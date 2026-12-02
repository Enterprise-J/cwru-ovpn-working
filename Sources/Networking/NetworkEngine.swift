import Darwin
import Dispatch
import Foundation
import Model
import SystemAccess

package actor NetworkEngine: NetworkControlling {
    private let queue = DispatchSerialQueue(label: "cwru-ovpn.network")
    package nonisolated var unownedExecutor: UnownedSerialExecutor { queue.asUnownedSerialExecutor() }
    private let system: any SystemNetwork, root: StateRoot, policy: CampusNetworkPolicy, clock: any SessionClock
    private let lock: LifecycleLock, rewriting: Bool, files: ResolverDirectory
    private var journal: Journal!, persisted: Journal?
    private enum WriteState { case confirmed, refused, uncertain }
    private var writeState = WriteState.confirmed, flushPending = false
    private var baseline: Baseline?, mode: AppTunnelMode = .split
    private var lastFullServers = [String]()

    private struct Baseline {
        let path: PhysicalNetwork, id: String
        let configured: [String], servers: [String], domains: [String], defaults: [String], ipv6Mode: String?
    }

    package init(system: any SystemNetwork, root: StateRoot, policy: CampusNetworkPolicy, clock: any SessionClock, holding lock: LifecycleLock) {
        self.system = system
        self.root = root
        self.policy = policy
        self.clock = clock
        self.lock = lock
        self.rewriting = true
        self.files = ResolverDirectory(root: root)
    }

    package init(recovering journal: Journal, rewriting: Bool, system: any SystemNetwork, root: StateRoot,
                 policy: CampusNetworkPolicy, clock: any SessionClock, holding lock: LifecycleLock) {
        self.system = system
        self.root = root
        self.policy = policy
        self.clock = clock
        self.lock = lock
        self.rewriting = rewriting
        self.files = ResolverDirectory(root: root)
        self.journal = journal
        self.persisted = journal
    }

    private func save(_ candidate: Journal) throws {
        try Task.checkCancellation()
        let growing = writeState == .uncertain || (persisted.map(candidate.grows) ?? true)
        if rewriting && (writeState == .uncertain || candidate != persisted) {
            do { try JournalStore.write(candidate, durable: growing, in: root, holding: lock) }
            catch {
                journal = candidate
                if writeState != .uncertain { writeState = error is NetworkFailure ? .refused : .uncertain }
                throw error
            }
            persisted = candidate
            writeState = .confirmed
        } else if !rewriting && growing { throw NetworkFailure.capacity }
        journal = candidate
    }

    private func reconcileWrite() throws {
        switch writeState {
        case .confirmed: return
        case .refused:
            journal = persisted
            writeState = .confirmed
            return
        case .uncertain: break
        }
        switch JournalStore.read(in: root) {
        case .loaded(let disk, 0) where disk.session == journal.session && disk.owner == journal.owner:
            persisted = disk
            journal = disk
        case .unreadable(let error): throw NetworkFailure(error)
        default: throw NetworkFailure("The recovery record holds entries that are not valid.")
        }
    }

    private func capture() throws -> (PhysicalNetwork, PhysicalService) {
        func usable(_ name: String, _ gateway: String) -> Bool {
            NetworkValidation.isSafeInterfaceName(name) && !NetworkValidation.isNonPhysicalUplinkInterface(name) && NetworkValidation.isValidIPv4Address(gateway)
        }
        let name: String, gateway: String
        if let route = try system.lookup("default"), !route.isRejected, let ip = route.gateway, usable(route.interface, ip) {
            (name, gateway) = (route.interface, ip)
        } else {
            var candidates = try system.routes(AF_INET).compactMap { entry -> (String, String, Bool)? in
                guard case .ipv4(let route) = entry.destination, route.prefixLength == 0, !entry.flags.blocksTraffic,
                      case .address(let gateway) = entry.gateway, usable(entry.interface, gateway) else { return nil }
                return (entry.interface, gateway, entry.flags.contains(.interfaceScope))
            }
            if candidates.contains(where: { !$0.2 }) { candidates.removeAll { $0.2 } }
            let selected = candidates.count == 1 ? candidates.first : try system.primaryInterface().flatMap { primary in candidates.first { $0.0 == primary } }
            guard let selected else { throw NetworkFailure.physical }
            (name, gateway) = (selected.0, selected.1)
        }
        guard let interface = try system.interfaces().first(where: { $0.name == name }), let service = try system.activeService(on: name) else {
            throw NetworkFailure.physical
        }
        return (PhysicalNetwork(gateway: gateway, interface: name, index: interface.index), service)
    }

    private func readBaseline(_ path: PhysicalNetwork, _ service: PhysicalService, keeping defaults: [String]? = nil) throws -> Baseline {
        let servers = service.dnsServers.isEmpty ? try system.dynamicDNS(serviceID: service.serviceID, dhcpOnly: false).servers : service.dnsServers
        let captured = try defaults ?? system.resolvers().filter { !$0.isScoped && $0.isDefault }.flatMap(\.searchDomains).map(NetworkValidation.normalizedDomain).uniqued()
        return Baseline(path: path, id: service.serviceID, configured: DNSPublication.addresses(service.dnsServers), servers: DNSPublication.addresses(servers),
                        domains: service.searchDomains.map(NetworkValidation.normalizedDomain).uniqued(), defaults: captured, ipv6Mode: service.ipv6Mode)
    }

    package func open(session: UUID, owner: uid_t, mode: AppTunnelMode) throws -> PhysicalNetwork {
        let (network, service) = try capture()
        baseline = try readBaseline(network, service)
        self.mode = mode
        try save(Journal(session: session, owner: owner))
        return network
    }

    package func changes() -> AsyncStream<NetworkChange> { system.changes() }

    private func scan() throws -> ResolverScan {
        let result = files.scan()
        if let error = result.failure { throw NetworkFailure(error) }
        return result
    }

    private func flush() throws {
        if flushPending {
            try system.flushDNS()
            flushPending = false
        }
    }

    private func dnsMutation(_ operation: () throws -> Void) throws {
        try Task.checkCancellation()
        try FileIO.withCleanup(operation, cleanup: {
            try Task.checkCancellation()
            try flush()
        })
    }

    package func installBootstrapResolvers(_ servers: [String]) throws {
        guard !servers.isEmpty else { return }
        try reconcileWrite()
        var candidate = journal!
        candidate.resolverDomains = try (candidate.resolverDomains + CampusNetworkPolicy.bootstrapDomains + scan().domainsToRecover).uniqued()
        try save(candidate)
        try dnsMutation { try files.install(CampusNetworkPolicy.bootstrapDomains, nameServers: servers) { flushPending = true } }
    }

    private func delete(_ spec: RouteSpec, from entries: [RouteEntry]) throws {
        guard entries.contains(where: { $0.matches(spec) }) else { return }
        try Task.checkCancellation()
        try system.delete(spec)
    }

    private func add(_ spec: RouteSpec, observing entries: [RouteEntry]) throws {
        guard !entries.contains(where: { $0.matches(spec) }) else { return }
        let replacingCache: Bool = if case .gateway = spec.target { true } else { false }
        if entries.contains(where: { $0.occupies(spec) && !(replacingCache && $0.isKernelCacheEntry) }) { throw occupied(spec) }
        try Task.checkCancellation()
        try system.add(spec)
    }

    private func occupied(_ spec: RouteSpec) -> NetworkFailure {
        NetworkFailure("Refusing to replace a pre-existing route for \(address: spec.destination.text) that is not owned by cwru-ovpn.")
    }

    private func removeTransport(_ claims: [TransportRoute], from entries: [RouteEntry]) throws -> [RouteEntry] {
        guard !claims.isEmpty else { return entries }
        for claim in claims { try delete(claim.spec, from: entries) }
        let after = try system.routes(AF_INET)
        journal.transportRoutes.removeAll { claim in claims.contains(claim) && !after.contains { $0.matches(claim.spec) } }
        return after
    }

    private func transportAddresses(on path: PhysicalNetwork) -> [String] {
        journal.transportRoutes.filter { $0.gateway == path.gateway && $0.interface == path.interface }.map(\.address)
    }

    private func restoreChange(_ change: ServiceChange) throws {
        guard let live = try system.configuration(serviceID: change.serviceID, kind: change.kind) else { return }
        guard try live.matches(change.original, for: change.kind) || live.matches(change.desired, for: change.kind)
            || live.matches(change.previous, for: change.kind) else { throw NetworkFailure.conflict }
        try Task.checkCancellation()
        if change.kind == .dns { flushPending = true }
        try system.replace(serviceID: change.serviceID, kind: change.kind, expected: live, desired: change.original)
    }

    private func restored(_ change: ServiceChange) throws -> Bool {
        guard let live = try system.configuration(serviceID: change.serviceID, kind: change.kind) else { return true }
        return try live.matches(change.original, for: change.kind)
    }

    private func migrate(_ path: PhysicalNetwork, _ service: PhysicalService) throws -> Bool? {
        guard let old = baseline else {
            baseline = try readBaseline(path, service)
            return nil
        }
        let serviceChanged = old.id != service.serviceID
        let pathChanged = old.path != path
        if serviceChanged {
            for change in journal.serviceChanges where change.serviceID == old.id {
                if change.kind == .dns { try dnsMutation { try restoreChange(change) } }
                else { try restoreChange(change) }
                guard try restored(change) else { throw NetworkFailure.conflict }
                journal.serviceChanges.removeAll { $0.serviceID == old.id && $0.kind == change.kind }
            }
        }
        if serviceChanged || pathChanged {
            let obsolete = journal.transportRoutes.filter { $0.gateway != path.gateway || $0.interface != path.interface }
            if !obsolete.isEmpty {
                _ = try removeTransport(obsolete, from: system.routes(AF_INET))
                if let leftover = journal.transportRoutes.first(where: obsolete.contains) {
                    throw leftover.deletionFailure
                }
            }
        }
        let refreshService = mode == .split && journal.serviceChanges.allSatisfy { $0.kind != .dns }
        let next: Baseline
        if serviceChanged || (pathChanged && refreshService) {
            next = try readBaseline(path, service)
        } else if pathChanged {
            next = Baseline(path: path, id: old.id, configured: old.configured, servers: old.servers,
                            domains: old.domains, defaults: [], ipv6Mode: old.ipv6Mode)
        } else {
            guard refreshService else { return nil }
            next = try readBaseline(path, service, keeping: old.defaults)
            guard old.configured != next.configured || old.servers != next.servers || old.domains != next.domains
                    || old.ipv6Mode != next.ipv6Mode else { return nil }
        }
        if journal.physical != nil {
            var candidate = journal!
            candidate.physical = .init(interface: path.interface, serviceID: next.id)
            candidate.dnsWithdrawal?.serviceID = next.id
            candidate.dnsWithdrawal?.baselineServers = next.configured
            candidate.dnsWithdrawal?.baselineSearchDomains = next.domains
            candidate.dnsWithdrawal?.baselineDefaultSearchDomains = next.defaults
            try save(candidate)
        }
        baseline = next
        return serviceChanged || pathChanged
    }

    package func protectTransport(_ address: String) -> TransportProtection {
        guard TransportRoute.accepts(address) else { return .refused("The VPN transport endpoint \(address: address) is not a usable IPv4 address.") }
        do {
            try Task.checkCancellation()
            try reconcileWrite()
            let (path, service) = try capture()
            let migrated = try migrate(path, service) != nil
            let claim = TransportRoute(address: address, gateway: path.gateway, interface: path.interface), spec = claim.spec
            var entries = try system.routes(AF_INET)
            for entry in entries where entry.occupies(spec) && !entry.isKernelCacheEntry && !entry.matches(spec) {
                guard journal.transportRoutes.contains(where: { entry.matches($0.spec) }) else { throw occupied(spec) }
            }
            entries = try removeTransport(journal.transportRoutes.filter { $0 != claim }, from: entries)
            var candidate = journal!
            if !candidate.transportRoutes.contains(claim) {
                guard journal.transportRoutes.count < 4 else { throw NetworkFailure.capacity }
                candidate.transportRoutes.append(claim)
            }
            if writeState == .uncertain || persisted?.transportRoutes.contains(claim) != true { try save(candidate) }
            try delete(spec, from: entries)
            try Task.checkCancellation()
            try system.add(spec)
            guard try system.routes(AF_INET).filter({ $0.matches(spec) }).count == 1 else {
                throw NetworkFailure(spec.installFailure)
            }
            try Task.checkCancellation()
            try save(journal)
            return .ready(path, transportAddresses: transportAddresses(on: path), migrated: migrated)
        } catch is CancellationError { return .cancelled }
        catch { return .refused(Message(error)) }
    }

    private func inputs(_ tunnel: TunnelSnapshot, full: [String]) throws -> HealthInputs {
        let base = baseline!
        let servers = try base.configured.isEmpty && (journal.dnsWithdrawal != nil || journal.serviceChanges.contains { $0.kind == .dns && $0.serviceID == base.id })
            ? DNSPublication.addresses(system.dynamicDNS(serviceID: base.id, dhcpOnly: true).servers) : base.servers
        return HealthInputs(tunnelName: tunnel.name, tunnelIndex: tunnel.index, vpnIPv4: tunnel.vpnIPv4, vpnIPv6: tunnel.vpnIPv6,
                            physicalInterface: base.path.interface, physicalGateway: base.path.gateway, physicalServiceID: base.id,
                            baselineServers: servers, baselineSearchDomains: base.domains, baselineDefaultSearchDomains: base.defaults,
                            pushedServers: DNSPublication.addresses(tunnel.dns.addresses), pushedSearchDomains: tunnel.dns.searchDomains,
                            fullServers: full, transportAddresses: transportAddresses(on: base.path))
    }

    package static func observe(_ system: any SystemNetwork, root: StateRoot, mode: AppTunnelMode, policy: CampusNetworkPolicy, inputs: HealthInputs) throws -> NetworkObservation {
        let resolvers = try system.resolvers()
        let targets = PolicyAssessment.lookupTargets(mode: mode, policy: policy, inputs: inputs) + (mode == .full ? resolvers.flatMap(\.nameServers) : [])
        let lookups = try Dictionary(uniqueKeysWithValues: targets.uniqued().filter { !$0.utf8.contains(37) }.map { ($0, try system.lookup($0)) })
        return try NetworkObservation(ipv4: system.routes(AF_INET), ipv6: system.routes(AF_INET6), interfaces: system.interfaces(), resolvers: resolvers,
                                      resolverFiles: ResolverDirectory(root: root).scan(), lookups: lookups,
                                      physicalIPv6Mode: system.activeService(on: inputs.physicalInterface)?.ipv6Mode,
                                      dhcpSearchDomains: system.dynamicDNS(serviceID: inputs.physicalServiceID, dhcpOnly: true).domains)
    }

    private func observation(_ mode: AppTunnelMode, _ inputs: HealthInputs) throws -> NetworkObservation {
        try Self.observe(system, root: root, mode: mode, policy: policy, inputs: inputs)
    }

    private func assess(_ mode: AppTunnelMode, _ inputs: HealthInputs, _ observation: NetworkObservation, settling: Bool = false) -> PolicyAssessment {
        PolicyAssessment(mode: mode, policy: policy, inputs: inputs, observation: observation, settling: settling)
    }

    private func configuration(_ id: String, _ kind: ServiceProtocol) throws -> ProtocolConfiguration {
        guard let value = try system.configuration(serviceID: id, kind: kind) else { throw NetworkFailure("The network service was deleted.") }
        _ = try value.fields()
        return value
    }

    private func prepare(_ candidate: inout Journal, id: String, kind: ServiceProtocol, live: ProtocolConfiguration, desired: ProtocolConfiguration) throws {
        if let index = candidate.serviceChanges.firstIndex(where: { $0.serviceID == id && $0.kind == kind }) {
            let existing = candidate.serviceChanges[index]
            guard try [existing.original, existing.previous, existing.desired].contains(where: { try live.matches($0, for: kind) }) else {
                throw NetworkFailure.conflict
            }
            if try live.matches(desired, for: kind) && existing.desired.matches(desired, for: kind) { return }
            candidate.serviceChanges[index].previous = live
            candidate.serviceChanges[index].desired = desired
        } else if try !live.matches(desired, for: kind) {
            candidate.serviceChanges.append(.init(serviceID: id, kind: kind, original: live, previous: live, desired: desired))
        }
    }

    private func apply(_ kind: ServiceProtocol, id: String) throws {
        guard let change = journal.serviceChanges.first(where: { $0.kind == kind && $0.serviceID == id }) else { return }
        let live = try configuration(id, kind)
        guard try !live.matches(change.desired, for: kind) else { return }
        guard try live.matches(change.previous, for: kind) || live.matches(change.original, for: kind) else { throw NetworkFailure.conflict }
        try Task.checkCancellation()
        if kind == .dns { flushPending = true }
        try system.replace(serviceID: id, kind: kind, expected: live, desired: change.desired)
    }

    private func stableIPv6(_ inputs: HealthInputs) async throws {
        let deadline = clock.now + .milliseconds(2500)
        let system = system, policy = policy, root = root
        let claimed = journal.ipv6Rejects.map(RouteSpec.reject)
        let safe = try await converge(until: deadline, clock: clock, wakeOn: system.changes(), resample: .milliseconds(50), consecutive: 2) {
            let observation = try Self.observe(system, root: root, mode: .full, policy: policy, inputs: inputs)
            let assessment = PolicyAssessment(mode: .full, policy: policy, inputs: inputs, observation: observation, settling: false)
            return assessment.routingFault == nil && assessment.ipv6Fault == nil && claimed.allSatisfy { route in observation.ipv6.contains { $0.matches(route) } }
        }
        guard safe else { throw NetworkFailure("Failed to secure full-tunnel IPv6 traffic.") }
    }

    private func publish(_ desired: [String], servers: [String], full: Bool, signInPending: Bool) throws {
        try dnsMutation {
            try files.install(desired, nameServers: servers) { flushPending = true }
            if full { try apply(.dns, id: baseline!.id); flushPending = true }
            else {
                for change in journal.serviceChanges where change.kind == .dns { try restoreChange(change) }
            }
            let retained = DNSPublication.domains(desired + (signInPending ? CampusNetworkPolicy.bootstrapDomains : []))
            let stale = try scan().domainsToRecover.filter { !retained.contains(NetworkValidation.normalizedDomain($0)) }
            try files.remove(stale) { flushPending = true }
        }
    }

    private enum Publication {
        case full(HealthInputs), split(HealthInputs?, known: [String])
    }

    private func publication(_ request: Publication, retained: [String]) async throws {
        let deadline = clock.now + .seconds(2)
        let system = system, files = files, policy = policy, claim = journal!, original = baseline
        let clean = try await converge(until: deadline, clock: clock, wakeOn: system.changes(), resample: .milliseconds(200)) {
            let resolvers = try system.resolvers()
            switch request {
            case .full(let inputs):
                let ips = resolvers.flatMap(\.nameServers).uniqued()
                let routed = try Set(ips.filter { try NetworkObservation.through(inputs.tunnelName, $0, lookup: system.lookup) })
                return DNSPublication.full(resolvers, servers: inputs.fullServers, domains: retained, throughTunnel: routed.contains) == .matches
            case .split(let inputs, let known):
                let withdrawal = claim.dnsWithdrawal
                let service = try original == nil && withdrawal == nil ? claim.physical.flatMap { try system.activeService(on: $0.interface) } : nil
                let id = original?.id ?? withdrawal?.serviceID ?? service?.serviceID ?? claim.physical?.serviceID
                let dhcp = try id.map { try system.dynamicDNS(serviceID: $0, dhcpOnly: true) }
                let scan = files.scan()
                if let error = scan.failure { throw NetworkFailure(error) }
                let configured = original?.configured ?? withdrawal?.baselineServers ?? service?.dnsServers ?? []
                let servers = configured.isEmpty ? (withdrawal == nil ? inputs?.baselineServers : nil) ?? dhcp?.servers ?? [] : configured
                let domains = (original?.domains ?? withdrawal?.baselineSearchDomains ?? service?.searchDomains ?? [])
                    + (original?.defaults ?? withdrawal?.baselineDefaultSearchDomains ?? [])
                return DNSPublication.split(resolvers, files: scan, policy: policy, retained: retained, known: known,
                                            vpnServers: inputs?.pushedServers ?? [], vpnDomains: inputs?.pushedSearchDomains ?? [],
                                            baselineServers: servers, baselineDomains: domains, dhcpDomains: dhcp?.domains ?? [],
                                            pendingServers: withdrawal?.servers ?? [], pendingDomains: withdrawal?.searchDomains ?? [],
                                            checkDefault: id != nil) == .matches
            }
        }
        if !clean {
            switch request { case .full: throw NetworkFailure.fullDNS; case .split: throw NetworkFailure.splitDNS }
        }
    }

    package func enforce(_ requested: AppTunnelMode, tunnel: TunnelSnapshot, signInPending: Bool) async -> EnforceResult {
        do {
            try Task.checkCancellation()
            try reconcileWrite()
            guard try system.interfaces().contains(where: { $0.name == tunnel.name && $0.index == tunnel.index }) else { return .tunnelMissing }
            let path: PhysicalNetwork, service: PhysicalService
            do { (path, service) = try capture() }
            catch {
                guard baseline != nil else { return .failed(Message(error)) }
                let input = try inputs(tunnel, full: lastFullServers)
                let check = try assess(mode, input, observation(mode, input), settling: true)
                return check.isSafeWhileSettling ? .settling(Message(error)) : .failed(check.failure ?? Message(error))
            }
            var ipv6: ProtocolConfiguration?
            if requested == .full {
                let captured = try configuration(service.serviceID, .ipv6)
                if captured.enabled == true {
                    let method = try captured.ipv6Method
                    guard let method, ["automatic", "link-local only", "link local only", "linklocal", "off"].contains(method) else {
                        throw NetworkFailure("IPv6 mode on the physical network service is not supported because it cannot be safely disabled and restored. Use Automatic, Link-local, or Off.")
                    }
                }
                guard try !system.usesCLAT(path.interface) else {
                    throw NetworkFailure("Full tunnel is not supported on IPv6-only networks that reach IPv4 through NAT64/CLAT, because the translation path cannot be closed without cutting the VPN transport. Use split tunnel on this network.")
                }
                try tunnel.dns.validateForSystemDNS()
                ipv6 = captured
                _ = try configuration(service.serviceID, .dns)
            } else if tunnel.vpnIPv4 == nil { throw NetworkFailure("The fixed split-tunnel IPv4 policy requires a tunnel IPv4 address.") }

            let migration = try migrate(path, service)
            let desired = PolicyAssessment.domains(requested, policy: policy, ipv6: tunnel.vpnIPv6 != nil)
            var candidate = journal!
            candidate.physical = .init(interface: path.interface, serviceID: service.serviceID)
            candidate.resolverDomains = try (candidate.resolverDomains + desired + scan().domainsToRecover).uniqued()
            if let ipv6 {
                let entries = try system.routes(AF_INET6)
                for prefix in Journal.halves {
                    let spec = RouteSpec.reject(prefix)
                    if let occupant = entries.first(where: { $0.occupies(spec) }) {
                        guard occupant.matches(spec) else { throw occupied(spec) }
                    } else if !candidate.ipv6Rejects.contains(prefix) { candidate.ipv6Rejects.append(prefix) }
                }
                if ipv6.enabled == true {
                    try prepare(&candidate, id: service.serviceID, kind: .ipv6, live: ipv6, desired: ProtocolConfiguration(enabled: false, fields: ipv6.fields()))
                }
            }
            try save(candidate)
            var input = try inputs(tunnel, full: lastFullServers)
            var view = try observation(requested, input)
            let missing = assess(requested, input, view).missingRoutes
            for spec in missing.sorted(by: { $0.scopedTo != nil && $1.scopedTo == nil }) {
                let entries: [RouteEntry] = if case .ipv6 = spec.destination { view.ipv6 } else { view.ipv4 }
                try add(spec, observing: entries)
            }
            view = try observation(requested, input)
            let assessment = assess(requested, input, view)
            if let fault = assessment.preDNSFault { throw NetworkFailure(fault) }
            if requested == .full {
                for prefix in journal.ipv6Rejects { try add(RouteSpec.reject(prefix), observing: view.ipv6) }
                try apply(.ipv6, id: service.serviceID)
                try await stableIPv6(input)
                let options = input.pushedServers.isEmpty ? policy.dnsServers : input.pushedServers
                let servers = try options.filter { try NetworkObservation.through(tunnel.name, $0, lookup: system.lookup) }
                guard !servers.isEmpty else { throw NetworkFailure.fullDNS }
                let domains = input.pushedSearchDomains.isEmpty ? policy.dnsDomains : input.pushedSearchDomains
                candidate = journal
                let live = try configuration(service.serviceID, .dns)
                try prepare(&candidate, id: service.serviceID, kind: .dns, live: live, desired: live.replacingDNS(servers: servers, domains: domains))
                candidate.dnsWithdrawal = .init(serviceID: service.serviceID, servers: ((candidate.dnsWithdrawal?.servers ?? []) + servers).uniqued(),
                                                searchDomains: ((candidate.dnsWithdrawal?.searchDomains ?? []) + domains).uniqued(),
                                                baselineServers: baseline!.configured, baselineSearchDomains: input.baselineSearchDomains,
                                                baselineDefaultSearchDomains: input.baselineDefaultSearchDomains)
                try save(candidate)
                input = try inputs(tunnel, full: servers)
                try publish(desired, servers: servers, full: true, signInPending: signInPending)
                try await publication(.full(input), retained: desired)
            } else {
                try publish(desired, servers: policy.dnsServers, full: false, signInPending: signInPending)
                try await publication(.split(input, known: journal.resolverDomains), retained: desired)
                for half in PolicyAssessment.halves {
                    let spec = RouteSpec(destination: .ipv4(half), target: .interface(tunnel.name), scopedTo: nil)
                    try delete(spec, from: view.ipv4)
                }
                for change in journal.serviceChanges where change.kind == .ipv6 { try restoreChange(change) }
                try removeRejects()
                let after = try observation(requested, input)
                for entry in assess(requested, input, after).unexpectedRoutes where entry.interface == tunnel.name {
                    try Task.checkCancellation()
                    try system.delete(.init(destination: entry.destination, target: .interface(tunnel.name),
                                            scopedTo: entry.flags.contains(.interfaceScope) ? tunnel.name : nil))
                }
            }
            view = try observation(requested, input)
            if let fault = assess(requested, input, view).failure { throw NetworkFailure(fault) }
            if !signInPending && view.resolverFiles.managed.keys.contains(where: { CampusNetworkPolicy.bootstrapDomains.contains(NetworkValidation.normalizedDomain($0)) }) {
                throw NetworkFailure.splitDNS
            }
            candidate = journal
            candidate.resolverDomains.removeAll { view.resolverFiles.managed[$0] == nil && !view.resolverFiles.stagedDomains.contains($0) }
            if requested == .split {
                for change in candidate.serviceChanges {
                    guard try restored(change) else { throw NetworkFailure.conflict }
                }
                guard candidate.ipv6Rejects.allSatisfy({ prefix in !view.ipv6.contains { $0.matches(RouteSpec.reject(prefix)) } }) else {
                    throw NetworkFailure("Failed to restore full-tunnel default routes.")
                }
                candidate.serviceChanges.removeAll()
                candidate.ipv6Rejects.removeAll()
                candidate.dnsWithdrawal = nil
            }
            try Task.checkCancellation()
            try save(candidate)
            lastFullServers = requested == .full ? input.fullServers : []
            mode = requested
            return migration.map { .migrated(input, physicalIndex: path.index, transportAffecting: $0) } ?? .ok(input)
        } catch is CancellationError { return .cancelled }
        catch { return .failed(Message(error)) }
    }

    private func removeRejects() throws {
        let entries = try system.routes(AF_INET6)
        for prefix in journal.ipv6Rejects { try delete(RouteSpec.reject(prefix), from: entries) }
    }

    private struct WithdrawalResult {
        var issue: Message?
        var verifiedServices = Set<String>()
        var publishedClean = false
        var domains: [String]

        mutating func record(_ error: any Error) {
            if issue == nil { issue = Message(error) }
        }
    }

    private func withdraw(_ known: [String]) async -> WithdrawalResult {
        var result = WithdrawalResult(domains: known)
        for change in journal.serviceChanges where change.kind == .dns {
            do {
                try restoreChange(change)
                guard try restored(change) else { throw NetworkFailure.conflict }
                result.verifiedServices.insert(change.serviceID)
            } catch { result.record(error) }
        }
        do {
            result.domains = try (known + scan().domainsToRecover).uniqued()
            try files.remove(result.domains) { flushPending = true }
        } catch { result.record(error) }
        do { try flush() } catch { result.record(error) }
        do {
            try await publication(.split(nil, known: result.domains), retained: [])
            result.publishedClean = true
        } catch { result.record(error) }
        return result
    }

    package func withdrawDNS() async -> Message? {
        do { try reconcileWrite() } catch { return Message(error) }
        return await withdraw(journal.resolverDomains).issue
    }

    package func restore(renewDHCP: Bool) async -> Message? {
        var last: Message?, known = [String]()
        for _ in 0..<2 {
            do { try reconcileWrite() } catch { last = Message(error); continue }
            var failure: Message?
            func attempt(_ action: () throws -> Void) {
                do { try action() } catch { if failure == nil { failure = Message(error) } }
            }
            if renewDHCP, let id = journal.physical?.serviceID {
                attempt { try system.refreshDHCP(serviceID: id) }
            }
            let dns = await withdraw((known + journal.resolverDomains).uniqued())
            known = dns.domains
            if failure == nil { failure = dns.issue }
            attempt { try removeRejects() }
            var ipv6Verified = Set<String>()
            for change in journal.serviceChanges where change.kind == .ipv6 {
                attempt {
                    try restoreChange(change)
                    guard try restored(change) else { throw NetworkFailure.conflict }
                    ipv6Verified.insert(change.serviceID)
                }
            }
            attempt {
                _ = try removeTransport(journal.transportRoutes, from: system.routes(AF_INET))
                if let leftover = journal.transportRoutes.first { throw leftover.deletionFailure }
            }
            var candidate = journal!
            if dns.publishedClean {
                attempt {
                    let files = try scan()
                    candidate.resolverDomains.removeAll { files.managed[$0] == nil && !files.stagedDomains.contains($0) }
                }
                candidate.dnsWithdrawal = nil
            }
            attempt {
                let entries = try system.routes(AF_INET6)
                candidate.ipv6Rejects.removeAll { prefix in !entries.contains { $0.matches(RouteSpec.reject(prefix)) } }
            }
            candidate.serviceChanges.removeAll { ($0.kind == .dns ? dns.verifiedServices : ipv6Verified).contains($0.serviceID) }
            if !candidate.hasClaims && failure == nil { candidate.physical = nil }
            attempt { try save(candidate) }
            if failure == nil && !journal.hasClaims { return nil }
            last = failure ?? "The network changes could not be restored."
        }
        return last
    }

    package func retire(keepingEmptyJournal: Bool) throws {
        guard rewriting else { return }
        try reconcileWrite()
        guard !journal.hasClaims else { throw NetworkFailure("The network changes could not be restored.") }
        if keepingEmptyJournal { try save(Journal(session: journal.session, owner: journal.owner)) }
        else { try JournalStore.remove(in: root, holding: lock) }
    }

    package func probe(_ tunnel: TunnelSnapshot) async -> String? {
        await ReachabilityProbe.run(hosts: Array(policy.dnsServers.prefix(2)), interfaceIndex: tunnel.index)
    }
}
