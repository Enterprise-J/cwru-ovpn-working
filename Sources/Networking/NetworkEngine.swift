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
    private var journal: Journal!, written: Journal?
    private var flushPending = false
    private var owedMigration: Bool?
    private struct ServiceKey: Hashable {
        let id: String, kind: ServiceProtocol
        init(_ change: ServiceChange) { id = change.serviceID; kind = change.kind }
    }
    private var unreturned = Set<ServiceKey>()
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
        self.written = journal
        self.flushPending = !journal.resolverDomains.isEmpty || journal.dnsWithdrawal != nil || journal.serviceChanges.contains { $0.kind == .dns }
    }

    private func save(_ candidate: Journal) throws {
        let growing = candidate.grows(from: journal)
        if growing { try Task.checkCancellation() }
        else { journal = candidate }
        if rewriting && written != candidate {
            do { try JournalStore.write(candidate, durable: growing || written == nil, in: root, holding: lock) }
            catch { written = nil; throw error }
            written = candidate
        }
        if growing { journal = candidate }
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
        let configured = DNSPublication.addresses(service.dnsServers)
        let servers = configured.isEmpty ? try DNSPublication.addresses(system.dynamicDNS(serviceID: service.serviceID, dhcpOnly: false).servers) : configured
        let captured = try defaults ?? system.resolvers().filter { !$0.isScoped && $0.isDefault }.flatMap(\.searchDomains).map(NetworkValidation.normalizedDomain).uniqued()
        return Baseline(path: path, id: service.serviceID, configured: configured, servers: servers,
                        domains: service.searchDomains.map(NetworkValidation.normalizedDomain).uniqued(), defaults: captured, ipv6Mode: service.ipv6Mode)
    }

    package func open(session: UUID, owner: uid_t, mode: AppTunnelMode) throws -> PhysicalNetwork {
        journal = Journal(session: session, owner: owner)
        let (network, service) = try capture()
        baseline = try readBaseline(network, service)
        self.mode = mode
        try save(journal)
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
        let servers = DNSPublication.addresses(servers)
        guard !servers.isEmpty else { return }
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

    private func replace(_ change: ServiceChange, live: ProtocolConfiguration, with desired: ProtocolConfiguration) throws {
        try Task.checkCancellation()
        if change.kind == .dns { flushPending = true }
        let key = ServiceKey(change)
        do { try system.replace(serviceID: change.serviceID, kind: change.kind, expected: live, desired: desired) }
        catch { unreturned.insert(key); throw error }
        unreturned.remove(key)
    }

    @discardableResult
    private func restoreChange(_ change: ServiceChange) throws -> Bool {
        guard let live = try system.configuration(serviceID: change.serviceID, kind: change.kind) else { return false }
        guard try live.matches(change.original, for: change.kind) || live.matches(change.desired, for: change.kind)
            || live.matches(change.previous, for: change.kind) else { throw NetworkFailure.conflict }
        try replace(change, live: live, with: change.original)
        return true
    }

    private func restored(_ change: ServiceChange) throws -> Bool {
        guard let live = try system.configuration(serviceID: change.serviceID, kind: change.kind) else { return true }
        return try live.matches(change.original, for: change.kind)
    }

    private func migrate(_ path: PhysicalNetwork, _ service: PhysicalService) throws {
        guard let old = baseline else {
            baseline = try readBaseline(path, service)
            return
        }
        let serviceChanged = old.id != service.serviceID
        let pathChanged = old.path != path
        let refreshService = mode == .split && journal.dnsWithdrawal == nil
        let next: Baseline
        if serviceChanged || (pathChanged && refreshService) {
            next = try readBaseline(path, service)
        } else if pathChanged {
            next = Baseline(path: path, id: old.id, configured: old.configured, servers: old.servers,
                            domains: old.domains, defaults: [], ipv6Mode: old.ipv6Mode)
        } else {
            guard refreshService else { return }
            next = try readBaseline(path, service, keeping: old.defaults)
            guard DNSPublication.identities(old.configured) != DNSPublication.identities(next.configured)
                    || DNSPublication.identities(old.servers) != DNSPublication.identities(next.servers)
                    || old.domains != next.domains || old.ipv6Mode != next.ipv6Mode else { return }
        }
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
        owedMigration = owedMigration == true || serviceChanged || pathChanged
    }

    package func protectTransport(_ address: String) -> TransportProtection {
        guard let ip = TransportRoute.usableAddress(address) else {
            return .refused("The VPN transport endpoint \(address: address) is not a usable IPv4 address.")
        }
        let address = IPRoute.ipv4String(fromAddress: ip)
        do {
            try Task.checkCancellation()
            let (path, service) = try capture()
            try migrate(path, service)
            let claim = TransportRoute(address: address, gateway: path.gateway, interface: path.interface)
            let spec = TransportRoute.spec(for: ip, gateway: path.gateway, interface: path.interface)
            var entries = try system.routes(AF_INET)
            for entry in entries where entry.occupies(spec) && !entry.isKernelCacheEntry && !entry.matches(spec) {
                guard journal.transportRoutes.contains(where: { entry.matches($0.spec) }) else { throw occupied(spec) }
            }
            entries = try removeTransport(journal.transportRoutes.filter { $0 != claim }, from: entries)
            if !journal.transportRoutes.contains(claim) {
                guard journal.transportRoutes.count < 4 else { throw NetworkFailure.capacity }
                var candidate = journal!
                candidate.transportRoutes.append(claim)
                try save(candidate)
            }
            try delete(spec, from: entries)
            try Task.checkCancellation()
            try system.add(spec)
            guard try system.routes(AF_INET).filter({ $0.matches(spec) }).count == 1 else {
                throw NetworkFailure(spec.installFailure)
            }
            try save(journal)
            try Task.checkCancellation()
            defer { owedMigration = nil }
            return .ready(path, transportAddresses: transportAddresses(on: path), migrated: owedMigration != nil)
        } catch is CancellationError { return .cancelled }
        catch { return .refused(Message(error)) }
    }

    private func inputs(_ tunnel: TunnelSnapshot, pushed: [String], full: [String]) throws -> HealthInputs {
        let base = baseline!
        let servers = try base.configured.isEmpty && journal.dnsWithdrawal != nil
            ? DNSPublication.addresses(system.dynamicDNS(serviceID: base.id, dhcpOnly: true).servers) : base.servers
        return HealthInputs(tunnelName: tunnel.name, tunnelIndex: tunnel.index, vpnIPv4: tunnel.vpnIPv4, vpnIPv6: tunnel.vpnIPv6,
                            physicalInterface: base.path.interface, physicalGateway: base.path.gateway, physicalServiceID: base.id,
                            baselineServers: servers, baselineSearchDomains: base.domains, baselineDefaultSearchDomains: base.defaults,
                            pushedServers: pushed, pushedSearchDomains: tunnel.dns.searchDomains,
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

    private struct TunnelMissing: Error {}

    private static func checkedObservation(_ system: any SystemNetwork, root: StateRoot, mode: AppTunnelMode,
                                           policy: CampusNetworkPolicy, inputs: HealthInputs) throws -> NetworkObservation {
        let view = try observe(system, root: root, mode: mode, policy: policy, inputs: inputs)
        guard view.interfaces.contains(where: { $0.name == inputs.tunnelName && $0.index == inputs.tunnelIndex }) else { throw TunnelMissing() }
        return view
    }

    private func observation(_ mode: AppTunnelMode, _ inputs: HealthInputs) throws -> NetworkObservation {
        try Self.checkedObservation(system, root: root, mode: mode, policy: policy, inputs: inputs)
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
        if try live.matches(change.desired, for: kind) {
            guard unreturned.contains(ServiceKey(change)) else { return }
        } else if try !live.matches(change.previous, for: kind) && !live.matches(change.original, for: kind) {
            throw NetworkFailure.conflict
        }
        try replace(change, live: live, with: change.desired)
    }

    private func stableIPv6(_ inputs: HealthInputs) async throws {
        let deadline = clock.now + .milliseconds(2500)
        let system = system, policy = policy, root = root
        let safe = try await converge(until: deadline, clock: clock, wakeOn: system.changes(), resample: .milliseconds(50), consecutive: 2) {
            let observation = try Self.checkedObservation(system, root: root, mode: .full, policy: policy, inputs: inputs)
            let assessment = PolicyAssessment(mode: .full, policy: policy, inputs: inputs, observation: observation, settling: false)
            if let fault = assessment.routingFault { throw NetworkFailure(fault) }
            return assessment.ipv6Fault == nil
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
            let retained = Set(desired + (signInPending ? CampusNetworkPolicy.bootstrapDomains : []))
            let stale = try scan().domainsToRecover.filter { !retained.contains($0) }
            try files.remove(stale) { flushPending = true }
        }
    }

    private func awaitPublication(_ failure: NetworkFailure, matches: @Sendable () throws -> Bool) async throws {
        let clean = try await converge(until: clock.now + .seconds(2), clock: clock, wakeOn: system.changes(),
                                       resample: .milliseconds(200), matches)
        guard clean else { throw failure }
    }

    private func finishSplit(_ inputs: HealthInputs, matches: @Sendable ([ActiveDNSResolver], ResolverScan, [String]) throws -> Bool) async throws {
        try await awaitPublication(.splitDNS) { [system, files] in
            try matches(system.resolvers(), files.scan(), system.dynamicDNS(serviceID: inputs.physicalServiceID, dhcpOnly: true).domains)
        }
        let view = try observation(.split, inputs)
        guard try matches(view.resolvers, view.resolverFiles, view.dhcpSearchDomains) else { throw NetworkFailure.splitDNS }
        for entry in assess(.split, inputs, view).unexpectedRoutes {
            try Task.checkCancellation()
            try system.delete(.init(destination: entry.destination, target: .interface(inputs.tunnelName),
                                    scopedTo: entry.flags.contains(.interfaceScope) ? inputs.tunnelName : nil))
        }
        for change in journal.serviceChanges where change.kind == .ipv6 { try restoreChange(change) }
        for prefix in journal.ipv6Rejects { try delete(.reject(prefix), from: view.ipv6) }
    }

    package func enforce(_ requested: AppTunnelMode, tunnel: TunnelSnapshot, signInPending: Bool) async -> EnforceResult {
        do {
            try Task.checkCancellation()
            guard try system.interfaces().contains(where: { $0.name == tunnel.name && $0.index == tunnel.index }) else { return .tunnelMissing }
            let rawPushed = tunnel.dns.servers.sorted { $0.priority < $1.priority }.flatMap(\.addresses)
            let path: PhysicalNetwork, service: PhysicalService
            do { (path, service) = try capture() }
            catch {
                guard baseline != nil else { return .failed(Message(error)) }
                let input = try inputs(tunnel, pushed: rawPushed, full: lastFullServers)
                let check = try assess(mode, input, observation(mode, input), settling: true)
                return check.isSafeWhileSettling ? .settling(Message(error)) : .failed(check.failure!)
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

            try migrate(path, service)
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
            guard let pushed = DNSPublication.checkedAddresses(rawPushed) else {
                throw requested == .split ? NetworkFailure.splitDNS : NetworkFailure.fullDNS
            }
            var input = try inputs(tunnel, pushed: pushed, full: requested == .split ? [] : lastFullServers)
            var view = try observation(requested, input)
            let missing = assess(requested, input, view).missingRoutes
            for spec in missing.sorted(by: { $0.scopedTo != nil && $1.scopedTo == nil }) {
                let entries: [RouteEntry] = if case .ipv6 = spec.destination { view.ipv6 } else { view.ipv4 }
                try add(spec, observing: entries)
            }
            view = try observation(requested, input)
            let assessment = assess(requested, input, view)
            if let fault = assessment.preDNSFault { throw NetworkFailure(fault) }
            guard let policyServers = DNSPublication.checkedAddresses(policy.dnsServers) else {
                throw requested == .split ? NetworkFailure.splitDNS : NetworkFailure.fullDNS
            }
            let matchesSplit: @Sendable ([ActiveDNSResolver], ResolverScan, [String]) throws -> Bool = {
                [policy, input, known = journal.resolverDomains, withdrawal = journal.dnsWithdrawal] resolvers, files, dhcpDomains in
                if let error = files.failure { throw NetworkFailure(error) }
                return DNSPublication.split(resolvers, files: files, policy: policy, retained: desired, known: known,
                                            vpnServers: input.pushedServers, vpnDomains: input.pushedSearchDomains,
                                            baselineServers: input.baselineServers, baselineDomains: input.baselineSearchDomains + input.baselineDefaultSearchDomains,
                                            dhcpDomains: dhcpDomains, pendingServers: withdrawal?.servers ?? [], pendingDomains: withdrawal?.searchDomains ?? []) == .matches
            }
            if requested == .full {
                for prefix in journal.ipv6Rejects { try add(RouteSpec.reject(prefix), observing: view.ipv6) }
                try apply(.ipv6, id: service.serviceID)
                try await stableIPv6(input)
                let options = input.pushedServers.isEmpty ? policyServers : input.pushedServers
                let servers = try options.filter { try NetworkObservation.through(tunnel.name, $0, lookup: system.lookup) }
                guard !servers.isEmpty else { throw NetworkFailure.fullDNS }
                let domains = input.pushedSearchDomains.isEmpty ? policy.dnsDomains : input.pushedSearchDomains
                candidate = journal
                let live = try configuration(service.serviceID, .dns)
                try prepare(&candidate, id: service.serviceID, kind: .dns, live: live, desired: live.replacingDNS(servers: servers, domains: domains))
                candidate.dnsWithdrawal = .init(serviceID: service.serviceID, servers: DNSPublication.addresses((candidate.dnsWithdrawal?.servers ?? []) + servers),
                                                searchDomains: ((candidate.dnsWithdrawal?.searchDomains ?? []) + domains).uniqued(),
                                                baselineServers: baseline!.configured, baselineSearchDomains: input.baselineSearchDomains,
                                                baselineDefaultSearchDomains: input.baselineDefaultSearchDomains)
                try save(candidate)
                input = try inputs(tunnel, pushed: pushed, full: servers)
                try publish(desired, servers: servers, full: true, signInPending: signInPending)
                try await awaitPublication(.fullDNS) { [system, policy, input] in
                    let resolvers = try system.resolvers()
                    let ips = resolvers.flatMap(\.nameServers).uniqued()
                    let routed = try Set(ips.filter { try NetworkObservation.through(input.tunnelName, $0, lookup: system.lookup) })
                    return DNSPublication.full(resolvers, policyServers: policy.dnsServers, pushedServers: input.pushedServers,
                                               servers: input.fullServers, domains: desired, throughTunnel: routed.contains) == .matches
                }
            } else {
                try publish(desired, servers: policyServers, full: false, signInPending: signInPending)
                try await finishSplit(input, matches: matchesSplit)
            }
            view = try observation(requested, input)
            if let fault = assess(requested, input, view).failure { throw NetworkFailure(fault) }
            if !signInPending && view.resolverFiles.managed.keys.contains(where: { CampusNetworkPolicy.bootstrapDomains.contains($0) }) {
                throw NetworkFailure.splitDNS
            }
            if requested == .split, try !matchesSplit(view.resolvers, view.resolverFiles, view.dhcpSearchDomains) { throw NetworkFailure.splitDNS }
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
            try save(candidate)
            lastFullServers = input.fullServers
            mode = requested
            try Task.checkCancellation()
            defer { owedMigration = nil }
            return owedMigration.map { .migrated(input, physicalIndex: path.index, transportAffecting: $0) } ?? .ok(input)
        } catch is CancellationError { return .cancelled }
        catch is TunnelMissing { return .tunnelMissing }
        catch { return .failed(Message(error)) }
    }

    private struct WithdrawalResult {
        var issue: Message?
        var returned = Set<ServiceKey>()
        var publishedClean = false
        var domains: [String]

        mutating func record(_ error: any Error) {
            if issue == nil { issue = Message(error) }
        }
    }

    private func withdraw(_ known: [String]) async -> WithdrawalResult {
        var result = WithdrawalResult(domains: known)
        for change in journal.serviceChanges where change.kind == .dns {
            do { if try restoreChange(change) { result.returned.insert(ServiceKey(change)) } }
            catch { result.record(error) }
        }
        do { result.domains = try (known + scan().domainsToRecover).uniqued() }
        catch { result.record(error) }
        do { try files.remove(result.domains) { flushPending = true } }
        catch { result.record(error) }
        do { try flush() } catch { result.record(error) }
        do {
            try await awaitPublication(.splitDNS) { [system, files, policy, withdrawal = journal.dnsWithdrawal, domains = result.domains] in
                let resolvers = try system.resolvers()
                let scan = files.scan()
                if let error = scan.failure { throw NetworkFailure(error) }
                let baseline: [String], dhcpDomains: [String]
                if let withdrawal {
                    let dhcp = try system.dynamicDNS(serviceID: withdrawal.serviceID, dhcpOnly: true)
                    baseline = withdrawal.baselineServers.isEmpty ? dhcp.servers : withdrawal.baselineServers
                    dhcpDomains = dhcp.domains
                } else { baseline = []; dhcpDomains = [] }
                return DNSPublication.split(resolvers, files: scan, policy: policy, retained: [], known: domains,
                                            vpnServers: [], vpnDomains: [], baselineServers: baseline,
                                            baselineDomains: (withdrawal?.baselineSearchDomains ?? []) + (withdrawal?.baselineDefaultSearchDomains ?? []),
                                            dhcpDomains: dhcpDomains, pendingServers: withdrawal?.servers ?? [], pendingDomains: withdrawal?.searchDomains ?? [],
                                            checkDefault: withdrawal != nil) == .matches
            }
            result.publishedClean = true
        } catch { result.record(error) }
        return result
    }

    package func withdrawDNS() async -> Message? {
        await withdraw(journal.resolverDomains).issue
    }

    package func restore(renewDHCP: Bool) async -> Message? {
        var last: Message?, known = journal.resolverDomains
        for _ in 0..<2 {
            var failure: Message?
            @discardableResult
            func attempt<T>(_ action: () throws -> T) -> T? {
                do { return try action() }
                catch { if failure == nil { failure = Message(error) }; return nil }
            }
            func undoRoutes(_ specs: [RouteSpec], family: Int32) {
                guard !specs.isEmpty, let entries = attempt({ try system.routes(family) }) else { return }
                for spec in specs { attempt { try delete(spec, from: entries) } }
            }
            if renewDHCP, let id = journal.physical?.serviceID {
                attempt { try system.refreshDHCP(serviceID: id) }
            }
            let dns = await withdraw(known)
            known = dns.domains
            if failure == nil { failure = dns.issue }
            undoRoutes(journal.ipv6Rejects.map(RouteSpec.reject), family: AF_INET6)
            var returned = dns.returned
            for change in journal.serviceChanges where change.kind == .ipv6 {
                attempt { if try restoreChange(change) { returned.insert(ServiceKey(change)) } }
            }
            undoRoutes(journal.transportRoutes.map(\.spec), family: AF_INET)

            var restored = Set<ServiceKey>()
            for change in journal.serviceChanges {
                attempt {
                    let key = ServiceKey(change)
                    if let live = try system.configuration(serviceID: change.serviceID, kind: change.kind) {
                        guard returned.contains(key) else { return }
                        guard try live.matches(change.original, for: change.kind) else { throw NetworkFailure.conflict }
                    }
                    restored.insert(key)
                }
            }
            let files = attempt { try scan() }
            let ipv6 = attempt { try system.routes(AF_INET6) }
            let ipv4 = attempt { try system.routes(AF_INET) }

            var candidate = journal!
            if let ipv6 { candidate.ipv6Rejects.removeAll { half in !ipv6.contains { $0.matches(.reject(half)) } } }
            if let ipv4 {
                candidate.transportRoutes.removeAll { claim in !ipv4.contains { $0.matches(claim.spec) } }
                if failure == nil, let leftover = candidate.transportRoutes.first { failure = leftover.deletionFailure.message }
            }
            candidate.serviceChanges.removeAll { restored.contains(ServiceKey($0)) && ($0.kind != .dns || !flushPending) }
            if let files, !flushPending && dns.publishedClean {
                candidate.resolverDomains.removeAll { files.managed[$0] == nil && !files.stagedDomains.contains($0) }
            }
            if !flushPending && dns.publishedClean && candidate.resolverDomains.isEmpty && !candidate.serviceChanges.contains(where: { $0.kind == .dns }) {
                candidate.dnsWithdrawal = nil
            }
            let clean = failure == nil && !candidate.hasClaims
            if clean { candidate.physical = nil }
            try? save(candidate)
            if clean { return nil }
            last = failure ?? "The network changes could not be restored."
        }
        return last
    }

    package func retire(keepingEmptyJournal: Bool) throws {
        guard let journal else { return }
        guard !journal.hasClaims else { throw NetworkFailure("The network changes could not be restored.") }
        if keepingEmptyJournal { try save(Journal(session: journal.session, owner: journal.owner)) }
        else if rewriting {
            defer { written = nil }
            try JournalStore.remove(in: root, holding: lock)
        }
    }

    package func probe(_ tunnel: TunnelSnapshot) async -> String? {
        await ReachabilityProbe.run(hosts: Array(policy.dnsServers.prefix(2)), interfaceIndex: tunnel.index)
    }
}
