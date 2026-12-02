import Darwin
import Foundation
import Model
import SystemAccess
import Synchronization
import TestSupport
import Testing
@testable import Networking

struct NetworkFixture {
    let root: StateRoot, owner: Account, lock: LifecycleLock, system: FakeSystemNetwork, engine: NetworkEngine
    let tunnel = Fixtures.tunnel

    var journal: Journal {
        get throws {
            guard case .loaded(let journal, 0) = JournalStore.read(in: root) else { throw JSONFault.invalid }
            return journal
        }
    }

    func enforce(_ mode: AppTunnelMode, pending: Bool = false) async throws -> HealthInputs {
        let result = await engine.enforce(mode, tunnel: tunnel, signInPending: pending)
        switch result {
        case .ok(let inputs), .migrated(let inputs, _, _): return inputs
        case .failed(let issue), .settling(let issue): throw NetworkFailure(issue)
        default: throw JSONFault.invalid
        }
    }

    func recover(renewDHCP: Bool = false) async -> RecoveryOutcome {
        await Recovery.run(holding: lock, renewDHCP: renewDHCP, in: root, system: system, policy: .fixed, clock: SystemClock())
    }

    func stopTunnel() { system.edit { $0.interfaces.removeAll { $0.name == tunnel.name }; $0.routes.removeAll { $0.interface == tunnel.name } } }
}

func withNetwork(_ mode: AppTunnelMode = .split, clock: any SessionClock = SystemClock(), policy: CampusNetworkPolicy = .fixed,
                 configure: (FakeSystemNetwork) throws -> Void = { _ in }, _ body: (NetworkFixture) async throws -> Void) async throws {
    try await Fixtures.withNetwork { root, owner, lock, system in
        try configure(system)
        let engine = NetworkEngine(system: system, root: root, policy: policy, clock: clock, holding: lock)
        _ = try await engine.open(session: UUID(), owner: owner.uid, mode: mode)
        try await body(NetworkFixture(root: root, owner: owner, lock: lock, system: system, engine: engine))
    }
}

struct EngineTests {
    private func ready(_ value: TransportProtection) throws -> (PhysicalNetwork, [String], Bool) {
        guard case let .ready(path, ips, migrated) = value else { throw JSONFault.invalid }
        return (path, ips, migrated)
    }

    @Test func transportLifecycle() async throws {
        try await withNetwork { f in
            let ip = "8.8.8.8", other = "1.1.1.2", claim = TransportRoute(address: ip, gateway: "192.168.1.1", interface: "en0")
            f.system.record { point in
                if point.operation == .add(claim.spec), !point.after { let claims = try f.journal.transportRoutes; #expect(claims == [claim]) }
            }
            #expect(try await ready(f.engine.protectTransport(ip)).1 == [ip])
            f.system.record()
            _ = try await ready(f.engine.protectTransport(ip))
            let writes = f.system.log.filter { !$0.after && [.delete(claim.spec), .add(claim.spec)].contains($0.operation) }.map(\.operation)
            #expect(writes == [.delete(claim.spec), .add(claim.spec)])
            f.system.edit { $0.routes.removeAll { $0.matches(claim.spec) } }
            let before = try f.journal.transportRoutes
            #expect(try await f.enforce(.split).transportAddresses == [ip])
            #expect(try f.journal.transportRoutes == before)
            #expect(f.system.snapshot.routes.contains { $0.matches(claim.spec) })
            #expect(try await ready(f.engine.protectTransport(other)).1 == [other])
            #expect(!f.system.snapshot.routes.contains { $0.matches(claim.spec) })
            #expect(try f.journal.transportRoutes.map(\.address) == [other])
        }
    }

    @Test func foreignRouteAndAdoption() async throws {
        try await withNetwork { f in
            let claim = TransportRoute(address: "8.8.8.8", gateway: "192.168.1.1", interface: "en0")
            let entry = RouteEntry(destination: claim.spec.destination, gateway: .address("192.168.1.222"), flags: [.gateway, .isStatic, .host, .interfaceScope], interface: "en0")
            f.system.edit { $0.routes.append(entry) }
            guard case .refused = await f.engine.protectTransport(claim.address) else { Issue.record("Accepted a foreign scoped route"); return }
            #expect(f.system.snapshot.routes.contains(entry))
            #expect(try f.journal.transportRoutes.isEmpty)
            f.system.edit { $0.routes.removeAll { $0 == entry } }
            try f.system.add(claim.spec)
            _ = try await ready(f.engine.protectTransport(claim.address))
            #expect(try f.journal.transportRoutes == [claim])
        }
    }

    @Test func refusedEndpoints() async throws {
        try await withNetwork { f in
            f.system.record()
            for endpoint in ["0.0.0.0", "127.0.0.1", "224.0.0.1", "255.255.255.255", "::1", "example.com", "198.051.100.0007"] {
                #expect(await f.engine.protectTransport(endpoint) == .refused("The VPN transport endpoint \(address: endpoint) is not a usable IPv4 address."))
            }
            #expect(f.system.log.isEmpty)
            #expect(try f.journal.transportRoutes.isEmpty)
            for n in 1...4 {
                f.system.edit { $0.preserveDeletes = true }
                _ = try await ready(f.engine.protectTransport("8.8.8.\(n)"))
            }
            #expect(await f.engine.protectTransport("8.8.8.5") == .refused(NetworkFailure.capacity.message))
            #expect(try f.journal.transportRoutes.count == 4)
        }
    }

    @Test func refusedGrowingWrite() async throws {
        try await withNetwork { f in
            let url = f.root.stateDirectory.appending(path: StateRoot.journalName)
            let old = try Data(contentsOf: url)
            try FileManager.default.removeItem(at: url)
            try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false)
            f.system.record()
            guard case .refused = await f.engine.protectTransport("8.8.8.8") else { Issue.record("Added route after failed claim write"); return }
            guard case .failed = await f.engine.enforce(.split, tunnel: f.tunnel, signInPending: false) else { Issue.record("Enforced after failed claim write"); return }
            #expect(!f.system.log.contains { if case .add = $0.operation { true } else { false } })
            try FileManager.default.removeItem(at: url)
            try old.write(to: url)
            #expect(chmod(url.path(percentEncoded: false), 0o600) == 0)
            #expect(try await f.enforce(.split).transportAddresses.isEmpty)
            #expect(try f.journal.transportRoutes.isEmpty)
            _ = try await ready(f.engine.protectTransport("8.8.8.8"))
            let retained = try f.journal
            #expect(retained.resolverDomains.contains("case.edu"))
            #expect(try await f.enforce(.split).transportAddresses == ["8.8.8.8"])
        }
    }

    @Test func writeOrder() async throws {
        try await withNetwork(.full) { f in
            let versions = Mutex([(ino_t, Journal)]())
            let path = f.root.stateDirectory.appending(path: StateRoot.journalName)
            let original = try #require(f.system.snapshot.configs["service-A"]?[.ipv6])
            let disabled = try ProtocolConfiguration(enabled: false, fields: original.fields())
            var candidate = try f.journal
            candidate.physical = .init(interface: "en0", serviceID: "service-A")
            candidate.resolverDomains = CampusNetworkPolicy.fixedDNSDomains
            candidate.ipv6Rejects = Journal.halves
            candidate.serviceChanges = [.init(serviceID: "service-A", kind: .ipv6, original: original, previous: original, desired: disabled)]
            let first = candidate
            @Sendable func sample() throws -> Journal {
                let j = try f.journal
                var info = stat()
                guard stat(path.path(percentEncoded: false), &info) == 0 else { throw SystemFailure() }
                versions.withLock { if $0.last?.0 != info.st_ino { $0.append((info.st_ino, j)) } }
                return j
            }
            f.system.record { point in
                let j = try sample()
                guard !point.after else { return }
                switch point.operation {
                case .add: #expect(j == first)
                case .replace(_, .dns):
                    #expect(j.dnsWithdrawal?.servers == CampusNetworkPolicy.fixedDNSServers)
                    #expect(j.serviceChanges.contains { $0.kind == .dns })
                    #expect(ResolverDirectory(root: f.root).scan().managed.count == 2)
                default: break
                }
            }
            _ = try await f.enforce(.full)
            _ = try sample()
            let changes = versions.withLock { $0.map(\.1).filter(\.hasClaims) }
            #expect(changes.count == 2)
        }
    }

    @Test func bootstrapLifetime() async throws {
        try await withNetwork { f in
            try await f.engine.installBootstrapResolvers(["1.1.1.1", "001.001.001.001"])
            _ = try await f.enforce(.split, pending: true)
            let dir = ResolverDirectory(root: f.root)
            let managed = dir.scan().managed
            #expect(CampusNetworkPolicy.bootstrapDomains.allSatisfy { managed[$0] == dir.contents(domain: $0, nameServers: ["1.1.1.1"]) })
            _ = try await f.enforce(.split)
            #expect(Set(dir.scan().managed.keys).isDisjoint(with: CampusNetworkPolicy.bootstrapDomains))
        }
    }

    @Test func canonicalPolicyServers() async throws {
        let servers = ["1.1.1.1", "001.001.001.001"]
        let policy = CampusNetworkPolicy(ipv4Routes: ["1.1.1.1/32"], dnsDomains: ["case.edu"], dnsServers: servers)
        try await withNetwork(policy: policy) { f in
            _ = try await f.enforce(.split)
            let files = ResolverDirectory(root: f.root)
            #expect(files.scan().managed["case.edu"] == files.contents(domain: "case.edu", nameServers: ["1.1.1.1"]))
            let input = try await f.enforce(.full)
            #expect(input.fullServers == ["1.1.1.1"])
            let journal = try f.journal
            let change = try #require(journal.serviceChanges.first { $0.kind == .dns })
            #expect(try change.desired.fields()?["ServerAddresses"] as? [String] == ["1.1.1.1"])
            #expect(journal.dnsWithdrawal?.servers == ["1.1.1.1"])
            #expect(!f.system.log.contains { $0.operation == .lookup(servers[1]) })
        }
    }

    @Test func boundedZonedServerWrites() async throws {
        let name = "utun12345", server = "2001:abcd:1234:5678:9abc:def0::1234%utun12345"
        let equivalent = "2001:ABCD:1234:5678:9ABC:DEF0::1234%utun12345"
        try await withNetwork(.full) { f in
            f.system.edit { state in
                state.interfaces = state.interfaces.map {
                    $0.name == f.tunnel.name ? .init(name: name, index: $0.index, ipv4: $0.ipv4, hasIPv6: $0.hasIPv6) : $0
                }
            }
            let files = ResolverDirectory(root: f.root)
            try await f.engine.installBootstrapResolvers([server, equivalent])
            #expect(files.scan().managed["openvpn.com"] == files.contents(domain: "openvpn.com", nameServers: [server]))
            for spelling in [server, equivalent] {
                let result = await f.engine.enforce(.full, tunnel: f.tunnel(name: name, servers: [spelling]), signInPending: false)
                guard case .ok(let input) = result else { Issue.record("Full enforcement refused the bounded zoned server"); return }
                #expect(input.pushedServers == [spelling] && input.fullServers == [spelling])
                #expect(files.scan().managed["case.edu"] == files.contents(domain: "case.edu", nameServers: [spelling]))
                let journal = try f.journal
                let dns = try #require(journal.serviceChanges.first { $0.kind == .dns })
                #expect(try dns.desired.fields()?["ServerAddresses"] as? [String] == [spelling])
                #expect(journal.dnsWithdrawal?.servers == [server])
            }
        }
    }

    @Test func splitRejectsInvalidPushedServer() async throws {
        let base = "fe80:0000:0000:0000:0000:0000:0000:0001"
        let valid = base + "%utunK", invalid = base + "%utunK"
        try await withNetwork { f in
            for servers in [["1.1.1.1", "198.051.100.0007"], [valid, invalid], [invalid, valid]] {
                #expect(await f.engine.enforce(.split, tunnel: f.tunnel(servers: servers), signInPending: false) == .failed(NetworkFailure.splitDNS.message))
                #expect(ResolverDirectory(root: f.root).scan().managed.isEmpty)
            }
            guard case .ok(let input) = await f.engine.enforce(.split, tunnel: f.tunnel(servers: [valid]), signInPending: false)
            else { Issue.record("Split enforcement refused the 45-byte push"); return }
            #expect(input.pushedServers == ["fe80::1%utunK"])
        }
    }

    @Test func configuredBaselineUsesAdmittedServers() async throws {
        let campus = "129.22.4.32", home = "192.168.1.53", invalid = "198.51.100.256"
        let policy = CampusNetworkPolicy(ipv4Routes: ["129.22.0.0/16"], dnsDomains: ["case.edu"], dnsServers: [campus])
        for (configured, dynamic, expected) in [([], campus, [campus]), ([invalid], campus, [campus]),
                                                 ([invalid, home, campus], "192.0.2.53", [home, campus])] {
            try await withNetwork(policy: policy, configure: { system in
                let dns = try ProtocolConfiguration(enabled: true, fields: ["ServerAddresses": configured])
                system.edit {
                    $0.configs["service-A"]?[.dns] = dns
                    $0.dynamicServers = [dynamic]
                    $0.publication = [.init(isScoped: false, port: 53, domain: nil, nameServers: [campus], searchDomains: [])]
                        + policy.resolverDomains(forIPv4Routes: policy.ipv4Routes, ipv6Routes: []).map {
                            .init(isScoped: false, port: 53, domain: $0, nameServers: [campus], searchDomains: [])
                        }
                }
            }) { f in
                let input = try await f.enforce(.split)
                #expect(input.baselineServers == expected)
            }
        }
    }

    @Test func migrations() async throws {
        try await withNetwork { f in
            let address = "8.8.4.4"
            _ = try await ready(f.engine.protectTransport(address))
            f.system.edit { $0.dynamicServers = ["192.168.1.2"] }
            guard case .migrated(_, 4, false) = await f.engine.enforce(.split, tunnel: f.tunnel, signInPending: false) else { Issue.record("Missed split baseline migration"); return }
            _ = try await f.enforce(.full)
            let old = try f.journal.serviceChanges
            f.system.edit { s in
                s.routes[0] = .init(destination: s.routes[0].destination, gateway: .address("192.168.1.254"), flags: [.gateway], interface: "en0")
            }
            guard case .migrated(let input, 4, true) = await f.engine.enforce(.full, tunnel: f.tunnel, signInPending: false) else { Issue.record("Missed gateway migration"); return }
            #expect(input.transportAddresses.isEmpty && input.baselineDefaultSearchDomains.isEmpty)
            _ = try await ready(f.engine.protectTransport(address))
            f.system.edit { s in s.serviceIDs["en0"] = "service-B"; s.configs["service-B"] = Dictionary(uniqueKeysWithValues: old.map { ($0.kind, $0.original) }) }
            #expect(try await ready(f.engine.protectTransport(address)).2)
            #expect(try f.journal.serviceChanges.isEmpty)
            for change in old { #expect(try f.system.configuration(serviceID: "service-A", kind: change.kind)?.matches(change.original, for: change.kind) == true) }
        }
    }

    @Test func serviceIDAdmissionBeforeMigration() async throws {
        let id = "service-K", endpoint = "129.22.4.32"
        try await withNetwork(configure: { system in
            system.edit { state in
                state.serviceIDs["en0"] = id
                state.configs[id] = state.configs["service-A"]
            }
        }) { f in
            guard case .ok = await f.engine.enforce(.split, tunnel: f.tunnel, signInPending: false) else {
                Issue.record("Initial split enforcement failed"); return
            }
            f.system.edit { $0.serviceIDs["en0"] = "service-\u{212A}" }
            #expect(await f.engine.enforce(.split, tunnel: f.tunnel, signInPending: false) == .settling(NetworkFailure.physical.message))
            let stored = try #require(try f.journal.physical)
            #expect(stored.serviceID.utf8.elementsEqual(id.utf8))
            let routes = f.system.snapshot.routes
            #expect(await f.engine.protectTransport(endpoint) == .refused(NetworkFailure.physical.message))
            #expect(try f.journal.transportRoutes.isEmpty)
            #expect(f.system.snapshot.routes == routes)
            f.system.edit { $0.serviceIDs["en0"] = id }
            #expect(try await ready(f.engine.protectTransport(endpoint)).1 == [endpoint])
        }
    }

    @Test func openRequiresAdmittedPhysicalNetwork() async throws {
        for (name, id) in [("en0", "service-\u{212A}"), (String(repeating: "e", count: 16), "service-A")] {
            try await Fixtures.withNetwork { root, owner, lock, system in
                system.edit { state in
                    let route = state.routes[0], interface = state.interfaces[0]
                    state.routes[0] = .init(destination: route.destination, gateway: route.gateway, flags: route.flags, interface: name)
                    state.interfaces[0] = .init(name: name, index: interface.index, ipv4: interface.ipv4, hasIPv6: interface.hasIPv6)
                    state.primary = name
                    state.serviceIDs = [name: id]
                    state.configs[id] = state.configs["service-A"]
                }
                let engine = NetworkEngine(system: system, root: root, policy: .fixed, clock: SystemClock(), holding: lock)
                do {
                    _ = try await engine.open(session: UUID(), owner: owner.uid, mode: .split)
                    Issue.record("Opened a session on an invalid physical network")
                } catch let error as NetworkFailure { #expect(error.message == NetworkFailure.physical.message) }
                #expect(!FileManager.default.fileExists(atPath: root.stateDirectory.appending(path: StateRoot.journalName).path(percentEncoded: false)))
            }
        }
    }
}
extension EngineTests {
    @Test func fifthChangeBeforeMutation() async throws {
        try await withNetwork { f in
            var record = try f.journal
            let value = try ProtocolConfiguration(enabled: true, fields: [:])
            record.serviceChanges = (1...4).map { .init(serviceID: "prior-\($0)", kind: .dns, original: value, previous: value, desired: value) }
            try JournalStore.write(record, durable: true, in: f.root, holding: f.lock)
            let engine = NetworkEngine(recovering: record, rewriting: true, system: f.system, root: f.root, policy: .fixed, clock: SystemClock(), holding: f.lock)
            let before = f.system.snapshot
            #expect(await engine.enforce(.full, tunnel: f.tunnel, signInPending: false) == .failed(NetworkFailure.capacity.message))
            #expect(try f.journal == record)
            #expect(f.system.snapshot.routes == before.routes && f.system.snapshot.configs == before.configs)
        }
    }

    @Test func cancellationBetweenEnforceSteps() async throws {
        for mode in [AppTunnelMode.split, .full] {
            try await withNetwork(mode) { f in
                f.system.record { point in
                    if case .add = point.operation, point.after { withUnsafeCurrentTask { $0?.cancel() } }
                }
                let result = await Task { await f.engine.enforce(mode, tunnel: f.tunnel, signInPending: false) }.value
                #expect(result == .cancelled)
                #expect(f.system.log.filter { if case .add = $0.operation { return $0.after }; return false }.count == 1)
                f.system.record()
                f.stopTunnel()
                #expect(await f.recover() == .restored(owner: f.owner.uid))
            }
        }
    }

    @Test func cancellationAroundTransportMutations() async throws {
        let ip = "8.8.8.8"
        for prior in [nil, ip, "1.1.1.1"] as [String?] {
            var trace = [FakeSystemNetwork.Point]()
            try await withNetwork { f in
                if let prior { _ = try await ready(f.engine.protectTransport(prior)) }
                f.system.record()
                _ = try await ready(f.engine.protectTransport(ip))
                trace = f.system.log
            }
            let boundaries = trace.indices.filter { i in
                if i == trace.count - 1 { return true }
                guard trace[i].after else { return false }
                switch trace[i + 1].operation { case .add, .delete: return true; default: return false }
            }
            for boundary in boundaries {
                try await withNetwork { f in
                    if let prior { _ = try await ready(f.engine.protectTransport(prior)) }
                    let count = Mutex(0)
                    f.system.record { _ in
                        let n = count.withLock { let n = $0; $0 += 1; return n }
                        if n == boundary { withUnsafeCurrentTask { $0?.cancel() } }
                    }
                    let result = await Task { await f.engine.protectTransport(ip) }.value
                    #expect(result == .cancelled)
                    #expect(!f.system.log.dropFirst(boundary + 1).contains { point in
                        switch point.operation { case .add, .delete: true; default: false }
                    })
                    f.system.record()
                    #expect(await f.recover() == .restored(owner: f.owner.uid))
                }
            }
        }
    }
}

extension NetworkFixture {
    func tunnel(name: String? = nil, ipv6: String? = nil, servers: [String] = []) -> TunnelSnapshot {
        let dns = TunnelDNS.Server(priority: 1, addresses: servers, ports: Array(repeating: 53, count: servers.count), domains: [], security: "Unset", transport: "Unset", sni: "")
        return TunnelSnapshot(name: name ?? tunnel.name, index: tunnel.index, vpnIPv4: tunnel.vpnIPv4, vpnIPv6: ipv6,
                              serverHost: tunnel.serverHost, serverIP: tunnel.serverIP,
                              dns: TunnelDNS(servers: servers.isEmpty ? [] : [dns], searchDomains: []))
    }
}

extension EngineTests {
    @Test func splitAdmitsServiceSearchDomains() async throws {
        for domain in ["case.edu..", "Case.Edu."] {
            try await withNetwork(configure: { system in
                let dns = try ProtocolConfiguration(enabled: true, fields: ["SearchDomains": [domain]])
                system.edit { state in
                    state.unapplied["service-A"] = state.configs["service-A"]
                    state.configs["service-A"]?[.dns] = dns
                }
            }) { f in
                f.system.edit { $0.dynamicDomains = ["case.edu"] }
                let result = await f.engine.enforce(.split, tunnel: f.tunnel, signInPending: false)
                if domain == "case.edu.." {
                    #expect(result == .failed(NetworkFailure.splitDNS.message))
                } else {
                    guard case .ok(let input) = result else { Issue.record("Admitted service domain did not exempt the publication"); return }
                    #expect(input.baselineSearchDomains == ["case.edu"])
                }
            }
        }
    }

    @Test func fullOmitsInvalidBaselineSearchDomains() async throws {
        try await withNetwork(.full, configure: { system in
            let dns = try ProtocolConfiguration(enabled: true, fields: ["SearchDomains": ["x_y.example"]])
            system.edit { $0.configs["service-A"]?[.dns] = dns }
        }) { f in
            guard case .ok = await f.engine.enforce(.full, tunnel: f.tunnel, signInPending: false) else {
                Issue.record("Full enforcement failed with an invalid baseline search domain"); return
            }
            let withdrawal = try #require(try f.journal.dnsWithdrawal)
            #expect(withdrawal.baselineSearchDomains.isEmpty && withdrawal.baselineDefaultSearchDomains.isEmpty)
        }
    }

    @Test func splitRefresh() async throws {
        try await withNetwork { f in
            _ = try await f.enforce(.split)
            var published = try f.system.resolvers()
            published[0].searchDomains = ["case.edu"]
            f.system.edit { $0.publication = published }
            #expect(await f.engine.enforce(.split, tunnel: f.tunnel, signInPending: false) == .failed(NetworkFailure.splitDNS.message))
            let config = try ProtocolConfiguration(enabled: true, fields: ["SearchDomains": ["Case.Edu."]])
            f.system.edit { $0.configs["service-A"]?[.dns] = config }
            guard case .migrated(let input, _, false) = await f.engine.enforce(.split, tunnel: f.tunnel, signInPending: false) else {
                Issue.record("Configured search domain was refused"); return
            }
            #expect(input.baselineSearchDomains == ["case.edu"] && input.baselineDefaultSearchDomains == ["home.test"])
        }
    }

    @Test func zoneAdmission() async throws {
        for hasTunnelZone in [false, true] {
            try await withNetwork { (f: NetworkFixture) async throws in
                let servers = ["fe80::1%en0"] + (hasTunnelZone ? ["fe80::1%utun3"] : [])
                let result = await f.engine.enforce(.full, tunnel: f.tunnel(servers: servers), signInPending: false)
                if hasTunnelZone {
                    guard case .ok(let input) = result else { Issue.record("Tunnel zone refused"); return }
                    #expect(input.fullServers == ["fe80::1%utun3"])
                    #expect(try f.journal.dnsWithdrawal?.servers == input.fullServers)
                } else {
                    #expect(result == .failed(NetworkFailure.fullDNS.message))
                    #expect(try f.journal.dnsWithdrawal == nil)
                }
                #expect(!f.system.log.contains { if case .lookup(let ip) = $0.operation { ip.utf8.contains(37) } else { false } })
            }
        }
    }

    @Test func cancelledBeforeEndpointClaim() async throws {
        try await withNetwork { (f: NetworkFixture) async throws in
            f.system.record { point in
                if point.operation == .routes(AF_INET) && point.after { withUnsafeCurrentTask { $0?.cancel() } }
            }
            #expect(await Task { await f.engine.protectTransport("8.8.8.8") }.value == .cancelled)
            #expect(!f.system.log.contains { if case .add = $0.operation { true } else { false } })
            #expect(try f.journal.transportRoutes.isEmpty)
            f.system.record()
            #expect(try await f.enforce(.split).transportAddresses.isEmpty)
        }
    }

    @Test func claimWriteFailures() async throws {
        for phase in ["split", "F2", "F7"] {
            try await withNetwork { f in
                let url = f.root.stateDirectory.appending(path: StateRoot.journalName)
                @Sendable func obstruct() throws {
                    try FileManager.default.moveItem(at: url, to: url.deletingLastPathComponent().appending(path: "saved"))
                    try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false)
                }
                if phase == "F7" {
                    f.system.record { point in
                        if point.operation == .configuration("service-A", .dns), point.after,
                           f.system.snapshot.configs["service-A"]?[.ipv6]?.enabled == false { try obstruct() }
                    }
                } else { try obstruct(); f.system.record() }
                guard case .failed = await f.engine.enforce(phase == "split" ? .split : .full, tunnel: f.tunnel, signInPending: false) else {
                    Issue.record("Failed claim write allowed enforcement"); return
                }
                if phase == "F7" {
                    #expect(f.system.snapshot.routes.contains { $0.matches(RouteSpec.reject("::/1")) })
                    #expect(!f.system.log.contains { $0.operation == .replace("service-A", .dns) })
                } else { #expect(!f.system.log.contains { if case .add = $0.operation { true } else { false } }) }
                #expect(ResolverDirectory(root: f.root).scan().managed.isEmpty)
            }
        }
    }

    @Test func refusedSecondClaimAllowsRollback() async throws {
        try await withNetwork(configure: { system in
            system.edit { $0.dynamicDomains = (0...16).map { "site\($0).test" } }
        }) { f in
            let original = try await f.enforce(.split)
            #expect(original.baselineDefaultSearchDomains.count == 17)
            #expect(await f.engine.enforce(.full, tunnel: f.tunnel, signInPending: false) == .failed(NetworkFailure.capacity.message))
            let record = try f.journal
            #expect(record.ipv6Rejects == Journal.halves && record.dnsWithdrawal == nil)
            #expect(!f.system.log.contains { $0.operation == .replace("service-A", .dns) })
            #expect(try await f.enforce(.split) == original)
            #expect(try f.journal.serviceChanges.isEmpty && f.journal.ipv6Rejects.isEmpty)
            #expect(f.system.snapshot.configs["service-A"]?[.ipv6]?.enabled == true)
            let routes = f.system.snapshot.routes
            #expect(!routes.contains { entry in
                Journal.halves.contains { entry.matches(.reject($0)) } || PolicyAssessment.halves.contains { entry.destination == .ipv4($0) }
            })
        }
    }

    @Test func settlingUsesCurrentMode() async throws {
        for current in [AppTunnelMode.split, .full] {
            try await withNetwork(current) { f in
                _ = try await f.enforce(current)
                f.system.record { point in if point.operation == .lookup("default") { throw SystemFailure(EIO) } }
                for request in [AppTunnelMode.split, .full] {
                    guard case .settling = await f.engine.enforce(request, tunnel: f.tunnel, signInPending: false) else {
                        Issue.record("Settling selected requested mode"); return
                    }
                }
                #expect(!f.system.log.contains { if case .replace = $0.operation { true } else { false } })
            }
        }
    }

    @Test func settlingReportsMissingRouteBeforeInvalidPush() async throws {
        try await withNetwork { f in
            _ = try await f.enforce(.split)
            let saved = try f.journal, files = ResolverDirectory(root: f.root).scan().managed
            let tunnel = f.tunnel(servers: ["198.51.100.256"])
            let route = try #require(f.system.snapshot.routes.first { $0.destination.text == "129.22.0.0/16" })
            f.system.record { point in
                switch point.operation {
                case .lookup("default"): throw SystemFailure(EIO)
                case .add, .delete, .replace, .apply, .refresh, .flush: Issue.record("Mutation during settling")
                default: break
                }
            }
            f.system.edit { $0.routes.removeAll { $0 == route } }
            #expect(await f.engine.enforce(.full, tunnel: tunnel, signInPending: false) == .failed("missing on utun3: 129.22.0.0/16"))
            f.system.edit { $0.routes.append(route) }
            #expect(await f.engine.enforce(.full, tunnel: tunnel, signInPending: false) == .failed(DNSPublication.Split.mismatched.check.detail))
            #expect(try f.journal == saved)
            #expect(ResolverDirectory(root: f.root).scan().managed == files)
        }
    }

    @Test func probeAdmission() async {
        #expect(await ReachabilityProbe.run(hosts: ["127.0.0.1", "::1", "example.com", ""], interfaceIndex: 0) == nil)
        #expect(await ReachabilityProbe.run(hosts: ["::1", "example.com", ""], interfaceIndex: 1) == nil)
    }
}

extension EngineTests {
    @Test func migrationUsesNewServiceForSplitPublication() async throws {
        let campus = CampusNetworkPolicy.fixedDNSServers[0], home = "192.168.1.53"
        for newCampus in [false, true] {
            try await withNetwork(.full, configure: { system in
                let dns = try ProtocolConfiguration(enabled: true, fields: ["ServerAddresses": [newCampus ? home : campus], "SearchDomains": newCampus ? [] : ["case.edu"]])
                system.edit { $0.configs["service-A"]?[.dns] = dns }
            }) { f in
                _ = try await f.enforce(.full)
                let dns = try ProtocolConfiguration(enabled: true, fields: ["ServerAddresses": [newCampus ? campus : home], "SearchDomains": newCampus ? ["case.edu"] : []])
                let ipv6 = try ProtocolConfiguration(enabled: true, fields: ["ConfigMethod": "Automatic"])
                let split = CampusNetworkPolicy.fixed.resolverDomains(forIPv4Routes: CampusNetworkPolicy.fixedIPv4Routes, ipv6Routes: [])
                f.system.edit {
                    $0.serviceIDs["en0"] = "B"
                    $0.configs["B"] = [.dns: dns, .ipv6: ipv6]
                    $0.publication = newCampus ? nil : [.init(isScoped: false, port: 53, domain: nil, nameServers: [campus], searchDomains: ["case.edu"])] + split.map {
                        .init(isScoped: false, port: 53, domain: $0, nameServers: CampusNetworkPolicy.fixedDNSServers, searchDomains: [])
                    }
                }
                let result = await f.engine.enforce(.split, tunnel: f.tunnel, signInPending: false)
                if newCampus {
                    guard case .migrated(_, 4, true) = result else { Issue.record("New service baseline rejected"); return }
                } else {
                    #expect(result == .failed(NetworkFailure.splitDNS.message))
                    let routes = f.system.snapshot.routes
                    #expect(PolicyAssessment.halves.allSatisfy { half in routes.contains { $0.destination == .ipv4(half) && $0.interface == "utun3" } })
                    #expect(Journal.halves.allSatisfy { half in routes.contains { $0.matches(.reject(half)) } })
                }
            }
        }
    }

    @Test func endpointMigrationUpdatesWithdrawal() async throws {
        try await withNetwork(.full, configure: { $0.edit { $0.dynamicDomains = ["OLD.test."] } }) { f in
            _ = try await f.enforce(.full)
            #expect(try f.journal.dnsWithdrawal?.baselineDefaultSearchDomains == ["old.test"])
            f.system.edit {
                $0.routes[0] = .init(destination: $0.routes[0].destination, gateway: .address("192.168.1.254"), flags: [.gateway], interface: "en0")
            }
            _ = try await ready(f.engine.protectTransport("8.8.8.8"))
            #expect(try f.journal.dnsWithdrawal?.baselineDefaultSearchDomains == [])
        }
    }

    @Test func serviceAndPathMigrationRetiresOldRoute() async throws {
        try await withNetwork { f in
            _ = try await ready(f.engine.protectTransport("8.8.8.8"))
            _ = try await f.enforce(.split)
            let spec = try #require(f.journal.transportRoutes.first?.spec)
            f.system.edit {
                $0.configs["B"] = $0.configs["service-A"]
                $0.serviceIDs["en0"] = "B"
                $0.routes[0] = .init(destination: $0.routes[0].destination, gateway: .address("192.168.1.254"), flags: [.gateway], interface: "en0")
            }
            f.system.record()
            guard case .migrated(let input, _, true) = await f.engine.enforce(.split, tunnel: f.tunnel, signInPending: false) else {
                Issue.record("Service migration failed"); return
            }
            #expect(input.transportAddresses.isEmpty && !f.system.snapshot.routes.contains { $0.matches(spec) })
            #expect(!f.system.log.contains { if case .add = $0.operation { true } else { false } })
        }
    }

    @Test func cancelledAtServiceBoundary() async throws {
        try await withNetwork { f in
            f.system.record { point in
                if point.operation == .replace("service-A", .dns) && point.after { withUnsafeCurrentTask { $0?.cancel() } }
            }
            #expect(await Task { await f.engine.enforce(.full, tunnel: f.tunnel, signInPending: false) }.value == .cancelled)
            #expect(!f.system.log.contains { $0.operation == .flush })
            f.system.record()
            #expect(await f.engine.restore(renewDHCP: false) == nil)
            #expect(f.system.log.contains { $0.operation == .flush })
        }
    }

    @Test func preflightAndRepairFlush() async throws {
        try await withNetwork { f in
            let files = ResolverDirectory(root: f.root), name = "openvpn.com"
            _ = try files.install([name], nameServers: ["::1"])
            let domain = f.root.resolverDirectory.appending(path: name)
            try Data("nameserver 192.168.2.1".utf8).write(to: domain)
            f.system.record { point in if point.operation == .flush { throw SystemFailure(EIO) } }
            do { try await f.engine.installBootstrapResolvers(["::1"]); Issue.record("Independent resolver replaced") }
            catch let e as NetworkFailure { #expect(e.message != SystemFailure(EIO).message) }
            #expect(!f.system.log.contains { $0.operation == .flush })
            let stage = f.root.resolverDirectory.appending(path: ".\(name).\(UUID()).tmp")
            try FileManager.default.moveItem(at: domain, to: stage)
            try writeResolverFixture(files.contents(domain: name, nameServers: ["::1"]), to: domain)
            f.system.record()
            #expect(await f.engine.withdrawDNS() == nil)
            #expect(f.system.log.contains { $0.operation == .flush })
            #expect(try Data(contentsOf: domain) == Data("nameserver 192.168.2.1".utf8))
        }
    }
}

extension EngineTests {
    @Test func retryReestablishesDurability() async throws {
        for replacementVisible in [true, false] {
            try await withNetwork { f in
                let ip = "8.8.8.8", other = "8.8.4.4"
                _ = try await ready(f.engine.protectTransport(ip))
                let old = try f.journal
                let url = f.root.stateDirectory.appending(path: StateRoot.journalName)
                try FileManager.default.removeItem(at: url)
                try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false)
                guard case .refused = await f.engine.protectTransport(other) else { Issue.record("Missing claim accepted"); return }
                try FileManager.default.removeItem(at: url)
                var disk = old
                if replacementVisible { disk.transportRoutes = [.init(address: other, gateway: "192.168.1.1", interface: "en0")] }
                try JournalStore.write(disk, durable: true, in: f.root, holding: f.lock)
                let descriptor = open(url.path(percentEncoded: false), O_RDONLY)
                guard descriptor != -1 else { throw SystemFailure() }
                defer { close(descriptor) }
                var previous = stat()
                guard fstat(descriptor, &previous) == 0 else { throw SystemFailure() }
                let inode = previous.st_ino
                f.system.record { point in
                    guard case .add = point.operation, !point.after else { return }
                    var info = stat()
                    guard stat(url.path(percentEncoded: false), &info) == 0 else { throw SystemFailure() }
                    #expect(info.st_ino != inode)
                    #expect(try f.journal == old)
                }
                _ = try await ready(f.engine.protectTransport(ip))
            }
        }
    }

    @Test func staleResolverSpelling() async throws {
        try await withNetwork { f in
            let files = ResolverDirectory(root: f.root), name = "Case.Edu"
            try FileManager.default.createDirectory(at: f.root.resolverDirectory, withIntermediateDirectories: false)
            for stale in [name, "OpenVPN.Com"] {
                try writeResolverFixture(files.contents(domain: stale, nameServers: ["::1"]), to: f.root.resolverDirectory.appending(path: stale))
            }
            guard case .ok = await f.engine.enforce(.split, tunnel: f.tunnel, signInPending: true) else {
                Issue.record("Stale spelling survived split enforcement"); return
            }
            let managed = files.scan().managed
            #expect(managed[name] == nil && managed["OpenVPN.Com"] == nil)
            #expect(managed["case.edu"] == files.contents(domain: "case.edu", nameServers: CampusNetworkPolicy.fixedDNSServers))
        }
    }

    @Test func flushFailurePreservesMutationError() async throws {
        try await withNetwork { f in
            _ = try await f.enforce(.full)
            f.system.record { point in
                if point.operation == .replace("service-A", .dns) && point.after { throw SystemFailure(EINVAL) }
                if point.operation == .flush { throw SystemFailure(EIO) }
            }
            #expect(await f.engine.enforce(.split, tunnel: f.tunnel, signInPending: false) == .failed(SystemFailure(EINVAL).message))
            #expect(f.system.log.contains { $0.operation == .flush })
        }
    }
}

extension EngineTests {
    @Test func refusedResolverClaimLeavesRestorableJournal() async throws {
        try await Fixtures.withNetwork { root, owner, lock, system in
            let long = String(repeating: "abc.", count: 52) + "end"
            let policy = CampusNetworkPolicy(ipv4Routes: CampusNetworkPolicy.fixedIPv4Routes, dnsDomains: [long], dnsServers: CampusNetworkPolicy.fixedDNSServers)
            let engine = NetworkEngine(system: system, root: root, policy: policy, clock: SystemClock(), holding: lock)
            _ = try await engine.open(session: UUID(), owner: owner.uid, mode: .split)
            #expect(await engine.enforce(.split, tunnel: Fixtures.tunnel, signInPending: false) == .failed(NetworkFailure.capacity.message))
            guard case .loaded(let before, 0) = JournalStore.read(in: root) else { Issue.record("Invalid journal"); return }
            #expect(before.resolverDomains.isEmpty && ResolverDirectory(root: root).scan().managed.isEmpty)
            #expect(await engine.restore(renewDHCP: false) == nil)
        }
    }
}

extension EngineTests {
    @Test func retryAfterVerifiedEndpointRemoval() async throws {
        try await withNetwork { f in
            let ip = "8.8.8.8"
            _ = try await ready(f.engine.protectTransport(ip))
            let claim = try #require(f.journal.transportRoutes.first)
            f.system.record { point in
                if point.operation == .routes(AF_INET), point.after, !f.system.snapshot.routes.contains(where: { $0.matches(claim.spec) }) {
                    withUnsafeCurrentTask { $0?.cancel() }
                }
            }
            #expect(await Task { await f.engine.protectTransport("8.8.4.4") }.value == .cancelled)
            f.system.record()
            #expect(try await ready(f.engine.protectTransport(ip)).1 == [ip])
            #expect(try f.journal.transportRoutes == [claim])
            #expect(await f.recover() == .restored(owner: f.owner.uid))
            #expect(!f.system.snapshot.routes.contains { $0.matches(claim.spec) })
        }
    }

    @Test func teardownWithObstructedJournal() async throws {
        try await withNetwork(.full) { f in
            let before = f.system.snapshot
            _ = try await f.enforce(.full)
            let url = f.root.stateDirectory.appending(path: StateRoot.journalName)
            try FileManager.default.removeItem(at: url)
            try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false)
            guard case .refused = await f.engine.protectTransport("8.8.8.8") else { Issue.record("Obstructed claim succeeded"); return }
            #expect(await f.engine.withdrawDNS() == nil)
            #expect(f.system.snapshot.configs["service-A"]?[.dns] == before.configs["service-A"]?[.dns])
            #expect(ResolverDirectory(root: f.root).scan().managed.isEmpty)
            f.stopTunnel()
            #expect(await f.engine.restore(renewDHCP: false) == nil)
            #expect(f.system.snapshot.configs == before.configs && f.system.snapshot.routes == before.routes)
            await #expect(throws: SystemFailure.self) { try await f.engine.retire(keepingEmptyJournal: false) }
        }
    }

    @Test func migrationDelivery() async throws {
        for result in ["refused", "cancelled", "ready"] {
            try await withNetwork { f in
                _ = try await f.enforce(.split)
                let ip = "8.8.8.8"
                f.system.edit { s in
                    let old = s.interfaces[0]
                    s.interfaces[0] = .init(name: old.name, index: 7, ipv4: old.ipv4, hasIPv6: old.hasIPv6)
                    if result == "refused" {
                        s.routes.append(.init(destination: .ipv4(IPRoute.canonicalIPv4(ip)!), gateway: .address("192.168.1.254"),
                                              flags: [.gateway, .host, .interfaceScope, .isStatic], interface: old.name))
                    }
                }
                switch result {
                case "ready":
                    let (path, _, migrated) = try await ready(f.engine.protectTransport(ip))
                    #expect(migrated && path.index == 7)
                case "refused":
                    guard case .refused = await f.engine.protectTransport(ip) else { Issue.record("Foreign endpoint accepted"); return }
                default:
                    f.system.record { point in
                        if point.operation == .lookup("1.1.1.1") { withUnsafeCurrentTask { $0?.cancel() } }
                    }
                    #expect(await Task { await f.engine.enforce(.split, tunnel: f.tunnel, signInPending: false) }.value == .cancelled)
                    f.system.record()
                }
                let audit = await f.engine.enforce(.split, tunnel: f.tunnel, signInPending: false)
                if result == "ready" {
                    guard case .ok = audit else { Issue.record("Migration delivered twice"); return }
                } else {
                    guard case .migrated(_, 7, true) = audit else { Issue.record("Owed migration lost"); return }
                }
            }
        }
    }

    @Test func refusedMigrationRetainsVerifiedRemovals() async throws {
        try await withNetwork(.full) { f in
            _ = try await ready(f.engine.protectTransport("8.8.8.8"))
            _ = try await f.enforce(.full)
            let original = try f.journal.serviceChanges
            let dns = try ProtocolConfiguration(enabled: true, fields: ["SearchDomains": (0...16).map { "site\($0).test" }])
            f.system.edit { s in
                s.serviceIDs["en0"] = "B"
                s.configs["B"] = [.dns: dns, .ipv6: original.first { $0.kind == .ipv6 }!.original]
                s.routes[0] = .init(destination: s.routes[0].destination, gateway: .address("192.168.1.254"), flags: [.gateway], interface: "en0")
            }
            #expect(await f.engine.enforce(.full, tunnel: f.tunnel, signInPending: false) == .failed(NetworkFailure.capacity.message))
            for change in original { #expect(f.system.snapshot.configs["service-A"]?[change.kind] == change.original) }
            f.system.record()
            #expect(await f.engine.enforce(.full, tunnel: f.tunnel, signInPending: false) == .failed(NetworkFailure.capacity.message))
            #expect(!f.system.log.contains { point in
                switch point.operation { case .replace("service-A", _), .add: true; default: false }
            })
        }
    }

    @Test func observationRejectsReplacementTunnel() async throws {
        for duringPublication in [false, true] {
            try await withNetwork { f in
                if duringPublication { _ = try await f.enforce(.full) }
                let boundary = Mutex<Int?>(nil)
                f.system.record { point in
                    let trigger = duringPublication ? point.operation == .changes : point.operation == .lookup("1.1.1.1")
                    if trigger && !point.after && boundary.withLock({ $0 == nil }) {
                        f.system.edit { s in
                            s.interfaces[1] = .init(name: f.tunnel.name, index: 10, ipv4: [], hasIPv6: false)
                        }
                        boundary.withLock { $0 = f.system.log.count }
                    }
                }
                #expect(await f.engine.enforce(.split, tunnel: f.tunnel, signInPending: false) == .tunnelMissing)
                let offset = try #require(boundary.withLock { $0 })
                #expect(!f.system.log.dropFirst(offset).contains { point in
                    switch point.operation {
                    case .add(let route), .delete(let route): route.target == .interface(f.tunnel.name)
                    default: false
                    }
                })
            }
        }
    }

    @Test func repeatUnreturnedApply() async throws {
        for kind in [ServiceProtocol.dns, .ipv6] {
            try await withNetwork(.full) { f in
                f.system.record { point in
                    if point.operation == .apply("service-A", kind) && !point.after { throw SystemFailure(EIO) }
                }
                #expect(await f.engine.enforce(.full, tunnel: f.tunnel, signInPending: false) == .failed(SystemFailure(EIO).message))
                f.system.record()
                guard case .ok = await f.engine.enforce(.full, tunnel: f.tunnel, signInPending: false) else { Issue.record("Apply retry failed"); return }
                #expect(f.system.log.contains { $0.operation == .replace("service-A", kind) })
                #expect(f.system.snapshot.unapplied["service-A"]?[kind] == nil)
                f.system.record()
                _ = try await f.enforce(.full)
                #expect(!f.system.log.contains { if case .replace = $0.operation { true } else { false } })
            }
        }
    }
}

extension EngineTests {
    @Test func leaseChangesDuringSplitSwitch() async throws {
        try await withNetwork(.full) { f in
            _ = try await f.enforce(.full)
            let campus = CampusNetworkPolicy.fixedDNSServers[0]
            f.system.record { point in
                if point.operation == .replace("service-A", .dns), point.after {
                    f.system.edit { $0.dhcpServers = [campus]; $0.dynamicServers = [campus] }
                }
            }
            #expect(await f.engine.enforce(.split, tunnel: f.tunnel, signInPending: false) == .failed(NetworkFailure.splitDNS.message))
            #expect(!f.system.log.contains { point in
                switch point.operation { case .delete, .replace(_, .ipv6): true; default: false }
            })
            f.system.record()
            guard case .ok(let inputs) = await f.engine.enforce(.split, tunnel: f.tunnel, signInPending: false) else {
                Issue.record("Split retry failed on the updated lease"); return
            }
            #expect(inputs.baselineServers == [campus] && inputs.fullServers.isEmpty)
        }
    }

    @Test func splitFailuresBeforeReleaseAndRetirement() async throws {
        enum Fault { case withdrawn, bootstrap, campus, missingRouteAndCampus }
        let cases: [(fault: Fault, atRelease: Bool)] = [(.withdrawn, true), (.withdrawn, false), (.bootstrap, true),
                                                        (.bootstrap, false), (.campus, false), (.missingRouteAndCampus, false)]
        for (fault, atRelease) in cases {
            try await withNetwork(.full) { f in
                let server = "198.51.100.7", pending = fault == .bootstrap
                if pending { try await f.engine.installBootstrapResolvers(["1.1.1.1"]) }
                guard case .ok = await f.engine.enforce(.full, tunnel: f.tunnel(servers: [server]), signInPending: pending) else {
                    Issue.record("Full session setup failed"); return
                }
                let sample = Mutex<Int?>(nil)
                f.system.record { point in
                    if point.operation == .changes, point.after { sample.withLock { $0 = 0 } }
                    guard point.operation == .resolvers, !point.after else { return }
                    let inject = sample.withLock { count in
                        guard let prior = count else { return false }
                        count = prior + 1
                        return count == (atRelease ? 2 : 3)
                    }
                    guard inject else { return }
                    switch fault {
                    case .withdrawn: f.system.edit { $0.dynamicServers = [server] }
                    case .bootstrap:
                        var publication = try f.system.resolvers()
                        let index = try #require(publication.firstIndex { $0.domain == "openvpn.com" })
                        publication[index].nameServers = [server]
                        f.system.edit { $0.publication = publication }
                    case .campus, .missingRouteAndCampus:
                        f.system.edit { state in
                            state.dynamicServers = [CampusNetworkPolicy.fixedDNSServers[0]]
                            if fault == .missingRouteAndCampus {
                                state.routes.removeAll { $0.interface == "utun3" && $0.destination.text == "129.22.0.0/16" }
                            }
                        }
                    }
                }
                let expected: Message = switch fault {
                case .campus: "default resolver is using CWRU scoped DNS servers"
                case .missingRouteAndCampus: "missing on utun3: 129.22.0.0/16"
                case .bootstrap where !atRelease: DNSPublication.Split.mismatched.check.detail
                default: NetworkFailure.splitDNS.message
                }
                #expect(await f.engine.enforce(.split, tunnel: f.tunnel, signInPending: pending) == .failed(expected))
                if atRelease {
                    #expect(!f.system.log.contains { point in
                        switch point.operation { case .delete, .replace(_, .ipv6): true; default: false }
                    })
                } else {
                    let withdrawal = try f.journal.dnsWithdrawal
                    #expect(withdrawal?.servers == [server])
                    if fault == .withdrawn {
                        f.system.record()
                        #expect(await f.engine.restore(renewDHCP: false) == NetworkFailure.splitDNS.message)
                        f.system.edit { $0.dynamicServers = $0.dhcpServers }
                        #expect(await f.engine.restore(renewDHCP: false) == nil)
                    }
                }
            }
        }
    }

    @Test func canonicalTransportEndpoint() async throws {
        try await withNetwork { f in
            let ip = "129.22.4.32"
            #expect(try await ready(f.engine.protectTransport("129.22.004.32")).1 == [ip])
            let claims = try f.journal.transportRoutes
            #expect(claims.map(\.address) == [ip])
            #expect(try await ready(f.engine.protectTransport(ip)).1 == [ip])
            #expect(try f.journal.transportRoutes == claims)
        }
    }

    @Test func retireBeforeFirstWrite() async throws {
        for failedOpen in [false, true] {
            try await Fixtures.withNetwork { root, owner, lock, system in
                let engine = NetworkEngine(system: system, root: root, policy: .fixed, clock: SystemClock(), holding: lock)
                if failedOpen {
                    system.edit { $0.routes.removeAll() }
                    await #expect(throws: NetworkFailure.self) { try await engine.open(session: UUID(), owner: owner.uid, mode: .split) }
                }
                try await engine.retire(keepingEmptyJournal: false)
                #expect(!FileManager.default.fileExists(atPath: directoryPath(root.stateDirectory)))
            }
        }
    }
}
