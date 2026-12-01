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

    func recover() async -> RecoveryOutcome {
        await Recovery.run(holding: lock, renewDHCP: false, in: root, system: system, policy: .fixed, clock: SystemClock())
    }

    func stopTunnel() { system.edit { $0.interfaces.removeAll { $0.name == tunnel.name }; $0.routes.removeAll { $0.interface == tunnel.name } } }
}

func withNetwork(_ mode: AppTunnelMode = .split, clock: any SessionClock = SystemClock(), _ body: (NetworkFixture) async throws -> Void) async throws {
    try await Fixtures.withNetwork { root, owner, lock, system in
        let engine = NetworkEngine(system: system, root: root, policy: .fixed, clock: clock, holding: lock)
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
            for endpoint in ["0.0.0.0", "127.0.0.1", "224.0.0.1", "255.255.255.255", "::1", "example.com"] {
                guard case .refused = await f.engine.protectTransport(endpoint) else { Issue.record("Accepted an invalid endpoint"); continue }
            }
            #expect(f.system.log.isEmpty)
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
            #expect(chmod(url.path, 0o600) == 0)
            guard case .failed = await f.engine.enforce(.split, tunnel: f.tunnel, signInPending: false) else { Issue.record("Enforcement wrote a new transport claim"); return }
            _ = try await ready(f.engine.protectTransport("8.8.8.8"))
            let retained = try f.journal
            #expect(retained.resolverDomains.contains("case.edu"))
            #expect(try await f.enforce(.split).transportAddresses == ["8.8.8.8"])
        }
    }

    @Test func writeOrder() async throws {
        try await withNetwork(.full) { f in
            let versions = Mutex([Journal]())
            f.system.record { point in
                let j = try f.journal
                versions.withLock { if $0.last != j { $0.append(j) } }
                guard !point.after else { return }
                switch point.operation {
                case .add:
                    #expect(j.ipv6Rejects == Journal.halves)
                    #expect(j.serviceChanges.contains { $0.kind == .ipv6 })
                case .replace(_, .dns):
                    #expect(j.dnsWithdrawal?.servers == CampusNetworkPolicy.fixedDNSServers)
                    #expect(j.serviceChanges.contains { $0.kind == .dns })
                    #expect(ResolverDirectory(root: f.root).scan().managed.count == 2)
                default: break
                }
            }
            _ = try await f.enforce(.full)
            let changes = versions.withLock { $0.filter(\.hasClaims) }
            #expect(changes.count == 2)
            #expect(changes.first?.dnsWithdrawal == nil)
        }
    }

    @Test func bootstrapLifetime() async throws {
        try await withNetwork { f in
            try await f.engine.installBootstrapResolvers(["1.1.1.1"])
            _ = try await f.enforce(.split, pending: true)
            let dir = ResolverDirectory(root: f.root)
            #expect(CampusNetworkPolicy.bootstrapDomains.allSatisfy { dir.scan().managed[$0] != nil })
            _ = try await f.enforce(.split)
            #expect(Set(dir.scan().managed.keys).isDisjoint(with: CampusNetworkPolicy.bootstrapDomains))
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
