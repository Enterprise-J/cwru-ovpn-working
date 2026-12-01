import Darwin
import Foundation
import Model
import Synchronization
import SystemAccess
import TestSupport
import Testing
@testable import Networking

struct RecoveryTests {
    private let independent = RouteEntry(destination: .ipv4(IPRoute.canonicalIPv4("192.0.2.19")!), gateway: .address("192.168.1.1"),
                                         flags: [.host, .gateway, .isStatic], interface: "en0")

    @Test func failedOperationPrefixes() async throws {
        enum Transaction { case split, full, transport }
        for transaction in [Transaction.split, .full, .transport] {
            func execute(_ f: NetworkFixture) async -> Bool {
                switch transaction {
                case .split, .full:
                    if case .ok = await f.engine.enforce(transaction == .split ? .split : .full, tunnel: f.tunnel, signInPending: false) { return true }
                case .transport:
                    if case .ready = await f.engine.protectTransport("8.8.8.8") { return true }
                }
                return false
            }
            func arrange(_ f: NetworkFixture) throws -> Data {
                f.system.edit { $0.routes.append(independent) }
                try FileManager.default.createDirectory(at: f.root.resolverDirectory, withIntermediateDirectories: false)
                let bytes = Data("nameserver 192.168.1.1\n".utf8)
                try bytes.write(to: f.root.resolverDirectory.appending(path: "printer.test"))
                return bytes
            }
            var points = [FakeSystemNetwork.Point]()
            try await withNetwork { f in
                _ = try arrange(f)
                f.system.record()
                #expect(await execute(f))
                points = f.system.log
            }
            for (offset, point) in points.enumerated() {
                try await withNetwork { f in
                    let bytes = try arrange(f)
                    let initial = f.system.snapshot
                    let count = Mutex(0), injected = Mutex(false)
                    f.system.record { current in
                        let index = count.withLock { let index = $0; $0 += 1; return index }
                        if index == offset {
                            #expect(current == point)
                            injected.withLock { $0 = true }
                            throw SystemFailure(EIO)
                        }
                    }
                    #expect(await !execute(f))
                    #expect(injected.withLock { $0 })
                    f.system.record()
                    f.stopTunnel()
                    #expect(await f.recover() == .restored(owner: f.owner.uid))
                    #expect(f.system.snapshot.routes == initial.routes && f.system.snapshot.configs == initial.configs)
                    #expect(try FileManager.default.contentsOfDirectory(atPath: f.root.resolverDirectory.path) == ["printer.test"])
                    #expect(try Data(contentsOf: f.root.resolverDirectory.appending(path: "printer.test")) == bytes)
                }
            }
        }
    }

    @Test func validSubsetAndOwnerProjection() async throws {
        try await withNetwork { f in
            _ = try f.root.withUserState(of: f.owner, create: true) { _ in () }
            _ = try await f.enforce(.full)
            let url = f.root.stateDirectory.appending(path: StateRoot.journalName)
            var dict = try #require(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
            dict["resolverDomains"] = (dict["resolverDomains"] as! [String]) + ["../not-a-domain"]
            let bytes = try JSONSerialization.data(withJSONObject: dict)
            try bytes.write(to: url)
            f.stopTunnel()
            let message: Message = "The recovery record holds entries that are not valid."
            #expect(await f.recover() == .recoveryRequired(owner: f.owner.uid, detail: message))
            #expect(try Data(contentsOf: url) == bytes)
            guard case .loaded(let projection) = StatusStore.read(for: f.owner, in: f.root) else { Issue.record("Missing recovery projection"); return }
            #expect(projection == StatusProjection(session: projection.session, phase: .recoveryRequired, recoveryMessage: message))
            #expect(ResolverDirectory(root: f.root).scan().managed.isEmpty)
            #expect(f.system.snapshot.routes.count == 1)
            dict["resolverDomains"] = ["case.edu"]
            try JSONSerialization.data(withJSONObject: dict).write(to: url)
            #expect(await f.recover() == .restored(owner: f.owner.uid))
            guard case .absent = StatusStore.read(for: f.owner, in: f.root) else { Issue.record("Recovery projection remains"); return }
            #expect(await f.recover() == .nothing)
        }
    }

    @Test func noEffectAndMissingAccount() async throws {
        try await withNetwork { f in
            var j = Journal(session: UUID(), owner: UInt32.max - 23)
            j.physical = .init(interface: "en1", serviceID: "gone")
            j.resolverDomains = ["case.edu"]; j.ipv6Rejects = Journal.halves
            j.transportRoutes = [.init(address: "8.8.8.8", gateway: "192.168.2.1", interface: "en1")]
            let config = try ProtocolConfiguration(enabled: true, fields: [:])
            j.serviceChanges = [.init(serviceID: "gone", kind: .dns, original: config, previous: config, desired: config)]
            try JournalStore.write(j, durable: true, in: f.root, holding: f.lock)
            #expect(await f.recover() == .restored(owner: j.owner))
            #expect(!f.system.log.contains { $0.operation == .replace("gone", .dns) })
            #expect(!FileManager.default.fileExists(atPath: f.root.userState(of: f.owner).path))
        }
    }

    @Test func independentChangesAndDeletedService() async throws {
        try await withNetwork(.full) { f in
            _ = try await f.enforce(.full)
            let independentDNS = try ProtocolConfiguration(enabled: true, fields: ["ServerAddresses": ["192.168.1.19"]])
            f.system.edit { $0.configs["service-A"]?[.dns] = independentDNS }
            f.stopTunnel()
            guard case .recoveryRequired = await f.recover() else { Issue.record("External settings overwritten"); return }
            #expect(try f.journal.serviceChanges.map(\.kind) == [.dns])
            #expect(f.system.snapshot.configs["service-A"]?[.dns] == independentDNS)
            f.system.edit { $0.configs.removeValue(forKey: "service-A") }
            #expect(await f.recover() == .restored(owner: f.owner.uid))
        }
    }

    @Test func matchBeforeDelete() async throws {
        for variant in ["exact", "absent", "interface-gone", "gateway", "interface", "unscoped", "dynamic"] {
            try await withNetwork { f in
                let address = "8.8.8.8"
                guard case .ready = await f.engine.protectTransport(address) else { Issue.record("Transport setup failed"); return }
                let spec = try #require(f.journal.transportRoutes.first?.spec)
                let exact = try #require(f.system.snapshot.routes.first { $0.matches(spec) })
                f.system.edit { s in
                    s.routes.removeAll { $0 == exact }
                    if variant == "interface-gone" { s.interfaces.removeAll { $0.name == "en0" } }
                    guard variant != "absent" && variant != "interface-gone" else { return }
                    s.routes.append(.init(destination: exact.destination, gateway: variant == "gateway" ? .address("192.168.1.222") : exact.gateway,
                                          flags: variant == "unscoped" ? exact.flags.subtracting(.interfaceScope) : variant == "dynamic" ? exact.flags.subtracting(.isStatic) : exact.flags,
                                          interface: variant == "interface" ? "en1" : "en0"))
                }
                let expected = f.system.snapshot.routes.filter { $0 != exact }
                #expect(await f.recover() == .restored(owner: f.owner.uid))
                #expect(f.system.snapshot.routes == expected)
            }
        }
    }

    @Test func sweep() async throws {
        try await withNetwork { f in
            let dir = ResolverDirectory(root: f.root)
            _ = try dir.install(["case.edu"], nameServers: ["::1"])
            try Data("nameserver ::1".utf8).write(to: f.root.resolverDirectory.appending(path: "home.test"))
            guard case .ready = await f.engine.protectTransport("8.8.8.8") else { Issue.record("Transport setup failed"); return }
            for prefix in Journal.halves { try f.system.add(.init(destination: .ipv6(IPRoute.canonicalIPv6(prefix)!), target: .rejectLoopback, scopedTo: nil)) }
            let foreign = RouteEntry(destination: .ipv6(IPRoute.canonicalIPv6("::/1")!), gateway: .address("::2"), flags: [.isStatic, .reject, .interfaceScope], interface: "lo0")
            f.system.edit { $0.routes.append(foreign) }
            try Recovery.sweep(holding: f.lock, in: f.root, system: f.system)
            #expect(f.system.snapshot.routes.contains(foreign))
            #expect(f.system.snapshot.routes.filter { $0.flags.contains(.reject) } == [foreign])
            #expect(f.system.snapshot.routes.contains { $0.destination == .ipv4(IPRoute.canonicalIPv4("8.8.8.8")!) })
            #expect(try FileManager.default.contentsOfDirectory(atPath: f.root.resolverDirectory.path) == ["home.test"])
            guard case .absent = JournalStore.read(in: f.root) else { Issue.record("Journal survived sweep"); return }
        }
    }
}
