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
                    #expect(try FileManager.default.contentsOfDirectory(atPath: directoryPath(f.root.resolverDirectory)) == ["printer.test"])
                    #expect(try Data(contentsOf: f.root.resolverDirectory.appending(path: "printer.test")) == bytes)
                }
            }
        }
    }

    @Test func validSubsetAndOwnerProjection() async throws {
        try await withNetwork { f in
            _ = try f.root.withUserState(of: f.owner, create: true) { _ in () }
            let initial = f.system.snapshot.configs, session = try f.journal.session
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
            #expect(projection == StatusProjection(session: session, phase: .recoveryRequired, recoveryMessage: message))
            #expect(ResolverDirectory(root: f.root).scan().managed.isEmpty)
            #expect(f.system.snapshot.routes.count == 1)
            #expect(f.system.snapshot.configs == initial)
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
            #expect(!FileManager.default.fileExists(atPath: directoryPath(f.root.userState(of: f.owner))))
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
            #expect(try FileManager.default.contentsOfDirectory(atPath: directoryPath(f.root.resolverDirectory)) == ["home.test"])
            guard case .absent = JournalStore.read(in: f.root) else { Issue.record("Journal survived sweep"); return }
        }
    }
}

extension RecoveryTests {
    @Test func committedPreferenceNeedsSuccessfulApply() async throws {
        try await withNetwork { f in
            _ = try await f.enforce(.full)
            let restoreCalls = Mutex(0)
            f.system.record { point in
                if point.operation == .apply("service-A", .ipv6) && !point.after {
                    restoreCalls.withLock { $0 += 1 }
                    throw SystemFailure(EIO)
                }
            }
            guard case .recoveryRequired = await f.recover() else { Issue.record("Retired an unapplied change"); return }
            #expect(restoreCalls.withLock { $0 } == 2)
            #expect(f.system.snapshot.configs["service-A"]?[.ipv6]?.enabled == true)
            #expect(f.system.snapshot.unapplied["service-A"]?[.ipv6]?.enabled == false)
            #expect(try f.journal.serviceChanges.map(\.kind) == [.ipv6])
            f.system.record()
            #expect(await f.recover() == .restored(owner: f.owner.uid))
            #expect(f.system.snapshot.unapplied["service-A"]?[.ipv6] == nil)
        }
    }

    @Test func refusedEndpointNeverEntersMemory() async throws {
        for installed in [false, true] {
            try await withNetwork { f in
                let url = f.root.stateDirectory.appending(path: StateRoot.journalName)
                let old = try f.journal
                let t = TransportRoute(address: "8.8.8.8", gateway: "192.168.1.1", interface: "en0")
                try f.system.add(t.spec)
                try FileManager.default.removeItem(at: url)
                try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false)
                guard case .refused = await f.engine.protectTransport(t.address) else { Issue.record("Journal write succeeded"); return }
                try FileManager.default.removeItem(at: url)
                var disk = old
                if installed { disk.transportRoutes = [t] }
                try JournalStore.write(disk, durable: true, in: f.root, holding: f.lock)
                f.system.record()
                #expect(await f.engine.restore(renewDHCP: false) == nil)
                #expect(!f.system.log.contains { $0.operation == .delete(t.spec) })
                try await f.engine.retire(keepingEmptyJournal: true)
                #expect(try f.journal == old)
                #expect(f.system.snapshot.routes.contains { $0.matches(t.spec) })
            }
        }
    }

    @Test func outstandingPublicationSurvivesBothPasses() async throws {
        try await withNetwork { f in
            let name = "discovered.test", files = ResolverDirectory(root: f.root)
            _ = try files.install([name], nameServers: ["192.168.1.2"])
            var j = try f.journal
            j.resolverDomains = [name]
            try JournalStore.write(j, durable: true, in: f.root, holding: f.lock)
            f.system.edit { $0.publication = [.init(isScoped: false, port: 53, domain: name, nameServers: ["192.168.1.2"], searchDomains: [])] }
            guard case .recoveryRequired = await f.recover() else { Issue.record("Retired a published domain"); return }
            #expect(files.scan().managed.isEmpty)
            #expect(try f.journal.resolverDomains == [name])
            f.system.edit { $0.publication = [] }
            #expect(await f.recover() == .restored(owner: f.owner.uid))
        }
    }

    @Test func independentCampusDNSAndRenewal() async throws {
        for configured in [true, false] {
            try await withNetwork { f in
                let campus = CampusNetworkPolicy.fixedDNSServers
                let config = try ProtocolConfiguration(enabled: true, fields: ["ServerAddresses": campus, "SearchDomains": ["case.edu"]])
                f.system.edit {
                    if configured { $0.configs["service-A"]?[.dns] = config }
                    else { $0.dynamicServers = campus; $0.dhcpServers = campus; $0.dhcpDomains = ["case.edu"]; $0.dynamicDomains = ["case.edu"] }
                }
                _ = try await f.enforce(.split)
                f.stopTunnel()
                f.system.record()
                #expect(await f.recover(renewDHCP: true) == .restored(owner: f.owner.uid))
                #expect(f.system.log.first?.operation == .refresh("service-A"))
            }
        }
        try await withNetwork { f in
            f.system.edit { $0.dynamicServers = CampusNetworkPolicy.fixedDNSServers }
            #expect(await f.recover() == .restored(owner: f.owner.uid))
        }
    }

    @Test func withdrawalUsesRenewedLease() async throws {
        for initiallyCampus in [false, true] {
            try await withNetwork { f in
                let campus = CampusNetworkPolicy.fixedDNSServers, home = ["192.168.1.1"]
                f.system.edit { $0.dynamicServers = initiallyCampus ? campus : home }
                _ = try await f.enforce(.split)
                _ = try await f.enforce(.full)
                #expect(try f.journal.dnsWithdrawal?.baselineServers.isEmpty == true)
                f.system.edit { $0.dynamicServers = campus; $0.dhcpServers = initiallyCampus ? home : campus }
                if initiallyCampus {
                    guard case .recoveryRequired = await f.recover() else { Issue.record("Stale lease excused VPN DNS"); return }
                } else { #expect(await f.recover() == .restored(owner: f.owner.uid)) }
            }
        }
    }

    @Test func pendingFlushAndIndependentShrinks() async throws {
        try await withNetwork { f in
            _ = try await f.enforce(.split)
            let calls = Mutex(0)
            f.system.record { point in
                if point.operation == .flush && !point.after {
                    if calls.withLock({ $0 += 1; return $0 }) == 1 { throw SystemFailure(EIO) }
                }
            }
            #expect(await f.recover() == .restored(owner: f.owner.uid))
            #expect(calls.withLock { $0 } == 2)
        }
        try await withNetwork { f in
            _ = try await f.enforce(.full)
            f.system.record { point in
                if point.operation == .configuration("service-A", .ipv6), !point.after { throw SystemFailure(EIO) }
            }
            guard case .recoveryRequired = await f.recover() else { Issue.record("Unverified service retired"); return }
            let disk = try f.journal
            #expect(disk.serviceChanges.map(\.kind) == [.ipv6] && disk.ipv6Rejects.isEmpty && disk.resolverDomains.isEmpty)
        }
    }

    @Test func statusBoundAndOwnerDirectory() throws {
        try Fixtures.withRoot { root, owner in
            let status = StatusProjection(session: UUID(), phase: .connected)
            let dir = root.userState(of: owner), url = dir.appending(path: StateRoot.statusName)
            #expect(throws: SystemFailure(ENOENT)) { try StatusStore.write(status, for: owner, in: root) }
            guard case .absent = StatusStore.read(for: owner, in: root) else { Issue.record("Missing state was visible"); return }
            StatusStore.remove(for: owner, in: root)
            #expect(!FileManager.default.fileExists(atPath: directoryPath(dir)))
            _ = try root.withUserState(of: owner, create: true) { _ in () }
            let tooBig = StatusProjection(session: status.session, phase: .connected, configFilePath: String(repeating: "a", count: 16384))
            #expect(throws: NetworkFailure.self) { try StatusStore.write(tooBig, for: owner, in: root) }
            #expect(try FileManager.default.contentsOfDirectory(atPath: directoryPath(dir)).isEmpty)
            try StatusStore.write(status, for: owner, in: root)
            let bytes = try Data(contentsOf: url)
            func invalid() {
                guard case .invalid = StatusStore.read(for: owner, in: root) else { Issue.record("Unsafe projection accepted"); return }
            }
            try (bytes + Data(repeating: 32, count: 16385 - bytes.count)).write(to: url)
            invalid()
            try bytes.write(to: url)
            #expect(chmod(url.path(percentEncoded: false), 0o620) == 0)
            invalid()
            try FileManager.default.removeItem(at: url)
            #expect(mkfifo(url.path(percentEncoded: false), 0o600) == 0)
            invalid()
            try FileManager.default.removeItem(at: url)
            #expect(symlink("missing", url.path(percentEncoded: false)) == 0)
            invalid()
        }
    }
}

extension RecoveryTests {
    @Test func withdrawalEvidenceSurvivesServiceFailure() async throws {
        try await withNetwork(.full) { f in
            _ = try await f.enforce(.full)
            let withdrawal = try #require(f.journal.dnsWithdrawal)
            let attempts = Mutex(0)
            f.system.record { point in
                guard !point.after && point.operation == .replace("service-A", .dns) else { return }
                let first = attempts.withLock { $0 += 1; return $0 == 1 }
                f.system.edit { s in
                    s.publication = first ? [] : [.init(isScoped: false, port: 53, domain: nil, nameServers: withdrawal.servers, searchDomains: [])]
                }
                if first { throw SystemFailure(EIO) }
            }
            #expect(await f.engine.restore(renewDHCP: false) == NetworkFailure.splitDNS.message)
            #expect(try f.journal.dnsWithdrawal == withdrawal && f.journal.serviceChanges.isEmpty)
        }
    }

    @Test func owedFlushSurvivesRecovery() async throws {
        try await withNetwork { f in
            var j = try f.journal
            j.resolverDomains = ["case.edu"]
            try JournalStore.write(j, durable: true, in: f.root, holding: f.lock)
            f.system.record { point in if point.operation == .flush { throw SystemFailure(EIO) } }
            #expect(await f.recover() == .recoveryRequired(owner: f.owner.uid, detail: SystemFailure(EIO).message))
            #expect(try f.journal == j)
            f.system.record()
            #expect(await f.recover() == .restored(owner: f.owner.uid))
            #expect(f.system.log.contains { $0.operation == .flush && $0.after })
        }
    }

    @Test func independentRouteUndos() async throws {
        try await withNetwork { f in
            var j = try f.journal
            j.transportRoutes = ["8.8.8.8", "8.8.4.4"].map { TransportRoute(address: $0, gateway: "192.168.1.1", interface: "en0") }
            j.ipv6Rejects = Journal.halves
            try JournalStore.write(j, durable: true, in: f.root, holding: f.lock)
            let routes = j.transportRoutes.map(\.spec), rejects = Journal.halves.map(RouteSpec.reject)
            for spec in routes + rejects { try f.system.add(spec) }
            f.system.record { point in
                if !point.after && [.delete(routes[0]), .delete(rejects[0])].contains(point.operation) { throw SystemFailure(EIO) }
            }
            #expect(await f.recover() == .recoveryRequired(owner: f.owner.uid, detail: SystemFailure(EIO).message))
            let remaining = try f.journal
            #expect(remaining.transportRoutes == [j.transportRoutes[0]] && remaining.ipv6Rejects == [Journal.halves[0]])
            for spec in [routes[0], rejects[0]] { #expect(f.system.snapshot.routes.contains { $0.matches(spec) }) }
            for spec in [routes[1], rejects[1]] { #expect(!f.system.snapshot.routes.contains { $0.matches(spec) }) }
        }
    }

    @Test func unownedWithdrawalOnCampus() async throws {
        for scenario in ["withdraw", "recover", "service-gone"] {
            try await withNetwork(configure: { system in
                system.edit {
                    $0.dynamicServers = CampusNetworkPolicy.fixedDNSServers
                    $0.dynamicDomains = ["case.edu"]
                    $0.dhcpServers = []
                    $0.dhcpDomains = []
                }
            }) { f in
                _ = try await f.enforce(.split)
                if scenario == "service-gone" { f.system.edit { $0.serviceIDs.removeValue(forKey: "en0") } }
                f.system.record()
                if scenario == "withdraw" {
                    #expect(await f.engine.withdrawDNS() == nil)
                    #expect(await f.engine.restore(renewDHCP: false) == nil)
                } else {
                    f.stopTunnel()
                    #expect(await f.recover() == .restored(owner: f.owner.uid))
                }
                #expect(!f.system.log.contains { point in
                    switch point.operation { case .service, .dynamic: true; default: false }
                })
            }
        }
    }

    @Test func ownedWithdrawalUsesConfiguredServers() async throws {
        let servers = [CampusNetworkPolicy.fixedDNSServers[0]]
        try await withNetwork(.full, configure: { system in
            let config = try ProtocolConfiguration(enabled: true, fields: ["ServerAddresses": servers])
            system.edit { $0.configs["service-A"]?[.dns] = config }
        }) { f in
            _ = try await f.enforce(.full)
            #expect(try f.journal.dnsWithdrawal?.baselineServers == servers)
            #expect(await f.recover() == .restored(owner: f.owner.uid))
        }
    }
}
