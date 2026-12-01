import Foundation
import Model
import SystemAccess
import TestSupport
import Testing
@testable import Networking

struct DNSPublicationTests {
    @Test func grammar() throws {
        let resolvers = try DNSPublication.parse("""
        DNS configuration
        resolver #1
          nameserver[0] : 2001:db8::1
          search domain[0] : case.edu
          reach : 0x2
        resolver #2
          domain : cwru.edu
          nameserver[0] : 129.22.4.32
        DNS configuration (for scoped queries)
        resolver #12
          nameserver[0] : fe80::1%en0
          port : 5353
        """)
        #expect(resolvers.map(\.isScoped) == [false, false, true])
        #expect(resolvers[0].searchDomains == ["case.edu"])
        #expect(resolvers[1].domain == "cwru.edu")
        #expect(resolvers[2].port == 5353 && resolvers[2].nameServers == ["fe80::1%en0"])
        #expect(try DNSPublication.parse("No DNS configuration available").isEmpty)
    }

    @Test func refusedGrammar() {
        let section = "DNS configuration\n", resolver = section + "resolver #1\n"
        for text in ["some other line", "resolver #0", section + "domain : early", resolver + "port : nope",
                     resolver + "port : 0", resolver + "port : 65536", resolver + "nameserver[0] : a.host",
                     resolver + "domain : " + String(repeating: "a", count: 254),
                     section + String(repeating: "resolver #1\n", count: 257),
                     resolver + String(repeating: "nameserver[0] : ::1\n", count: 33),
                     resolver + String(repeating: "search domain[0] : home\n", count: 65)] {
            #expect(throws: NetworkFailure.self) { try DNSPublication.parse(text) }
        }
    }
}
extension DNSPublicationTests {
    @Test func fullPublicationStates() throws {
        let dns = "129.22.4.32"
        let ordinary = ActiveDNSResolver(isScoped: false, port: 53, domain: nil, nameServers: [dns], searchDomains: [])
        let forward = ActiveDNSResolver(isScoped: false, port: 53, domain: "case.edu", nameServers: [dns], searchDomains: [])
        func publication(_ resolvers: [ActiveDNSResolver]) -> DNSPublication.Full {
            DNSPublication.full(resolvers, servers: [dns], domains: ["case.edu"], throughTunnel: { $0 == dns })
        }
        #expect(publication([ordinary, forward]) == .matches)
        #expect(publication([forward]) == .missingDefaultResolver)
        #expect(publication([ordinary]) == .mismatched)
        var scoped = ordinary; scoped.isScoped = true; scoped.nameServers = ["1.1.1.1"]
        #expect(publication([ordinary, forward, scoped]) == .mismatched)
    }

    @Test func splitBaselines() async throws {
        try await withNetwork { f in
            let input = try await f.enforce(.split)
            let defaults = try f.system.resolvers()
            func assessment(_ domain: String, _ ip: String) throws -> PolicyAssessment {
                var resolvers = defaults
                let index = try #require(resolvers.firstIndex { $0.domain == nil })
                resolvers[index].searchDomains = [domain]
                resolvers[index].nameServers = [ip]
                f.system.edit { $0.publication = resolvers }
                let view = try NetworkEngine.observe(f.system, root: f.root, mode: .split, policy: .fixed, inputs: input)
                return PolicyAssessment(mode: .split, policy: .fixed, inputs: input, observation: view, settling: false)
            }
            #expect(try assessment("case.edu", "192.168.1.1").dnsFault != nil)
            f.system.edit { $0.dynamicDomains = ["case.edu"]; $0.dhcpDomains = ["cwru.edu"] }
            #expect(try assessment("case.edu", "192.168.1.1").dnsFault != nil)
            #expect(try assessment("cwru.edu", "192.168.1.1").dnsFault == nil)
            #expect(try assessment("home.test", "129.22.4.32").dnsFault != nil)
        }
        try await Fixtures.withNetwork { root, account, lock, system in
            let configuration = try ProtocolConfiguration(enabled: true, fields: ["ServerAddresses": ["129.22.4.32"], "SearchDomains": ["case.edu"]])
            system.edit { $0.configs["service-A"]?[.dns] = configuration; $0.dhcpDomains = ["other.test"] }
            let engine = NetworkEngine(system: system, root: root, policy: .fixed, clock: SystemClock(), holding: lock)
            _ = try await engine.open(session: UUID(), owner: account.uid, mode: .split)
            guard case .ok(let input) = await engine.enforce(.split, tunnel: Fixtures.tunnel, signInPending: false) else { Issue.record("Configured baseline rejected"); return }
            #expect(input.baselineSearchDomains == ["case.edu"] && input.baselineServers == ["129.22.4.32"])
        }
    }

    @Test func pushedDNSThroughTunnel() async throws {
        try await withNetwork(.full) { f in
            let pushed = TunnelDNS.Server(priority: 1, addresses: ["1.1.1.1"], ports: [53], domains: [], security: "Unset", transport: "Unset", sni: "")
            let t = f.tunnel
            let tunnel = TunnelSnapshot(name: t.name, index: t.index, vpnIPv4: t.vpnIPv4, vpnIPv6: nil, serverHost: t.serverHost, serverIP: t.serverIP,
                                        dns: .init(servers: [pushed], searchDomains: []))
            f.system.edit { $0.lookups["1.1.1.1"] = .init(gateway: "192.168.1.1", interface: "en0", isRejected: false) }
            #expect(await f.engine.enforce(.full, tunnel: tunnel, signInPending: false) == .failed(NetworkFailure.fullDNS.message))
            let saved = try f.journal; #expect(saved.dnsWithdrawal == nil)
            #expect(ResolverDirectory(root: f.root).scan().managed.isEmpty)
        }
    }

    private struct ObservedClock: SessionClock {
        let time = ManualClock()
        let sleeping: AsyncStream<Void>.Continuation
        var now: ContinuousClock.Instant { time.now }
        var wallNow: Date { time.wallNow }
        func sleep(until deadline: ContinuousClock.Instant) async throws {
            sleeping.yield(())
            try await time.sleep(until: deadline)
        }
    }

    @Test func convergence() async throws {
        for scenario in ["change", "timer", "deadline", "cancel"] {
            let (sleeps, sleeping) = AsyncStream<Void>.makeStream()
            let clock = ObservedClock(sleeping: sleeping), (events, send) = AsyncStream<NetworkChange>.makeStream()
            var iterator = sleeps.makeAsyncIterator()
            let deadline = clock.now + .seconds(2)
            let task = Task {
                var count = 0
                return try await converge(until: deadline, clock: clock, wakeOn: events, resample: .milliseconds(200)) {
                    count += 1
                    return (scenario != "deadline" && count == 2, count)
                }
            }
            _ = await iterator.next()
            switch scenario {
            case "change": send.yield(.configuration)
            case "timer": clock.time.advance(by: .milliseconds(200))
            case "deadline": clock.time.advance(by: .seconds(2))
            default: task.cancel()
            }
            if scenario == "cancel" {
                await #expect(throws: CancellationError.self) { try await task.value }
            } else { #expect(try await task.value == 2) }
            send.finish()
            sleeping.finish()
        }
    }
}
