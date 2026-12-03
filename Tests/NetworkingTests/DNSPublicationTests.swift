import Darwin
import Foundation
import Model
@testable import SystemAccess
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
          nameserver[0] : 001.001.001.001
          nameserver[1] : 1.1.1.1
        DNS configuration (for scoped queries)
        resolver #12
          nameserver[0] : fe80::1%en0
          port : 5353
        """)
        #expect(resolvers.map(\.isScoped) == [false, false, true])
        #expect(resolvers[0].searchDomains == ["case.edu"])
        #expect(resolvers[1].domain == "cwru.edu" && resolvers[1].nameServers == ["1.1.1.1"])
        #expect(resolvers[2].port == 5353 && resolvers[2].nameServers == ["fe80::1%en0"])
        #expect(try DNSPublication.parse("DNS configuration\nresolver #1\ndomain : .").isEmpty)
        #expect(try DNSPublication.parse("No DNS configuration available").isEmpty)
        #expect(try DNSPublication.parse("DNS configuration\nresolver #1\nreach : 2").isEmpty)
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
            DNSPublication.full(resolvers, policyServers: [dns], pushedServers: [], servers: [dns], domains: ["case.edu"], throughTunnel: { $0 == dns })
        }
        #expect(publication([ordinary, forward]) == .matches)
        #expect(publication([forward]) == .missingDefaultResolver)
        #expect(publication([ordinary]) == .mismatched)
        var scoped = ordinary; scoped.isScoped = true; scoped.nameServers = ["1.1.1.1"]
        #expect(publication([ordinary, forward, scoped]) == .mismatched)
    }

    @Test func boundedZonedPublication() throws {
        let server = "2001:abcd:1234:5678:9abc:def0::1234%utun12345"
        let equivalent = "2001:ABCD:1234:5678:9ABC:DEF0::1234%utun12345"
        let overlong = "2001:abcd:1234:5678:9abc:def0:0:1234%utun12345"
        let parsed = try DNSPublication.parse("""
        DNS configuration
        resolver #1
        nameserver[0] : \(server)
        nameserver[1] : \(equivalent)
        """)
        let ordinary = try #require(parsed.first)
        #expect(ordinary.nameServers == [server])
        var forward = ordinary
        forward.domain = "case.edu"
        func full(_ resolvers: [ActiveDNSResolver], expecting servers: [String]) -> DNSPublication.Full {
            DNSPublication.full(resolvers, policyServers: servers, pushedServers: [], servers: servers, domains: ["case.edu"], throughTunnel: { _ in true })
        }
        #expect(full([ordinary, forward], expecting: [equivalent]) == .matches)
        let expected = "1.1.1.1"
        for unexpected in [[server], [expected, server]] {
            var resolvers = [ordinary, forward]
            resolvers[0].nameServers = unexpected
            resolvers[1].nameServers = [expected]
            #expect(full(resolvers, expecting: [expected]) == .mismatched)
            resolvers[0].nameServers = [expected]
            resolvers[1].nameServers = unexpected
            #expect(full(resolvers, expecting: [expected]) == .mismatched)
        }
        var invalid = ordinary
        invalid.nameServers = [server, overlong]
        #expect(full([invalid, forward], expecting: [equivalent]) == .mismatched)
    }

    @Test func addressSpellingsRoundTrip() throws {
        let literals = ["001.001.001.001", "1.1.1.1", "129.22.004.32", "129.22.4.32", "198.51.100.007", "198.51.100.7",
                        "192.0.2.1", "192.0.2.2", "192.168.1.1", "::1", "2001:db8::1", "FE80:0::1%en0", "fe80::1%en0", "fe80::1%utun3",
                        "2001:abcd:1234:5678:9abc:def0::1234%utun12345", "2001:ABCD:1234:5678:9ABC:DEF0::1234%utun12345"]
        try Fixtures.withRoot { root, _ in
            let files = ResolverDirectory(root: root), domain = "case.edu"
            try FileManager.default.createDirectory(at: root.resolverDirectory, withIntermediateDirectories: false)
            for literal in literals {
                let identity = try #require(DNSPublication.identities([literal]).first)
                let spellings = DNSPublication.addresses([literal])
                #expect(DNSPublication.addresses(spellings) == spellings)
                let spelling = try #require(spellings.first)
                let resolvers = try DNSPublication.parse("DNS configuration\nresolver #1\nnameserver[0] : \(spelling)\n")
                #expect(DNSPublication.identities(resolvers.flatMap(\.nameServers)) == [identity])
                try writeResolverFixture(Data("nameserver \(spelling)\n".utf8), to: root.resolverDirectory.appending(path: domain))
                let servers = try #require(try files.unmanagedServers(for: domain))
                #expect(DNSPublication.identities(servers) == [identity])
            }
        }
    }

    @Test func refusedZoneAndSupplementalDomain() {
        let invalid = "2001:abcd:1234:5678:9abc:def0::1234%utun1\u{0D4E} "
        let server = "129.22.4.32"
        let forward = ActiveDNSResolver(isScoped: false, port: 53, domain: "case.edu", nameServers: [server], searchDomains: [])
        func split(_ resolvers: [ActiveDNSResolver], pushed: [String]) -> DNSPublication.Split {
            DNSPublication.split(resolvers, files: ResolverScan(), policy: .fixed, retained: ["case.edu"], known: ["case.edu"],
                                 vpnServers: pushed, vpnDomains: [], baselineServers: [], baselineDomains: [],
                                 dhcpDomains: [], pendingServers: [], pendingDomains: [])
        }
        var ordinary = forward
        ordinary.domain = nil
        #expect(DNSPublication.checkedAddresses([invalid]) == nil)
        #expect(DNSPublication.full([ordinary, forward], policyServers: [server], pushedServers: [invalid], servers: [server],
                                    domains: ["case.edu"], throughTunnel: { _ in true }) == .mismatched)
        #expect(split([forward], pushed: [invalid]) == .mismatched)
        var child = forward
        child.domain = "x\u{0D4E}.case.edu"
        child.nameServers = ["1.1.1.1"]
        #expect(split([forward, child], pushed: []) == .mismatched)
    }

    @Test func fullAssessmentRejectsInvalidServerLists() async throws {
        try await withNetwork(.full) { f in
            let valid = try await f.enforce(.full)
            let view = try NetworkEngine.observe(f.system, root: f.root, mode: .full, policy: .fixed, inputs: valid)
            let invalid = ["198.51.100.256"]
            let pushed = HealthInputs(tunnelName: valid.tunnelName, tunnelIndex: valid.tunnelIndex, vpnIPv4: valid.vpnIPv4, vpnIPv6: valid.vpnIPv6,
                                      physicalInterface: valid.physicalInterface, physicalGateway: valid.physicalGateway, physicalServiceID: valid.physicalServiceID,
                                      baselineServers: valid.baselineServers, baselineSearchDomains: valid.baselineSearchDomains,
                                      baselineDefaultSearchDomains: valid.baselineDefaultSearchDomains, pushedServers: invalid, pushedSearchDomains: valid.pushedSearchDomains,
                                      fullServers: valid.fullServers, transportAddresses: valid.transportAddresses)
            let policy = CampusNetworkPolicy(ipv4Routes: CampusNetworkPolicy.fixedIPv4Routes, ipv6Routes: CampusNetworkPolicy.fixedIPv6Routes,
                                             dnsDomains: CampusNetworkPolicy.fixedDNSDomains, dnsServers: invalid)
            for (inputs, rule) in [(pushed, CampusNetworkPolicy.fixed), (valid, policy)] {
                let assessment = PolicyAssessment(mode: .full, policy: rule, inputs: inputs, observation: view, settling: true)
                #expect(!assessment.isClean)
                #expect(assessment.healthChecks() == [.init(status: .fail, name: "policy", detail: NetworkFailure.fullDNS.message)])
            }
        }
    }

    @Test func canonicalIPv4Servers() {
        func publication(_ server: String, baseline: [String] = [], pushed: [String] = [],
                         policy: CampusNetworkPolicy = .fixed, withdrawn: [String] = []) -> DNSPublication.Split {
            let resolver = ActiveDNSResolver(isScoped: false, port: 53, domain: nil, nameServers: [server], searchDomains: [])
            return DNSPublication.split([resolver], files: ResolverScan(), policy: policy, retained: [], known: [],
                                        vpnServers: pushed, vpnDomains: [], baselineServers: baseline, baselineDomains: [],
                                        dhcpDomains: [], pendingServers: withdrawn, pendingDomains: [])
        }
        #expect(publication("129.22.4.32", baseline: ["129.22.004.32"]) == .matches)
        #expect(publication("198.51.100.7", pushed: ["198.51.100.007"]) == .serverLeak)
        let ip = "198.51.100.7", long = "198.051.100.0007"
        #expect(publication(ip, baseline: [long], pushed: [ip]) == .serverLeak)
        let resolver = ActiveDNSResolver(isScoped: false, port: 53, domain: nil, nameServers: [ip], searchDomains: [])
        for invalid in [long, "198.51.100.256", "fe80:0000:0000:0000:0000:0000:0000:0001%utun123"] {
            #expect(DNSPublication.addresses([invalid, ip]) == [ip])
            #expect(publication(ip, baseline: [invalid]) == .matches)
            #expect(publication(ip, pushed: [invalid]) == .mismatched)
            #expect(publication(ip, withdrawn: [invalid]) == .mismatched)
            #expect(publication(ip, policy: .init(ipv4Routes: [], dnsDomains: [], dnsServers: [invalid])) == .mismatched)
            #expect(DNSPublication.full([resolver], policyServers: [], pushedServers: [], servers: [ip, invalid], domains: [], throughTunnel: { _ in true }) == .mismatched)
        }
    }

    @Test func pushedSearchDomainGrammar() {
        let resolver = ActiveDNSResolver(isScoped: true, port: 53, domain: nil, nameServers: ["192.0.2.1"], searchDomains: ["office.example"])
        func publication(_ pushed: String) -> DNSPublication.Split {
            DNSPublication.split([resolver], files: ResolverScan(), policy: .fixed, retained: [], known: [],
                                 vpnServers: [], vpnDomains: [pushed], baselineServers: [], baselineDomains: [],
                                 dhcpDomains: [], pendingServers: [], pendingDomains: [])
        }
        #expect(publication("office.example.") == .domainLeak)
        #expect(publication("office.example") == .domainLeak)
    }

    @Test func splitSearchDomainAdmission() {
        let cases: [(String, [String], [String], DNSPublication.Split)] = [
            ("case.edu", [], [], .domainLeak), ("case.edu", ["case.edu.."], [], .domainLeak),
            ("case.edu..", [], [], .matches), ("case.edu..", ["case.edu.."], [], .matches),
            ("case.edu.", [], [], .domainLeak), ("case.edu.", ["Case.Edu."], [], .matches),
            ("x_y.case.edu", ["x_y.case.edu"], [], .domainLeak), ("x_y.case.edu", [], ["x_y.case.edu"], .domainLeak)
        ]
        for (published, baseline, dhcp, expected) in cases {
            for fold in [false, true] {
                func argument(_ domains: [String]) -> [String] { fold ? domains.map(NetworkValidation.normalizedDomain) : domains }
                let resolver = ActiveDNSResolver(isScoped: false, port: 53, domain: nil, nameServers: ["192.0.2.1"], searchDomains: argument([published]))
                let result = DNSPublication.split([resolver], files: ResolverScan(), policy: .fixed, retained: [], known: [],
                                                  vpnServers: [], vpnDomains: [], baselineServers: [], baselineDomains: argument(baseline),
                                                  dhcpDomains: argument(dhcp), pendingServers: [], pendingDomains: [])
                #expect(result == expected)
            }
        }
    }

    @Test func bootstrapPublicationPort() {
        var files = ResolverScan()
        files.managed["openvpn.com"] = ResolverDirectory.bytes(domain: "openvpn.com", servers: ["1.1.1.1"])
        func publication(_ port: Int) -> DNSPublication.Split {
            let resolver = ActiveDNSResolver(isScoped: false, port: port, domain: "openvpn.com", nameServers: ["1.1.1.1"], searchDomains: [])
            return DNSPublication.split([resolver], files: files, policy: .fixed, retained: [], known: [],
                                        vpnServers: [], vpnDomains: [], baselineServers: [], baselineDomains: [],
                                        dhcpDomains: [], pendingServers: [], pendingDomains: [])
        }
        #expect(publication(53) == .matches)
        #expect(publication(5353) == .mismatched)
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
                    return count == 2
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
            } else { #expect(try await task.value == (scenario != "deadline")) }
            send.finish()
            sleeping.finish()
        }
    }
}

extension DNSPublicationTests {
    @Test func sampleDeadlineAndStreak() async throws {
        let clock = ManualClock(), deadline = clock.now + .seconds(1)
        let (events, send) = AsyncStream<NetworkChange>.makeStream()
        let late = try await converge(until: deadline, clock: clock, wakeOn: events, resample: .milliseconds(50)) {
            clock.advance(by: .seconds(1))
            return true
        }
        #expect(!late)
        let expired = try await converge(until: deadline, clock: clock, wakeOn: events, resample: .milliseconds(50)) {
            Issue.record("Sample started at expiry")
            return true
        }
        #expect(!expired)
        for reset in [false, true] {
            let (sleeps, sleeping) = AsyncStream<Void>.makeStream()
            let observed = ObservedClock(sleeping: sleeping)
            let (changes, change) = AsyncStream<NetworkChange>.makeStream()
            var waits = sleeps.makeAsyncIterator()
            let samples = Task {
                defer { sleeping.finish() }
                var count = 0
                let result = try await converge(until: observed.now + .seconds(2), clock: observed, wakeOn: changes, resample: .milliseconds(50), consecutive: 2) {
                    count += 1
                    return !reset || count != 2
                }
                return (result, count)
            }
            _ = await waits.next()
            observed.time.advance(by: .milliseconds(1))
            change.yield(.routes)
            _ = await waits.next()
            observed.time.advance(by: .milliseconds(49))
            change.yield(.configuration)
            if reset {
                _ = await waits.next()
                observed.time.advance(by: .milliseconds(50))
            }
            let (result, count) = try await samples.value
            #expect(result && count == (reset ? 4 : 3))
            sleeping.finish()
            change.finish()
        }
        send.finish()
    }

    @Test func zonedIdentityAndRouting() throws {
        let servers = DNSPublication.addresses(["FE80:0::1%en0", "fe80::1%utun3", "fe80::1%en0"])
        #expect(servers == ["fe80::1%en0", "fe80::1%utun3"])
        let effective = servers.filter { NetworkObservation.through("utun3", $0) { _ in Issue.record("Lookup of zoned server"); return nil } }
        #expect(effective == ["fe80::1%utun3"])
    }
}

extension DNSPublicationTests {
    @Test func healthRowsAndSettling() async throws {
        try await withNetwork { f in
            var input = try await f.enforce(.split)
            func assess(_ mode: AppTunnelMode, settling: Bool) throws -> PolicyAssessment {
                let o = try NetworkEngine.observe(f.system, root: f.root, mode: mode, policy: .fixed, inputs: input)
                return PolicyAssessment(mode: mode, policy: .fixed, inputs: input, observation: o, settling: settling)
            }
            let split = try assess(.split, settling: false).healthChecks()
            #expect(split.map(\.name) == ["routes", "ipv6-routes", "dns", "resolvers", "ipv6"])
            #expect(split.allSatisfy { $0.status == .pass })
            var published = try f.system.resolvers()
            published[0].searchDomains = ["case.edu"]
            f.system.edit { $0.publication = published }
            let leaking = try assess(.split, settling: true)
            #expect(!leaking.isSafeWhileSettling && leaking.healthChecks().first { $0.name == "dns" }?.status == .warn)
            published[0].nameServers = CampusNetworkPolicy.fixedDNSServers
            f.system.edit { $0.publication = published }
            #expect(try assess(.split, settling: false).healthChecks().first { $0.name == "dns" }?.status == .fail)
            let restricted = CampusNetworkPolicy(ipv4Routes: Array(CampusNetworkPolicy.fixedIPv4Routes.dropLast()),
                                                 dnsDomains: CampusNetworkPolicy.fixedDNSDomains, dnsServers: CampusNetworkPolicy.fixedDNSServers)
            let view = try NetworkEngine.observe(f.system, root: f.root, mode: .split, policy: restricted, inputs: input)
            let gaps = PolicyAssessment(mode: .split, policy: restricted, inputs: input, observation: view, settling: false)
            #expect(gaps.healthChecks().first { $0.name == "cwru-routes" }?.status == .warn)
            let directory = directoryPath(f.root.resolverDirectory)
            guard chmod(directory, 0o777) == 0 else { throw SystemFailure() }
            let unreadable = try assess(.split, settling: false)
            #expect(unreadable.healthChecks().first { $0.name == "resolvers" }?.status == .warn)
            guard chmod(directory, 0o755) == 0 else { throw SystemFailure() }
            f.system.edit { $0.publication = nil }
            input = try await f.enforce(.full)
            #expect(try assess(.full, settling: false).healthChecks().first?.status == .pass)
            let supplemental = try f.system.resolvers().filter { !$0.isDefault }
            f.system.edit { $0.publication = supplemental }
            let recovering = try assess(.full, settling: true)
            #expect(recovering.isSafeWhileSettling && recovering.healthChecks().first?.status == .warn)
            #expect(try assess(.full, settling: false).healthChecks().first?.status == .fail)
        }
    }

    @Test func mixedCaseIndependentWithdrawal() async throws {
        try await withNetwork { f in
            try FileManager.default.createDirectory(at: f.root.resolverDirectory, withIntermediateDirectories: false)
            let path = f.root.resolverDirectory.appending(path: "Case.Edu")
            try Data("nameserver 192.0.2.2\n".utf8).write(to: path)
            #expect(chmod(path.path(percentEncoded: false), 0o644) == 0)
            f.system.edit { $0.publication = [.init(isScoped: false, port: 53, domain: "case.edu", nameServers: ["192.0.2.2"], searchDomains: [])] }
            #expect(await f.engine.withdrawDNS() == nil)
            #expect(chmod(path.path(percentEncoded: false), 0o600) == 0)
            #expect(await f.engine.withdrawDNS() == NetworkFailure.splitDNS.message)
            #expect(try Data(contentsOf: path) == Data("nameserver 192.0.2.2\n".utf8))
        }
    }
}
