import Model
import Testing
@testable import Networking

struct FullIPv4PolicyTests {
    @Test func halvesAndTransportMatch() async throws {
        try await withNetwork(.full) { f in
            let address = "8.8.4.4"
            guard case .ready = await f.engine.protectTransport(address) else { Issue.record("Transport setup failed"); return }
            let input = try await f.enforce(.full)
            let table = f.system.snapshot.routes
            let spec = TransportRoute(address: address, gateway: input.physicalGateway, interface: input.physicalInterface).spec
            let exact = try #require(table.first { $0.matches(spec) })
            func assessment() throws -> PolicyAssessment {
                let o = try NetworkEngine.observe(f.system, root: f.root, mode: .full, policy: .fixed, inputs: input)
                return PolicyAssessment(mode: .full, policy: .fixed, inputs: input, observation: o, settling: false)
            }
            for (flags, gateway, interface, dest) in [
                (exact.flags.subtracting(.interfaceScope), exact.gateway, "en0", exact.destination),
                (exact.flags.subtracting(.isStatic), exact.gateway, "en0", exact.destination),
                (exact.flags, .address("192.168.1.3"), "en0", exact.destination),
                (exact.flags, exact.gateway, "en1", exact.destination),
                (exact.flags, exact.gateway, "en0", .ipv4(IPRoute.canonicalIPv4("8.8.4.5")!)),
                (exact.flags.union(.reject), exact.gateway, "en0", exact.destination)
            ] {
                let replacement = RouteEntry(destination: dest, gateway: gateway, flags: flags, interface: interface)
                f.system.edit { $0.routes = table.filter { $0 != exact } + [replacement] }
                let check = try assessment()
                #expect(check.unexpectedRoutes.contains(replacement) && check.missingRoutes.contains(spec))
            }
            f.system.edit { s in
                s.routes = table.map { entry in
                    entry.destination == .ipv4(IPRoute.canonicalIPv4("128/1")!) ? .init(destination: entry.destination, gateway: entry.gateway, flags: [.blackhole], interface: entry.interface) : entry
                }
            }
            #expect(try assessment().missingRoutes.contains { $0.destination == .ipv4(IPRoute.canonicalIPv4("128/1")!) })
        }
    }

    @Test func paddedTransportAddress() async throws {
        try await withNetwork(.full) { f in
            guard case .ready = await f.engine.protectTransport("129.22.4.32") else { Issue.record("Transport setup failed"); return }
            var input = try await f.enforce(.full)
            input.transportAddresses = ["129.22.004.32"]
            let view = try NetworkEngine.observe(f.system, root: f.root, mode: .full, policy: .fixed, inputs: input)
            #expect(PolicyAssessment(mode: .full, policy: .fixed, inputs: input, observation: view, settling: false).isClean)
        }
    }

    @Test func physicalExceptions() async throws {
        try await withNetwork(.full) { f in
            let input = try await f.enforce(.full), original = f.system.snapshot.routes
            func entry(_ prefix: String, _ flags: RouteFlags, _ gateway: RouteGateway, _ interface: String = "en0") -> RouteEntry {
                .init(destination: .ipv4(IPRoute.canonicalIPv4(prefix)!), gateway: gateway, flags: flags, interface: interface)
            }
            let connected = entry("8.8.0/24", [.cloning, .isStatic], .interface(4))
            let witness = entry("8.8.0.1", [.isStatic], .interface(4))
            let physical = HealthInputs(tunnelName: input.tunnelName, tunnelIndex: input.tunnelIndex, vpnIPv4: input.vpnIPv4, vpnIPv6: nil, physicalInterface: "en0",
                                        physicalGateway: "8.8.0.1", physicalServiceID: input.physicalServiceID, baselineServers: input.baselineServers,
                                        baselineSearchDomains: [], baselineDefaultSearchDomains: [], pushedServers: [], pushedSearchDomains: [], fullServers: input.fullServers, transportAddresses: [])
            f.system.edit { $0.interfaces[0] = .init(name: "en0", index: 4, ipv4: [(IPRoute.canonicalIPv4Address("8.8.0.2")!, 24)], hasIPv6: false) }
            for (route, allowed) in [
                (connected, true), (entry("8.8.0/25", [.cloning, .isStatic], .interface(4)), false),
                (entry("8.8.0.4", [.isStatic], .interface(4)), true), (entry("8.8.0/24", [.cloning], .interface(4)), false),
                (entry("8.8.0/24", [.cloning, .isStatic, .interfaceScope], .interface(4)), false),
                (entry("8.8.0/24", [.cloning, .isStatic, .gateway], .address("8.8.0.1")), false),
                (entry("8.8.0.1", [.host, .isStatic, .interfaceScope], .interface(4)), true),
                (entry("8.8.0.4", [.host, .isStatic, .interfaceScope], .interface(4)), false),
                (entry("8.8.0.4", [.host, .linkLayer], .linkLayer), true),
                (entry("8.8.0.1", [.host, .linkLayer], .linkLayer), true),
                (entry("8.8.0.2", [.host, .linkLayer], .linkLayer, "lo0"), true),
                (entry("8.8.0.3", [.host, .linkLayer], .linkLayer, "lo0"), false),
                (entry("8.8.2.9", [.host, .linkLayer], .linkLayer), false),
                (entry("192.0.0.8", [.host], .interface(4)), true),
                (entry("192.0.0.9", [.host], .interface(4)), false), (entry("192.0.0.10", [.host], .interface(4)), false)
            ] {
                f.system.edit { $0.routes = original + [witness, route] }
                let o = try NetworkEngine.observe(f.system, root: f.root, mode: .full, policy: .fixed, inputs: physical)
                let check = PolicyAssessment(mode: .full, policy: .fixed, inputs: physical, observation: o, settling: false)
                #expect(check.unexpectedRoutes.contains(route) == !allowed)
            }
            let neighbor = entry("8.8.0.1", [.linkLayer, .host], .linkLayer)
            f.system.edit { $0.routes = original + [neighbor] }
            let view = try NetworkEngine.observe(f.system, root: f.root, mode: .full, policy: .fixed, inputs: physical)
            #expect(PolicyAssessment(mode: .full, policy: .fixed, inputs: physical, observation: view, settling: false).unexpectedRoutes.contains(neighbor))
            let wide = entry("8.8.0/15", [.cloning, .isStatic], .interface(4))
            f.system.edit {
                $0.interfaces[0] = .init(name: "en0", index: 4, ipv4: [(IPRoute.canonicalIPv4Address("8.8.0.2")!, 15)], hasIPv6: false)
                $0.routes = original + [wide]
            }
            let wideView = try NetworkEngine.observe(f.system, root: f.root, mode: .full, policy: .fixed, inputs: physical)
            #expect(PolicyAssessment(mode: .full, policy: .fixed, inputs: physical, observation: wideView, settling: false).unexpectedRoutes.contains(wide))

        }
    }
}

extension FullIPv4PolicyTests {
    @Test func claimedEndpointOnPublicSubnet() async throws {
        try await withNetwork { f in
            f.system.edit { state in
                state.routes[0] = .init(destination: state.routes[0].destination, gateway: .address("8.8.0.1"), flags: [.gateway], interface: "en0")
                state.interfaces[0] = .init(name: "en0", index: 4, ipv4: [(IPRoute.canonicalIPv4Address("8.8.0.2")!, 24)], hasIPv6: true)
            }
            guard case .ready = await f.engine.protectTransport("8.8.0.4") else { Issue.record("Endpoint setup"); return }
            let input = try await f.enforce(.full), spec = try #require(f.journal.transportRoutes.first?.spec)
            let bypass = RouteEntry(destination: spec.destination, gateway: .interface(4), flags: [.isStatic, .host], interface: "en0")
            f.system.edit { $0.routes.append(bypass) }
            let view = try NetworkEngine.observe(f.system, root: f.root, mode: .full, policy: .fixed, inputs: input)
            let check = PolicyAssessment(mode: .full, policy: .fixed, inputs: input, observation: view, settling: false)
            #expect(check.missingRoutes.isEmpty && check.unexpectedRoutes == [bypass])
            #expect(check.healthChecks().first?.detail == "Failed to secure full-tunnel IPv4 traffic.")
        }
    }

    @Test func missingTransportHealth() async throws {
        for mode in [AppTunnelMode.full, .split] {
            try await withNetwork { f in
                guard case .ready = await f.engine.protectTransport("8.8.8.8") else { Issue.record("Endpoint setup"); return }
                let input = try await f.enforce(mode), spec = try #require(f.journal.transportRoutes.first?.spec)
                f.system.edit { $0.routes.removeAll { $0.matches(spec) } }
                let view = try NetworkEngine.observe(f.system, root: f.root, mode: mode, policy: .fixed, inputs: input)
                let check = PolicyAssessment(mode: mode, policy: .fixed, inputs: input, observation: view, settling: true)
                let row = try #require(check.healthChecks().first { $0.name == (mode == .full ? "policy" : "routes") })
                #expect(row.status == .fail && row.detail == "Failed to install the cwru-ovpn-managed route 8.8.8.8/32.")
                #expect(!check.isSafeWhileSettling)
            }
        }
    }
}
