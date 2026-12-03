import Foundation
import Model
@testable import Networking
import Synchronization
@testable import SystemAccess
import TestSupport
import Testing

struct SplitPolicyTests {
    @Test func routesBeforeFilesAndRepair() async throws {
        try await withNetwork { f in
            let seen = Mutex(Set<String>()), firstPublished = Mutex(false)
            f.system.record { point in
                if !FileManager.default.fileExists(atPath: directoryPath(f.root.resolverDirectory)) {
                    if case .lookup(let ip) = point.operation, point.after, CampusNetworkPolicy.fixedDNSServers.contains(ip),
                       f.system.snapshot.routes.contains(where: { $0.interface == f.tunnel.name && $0.destination == .ipv4(IPRoute.canonicalIPv4("129.22/16")!) }) {
                        seen.withLock { _ = $0.insert(ip) }
                    }
                } else if !firstPublished.withLock({ let old = $0; $0 = true; return old }) {
                    #expect(seen.withLock { $0 } == Set(CampusNetworkPolicy.fixedDNSServers))
                }
            }
            _ = try await f.enforce(.split)
            #expect(firstPublished.withLock { $0 })
            f.system.record()
            f.system.edit { s in
                s.routes.removeAll { $0.destination == .ipv4(IPRoute.canonicalIPv4("192.5.110/24")!) }
                s.routes.append(.init(destination: .ipv4(IPRoute.canonicalIPv4("8/8")!), gateway: .interface(9), flags: [.isStatic], interface: "utun3"))
            }
            let files = ResolverDirectory(root: f.root)
            _ = try files.install(["case.edu", "old.test"], nameServers: ["9.9.9.9"])
            _ = try await f.enforce(.split)
            #expect(!f.system.snapshot.routes.contains { $0.destination == .ipv4(IPRoute.canonicalIPv4("8/8")!) })
            #expect(try files.status(of: "case.edu", expecting: files.contents(domain: "case.edu", nameServers: CampusNetworkPolicy.fixedDNSServers)) == .matching)
            #expect(try Fixtures.entryIsAbsent(at: directoryPath(f.root.resolverDirectory.appending(path: "old.test"))))
        }
    }

    @Test func removesKernelPeerAndBlockingTunnelRoute() async throws {
        try await withNetwork { f in
            let name = f.tunnel.name
            let peer = RouteEntry(destination: .ipv4(IPRoute.canonicalIPv4("198.51.100.1/32")!), gateway: .address("198.51.100.2"),
                                  flags: [.host], interface: name)
            let reject = RouteEntry(destination: .ipv4(IPRoute.canonicalIPv4("203.0.113.0/24")!), gateway: .interface(f.tunnel.index),
                                    flags: [.isStatic, .reject], interface: name)
            f.system.edit { $0.routes.append(contentsOf: [peer, reject]) }
            guard case .ok = await f.engine.enforce(.split, tunnel: f.tunnel, signInPending: false) else {
                Issue.record("Split enforcement failed to remove the tunnel routes")
                return
            }
            let deletes = f.system.log.compactMap { point -> RouteSpec? in
                guard !point.after, case .delete(let route) = point.operation else { return nil }
                return route
            }
            for entry in [peer, reject] {
                let spec = RouteSpec(destination: entry.destination, target: .interface(name), scopedTo: nil)
                #expect(!f.system.snapshot.routes.contains { $0.occupies(spec) })
                #expect(deletes.filter { $0.destination == entry.destination } == [spec])
            }
        }
    }

    @Test func competitorsAndRefusals() async throws {
        for scenario in ["scoped", "override", "blocked", "mask-on-tunnel", "mask-off-tunnel", "DNS"] {
            try await withNetwork { f in
                let entry: RouteEntry
                switch scenario {
                case "scoped", "override":
                    entry = .init(destination: .ipv4(IPRoute.canonicalIPv4("129.22.1/24")!), gateway: .interface(4),
                                  flags: scenario == "scoped" ? [.interfaceScope] : [], interface: "en0")
                case "blocked":
                    entry = .init(destination: .ipv4(IPRoute.canonicalIPv4("129.22/16")!), gateway: .interface(9), flags: [.reject], interface: "utun3")
                case "DNS":
                    f.system.edit { $0.lookups[CampusNetworkPolicy.fixedDNSServers[3]] = .init(gateway: nil, interface: "en0", isRejected: false) }
                    entry = f.system.snapshot.routes[0]
                default:
                    entry = .init(destination: .unrepresentable, gateway: .interface(4), flags: [], interface: scenario == "mask-on-tunnel" ? "utun3" : "en0")
                }
                f.system.edit { state in
                    if scenario == "mask-on-tunnel" { state.invalidIPv6 = [entry] }
                    else if scenario == "mask-off-tunnel" { state.invalidIPv4 = [entry] }
                    else { state.routes.append(entry) }
                }
                let result = await f.engine.enforce(.split, tunnel: f.tunnel, signInPending: false)
                if scenario == "scoped" {
                    guard case .ok = result else { Issue.record("Scoped competitor blocked split"); return }
                } else {
                    guard case .failed = result else { Issue.record("Unsafe split was accepted"); return }
                    let absent = try Fixtures.entryIsAbsent(at: directoryPath(f.root.resolverDirectory))
                    #expect(absent)
                }
                #expect((f.system.snapshot.routes + f.system.snapshot.invalidIPv4 + f.system.snapshot.invalidIPv6).contains(entry))
            }
        }
    }

    @Test func publicLookupChecks() async throws {
        for ip in ["1.1.1.1", "208.67.222.222", "2001:4860:4860::8888", "3000::1"] {
            try await withNetwork { f in
                f.system.edit {
                    $0.routes.append(.init(destination: .ipv4(IPRoute.canonicalIPv4("0/0")!), gateway: .interface(9), flags: [.interfaceScope], interface: "utun3"))
                    $0.lookups[ip] = .init(gateway: nil, interface: "utun3", isRejected: false)
                }
                guard case .failed = await f.engine.enforce(.split, tunnel: f.tunnel, signInPending: false) else { Issue.record("Public traffic reached tunnel"); return }
            }
        }
    }

    @Test func physicalIPv6ModeDetail() async throws {
        try await withNetwork { f in
            let input = try await f.enforce(.split)
            for (mode, detail): (String, Message) in [("oFf", "physical IPv6 is off"), ("OFF ", "public IPv6 avoids the CWRU tunnel")] {
                let config = try ProtocolConfiguration(enabled: true, fields: ["ConfigMethod": mode])
                f.system.edit { $0.configs["service-A"]?[.ipv6] = config }
                let view = try NetworkEngine.observe(f.system, root: f.root, mode: .split, policy: .fixed, inputs: input)
                let assessment = PolicyAssessment(mode: .split, policy: .fixed, inputs: input, observation: view, settling: false)
                #expect(assessment.healthChecks().first { $0.name == "ipv6" } == .init(status: .pass, name: "ipv6", detail: detail))
            }
        }
    }

    @Test func fullToSplitWaitsForPublication() async throws {
        try await withNetwork(.full) { f in
            _ = try await f.enforce(.full)
            let pinned = try f.system.resolvers()
            f.system.edit { $0.publication = pinned }
            #expect(await f.engine.enforce(.split, tunnel: f.tunnel, signInPending: false) == .failed(NetworkFailure.splitDNS.message))
            let table = f.system.snapshot.routes
            #expect(PolicyAssessment.halves.allSatisfy { half in table.contains { $0.destination == .ipv4(half) && $0.interface == "utun3" } })
            #expect(Journal.halves.allSatisfy { prefix in table.contains { $0.matches(.reject(prefix)) } })
            #expect(try f.journal.dnsWithdrawal != nil)
            f.system.edit { $0.publication = nil }
            _ = try await f.enforce(.split)
            #expect(try f.journal.ipv6Rejects.isEmpty && f.journal.dnsWithdrawal == nil)
        }
    }

    @Test func noIPv4ProbeResult() async throws {
        for address in ["1.1.1.1", "208.67.222.222"] {
            try await withNetwork { f in
                f.system.edit {
                    $0.routes.append(.init(destination: .ipv4(IPRoute.canonicalIPv4("0/0")!), gateway: .interface(9), flags: [.interfaceScope], interface: "utun3"))
                    $0.lookups[address] = .some(nil)
                }
                #expect(await f.engine.enforce(.split, tunnel: f.tunnel, signInPending: false) == .failed("Could not inspect public IPv4 routing safely."))
            }
        }
    }

    @Test func ipv6InstallationRepairAndOwnAddress() async throws {
        try await withNetwork { f in
            let tunnel = f.tunnel(ipv6: "2606:EA00:0::1")
            let spec = RouteSpec(destination: .ipv6(IPRoute.canonicalIPv6("2606:ea00::/32")!), target: .interface(tunnel.name), scopedTo: nil)
            for _ in 0..<2 {
                guard case .ok = await f.engine.enforce(.split, tunnel: tunnel, signInPending: false) else { Issue.record("IPv6 split failed"); return }
                #expect(f.system.snapshot.routes.contains { $0.matches(spec) })
                f.system.edit { $0.routes.removeAll { $0.matches(spec) } }
                if !f.system.snapshot.routes.contains(where: { $0.interface == "lo0" }) {
                    f.system.edit { $0.routes.append(.init(destination: .ipv6(IPRoute.canonicalIPv6(tunnel.vpnIPv6!)!), gateway: .address("2606:ea00::1"), flags: [.host], interface: "lo0")) }
                }
            }
        }
    }
}

extension SplitPolicyTests {
    @Test func identityMustStillMatchBeforeDNS() async throws {
        try await withNetwork { f in
            f.system.record { point in
                if case .add = point.operation, point.after {
                    f.system.edit {
                        $0.interfaces[1] = .init(name: "utun3", index: 10, ipv4: $0.interfaces[1].ipv4, hasIPv6: true)
                    }
                }
            }
            #expect(await f.engine.enforce(.split, tunnel: f.tunnel, signInPending: false) == .tunnelMissing)
            #expect(ResolverDirectory(root: f.root).scan().managed.isEmpty)
        }
    }
}

extension SplitPolicyTests {
    @Test func pushedOnlyServerIsNotALookupTarget() async throws {
        try await withNetwork { f in
            let pushed = "198.51.100.7"
            f.system.record { point in if point.operation == .lookup(pushed) { throw JSONFault.invalid } }
            guard case .ok(let input) = await f.engine.enforce(.split, tunnel: f.tunnel(servers: [pushed]), signInPending: false) else {
                Issue.record("Extraneous lookup prevented split enforcement"); return
            }
            #expect(input.pushedServers == [pushed])
        }
    }
}

extension SplitPolicyTests {
    @Test func paddedOwnIPv4Address() async throws {
        try await withNetwork { f in
            let tunnel = TunnelSnapshot(name: f.tunnel.name, index: f.tunnel.index, vpnIPv4: "129.22.001.9", vpnIPv6: nil,
                                        serverHost: f.tunnel.serverHost, serverIP: f.tunnel.serverIP, dns: f.tunnel.dns)
            let own = RouteEntry(destination: .ipv4(IPRoute.canonicalIPv4("129.22.1.9")!), gateway: .address("129.22.1.9"),
                                 flags: [.host], interface: "lo0")
            f.system.edit { $0.routes.append(own) }
            guard case .ok = await f.engine.enforce(.split, tunnel: tunnel, signInPending: false) else {
                Issue.record("The loopback route for the tunnel address was refused"); return
            }
        }
    }

    @Test func ownAddressRequiresSameFamilyGateway() async throws {
        try await withNetwork { f in
            let tunnel = f.tunnel(ipv6: "2606:ea00::1")
            for ipv6 in [false, true] {
                let entry = RouteEntry(destination: ipv6 ? .ipv6(IPRoute.canonicalIPv6(tunnel.vpnIPv6!)!) : .ipv4(IPRoute.canonicalIPv4(tunnel.vpnIPv4!)!),
                                       gateway: .address(ipv6 ? tunnel.vpnIPv4! : tunnel.vpnIPv6!), flags: [.host], interface: "lo0")
                f.system.edit { $0.routes.append(entry) }
                #expect(await f.engine.enforce(.split, tunnel: tunnel, signInPending: false) ==
                        .failed("physical routes override protected destinations: \(address: entry.destination.text)"))
                f.system.edit { $0.routes.removeAll { $0 == entry } }
            }
        }
    }

    @Test func storedNameDecidesStaleResolvers() async throws {
        try await withNetwork { f in
            let input = try await f.enforce(.split)
            let view = try NetworkEngine.observe(f.system, root: f.root, mode: .split, policy: .fixed, inputs: input)
            var files = view.resolverFiles
            files.managed["Case.Edu"] = files.managed["case.edu"]
            let both = NetworkObservation(ipv4: view.ipv4, ipv6: view.ipv6, interfaces: view.interfaces, resolvers: view.resolvers, resolverFiles: files,
                                          lookups: view.lookups, physicalIPv6Mode: view.physicalIPv6Mode, dhcpSearchDomains: view.dhcpSearchDomains)
            let check = PolicyAssessment(mode: .split, policy: .fixed, inputs: input, observation: both, settling: false)
            #expect(check.staleResolvers == ["Case.Edu"] && check.resolverDrift.isEmpty)
        }
    }
}
