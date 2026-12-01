import Darwin
import Foundation
import Model
import Networking
import Synchronization
import TestSupport
import Testing

struct SplitPolicyTests {
    @Test func routesBeforeFilesAndRepair() async throws {
        try await withNetwork { f in
            let seen = Mutex(Set<String>()), firstPublished = Mutex(false)
            f.system.record { point in
                if !FileManager.default.fileExists(atPath: f.root.resolverDirectory.path) {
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
            #expect(!FileManager.default.fileExists(atPath: f.root.resolverDirectory.appending(path: "old.test").path))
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
                f.system.edit { $0.routes.append(entry) }
                let result = await f.engine.enforce(.split, tunnel: f.tunnel, signInPending: false)
                if scenario == "scoped" {
                    guard case .ok = result else { Issue.record("Scoped competitor blocked split"); return }
                } else {
                    guard case .failed = result else { Issue.record("Unsafe split was accepted"); return }
                    #expect(!FileManager.default.fileExists(atPath: f.root.resolverDirectory.path))
                }
                #expect(f.system.snapshot.routes.contains(entry))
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

    @Test func fullToSplitWaitsForPublication() async throws {
        try await withNetwork(.full) { f in
            _ = try await f.enforce(.full)
            let seen = Mutex(false)
            f.system.record { point in
                if point.operation == .resolvers && point.after {
                    let table = f.system.snapshot.routes
                    let halves = ["0/1", "128/1"].allSatisfy { prefix in table.contains { $0.destination == .ipv4(IPRoute.canonicalIPv4(prefix)!) } }
                    if halves && FileManager.default.fileExists(atPath: f.root.resolverDirectory.appending(path: "22.129.in-addr.arpa").path) {
                        seen.withLock { $0 = true }
                    }
                }
                if case .delete(let spec) = point.operation, case .interface = spec.target { #expect(seen.withLock { $0 }) }
            }
            _ = try await f.enforce(.split)
            #expect(try f.journal.ipv6Rejects.isEmpty)
            #expect(try f.journal.dnsWithdrawal == nil)
        }
    }
}
