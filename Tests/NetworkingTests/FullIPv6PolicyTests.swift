import Darwin
import Foundation
import Model
import Synchronization
import SystemAccess
import TestSupport
import Testing
@testable import Networking

struct FullIPv6PolicyTests {
    @Test func refusalsBeforeMutation() async throws {
        for useCLAT in [false, true] {
            try await withNetwork(.full) { f in
                let unsupported = try ProtocolConfiguration(enabled: true, fields: ["ConfigMethod": "Manual"])
                f.system.edit { if useCLAT { $0.clat = true } else { $0.configs["service-A"]?[.ipv6] = unsupported } }
                let before = try f.journal
                guard case .failed = await f.engine.enforce(.full, tunnel: f.tunnel, signInPending: false) else { Issue.record("Unsupported uplink accepted"); return }
                #expect(try f.journal == before)
                #expect(f.system.snapshot.routes.count == 1 && !FileManager.default.fileExists(atPath: f.root.resolverDirectory.path))
            }
        }
    }

    @Test func existingRejectAndCommittedChange() async throws {
        try await withNetwork(.full) { f in
            let spec = RouteSpec(destination: .ipv6(IPRoute.canonicalIPv6("8000::/1")!), target: .rejectLoopback, scopedTo: nil)
            try f.system.add(spec)
            f.system.record { point in if point.operation == .replace("service-A", .ipv6) && point.after { throw SystemFailure(EIO) } }
            guard case .failed = await f.engine.enforce(.full, tunnel: f.tunnel, signInPending: false) else { Issue.record("Apply failure hidden"); return }
            #expect(try f.journal.ipv6Rejects == ["::/1"])
            #expect(try f.journal.serviceChanges.map(\.kind) == [.ipv6])
            #expect(f.system.snapshot.configs["service-A"]?[.ipv6]?.enabled == false)
            f.system.record()
            f.stopTunnel()
            #expect(await f.recover() == .restored(owner: f.owner.uid))
            #expect(f.system.snapshot.routes.contains { $0.matches(spec) })
            #expect(f.system.snapshot.configs["service-A"]?[.ipv6]?.enabled == true)
        }
    }

    @Test func stableSamplesAndDeadline() async throws {
        for oscillating in [false, true] {
            let clock = ManualClock()
            try await withNetwork(.full, clock: clock) { f in
                let active = Mutex(false), samples = Mutex(0)
                f.system.record { point in
                    if point.operation == .changes, point.after { active.withLock { $0 = true } }
                    guard active.withLock({ $0 }), !point.after, point.operation == .resolvers else { return }
                    let sample = samples.withLock { $0 += 1; return $0 }
                    let safe = sample.isMultiple(of: 2) == false || (!oscillating && sample >= 4)
                    f.system.edit { s in
                        s.lookups["9000::1"] = .init(gateway: safe ? "::1" : "fe80::1", interface: safe ? "lo0" : "en0", isRejected: safe)
                    }
                    clock.advance(by: .milliseconds(50))
                    f.system.signal(.routes)
                }
                let result = await f.engine.enforce(.full, tunnel: f.tunnel, signInPending: false)
                if oscillating {
                    guard case .failed = result else { Issue.record("Oscillating IPv6 accepted"); return }
                    #expect(samples.withLock { $0 } == 50)
                    let retained = try f.journal
                    #expect(retained.dnsWithdrawal == nil)
                } else {
                    guard case .ok = result else { Issue.record("Stable IPv6 refused"); return }
                    #expect(samples.withLock { $0 } >= 4)
                }
            }
        }
    }

    @Test func globalAndNAT64Overrides() async throws {
        try await withNetwork(.full) { f in
            let input = try await f.enforce(.full), before = f.system.snapshot.routes
            for (prefix, safe) in [("64:ff9b::/96", false), ("64:ff9b:1:aaaa::/64", false), ("2000::/4", false), ("2001:db8:1::/64", true), ("::/0", true)] {
                f.system.edit { $0.routes = before + [.init(destination: .ipv6(IPRoute.canonicalIPv6(prefix)!), gateway: .interface(4), flags: [], interface: "en0")] }
                let o = try NetworkEngine.observe(f.system, root: f.root, mode: .full, policy: .fixed, inputs: input)
                #expect((PolicyAssessment(mode: .full, policy: .fixed, inputs: input, observation: o, settling: false).ipv6Fault == nil) == safe)
            }
        }
    }
}
