import Darwin
import Foundation
import Model
import Synchronization
@testable import SystemAccess
import TestSupport
import Testing
@testable import Networking

struct FullIPv6PolicyTests {
    @Test func ipv6MethodFoldsASCII() throws {
        let linkLocal = try ProtocolConfiguration(enabled: true, fields: ["ConfigMethod": "LinkLocal"])
        let other = try ProtocolConfiguration(enabled: true, fields: ["ConfigMethod": "Lin\u{212A}Local"])
        #expect(try linkLocal.ipv6Method == "linklocal")
        #expect(try other.ipv6Method != "linklocal")
    }

    @Test func refusalsBeforeMutation() async throws {
        for scenario in ["missing", "manual", "clat"] {
            try await withNetwork(.full) { f in
                let unsupported = try ProtocolConfiguration(enabled: true, fields: scenario == "missing" ? [:] : ["ConfigMethod": "Manual"])
                f.system.edit { $0.clat = scenario == "clat" }
                f.system.record { point in
                    if scenario != "clat" && point.operation == .configuration("service-A", .ipv6) && !point.after {
                        f.system.edit { $0.configs["service-A"]?[.ipv6] = unsupported }
                    }
                }
                let before = try f.journal
                guard case .failed = await f.engine.enforce(.full, tunnel: f.tunnel, signInPending: false) else { Issue.record("Unsupported uplink accepted"); return }
                #expect(try f.journal == before)
                #expect(f.system.snapshot.routes.count == 1)
                #expect(try Fixtures.entryIsAbsent(at: directoryPath(f.root.resolverDirectory)))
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

extension FullIPv6PolicyTests {
    @Test func foreignRejectHalf() async throws {
        try await withNetwork { f in
            let foreign = RouteEntry(destination: RouteSpec.reject("::/1").destination, gateway: .address("::1"), flags: [.blackhole, .isStatic], interface: "lo0")
            let before = try f.journal
            f.system.edit { $0.routes.append(foreign) }
            guard case .failed = await f.engine.enforce(.full, tunnel: f.tunnel, signInPending: false) else { Issue.record("Foreign half accepted"); return }
            #expect(try f.journal == before)
            #expect(f.system.snapshot.routes.contains(foreign))
        }
    }

    @Test func containmentAtStabilization() async throws {
        for fault in ["v4", "v6", "half", "identity"] {
            let clock = ManualClock()
            try await withNetwork(.full, clock: clock) { (f: NetworkFixture) async throws in
                let healthy = Mutex<FakeSystemNetwork.State?>(nil), samples = Mutex(0)
                f.system.record { point in
                    if point.operation == .changes, point.after { healthy.withLock { $0 = f.system.snapshot } }
                    guard point.operation == .resolvers, !point.after, let original = healthy.withLock({ $0 }) else { return }
                    let sample = samples.withLock { $0 += 1; return $0 }
                    if sample == 1 {
                        f.system.edit { state in
                            let bad = RouteEntry(destination: .unrepresentable, gateway: .interface(4), flags: [], interface: "en0")
                            switch fault {
                            case "v4": state.invalidIPv4 = [bad]
                            case "v6": state.invalidIPv6 = [bad]
                            case "half": state.routes.removeAll { $0.destination == .ipv4(PolicyAssessment.halves[0]) }
                            default: state.interfaces.removeAll { $0.name == f.tunnel.name }
                            }
                        }
                    } else if sample == 2 { f.system.edit { $0 = original } }
                    clock.advance(by: .milliseconds(100))
                    f.system.signal(.routes)
                }
                let expected: EnforceResult = switch fault {
                case "v4": .failed("Could not inspect public IPv4 routing safely.")
                case "v6": .failed("Could not inspect public IPv6 routing safely.")
                case "half": .failed("Failed to secure full-tunnel IPv4 traffic.")
                default: .tunnelMissing
                }
                #expect(await f.engine.enforce(.full, tunnel: f.tunnel, signInPending: false) == expected)
                #expect(samples.withLock { $0 } == 1)
                let j = try f.journal
                #expect(j.dnsWithdrawal == nil && j.serviceChanges.map(\.kind) == [.ipv6])
                #expect(ResolverDirectory(root: f.root).scan().managed.isEmpty)
                #expect(!f.system.log.contains { $0.operation == .replace("service-A", .dns) })
            }
        }
    }
}

extension FullIPv6PolicyTests {
    @Test func missingRejectAfterStabilization() async throws {
        try await withNetwork(.full) { f in
            let input = try await f.enforce(.full)
            let reject = RouteSpec.reject("8000::/1")
            f.system.record { point in
                if point.operation == .flush && point.after {
                    f.system.edit {
                        $0.routes.removeAll { $0.matches(reject) }
                        for ip in PolicyAssessment.public6 { $0.lookups[ip] = .some(nil) }
                    }
                }
            }
            #expect(await f.engine.enforce(.full, tunnel: f.tunnel, signInPending: false) == .failed("Failed to secure full-tunnel IPv6 traffic."))
            let view = try NetworkEngine.observe(f.system, root: f.root, mode: .full, policy: .fixed, inputs: input)
            let assessment = PolicyAssessment(mode: .full, policy: .fixed, inputs: input, observation: view, settling: true)
            #expect(view.physicalIPv6Mode == "Off" && assessment.ipv6Fault != nil && !assessment.isSafeWhileSettling)
            #expect(assessment.healthChecks().first?.status == .fail)
        }
    }
}
