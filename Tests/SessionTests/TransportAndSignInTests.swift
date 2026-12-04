import Foundation
import Model
import Networking
@testable import Session
import TestSupport
import Testing
import Tunnel

struct TransportAndSignInTests {
    private let url = "https://cwru.openvpn.com/login"
    private let ready = TransportProtection.ready(MachineRun.physical, transportAddresses: ["192.0.2.9"], migrated: false)

    private func information(_ text: String, app: Bool) -> TunnelEvent {
        app ? .appControl("p:" + text) : .info(text)
    }

    @Test func signInFailures() throws {
        let cases: [(String, SignInURLError, String)] = [
            ("OPEN_URL:x", .unsupportedURLMethod, "UNSUPPORTED_AUTH_METHOD"),
            ("CR_TEXT:x", .unsupportedPrompt, "UNSUPPORTED_AUTH_CHALLENGE"),
            ("WEB_AUTH:broken", .invalidRequest, "INVALID_AUTH_REQUEST")
        ]
        for app in [false, true] {
            for (text, error, event) in cases {
                for phase in [SessionMachine.Phase.connecting(.handshake), .connecting(.authPending), .connected] {
                    var run = MachineRun()
                    if phase == .connected { try run.connect() } else { try run.start() }
                    if phase == .connecting(.authPending) { try run.auth() }
                    let generation = run.machine.signInGeneration
                    run.tunnel(information(text, app: app))
                    #expect(run.machine.stop?.failure == error.message && run.machine.stop?.origin == .failure(event: event))
                    #expect(run.machine.signInGeneration == generation)
                    #expect(!run.output.contains { if case .ui(.authenticate) = $0 { return true }; return false })
                    try run.retireWorker(keepingEmpty: false)
                    if phase == .connected {
                        #expect(run.output.contains(.finishInterface(Alert(style: .critical, message: error.message))))
                    } else { #expect(run.output.contains(.launch(.outcome(.failed(error.message))))) }
                }
            }
            var run = MachineRun()
            try run.start()
            try run.auth()
            let timers = run.machine.timers
            for text in ["hello", " OPEN_URL:x"] { #expect(run.tunnel(information(text, app: app)).isEmpty) }
            #expect(run.tunnel(.appControl("OPEN_URL:x")).isEmpty)
            #expect(run.machine.timers == timers)
            try run.fire(.signIn)
            #expect(run.machine.stop?.failure == "The sign-in request expired before the VPN connection completed. Reconnect to start a new request.")
        }
    }

    @Test func signInDuringTeardown() throws {
        for restart in [false, true] {
            var run = MachineRun()
            try run.start()
            try run.auth()
            run.tunnel(.info("WEB_AUTH::" + url))
            if restart { run.send(.interface(.retrySignIn)) }
            else { run.tunnel(.info("OPEN_URL:x")) }
            let first = run.machine.stop?.failure
            let generation = run.machine.signInGeneration
            try run.retireWorker(keepingEmpty: restart, beforeEach: { state in
                for text in ["OPEN_URL:x", "CR_TEXT:x", "WEB_AUTH::" + url] {
                    for app in [false, true] { #expect(state.tunnel(information(text, app: app)).isEmpty) }
                }
                #expect(state.machine.stop?.failure == first && state.machine.signInGeneration == generation)
            })
        }
    }

    @Test func signInURLBound() throws {
        for app in [false, true] {
            for n in [8192, 8193] {
                let text = url + String(repeating: "a", count: n - url.utf8.count)
                var run = MachineRun()
                try run.start()
                run.tunnel(information("WEB_AUTH::" + text, app: app))
                let updates = run.output.filter { if case .ui(.authenticate) = $0 { return true }; return false }
                if n == 8192 {
                    let expected = try #require(URL(string: text + "?embedded=true"))
                    #expect(updates == [.ui(.authenticate(url: expected, ephemeral: false, generation: 1))])
                } else {
                    #expect(updates.isEmpty && run.machine.stop?.failure == SignInURLError.invalidRequest.message)
                }
            }
        }
        var run = MachineRun()
        try run.start()
        run.tunnel(.appControl("p:WEB_AUTH::https://evil.example/?secret=private"))
        #expect(run.machine.stop?.failure == SignInURLError.invalidRequest.message)
    }

    @Test func authDeadlinesAndRetry() throws {
        for (info, seconds) in [("", 300), ("timeout 0", 300), ("timeout -1", 300), ("timeout 99999999999", 900),
                                ("timeout 12,timeout 14", 300), ("other,timeout 42", 42)] {
            var run = MachineRun()
            try run.start()
            try run.auth(info, seconds: seconds)
            let token = try #require(run.issued[.timer(.signIn)])
            #expect(run.output.contains(.arm(.signIn, token: token, run.now + .seconds(seconds))))
            #expect(run.output.contains(.launch(.authenticationPending)) && run.machine.timers[.connecting] == nil)
            try run.auth("timeout 1", seconds: 1)
            #expect(run.machine.timers[.signIn] == token && !run.output.contains(.launch(.authenticationPending)))
        }

        var run = MachineRun()
        try run.start()
        try run.auth()
        run.tunnel(.info("WEB_AUTH::" + url + "?request=first"))
        let old = try #require(run.issued[.signIn])
        run.tunnel(.info("WEB_AUTH::" + url + "?request=second"))
        let second = try #require(URL(string: url + "?request=second&embedded=true"))
        #expect(run.output.contains(.ui(.authenticate(url: second, ephemeral: false, generation: old + 1))))
        #expect(run.deliver(.interface(.signInCancelled(generation: old))).isEmpty)
        #expect(run.deliver(.interface(.signInFailed(generation: old))).isEmpty)
        run.send(.power(.willSleep))
        #expect(run.send(.interface(.retrySignIn)).isEmpty)
        run.send(.power(.didWake))
        #expect(run.machine.canRetrySignIn)
        run.send(.interface(.retrySignIn))
        try run.retireWorker(keepingEmpty: true)
        #expect(run.machine.instance == 2 && run.machine.retryUsed)
        for stale in [TunnelEvent.connected(Fixtures.tunnel), .endpoint(request: 7, address: "192.0.2.9"), .stopped] {
            let commands = run.deliver(.tunnel(instance: 1, stale))
            #expect(commands.count == 1 && commands.contains { if case .log = $0 { return true }; return false })
            #expect(run.machine.phase == .connecting(.handshake) && run.machine.workerLive)
        }
        let staleFatal = TunnelEvent.state(.other, name: "OLD_FATAL", info: "private", isError: true, isFatal: true)
        #expect(run.deliver(.tunnel(instance: 1, staleFatal)) == [.log(.event(name: "OLD_FATAL", isError: true, isFatal: true, phase: .connecting))])
        try run.auth()
        run.tunnel(.info("WEB_AUTH::" + url))
        #expect(run.send(.interface(.retrySignIn)).isEmpty)
        for cancel in [true, false] {
            var branch = run
            let g = try #require(branch.issued[.signIn])
            branch.send(.interface(cancel ? .signInCancelled(generation: g) : .signInFailed(generation: g)))
            #expect(branch.machine.stop?.failure == (cancel ? "Sign-in was cancelled." : "The sign-in session failed."))
        }
    }

    @Test func bootstrapDecisions() throws {
        let config = try AppConfig(data: Data(#"{"dnsBootstrapServers":["1.1.1.1"],"webAuthSession":"system"}"#.utf8))
        for host in ["192.0.2.9", "2001:db8::1"] {
            var literal = MachineRun(config: config, host: host)
            try literal.start()
            #expect(literal.output.contains(.startTunnel(instance: 1, serverOverride: nil)))
            #expect(try literal.fire(.bootstrapRetry).isEmpty)
        }
        var run = MachineRun(config: config)
        try run.start()
        #expect(run.output.contains(.resolveGateway(attempt: 1, host: "vpn.case.edu", checkSinkhole: true)))
        #expect(run.deliver(.gatewayResolved(attempt: 8, sinkholed: true, address: "192.0.2.7")).isEmpty)
        run.send(.gatewayResolved(attempt: 1, sinkholed: true, address: "192.0.2.7"))
        #expect(run.output.contains(.startTunnel(instance: 1, serverOverride: "192.0.2.7")))
        var retry = run
        #expect(try retry.fire(.bootstrapRetry) == [.resolveGateway(attempt: 1, host: "vpn.case.edu", checkSinkhole: false)])
        var unresolved = retry
        unresolved.send(.gatewayResolved(attempt: 1, sinkholed: false, address: nil))
        #expect(unresolved.machine.phase == .connecting(.handshake))
        retry.send(.gatewayResolved(attempt: 1, sinkholed: false, address: "192.0.2.8"))
        #expect(retry.output.contains(.withdrawDNS))
        try retry.retireWorker(keepingEmpty: true)
        #expect(retry.output.contains(.startTunnel(instance: 2, serverOverride: "192.0.2.8")))
        run.tunnel(.state(.getConfig, name: "GET_CONFIG", info: "", isError: false, isFatal: false))
        #expect(try run.fire(.bootstrapRetry).isEmpty)
        try run.auth()
        run.tunnel(.info("WEB_AUTH::" + url + "?request=first"))
        let g = try #require(run.issued[.signIn])
        #expect(run.output.contains(.checkSignInDNS(generation: g, host: "cwru.openvpn.com")))
        #expect(run.deliver(.signInDNSChecked(generation: g - 1, sinkholed: true)).isEmpty)
        var clear = run
        clear.send(.signInDNSChecked(generation: g, sinkholed: false))
        #expect(clear.machine.presenting)
        #expect(run.send(.signInDNSChecked(generation: g, sinkholed: true)) == [.installBootstrap(generation: g)])
        #expect(run.deliver(.bootstrapInstalled(generation: g - 1, error: nil)).isEmpty)
        for error in [nil, Message("bootstrap failed")] {
            var branch = run
            branch.send(.bootstrapInstalled(generation: g, error: error))
            let expected = try #require(URL(string: url + "?request=first&embedded=true"))
            #expect(branch.output.contains(.ui(.authenticate(url: expected, ephemeral: true, generation: g))))
            branch.send(.interface(.retrySignIn))
            try branch.retireWorker(keepingEmpty: true)
            #expect(branch.output.contains(.startTunnel(instance: 2, serverOverride: "192.0.2.7")))
            #expect(branch.machine.timers[.bootstrapRetry] != nil && !branch.machine.handshakeObserved)
        }
        var replaced = run
        let second = url + "?request=second"
        let received = replaced.tunnel(.info("WEB_AUTH::" + second))
        #expect(!received.contains { if case .ui(.authenticate) = $0 { return true }; return false })
        let checks = received.compactMap { command -> (generation: UInt64, host: String)? in
            guard case .checkSignInDNS(let generation, let host) = command else { return nil }
            return (generation, host)
        }
        try #require(checks.count == 1)
        let check = checks[0]
        try #require(check.generation == g + 1 && check.host == "cwru.openvpn.com")
        replaced.send(.signInDNSChecked(generation: check.generation, sinkholed: true))
        let presentation = try #require(URL(string: second + "&embedded=true"))
        let windows = replaced.output.filter { if case .ui(.authenticate) = $0 { return true }; return false }
        #expect(windows == [.ui(.authenticate(url: presentation, ephemeral: true, generation: check.generation))])
        #expect(!replaced.output.contains { if case .installBootstrap = $0 { return true }; return false })
        try #require(replaced.machine.work == .bootstrap(g))
        replaced.send(.bootstrapInstalled(generation: g, error: nil))
        #expect(replaced.output.isEmpty && replaced.machine.work == nil && replaced.machine.presenting)
        #expect(replaced.machine.signInGeneration == g + 1 && replaced.machine.signInURL?.absoluteString == second)
        replaced.tunnel(.state(.assignIP, name: "ASSIGN_IP", info: "", isError: false, isFatal: false))
        #expect(replaced.output.contains(.ui(.closeAuthentication)) && !replaced.machine.presenting)
    }

    @Test func requestDispositions() throws {
        var run = MachineRun()
        let id = ClientID(raw: 1), other = ClientID(raw: 2)
        #expect(run.request(.split, 1) == [.control(id, .alreadyConnecting(.split), close: true)])
        #expect(run.send(.control(id, .connect(mode: .full, configPath: "/cafe\u{301}"))) == [.control(id, .configMismatch, close: true)])
        run.send(.control(id, .connect(mode: .full, configPath: "/café")))
        #expect(run.output.contains(.control(id, .queuedUntilConnected(.full), close: true)))
        #expect(run.request(.full, 2).contains(.control(other, .queuedUntilConnected(.full), close: true)))
        #expect(run.request(.split, 1).contains(.control(id, .pendingCancelled(current: .split, connected: false), close: true)))
        try run.connect()
        #expect(run.request(.split, 1) == [.control(id, .alreadyConnected(.split), close: true)])
        run.send(.networkChanged(.configuration))
        run.request(.full, 1)
        #expect(run.machine.lastProjection?.pendingMode == .full && run.machine.lastView?.pendingMode == .full)
        run.request(.full, 2)
        run.send(.controlGone(other))
        run.request(.split, 2)
        #expect(run.output.starts(with: [.control(id, .superseded, close: true), .control(other, .pendingCancelled(current: .split, connected: true), close: true)]))
        run.send(.interface(.selectMode(.full)))
        run.enforce(.ok(MachineRun.health))
        #expect(run.machine.applying?.target == .full)
        run.request(.split, 2)
        #expect(run.machine.lastProjection?.pendingMode == nil && run.machine.lastView?.pendingMode == nil)
        run.request(.full, 1)
        #expect(run.output.contains(.control(other, .superseded, close: true)))
        #expect(run.machine.lastProjection?.pendingMode == .full && run.machine.lastView?.pendingMode == .full)
        run.request(.split, 2)
        run.enforce(.ok(MachineRun.health))
        #expect(run.output.contains(.control(id, .applied(.full), close: true)))
        #expect(run.machine.mode == .full && run.machine.applying?.target == .split)
        run.enforce(.ok(MachineRun.health))
        #expect(run.output.contains(.control(other, .applied(.split), close: true)))
        #expect(run.machine.mode == .split && run.machine.lastProjection?.pendingMode == nil)
        run.send(.signal(2))
        #expect(run.request(.full, 2) == [.control(other, .stopping, close: true)])
    }

    @Test func rollbackAndDeferral() throws {
        let id = ClientID(raw: 1)
        for mode in AppTunnelMode.allCases {
            var run = MachineRun(mode: mode)
            try run.connect()
            run.request(mode.opposite, 1)
            #expect(run.machine.lastProjection?.pendingMode == mode.opposite)
            var deferred = run
            let deferrals: [(EnforceResult, Message)] = [(.settling("unavailable"), "the physical network is still settling"),
                                                         (.tunnelMissing, "tunnel interface utun3 is unavailable")]
            for (result, reason) in deferrals {
                var branch = deferred
                branch.enforce(result)
                let notes = branch.output.filter { if case .log(.note) = $0 { return true }; return false }
                #expect(notes == [.log(.note("Deferred mode switch to \(mode.opposite.modeDescription) because \(reason).", phase: .connected))])
                let expected: Message = "The switch to \(mode.opposite.modeDescription) mode is queued because \(reason). It will apply automatically."
                #expect(branch.machine.lastProjection?.pendingMode == mode.opposite && branch.machine.lastView?.pendingMode == mode.opposite)
                #expect(branch.machine.lastProjection?.pendingDetail == expected && branch.machine.pending?.waiters == [])
                #expect(replies(branch.output) == [.control(id, .deferred(expected), close: true)])
            }
            deferred.request(mode, 2)
            #expect(deferred.enforce(.tunnelMissing).contains(.control(id, .superseded, close: true)))
            run.enforce(.failed("switch failure"))
            #expect(run.machine.lastProjection?.pendingMode == nil && run.machine.lastView?.pendingMode == nil)
            #expect(run.output.contains(.enforce(transaction: 3, mode, Fixtures.tunnel, signInPending: false)))
            for target in AppTunnelMode.allCases {
                var queued = run
                queued.request(target, 2)
                let displayed: AppTunnelMode? = target == mode ? nil : target
                #expect(queued.machine.lastProjection?.pendingMode == displayed && queued.machine.lastView?.pendingMode == displayed)
            }
            var rolledBack = run
            #expect(rolledBack.enforce(.ok(MachineRun.health)).contains(.control(id, .rolledBack("switch failure"), close: true)))
            #expect(rolledBack.machine.mode == mode && rolledBack.machine.lastProjection?.detail == "switch failure")
            rolledBack.request(mode.opposite, 3)
            rolledBack.enforce(.ok(MachineRun.health))
            #expect(rolledBack.machine.lastProjection?.detail == nil)
            for failure in [EnforceResult.failed("rollback failure"), .tunnelMissing, .settling("settling"), .cancelled] {
                var branch = run
                branch.enforce(failure)
                #expect(branch.machine.stop?.failure != nil && branch.output.contains(.withdrawDNS))
                #expect(branch.output.contains { if case .control(id, .failed, close: true) = $0 { return true }; return false })
                if failure == .cancelled {
                    let cancelled: Message = "Mode switch failed, and restoring \(mode.modeDescription) mode also failed. Disconnecting to avoid inconsistent routing or DNS. Switch error: switch failure. Restore error: The network transaction was cancelled."
                    #expect(branch.machine.stop?.failure == cancelled && branch.output.contains(.control(id, .failed(cancelled), close: true)))
                }
            }
        }
    }

    @Test func endpointOrdering() throws {
        var run = MachineRun()
        try run.connect()
        run.send(.networkChanged(.configuration))
        let address = "192.0.2.9"
        #expect(run.tunnel(.endpoint(request: 41, address: address)).isEmpty)
        run.request(.full, 1)
        run.send(.networkChanged(.configuration))
        run.enforce(.ok(MachineRun.health))
        #expect(run.output.last == .protectTransport(request: 41, address: address))
        #expect(run.deliver(.transportProtected(request: 40, ready)).isEmpty)
        run.send(.transportProtected(request: 41, ready))
        func lastBind(before answer: Int, in commands: [SessionCommand]) -> SessionCommand? {
            commands[..<answer].last { if case .setTransportInterface = $0 { return true }; return false }
        }
        let allow = try #require(run.output.firstIndex(of: .resolveEndpoint(instance: 1, request: 41, allowed: true)))
        let change = try #require(run.output.firstIndex(of: .enforce(transaction: 3, .full, Fixtures.tunnel, signInPending: false)))
        #expect(lastBind(before: allow, in: run.output) == .setTransportInterface(MachineRun.physical.index))
        #expect(allow < change && run.machine.health?.transportAddresses == [address])
        #expect(run.enforce(.ok(MachineRun.health)).contains(.enforce(transaction: 4, .full, Fixtures.tunnel, signInPending: false)))
        for result in [TransportProtection.refused("protected by another route"), .ready(MachineRun.migratedPhysical, transportAddresses: [], migrated: true)] {
            var idle = MachineRun()
            try idle.connect()
            idle.tunnel(.endpoint(request: 4, address: address))
            idle.send(.transportProtected(request: 4, result))
            #expect(idle.output.last == .enforce(transaction: 2, .split, Fixtures.tunnel, signInPending: false))
            if case .ready(let physical, _, _) = result {
                let answer = try #require(idle.output.firstIndex(of: .resolveEndpoint(instance: 1, request: 4, allowed: true)))
                #expect(lastBind(before: answer, in: idle.output) == .setTransportInterface(physical.index))
            } else { #expect(idle.output.contains(.resolveEndpoint(instance: 1, request: 4, allowed: false))) }
        }
        for restart in [false, true] {
            var branch = MachineRun()
            try branch.start()
            try branch.auth()
            branch.tunnel(.info("WEB_AUTH::" + url))
            branch.tunnel(.endpoint(request: 7, address: address))
            branch.send(restart ? .interface(.retrySignIn) : .signal(15))
            #expect(branch.output.contains(.cancelNetwork) && !branch.output.contains(.withdrawDNS))
            for result in [ready, .cancelled, .refused("late")] {
                var waiting = branch
                #expect(waiting.send(.transportProtected(request: 7, result)) == [.resolveEndpoint(instance: 1, request: 7, allowed: false), .withdrawDNS])
                #expect(waiting.tunnel(.endpoint(request: 8, address: address)) == [.resolveEndpoint(instance: 1, request: 8, allowed: false)])
            }
        }
    }
}

extension TransportAndSignInTests {
    @Test func transportWindowsAndBudget() throws {
        for foreground in [false, true] {
            var run = MachineRun(foreground: foreground)
            try run.connect()
            for (offset, delay) in [0, 2, 1, 9, 1, 7].enumerated() {
                run.elapse(delay)
                try run.localFailure(offset + 1, degradesAt: 3, entersAt: 6)
            }
            #expect(run.machine.restart == .managed)
            try run.retireWorker(keepingEmpty: true)
            run.tunnel(.connected(Fixtures.tunnel))
            run.enforce(.ok(MachineRun.health))
            #expect(run.machine.transportHealth == .stabilizing)
            #expect(!run.output.contains(.launch(.outcome(.connected))))
            var stable = run
            try stable.fire(.stable)
            #expect(stable.machine.budget == nil && stable.machine.transportHealth == nil && stable.machine.timers[.outage] == nil)
            for attempt in 2...3 {
                try run.managedRestart(ending: attempt == 2 ? .restart : .exhausted)
                if attempt == 2 {
                    #expect(run.machine.restart == .managed)
                    try run.retireWorker(keepingEmpty: true)
                    run.tunnel(.connected(Fixtures.tunnel))
                    run.enforce(.ok(MachineRun.health))
                } else {
                    #expect(run.machine.stop?.failure == "VPN recovery failed repeatedly. Automatic reconnect stopped to restore normal network settings. Reconnect when the network is stable.")
                }
            }
        }
        var run = MachineRun()
        try run.connect()
        run.send(.power(.willSleep))
        try run.managedRestart(ending: .asleep)
        #expect(run.machine.phase == .connected && run.machine.budget == nil)
        run.elapse(61)
        #expect(run.tunnel(.localTransportFailure).isEmpty)
        #expect(run.machine.localFailures?.count == 1)
        #expect(try run.fire(.outage).contains(.withdrawDNS))
        #expect(run.machine.stop?.failure == "VPN recovery did not complete within 10 minutes. Disconnecting to restore normal network settings. Reconnect when the network is stable.")
    }

    @Test func budgetWindowExpires() throws {
        var run = MachineRun()
        try run.connect()
        for i in 1...3 {
            try run.managedRestart()
            #expect(run.machine.restart == .managed)
            #expect(run.machine.budget?.count == (i == 2 ? 2 : 1))
            try run.retireWorker(keepingEmpty: true)
            run.tunnel(.connected(Fixtures.tunnel))
            run.enforce(.ok(MachineRun.health))
            if i == 2 { run.elapse(860) }
        }
    }

    @Test func probeConfirmationAndThrottling() throws {
        var run = MachineRun()
        try run.connect()
        #expect(run.output.contains(.probe(generation: 1, Fixtures.tunnel)))
        #expect(run.deliver(.probed(generation: 0, reachableHost: nil)).isEmpty)
        let alert: SessionCommand = .emit(.error, "CWRU data-path check failed for both fixed CWRU DNS endpoints. Reconnect after the network stabilizes.")
        for elapsed in [0, 30, 270] {
            run.elapse(elapsed)
            if elapsed > 0 { try run.fire(.probeRetry) }
            let first = try #require(run.issued[.probe])
            try #require(run.send(.probed(generation: first, reachableHost: nil)) == [.probe(generation: first + 1, Fixtures.tunnel)])
            run.send(.probed(generation: first + 1, reachableHost: nil))
            #expect(run.output.contains(alert) == (elapsed != 30))
            #expect(run.machine.transportHealth == .hostPathDegraded)
            let token = try #require(run.issued[.timer(.probeRetry)])
            #expect(run.output.contains(.arm(.probeRetry, token: token, run.now + .seconds(30))))
        }
        run.request(.full, 9)
        #expect(run.machine.pending?.waiters == [] && run.machine.pending?.deferral != nil)
        try run.fire(.probeRetry)
        let probe = try #require(run.issued[.probe])
        run.send(.probed(generation: probe, reachableHost: "192.0.2.8"))
        #expect(run.machine.lastProjection?.detail == nil && run.machine.lastProjection?.transportHealth == .stabilizing)
        #expect(run.output.contains(.enforce(transaction: 2, .full, Fixtures.tunnel, signInPending: false)))
        run.enforce(.ok(MachineRun.health))
        #expect(!run.machine.probeOutstanding && run.machine.mode == .full)
    }

    @Test func auditDeadlinesAndResults() throws {
        var run = MachineRun()
        try run.connect()
        run.send(.networkChanged(.routes))
        let token = try #require(run.issued[.timer(.audit)])
        #expect(run.output == [.arm(.audit, token: token, run.now + .seconds(1))])
        #expect(run.send(.networkChanged(.routes)).isEmpty)
        run.send(.networkChanged(.configuration))
        #expect(run.deliver(.timer(.audit, token: token)).isEmpty)
        for result in [EnforceResult.tunnelMissing, .failed("policy error")] {
            var branch = run
            branch.enforce(result)
            #expect(branch.machine.stop?.failure != nil && branch.output.contains(.withdrawDNS))
        }
        run.enforce(.settling("network change"))
        #expect(run.machine.transportHealth == .networkSettling)
        #expect(run.machine.auditDeadline == run.now + .seconds(3))
        run.elapse(3)
        try run.fire(.audit)
        run.enforce(.migrated(MachineRun.health, physicalIndex: 8, transportAffecting: true))
        #expect(run.machine.lastProjection?.detail == nil && run.machine.lastProjection?.transportHealth == .stabilizing)
        #expect(run.output.contains(.setTransportInterface(8)))
        #expect(run.output.contains(.reconnectTunnel(instance: 1)))
        run.send(.networkChanged(.configuration))
        run.enforce(.migrated(MachineRun.health, physicalIndex: 9, transportAffecting: true))
        #expect(run.output.contains(.setTransportInterface(9)) && !run.output.contains(.reconnectTunnel(instance: 1)))
        let stable = try #require(run.issued[.timer(.stable)])
        try run.auth()
        #expect(run.machine.transportHealth == .reconnecting)
        #expect(run.deliver(.timer(.stable, token: stable)).isEmpty)
    }

    @Test func endpointAcrossModeSlots() throws {
        let protect = SessionCommand.protectTransport(request: 3, address: "192.0.2.9")
        for duringRollback in [false, true] {
            var run = MachineRun()
            try run.connect()
            run.request(.full, 1)
            if duringRollback { run.enforce(.failed("switch error")) }
            #expect(run.tunnel(.endpoint(request: 3, address: "192.0.2.9")).isEmpty)
            #expect(run.enforce(.ok(MachineRun.health)).contains(protect))
            #expect(run.send(.transportProtected(request: 3, ready)).contains(.resolveEndpoint(instance: 1, request: 3, allowed: true)))
        }
        for fails in [false, true] {
            var run = MachineRun()
            try run.connect()
            run.request(.full, 1)
            run.tunnel(.endpoint(request: 3, address: "192.0.2.9"))
            run.enforce(.failed("switch error"))
            #expect(run.output.contains(.enforce(transaction: 3, .split, Fixtures.tunnel, signInPending: false)))
            #expect(!run.output.contains(protect))
            run.send(.networkChanged(.configuration))
            run.request(.full, 2)
            run.enforce(fails ? .failed("rollback error") : .ok(MachineRun.health))
            if fails {
                #expect(run.output.suffix(2) == [.resolveEndpoint(instance: 1, request: 3, allowed: false), .withdrawDNS])
            } else {
                #expect(run.output.contains(protect) && enforcements(run.output).isEmpty)
                run.send(.transportProtected(request: 3, ready))
                let actions = run.output.filter {
                    switch $0 { case .setTransportInterface, .resolveEndpoint, .enforce: true; default: false }
                }
                #expect(actions == [.setTransportInterface(4), .resolveEndpoint(instance: 1, request: 3, allowed: true),
                                    .enforce(transaction: 4, .full, Fixtures.tunnel, signInPending: false)])
                run.enforce(.ok(MachineRun.health))
                #expect(run.output.contains(.enforce(transaction: 5, .full, Fixtures.tunnel, signInPending: false)))
            }
        }
        var run = MachineRun()
        try run.start()
        run.tunnel(.endpoint(request: 7, address: "192.0.2.9"))
        run.tunnel(.connected(Fixtures.tunnel))
        #expect(!run.output.contains(.enforce(transaction: 1, .split, Fixtures.tunnel, signInPending: false)))
        run.send(.transportProtected(request: 7, ready))
        #expect(run.output.last == .enforce(transaction: 1, .split, Fixtures.tunnel, signInPending: false))
    }
}


extension TransportAndSignInTests {
    @Test func endpointInPreparationAndTeardown() throws {
        let endpoint = TunnelEvent.endpoint(request: 5, address: "192.0.2.9")
        var run = MachineRun()
        #expect(run.deliver(.tunnel(instance: 0, endpoint)) == [.resolveEndpoint(instance: 0, request: 5, allowed: false)])
        try run.start()
        #expect(run.tunnel(endpoint) == [.protectTransport(request: 5, address: "192.0.2.9")])
        run.send(.transportProtected(request: 5, .cancelled))
        try run.auth()
        run.tunnel(.info("WEB_AUTH::" + url))
        for restart in [false, true] {
            var branch = run
            branch.send(restart ? .interface(.retrySignIn) : .signal(2))
            try branch.retireWorker(keepingEmpty: restart, beforeEach: { state in
                #expect(state.tunnel(endpoint) == [.resolveEndpoint(instance: 1, request: 5, allowed: false)])
            })
        }
    }

    @Test func lateProbeForPreviousSnapshot() throws {
        var run = MachineRun()
        try run.connect()
        let generation = try #require(run.issued[.probe])
        run.tunnel(.connected(Fixtures.tunnel))
        #expect(run.send(.probed(generation: generation, reachableHost: nil)).isEmpty)
        run.enforce(.ok(MachineRun.health))
        #expect(run.output.contains(.probe(generation: generation + 1, Fixtures.tunnel)))
    }

    @Test func currentRequestWhileCheckingDNS() throws {
        let config = try AppConfig(data: Data(#"{"dnsBootstrapServers":["1.1.1.1"]}"#.utf8))
        var run = MachineRun(config: config, host: "192.0.2.12")
        try run.start()
        try run.auth()
        run.tunnel(.info("WEB_AUTH::" + url))
        let generation = try #require(run.issued[.signIn])
        run.send(.interface(.signInFailed(generation: generation)))
        #expect(run.machine.stop?.failure == "The sign-in session failed.")
        #expect(run.send(.signInDNSChecked(generation: generation, sinkholed: true)).isEmpty)
    }
}

extension TransportAndSignInTests {
    @Test func gatewayRetryAndAuthenticationAttempt() throws {
        let config = try AppConfig(data: Data(#"{"dnsBootstrapServers":["1.1.1.1"]}"#.utf8))
        var base = MachineRun(config: config)
        try base.start()
        base.send(.gatewayResolved(attempt: 1, sinkholed: false, address: nil))
        var early = base
        let connectToken = try #require(early.issued[.timer(.connecting)])
        early.tunnel(.info("WEB_AUTH::" + url))
        #expect(early.output.contains(.checkSignInDNS(generation: 1, host: "cwru.openvpn.com")))
        #expect(!early.output.contains(.launch(.authenticationPending)) && early.machine.phase == .connecting(.handshake))
        #expect(early.machine.timers[.connecting] == connectToken && early.machine.timers[.signIn] == nil)
        #expect(try early.fire(.bootstrapRetry).isEmpty)
        early.send(.signInDNSChecked(generation: 1, sinkholed: false))
        #expect(early.machine.presenting)
        var timedOut = early
        try timedOut.fire(.connecting)
        #expect(timedOut.machine.stop?.origin == .failure(event: "CONNECT_TIMEOUT"))
        try early.auth("timeout 60", seconds: 60)
        let deadline = try #require(early.issued[.timer(.signIn)])
        #expect(early.machine.phase == .connecting(.authPending) && early.output.contains(.cancel(.connecting)))
        #expect(early.output.contains(.launch(.authenticationPending)) && early.output.contains(.arm(.signIn, token: deadline, early.now + .seconds(60))))
        #expect(try base.fire(.bootstrapRetry) == [.resolveGateway(attempt: 1, host: "vpn.case.edu", checkSinkhole: false)])
        base.tunnel(.info("WEB_AUTH::" + url))
        for stage in 0..<3 {
            var branch = base
            if stage > 0 { branch.send(.signInDNSChecked(generation: 1, sinkholed: true)) }
            if stage == 2 { branch.send(.bootstrapInstalled(generation: 1, error: nil)) }
            #expect(branch.send(.gatewayResolved(attempt: 1, sinkholed: false, address: "192.0.2.4")).isEmpty)
            #expect(branch.machine.restart == nil && branch.machine.phase == .connecting(.handshake))
        }
    }

    @Test func connectedSignInDeadline() throws {
        let config = try AppConfig(data: Data(#"{"dnsBootstrapServers":["1.1.1.1"]}"#.utf8))
        var run = MachineRun(config: config)
        try run.start()
        run.send(.gatewayResolved(attempt: 1, sinkholed: false, address: nil))
        run.tunnel(.connected(Fixtures.tunnel))
        run.enforce(.ok(MachineRun.health))
        run.tunnel(MachineRun.reconnecting)
        run.enforce(.ok(MachineRun.health))
        try run.auth("timeout 60", seconds: 60)
        let token = try #require(run.issued[.timer(.signIn)])
        #expect(run.machine.phase == .connected && run.output.contains(.arm(.signIn, token: token, run.now + .seconds(60))))
        run.tunnel(.info("WEB_AUTH::" + url))
        #expect(run.output.contains(.checkSignInDNS(generation: 1, host: "cwru.openvpn.com")))
        run.send(.signInDNSChecked(generation: 1, sinkholed: false))
        let presented = try #require(URL(string: url + "?embedded=true"))
        #expect(run.output.contains(.ui(.authenticate(url: presented, ephemeral: false, generation: 1))))
        var expired = run
        expired.elapse(60)
        expired.send(.timer(.signIn, token: token))
        let expiry: Message = "The sign-in request expired before the VPN connection completed. Reconnect to start a new request."
        #expect(expired.machine.stop?.failure == expiry)
        try expired.retireWorker(keepingEmpty: false)
        #expect(expired.output.contains(.finishInterface(Alert(style: .critical, message: expiry))))
        run.tunnel(.connected(Fixtures.tunnel))
        #expect(run.output.contains(.ui(.closeAuthentication)) && run.output.contains(.cancel(.signIn)))
        #expect(run.deliver(.timer(.signIn, token: token)).isEmpty && run.machine.stop == nil)
        try run.auth()
        let newToken = try #require(run.issued[.timer(.signIn)])
        #expect(newToken != token && run.output.contains(.arm(.signIn, token: newToken, run.now + .seconds(300))))
    }

    @Test func phaseSpecificTransportEvents() throws {
        for auth in [false, true] {
            var run = MachineRun()
            try run.start()
            if auth {
                try run.auth("timeout 900", seconds: 900)
                run.tunnel(.info("WEB_AUTH::" + url))
            }
            let timers = run.machine.timers
            #expect(run.tunnel(MachineRun.reconnecting) == [.log(.event(name: "RECONNECTING", isError: false, isFatal: false, phase: auth ? .authPending : .connecting))])
            for n in 0..<5 {
                if n > 0 { run.elapse(5) }
                #expect(run.tunnel(.localTransportFailure).isEmpty)
            }
            #expect(run.machine.timers == timers && run.machine.budget == nil && run.machine.transportHealth == nil)
            #expect(run.machine.presenting == auth && run.machine.phase == .connecting(auth ? .authPending : .handshake))
        }
        var run = MachineRun()
        try run.connect()
        try run.auth()
        run.tunnel(.info("WEB_AUTH::" + url))
        run.tunnel(MachineRun.assignIP)
        #expect(run.machine.tunnel == nil && run.machine.transportHealth == .reconnecting)
        #expect(!run.output.contains(.ui(.closeAuthentication)) && run.machine.presenting)
    }

    private func replies(_ commands: [SessionCommand]) -> [SessionCommand] {
        commands.filter { if case .control = $0 { return true }; return false }
    }

    private func workerStarts(_ commands: [SessionCommand]) -> [SessionCommand] {
        commands.filter { if case .startTunnel = $0 { return true }; return false }
    }

    private func enforcements(_ commands: [SessionCommand]) -> [SessionCommand] {
        commands.filter { if case .enforce = $0 { return true }; return false }
    }

    @Test func retainedReverseRequest() throws {
        let first = ClientID(raw: 1), second = ClientID(raw: 2)
        for degraded in [false, true] {
            for result in [EnforceResult.failed("switch error"), .settling("settling"), .tunnelMissing] {
                var run = MachineRun()
                try run.connect()
                run.request(.full, 1)
                run.request(.split, 2)
                if degraded {
                    try run.localFailure(1)
                    run.elapse(3)
                    try run.localFailure(2)
                }
                run.enforce(result)
                if result == .failed("switch error") {
                    run.enforce(.ok(MachineRun.health))
                    #expect(replies(run.output) == [.control(first, .rolledBack("switch error"), close: true),
                                                    .control(second, .applied(.split), close: true)])
                    #expect(!run.output.contains { if case .enforce = $0 { return true }; return false })
                    #expect(run.machine.applying == nil && run.machine.pending == nil)
                    #expect(run.machine.lastProjection?.pendingDetail == nil && run.machine.lastProjection?.detail == "switch error")
                } else {
                    let deferred: Message = "The switch to split-tunnel mode is queued because the VPN connection is recovering. It will apply automatically."
                    var expected: [SessionCommand] = [.control(first, .superseded, close: true)]
                    if degraded { expected.append(.control(second, .deferred(deferred), close: true)) }
                    #expect(replies(run.output) == expected)
                    if degraded {
                        #expect(run.machine.pending?.deferral == deferred && run.machine.pending?.waiters == [])
                        #expect(run.machine.lastProjection?.pendingDetail == nil)
                        run.tunnel(.connected(Fixtures.tunnel))
                    }
                    #expect(run.machine.applying?.target == .split)
                    _ = try run.issuedEnforcement(for: .split, on: Fixtures.tunnel)
                    run.enforce(.ok(MachineRun.health))
                    #expect(replies(run.output) == (degraded ? [] : [.control(second, .applied(.split), close: true)]))
                }
                #expect(run.machine.lastProjection?.pendingMode == nil && run.machine.lastView?.pendingMode == nil)
            }
        }
    }

    @Test func restartAnswersModeWaiters() throws {
        let first = ClientID(raw: 1), second = ClientID(raw: 2)
        enum Slots: CaseIterable { case applying, reverse, deferredFull, deferredSplit }
        for slots in Slots.allCases {
            var run = MachineRun()
            let started = run.wall, session = run.session
            let connectedAt = try run.connect()
            let retained = slots == .applying || slots == .deferredFull
            let pendingMode: AppTunnelMode? = retained ? .full : nil
            let queued = pendingMode.map { SessionPresentation.queuedUntilConnectedDetail(for: $0) }
            let deferredTarget: AppTunnelMode = slots == .deferredSplit ? .split : .full
            let deferral: Message = "The switch to \(deferredTarget.modeDescription) mode is queued because the VPN connection is recovering. It will apply automatically."
            let entryReplies: [SessionCommand] = switch slots {
            case .applying: [.control(first, .queuedUntilConnected(.full), close: true)]
            case .reverse: [.control(first, .superseded, close: true), .control(second, .alreadyConnecting(.split), close: true)]
            case .deferredFull, .deferredSplit: []
            }
            func projection(_ phase: SessionPhase, _ snapshot: TunnelSnapshot?, _ transport: TransportHealth, health: HealthInputs?, detail: Message? = nil) -> StatusProjection {
                StatusProjection(session: session, controller: MachineRun.stamp, phase: phase, mode: .split, pendingMode: pendingMode,
                                 pendingDetail: detail, transportHealth: transport, startedAt: started, connectedAt: connectedAt,
                                 gatewayHost: snapshot?.serverHost, configFilePath: "/café", profilePath: "/profile", health: health)
            }
            func view(_ phase: SessionPhase, _ snapshot: TunnelSnapshot?, _ transport: TransportHealth) -> StatusView {
                StatusView(phase: phase, mode: .split, pendingMode: pendingMode, transportHealth: transport, connectedAt: connectedAt,
                           gatewayHost: snapshot?.serverHost, canRetrySignIn: false)
            }
            func handoffEffects(_ batch: [SessionCommand]) -> [SessionCommand] {
                batch.filter { switch $0 { case .publish, .ui(.status), .startTunnel, .enforce, .control, .cancelNetwork: true; default: false } }
            }
            func checkRetained(_ slot: SessionMachine.Request?) throws {
                if retained {
                    let request = try #require(slot)
                    try #require(request.target == .full && !request.menuStarted && request.waiters.isEmpty && request.deferral == nil)
                } else { try #require(slot == nil) }
            }
            let entry = projection(.disconnecting, Fixtures.tunnel, .reconnecting, health: MachineRun.health, detail: queued)
            let outstanding: UInt64?
            try #require(run.machine.phase == .connected && run.machine.tunnel == Fixtures.tunnel)
            if slots == .deferredFull {
                run.tunnel(MachineRun.reconnecting)
                let audit = try run.issuedEnforcement(for: .split, on: Fixtures.tunnel)
                run.request(.full, 1)
                try #require(run.machine.pending?.waiters == [first] && replies(run.output).isEmpty)
                run.send(.enforced(transaction: audit, .ok(MachineRun.health)))
                try #require(replies(run.output) == [.control(first, .deferred(deferral), close: true)] && enforcements(run.output).isEmpty)
                outstanding = nil
            } else {
                run.request(.full, 1)
                let applying = try run.issuedEnforcement(for: .full, on: Fixtures.tunnel)
                if slots != .applying {
                    run.request(.split, 2)
                    try #require(run.machine.pending?.waiters == [second] && replies(run.output).isEmpty)
                }
                if slots == .deferredSplit {
                    run.tunnel(MachineRun.reconnecting)
                    try #require(run.machine.transportHealth == .reconnecting && run.machine.work == .enforce(.applying))
                    run.send(.enforced(transaction: applying, .settling("settling")))
                    try #require(replies(run.output) == [.control(first, .superseded, close: true), .control(second, .deferred(deferral), close: true)])
                    outstanding = try run.issuedEnforcement(for: .split, on: Fixtures.tunnel)
                } else { outstanding = applying }
            }

            for failure in 1...5 {
                if failure > 1 { run.elapse(5) }
                if failure == 5 {
                    switch slots {
                    case .deferredFull, .deferredSplit:
                        let pending = try #require(run.machine.pending)
                        try #require(pending.target == deferredTarget && !pending.menuStarted && pending.waiters.isEmpty && pending.deferral == deferral)
                    case .applying, .reverse:
                        try #require(run.machine.applying?.target == .full && run.machine.applying?.waiters == [first])
                        if slots == .reverse { try #require(run.machine.pending?.target == .split && run.machine.pending?.waiters == [second]) }
                        else { try #require(run.machine.pending == nil) }
                    }
                }
                try run.localFailure(failure)
                if failure < 5 { try #require(run.machine.localFailures?.count == failure && replies(run.output).isEmpty) }
            }
            try #require(run.machine.restart == .managed && run.machine.phase == .tearingDown(.withdrawingDNS))
            #expect(replies(run.output) == entryReplies)
            try #require(run.machine.applying == nil)
            try checkRetained(run.machine.pending)
            #expect(run.output.filter { if case .publish = $0 { return true }; return false } == [.publish(entry)])
            if retained {
                var stopped = run
                if let outstanding {
                    try #require(stopped.machine.work == .retiredEnforcement && stopped.issued[.enforcement] == outstanding)
                } else { try #require(stopped.machine.work == .withdraw && stopped.issued[.withdrawal] != nil) }
                stopped.send(.signal(15))
                #expect(stopped.machine.stop?.origin == .signal(15) && stopped.machine.restart == nil)
                #expect(stopped.machine.pending == nil && stopped.machine.lastProjection?.pendingMode == nil && stopped.machine.lastView?.pendingMode == nil)
                try #require(replies(stopped.output).isEmpty && stopped.networkCommands.isEmpty)
                if let outstanding {
                    try #require(stopped.machine.work == .retiredEnforcement)
                    try #require(stopped.send(.enforced(transaction: outstanding, .cancelled)) == [.withdrawDNS])
                } else { try #require(stopped.machine.work == .withdraw && stopped.issued[.withdrawal] != nil) }
            }
            let drain = run.output.filter { $0 == .cancelNetwork || $0 == .withdrawDNS }
            if let outstanding {
                try #require(drain == [.cancelNetwork] && run.output.last == .cancelNetwork && run.machine.work == .retiredEnforcement)
                try #require(run.send(.enforced(transaction: outstanding, .cancelled)) == [.withdrawDNS])
                #expect(run.machine.health == MachineRun.health && run.machine.lastProjection?.health == MachineRun.health)
            } else { try #require(drain == [.withdrawDNS] && run.output.last == .withdrawDNS && run.machine.work == .withdraw) }
            try run.stopWorkerAfterWithdrawal(1)
            try #require(run.send(.tunnel(instance: 1, .stopped)) == [.cancel(.workerStop), .restore])
            var failedRestore = run
            failedRestore.send(.restored("restore failed"))
            #expect(replies(failedRestore.output).isEmpty && failedRestore.output.last == .exit(1))
            try #require(run.send(.restored(nil)) == [.retire(keepEmpty: true)])
            var failedRetirement = run
            failedRetirement.send(.retired("retire failed"))
            #expect(replies(failedRetirement.output).isEmpty && failedRetirement.output.last == .exit(1))

            let handshake = projection(.connecting, nil, .reconnecting, health: nil, detail: queued)
            let resumed = run.send(.retired(nil))
            try #require(handoffEffects(resumed) == [.startTunnel(instance: 2, serverOverride: nil), .publish(handshake),
                                                     .ui(.status(view(.connecting, nil, .reconnecting)))])
            try #require(run.machine.phase == .connecting(.handshake) && run.machine.connectedAt == connectedAt)
            let snapshot = MachineRun.newer
            let configuring = projection(.connecting, snapshot, .reconnecting, health: nil, detail: queued)
            let native = run.send(.tunnel(instance: 2, .connected(snapshot)))
            let id = try run.issuedEnforcement(for: .split, on: snapshot)
            try #require(handoffEffects(native) == [.publish(configuring), .ui(.status(view(.connecting, snapshot, .reconnecting))),
                                                    .enforce(transaction: id, .split, snapshot, signInPending: false)])
            try #require(run.machine.phase == .connecting(.configuring) && run.machine.tunnel == snapshot && run.machine.work == .enforce(.configuration))
            let health = MachineRun.inputs(for: snapshot)
            let connected = projection(.connected, snapshot, .stabilizing, health: health)
            var expectedCommit: [SessionCommand] = [.publish(connected), .ui(.status(view(.connected, snapshot, .stabilizing)))]
            if retained { expectedCommit.append(.enforce(transaction: id + 1, .full, snapshot, signInPending: false)) }
            let committed = run.send(.enforced(transaction: id, .ok(health)))
            try #require(handoffEffects(committed) == expectedCommit)
            try #require(run.machine.phase == .connected && run.machine.tunnel == snapshot && run.machine.health == health && run.machine.pending == nil)
            try checkRetained(run.machine.applying)
        }
    }

    @Test func restartDuringRollback() throws {
        let first = ClientID(raw: 1), second = ClientID(raw: 2)
        let entryReplies: [SessionCommand] = [.control(first, .rolledBack("original"), close: true), .control(second, .alreadyConnecting(.split), close: true)]
        let assigning = SessionCommand.log(.event(name: "ASSIGN_IP", isError: false, isFatal: false, phase: .disconnecting))
        let results: [EnforceResult] = [.ok(MachineRun.retiredHealth), .migrated(MachineRun.retiredHealth, physicalIndex: 8, transportAffecting: true),
                                        .tunnelMissing, .failed("x"), .settling("settling"), .cancelled]
        let rollingBack = try switching(rollback: true)
        var restart = rollingBack
        try restart.managedRestart()
        #expect(replies(restart.output) == entryReplies && restart.machine.restart == .managed)
        #expect(restart.output.contains { if case .publish(let p?) = $0 { return p.phase == .disconnecting && p.detail == nil }; return false })
        #expect(restart.output.last == .cancelNetwork && restart.output.filter { $0 == .cancelNetwork }.count == 1 && !restart.output.contains(.withdrawDNS))
        #expect(restart.machine.applying == nil && restart.machine.rollback == nil && restart.machine.pending == nil)
        var drained = restart
        #expect(drained.drain(.tunnelMissing) == [.withdrawDNS])
        #expect(drained.tunnel(MachineRun.assignIP) == [assigning] && drained.tunnel(.connected(MachineRun.newer)).isEmpty)
        var persisted = restart
        #expect(persisted.tunnel(.connected(Fixtures.tunnel)).isEmpty && persisted.drain(.tunnelMissing) == [.withdrawDNS])
        #expect(restart.tunnel(MachineRun.assignIP) == [assigning] && restart.tunnel(.connected(MachineRun.newer)).isEmpty)
        #expect(restart.machine.tunnel == Fixtures.tunnel)
        for result in results {
            var branch = restart
            #expect(branch.drain(result) == [.withdrawDNS] && branch.machine.stop == nil)
            try branch.retireWorker(keepingEmpty: true)
            #expect(branch.output.contains(.startTunnel(instance: 2, serverOverride: nil)))
            branch.tunnel(.connected(MachineRun.newer))
            #expect(enforcements(branch.output) == [.enforce(transaction: 4, .split, MachineRun.newer, signInPending: false)])
            let fresh = MachineRun.inputs(for: MachineRun.newer)
            branch.enforce(.ok(fresh))
            #expect(branch.machine.phase == .connected && branch.machine.mode == .split && branch.machine.lastProjection?.health == fresh)
        }
        var invalidated = rollingBack
        invalidated.tunnel(MachineRun.assignIP)
        #expect(invalidated.output.filter { $0 == .cancelNetwork }.count == 1)
        var live = invalidated
        #expect(live.drain(.tunnelMissing).isEmpty && live.machine.stop == nil)
        invalidated.tunnel(.connected(MachineRun.newer))
        #expect(!invalidated.output.contains(.cancelNetwork))
        try invalidated.managedRestart()
        #expect(replies(invalidated.output) == entryReplies && !invalidated.output.contains(.cancelNetwork))
        #expect(invalidated.drain(.tunnelMissing) == [.withdrawDNS])

        var failed = rollingBack
        failed.enforce(.tunnelMissing)
        let failure: Message = "Mode switch failed, and restoring split-tunnel mode also failed. Disconnecting to avoid inconsistent routing or DNS. Switch error: original. Restore error: \(SessionMachine.missingTunnel)"
        #expect(replies(failed.output) == [.control(first, .failed(failure), close: true), .control(second, .stopping, close: true)])
        #expect(failed.machine.stop?.origin == .failure(event: "MODE_SWITCH_FAILED"))
        for n in 0..<5 {
            if n > 0 { failed.elapse(5) }
            #expect(failed.tunnel(.localTransportFailure).isEmpty)
        }
        #expect(try !failed.retireWorker(keepingEmpty: false).contains(.startTunnel(instance: 2, serverOverride: nil)) && failed.output.last == .exit(1))
    }

    @Test func stopBeforeRollbackDrains() throws {
        let initial = try switching(rollback: true)
        var direct = initial
        direct.send(.signal(15))
        let answers = replies(direct.output)
        #expect(answers.count == 2 && [1, 2].allSatisfy { answers.contains(.control(ClientID(raw: $0), .stopping, close: true)) })
        #expect(direct.output.contains { if case .publish(let p?) = $0 { return p.phase == .disconnecting && p.detail == nil }; return false })
        #expect(direct.output.last == .cancelNetwork && direct.output.filter { $0 == .cancelNetwork }.count == 1 && !direct.output.contains(.withdrawDNS))
        for result in MachineRun.obsoleteResults {
            var branch = direct
            #expect(branch.drain(result) == [.withdrawDNS])
        }
        var restart = initial
        try restart.managedRestart()
        let stopClient = ClientID(raw: 3)
        let watchdog: Message = "The cleanup watchdog stopped unexpectedly. Disconnecting to restore normal network settings."
        for userStop in [false, true] {
            var stopped = restart
            stopped.send(userStop ? .control(stopClient, .stop) : .watchdogLost)
            #expect(replies(stopped.output) == (userStop ? [.control(stopClient, .stopping, close: false)] : []))
            #expect(!stopped.output.contains(.cancelNetwork) && !stopped.output.contains(.withdrawDNS))
            if !userStop {
                let cancel = try #require(stopped.output.firstIndex(of: .cancel(.outage)))
                let publish = try #require(stopped.output.firstIndex { if case .publish(let p?) = $0 { return p.detail == watchdog }; return false })
                #expect(cancel < publish && !stopped.output.contains { if case .ui(.status) = $0 { return true }; return false })
            }
            #expect(stopped.deliver(.enforced(transaction: 2, .cancelled)).isEmpty)
            for result in [EnforceResult.cancelled, .ok(MachineRun.retiredHealth)] {
                var branch = stopped
                #expect(branch.drain(result) == [.withdrawDNS])
                #expect(try !branch.retireWorker(keepingEmpty: false).contains { if case .startTunnel = $0 { return true }; return false })
                let finish: [SessionCommand] = userStop
                    ? [.control(stopClient, .stopped(recovery: nil), close: true), .finishInterface(nil), .retireWatchdog, .exit(0)]
                    : [.finishInterface(Alert(style: .critical, message: watchdog)), .retireWatchdog, .exit(1)]
                #expect(branch.output == finish)
            }
        }
    }

    @Test func restartRetiresAuditSwitchAndConfiguration() throws {
        for applying in [false, true] {
            var run = MachineRun()
            try run.connect()
            if applying { run.request(.full, 1) }
            else { run.send(.networkChanged(.configuration)) }
            try run.managedRestart()
            let reply = SessionCommand.control(ClientID(raw: 1), .queuedUntilConnected(.full), close: true)
            #expect(replies(run.output) == (applying ? [reply] : []))
            #expect(run.output.filter { $0 == .cancelNetwork }.count == 1 && run.output.last == .cancelNetwork && !run.output.contains(.withdrawDNS))
            for result in MachineRun.obsoleteResults {
                var branch = run
                #expect(branch.drain(result) == [.withdrawDNS] && branch.machine.mode == .split && branch.machine.stop == nil)
            }
        }
        var retry = MachineRun()
        try retry.start()
        retry.tunnel(.connected(Fixtures.tunnel))
        try retry.auth()
        #expect(retry.output.filter { $0 == .cancelNetwork }.count == 1)
        retry.tunnel(.info("WEB_AUTH::" + url))
        retry.send(.interface(.retrySignIn))
        #expect(retry.machine.restart == .signInRetry && !retry.output.contains(.cancelNetwork) && !retry.output.contains(.withdrawDNS))
        #expect(retry.drain(.failed("x")) == [.withdrawDNS] && retry.machine.stop == nil)
    }
}

extension TransportAndSignInTests {
    @Test func fullSwitchRetiresSplitProbes() throws {
        for confirming in [false, true] {
            var run = MachineRun()
            try run.connect()
            if confirming { run.send(.probed(generation: 1, reachableHost: nil)) }
            let stale = try #require(run.issued[.probe])
            run.request(.full, 1)
            #expect(run.deliver(.probed(generation: stale, reachableHost: nil)).isEmpty)
            run.enforce(.ok(MachineRun.health))
            run.send(.networkChanged(.configuration))
            run.enforce(.ok(MachineRun.health))
            #expect(run.deliver(.probed(generation: stale, reachableHost: nil)).isEmpty)
            #expect(run.machine.transportHealth == nil && run.machine.timers[.outage] == nil && run.machine.timers[.probeRetry] == nil)
            run.elapse(600)
            run.request(.split, 2)
            #expect(run.output.contains(.enforce(transaction: 4, .split, Fixtures.tunnel, signInPending: false)))
        }
        var independent = MachineRun()
        try independent.connect()
        independent.request(.full, 1)
        independent.tunnel(MachineRun.reconnecting)
        let outage = try #require(independent.issued[.timer(.outage)])
        independent.enforce(.ok(MachineRun.health))
        independent.enforce(.ok(MachineRun.health))
        #expect(independent.machine.transportHealth == .reconnecting && independent.machine.timers[.outage] == outage)
        independent.elapse(600)
        #expect(try independent.fire(.outage).contains(.withdrawDNS))
    }

    @Test func probeThrottleAcrossRestart() throws {
        let alert = SessionCommand.emit(.error, "CWRU data-path check failed for both fixed CWRU DNS endpoints. Reconnect after the network stabilizes.")
        var run = MachineRun()
        func confirm(_ run: inout MachineRun, expectingAlert: Bool) throws -> UInt64 {
            let first = try #require(run.issued[.probe])
            try #require(run.send(.probed(generation: first, reachableHost: nil)) == [.probe(generation: first + 1, Fixtures.tunnel)])
            let second = try #require(run.issued[.probe])
            run.elapse(1)
            let retryAt = run.now + .seconds(30)
            let batch = run.send(.probed(generation: second, reachableHost: nil))
            let token = try #require(run.issued[.timer(.probeRetry)])
            let reports = batch.filter { switch $0 { case .arm(.probeRetry, _, _), .emit(.error, _), .probe: true; default: false } }
            let expected = [SessionCommand.arm(.probeRetry, token: token, retryAt)] + (expectingAlert ? [alert] : [])
            try #require(reports == expected && run.machine.transportHealth == .hostPathDegraded && !run.machine.probeOutstanding)
            return second
        }
        try run.connect()
        let old = try confirm(&run, expectingAlert: true)
        let retry = try #require(run.issued[.timer(.probeRetry)])
        try run.managedRestart()
        #expect(run.output.filter { $0 == .cancel(.probeRetry) }.count == 1 && run.deliver(.timer(.probeRetry, token: retry)).isEmpty)
        try run.retireWorker(keepingEmpty: true)
        run.tunnel(.connected(Fixtures.tunnel))
        run.enforce(.ok(MachineRun.health))
        #expect(run.deliver(.probed(generation: old, reachableHost: nil)).isEmpty)
        _ = try confirm(&run, expectingAlert: false)
        run.elapse(280)
        try run.fire(.probeRetry)
        _ = try confirm(&run, expectingAlert: true)
    }

    @Test func deferralSurvivesAuditAndProbe() throws {
        var run = MachineRun()
        try run.connect()
        run.tunnel(MachineRun.reconnecting)
        run.request(.full, 1)
        run.enforce(.ok(MachineRun.health))
        let reason = try #require(run.machine.pending?.deferral)
        #expect(run.machine.lastProjection?.pendingDetail == reason)
        run.send(.networkChanged(.configuration))
        run.tunnel(.endpoint(request: 3, address: "192.0.2.9"))
        run.enforce(.migrated(MachineRun.health, physicalIndex: 8, transportAffecting: false))
        #expect(run.output.contains(.protectTransport(request: 3, address: "192.0.2.9")))
        var emitted = run.output
        let probe = try #require(run.issued[.probe])
        emitted += run.send(.probed(generation: probe, reachableHost: "192.0.2.8"))
        emitted += run.send(.transportProtected(request: 3, ready))
        for command in emitted {
            switch command {
            case .publish(let projection?): #expect(projection.pendingMode == .full && projection.pendingDetail == reason)
            case .ui(.status(let view)): #expect(view.pendingMode == .full)
            case .enforce: Issue.record("Dispatched a deferred request during reconnect")
            default: break
            }
        }
        #expect(run.machine.pending?.deferral == reason && run.machine.lastProjection?.pendingDetail == reason)
        run.tunnel(.connected(Fixtures.tunnel))
        #expect(run.output.filter { if case .enforce(_, .full, _, _) = $0 { return true }; return false }.count == 1)
        #expect(run.machine.pending == nil && run.machine.applying?.target == .full)
    }
}

extension TransportAndSignInTests {
    private func switching(rollback: Bool) throws -> MachineRun {
        var run = MachineRun()
        try run.connect()
        let full = run.request(.full, 1)
        let id = try run.issuedEnforcement(for: .full, on: Fixtures.tunnel)
        try #require(replies(full).isEmpty && run.machine.applying?.waiters == [ClientID(raw: 1)])
        if rollback {
            let reverse = run.request(.split, 2)
            try #require(enforcements(reverse).isEmpty && replies(reverse).isEmpty && run.machine.pending?.waiters == [ClientID(raw: 2)])
            run.send(.enforced(transaction: id, .failed("original")))
            _ = try run.issuedEnforcement(for: .split, on: Fixtures.tunnel)
            try #require(replies(run.output).isEmpty && run.machine.rollback == "original" && run.machine.work == .enforce(.rollback))
        }
        return run
    }

    @Test func switchOnReplacementSnapshot() throws {
        let first = ClientID(raw: 1), second = ClientID(raw: 2)
        for rollback in [false, true] {
            let run = try switching(rollback: rollback)
            let target: AppTunnelMode = rollback ? .split : .full
            let next = try #require(run.issued[.enforcement]) + 1
            for snapshot in [Fixtures.tunnel, MachineRun.newer] {
                var replaced = run
                replaced.tunnel(.connected(snapshot))
                #expect(replaced.output.filter { $0 == .cancelNetwork }.count == 1 && replies(replaced.output).isEmpty)
                let fresh = MachineRun.inputs(for: snapshot)
                let reissue = SessionCommand.enforce(transaction: next, target, snapshot, signInPending: false)
                let migration = EnforceResult.migrated(MachineRun.retiredHealth, physicalIndex: 8, transportAffecting: true)
                for result in MachineRun.obsoleteResults + [migration] {
                    var branch = replaced
                    branch.drain(result)
                    var expected: [SessionCommand] = []
                    if case .migrated(_, let index, let affecting) = result {
                        expected.append(.setTransportInterface(index))
                        if affecting { expected.append(.reconnectTunnel(instance: 1)) }
                    }
                    expected.append(reissue)
                    #expect(branch.output == expected && branch.machine.stop == nil && branch.machine.mode == .split)
                    #expect(branch.machine.health == MachineRun.health && branch.machine.lastProjection?.health == MachineRun.health)
                    #expect(branch.machine.applying?.waiters == [first] && branch.machine.pending?.waiters == (rollback ? [second] : nil))
                    #expect(branch.machine.rollback == (rollback ? "original" : nil))
                    branch.enforce(.ok(fresh))
                    let answered: [SessionCommand] = rollback
                        ? [.control(first, .rolledBack("original"), close: true), .control(second, .applied(.split), close: true)]
                        : [.control(first, .applied(.full), close: true)]
                    #expect(replies(branch.output) == answered && branch.machine.applying == nil && branch.machine.pending == nil)
                    #expect(branch.machine.lastProjection?.health == fresh && branch.machine.lastProjection?.mode == target)
                    #expect(enforcements(branch.output) == [.enforce(transaction: next + 1, target, snapshot, signInPending: false)])
                }
            }
            var failed = run
            failed.tunnel(.connected(MachineRun.newer))
            failed.drain(.ok(MachineRun.retiredHealth))
            failed.enforce(.failed("new"))
            if rollback {
                let message: Message = "Mode switch failed, and restoring split-tunnel mode also failed. Disconnecting to avoid inconsistent routing or DNS. Switch error: original. Restore error: new"
                #expect(replies(failed.output) == [.control(first, .failed(message), close: true), .control(second, .stopping, close: true)])
                #expect(failed.machine.stop?.failure == message)
            } else {
                #expect(enforcements(failed.output) == [.enforce(transaction: 4, .split, MachineRun.newer, signInPending: false)])
                failed.enforce(.ok(MachineRun.inputs(for: MachineRun.newer)))
                #expect(replies(failed.output) == [.control(first, .rolledBack("new"), close: true)])
            }
            for replaceFirst in [true, false] {
                var rebuild = run
                rebuild.tunnel(MachineRun.assignIP)
                #expect(rebuild.output.filter { $0 == .cancelNetwork }.count == 1)
                if replaceFirst {
                    rebuild.tunnel(.connected(MachineRun.newer))
                    #expect(enforcements(rebuild.output).isEmpty && !rebuild.output.contains(.cancelNetwork))
                }
                rebuild.drain(rollback ? .tunnelMissing : .ok(MachineRun.retiredHealth))
                if !replaceFirst {
                    #expect(rebuild.output.isEmpty && rebuild.machine.stop == nil)
                    rebuild.tunnel(.connected(MachineRun.newer))
                }
                #expect(enforcements(rebuild.output) == [.enforce(transaction: next, target, MachineRun.newer, signInPending: false)])
                #expect(replies(rebuild.output).isEmpty && rebuild.machine.stop == nil)
                if !rollback {
                    rebuild.enforce(.ok(MachineRun.inputs(for: MachineRun.newer)))
                    #expect(rebuild.machine.work == .enforce(.audit))
                    #expect(rebuild.machine.lastProjection?.detail == nil && rebuild.machine.lastProjection?.transportHealth == .stabilizing)
                }
            }
        }
    }

    @Test func obsoleteSwitchBeforeProtectionOrTeardown() throws {
        let first = ClientID(raw: 1), second = ClientID(raw: 2)
        for rollback in [false, true] {
            var run = try switching(rollback: rollback)
            let next = try #require(run.issued[.enforcement]) + 1
            run.tunnel(.connected(MachineRun.newer))
            var stopped = run
            stopped.send(.signal(15))
            #expect(!stopped.output.contains(.cancelNetwork) && stopped.output.contains(.control(first, .stopping, close: true)))
            #expect(stopped.drain(.cancelled) == [.withdrawDNS])

            let protect = SessionCommand.protectTransport(request: 7, address: "192.0.2.7")
            run.tunnel(.endpoint(request: 7, address: "192.0.2.7"))
            #expect(run.drain(.ok(MachineRun.retiredHealth)) == [.enforce(transaction: next, rollback ? .split : .full, MachineRun.newer, signInPending: false)])
            run.enforce(.ok(MachineRun.inputs(for: MachineRun.newer)))
            let applied = try #require(run.output.firstIndex(of: .control(rollback ? second : first, .applied(rollback ? .split : .full), close: true)))
            let protection = try #require(run.output.firstIndex(of: protect))
            #expect(applied < protection)
        }
        for owed in [false, true] {
            var run = try switching(rollback: true)
            run.tunnel(owed ? MachineRun.assignIP : .connected(MachineRun.newer))
            if owed { #expect(run.drain(.tunnelMissing).isEmpty) }
            try run.managedRestart()
            #expect(replies(run.output) == [.control(first, .rolledBack("original"), close: true), .control(second, .alreadyConnecting(.split), close: true)])
            #expect(run.machine.applying == nil && run.machine.rollback == nil && run.machine.pending == nil)
            #expect(!run.output.contains(.cancelNetwork) && run.output.contains(.withdrawDNS) == owed)
            if !owed { #expect(run.drain(.cancelled) == [.withdrawDNS]) }
        }
    }

    @Test func repeatedCurrentMode() throws {
        let first = ClientID(raw: 1), second = ClientID(raw: 2)
        let reason: Message = "The switch to split-tunnel mode is queued because the VPN connection is recovering. It will apply automatically."
        for result in [EnforceResult.settling("x"), .tunnelMissing] {
            var run = try switching(rollback: false)
            run.request(.split, 2)
            run.tunnel(MachineRun.reconnecting)
            run.enforce(result)
            #expect(replies(run.output) == [.control(first, .superseded, close: true), .control(second, .deferred(reason), close: true)])
            #expect(run.machine.pending?.target == .split && run.machine.pending?.deferral == reason)
            let audit = SessionCommand.enforce(transaction: 3, .split, Fixtures.tunnel, signInPending: false)
            #expect(enforcements(run.output) == [audit])
            run.enforce(.ok(MachineRun.health))
            for id: UInt64 in [3, 4] {
                #expect(run.request(.split, id) == [.log(.note("Deferred mode switch to split-tunnel because the VPN connection is recovering.", phase: .connected)),
                                                   .control(ClientID(raw: id), .deferred(reason), close: true)])
                #expect(run.machine.pending?.target == .split && run.machine.pending?.deferral == reason && run.machine.pending?.waiters == [])
            }
            run.tunnel(.connected(MachineRun.newer))
            #expect(enforcements(run.output) == [.enforce(transaction: 4, .split, MachineRun.newer, signInPending: false)])
            run.enforce(.ok(MachineRun.inputs(for: MachineRun.newer)))
            #expect(replies(run.output).isEmpty && run.machine.applying == nil && run.machine.pending == nil)
        }
        var joined = try switching(rollback: false)
        joined.request(.split, 2)
        joined.tunnel(.endpoint(request: 7, address: "192.0.2.7"))
        joined.enforce(.settling("x"))
        #expect(joined.request(.split, 3).isEmpty)
        joined.send(.transportProtected(request: 7, ready))
        #expect(enforcements(joined.output) == [.enforce(transaction: 3, .split, Fixtures.tunnel, signInPending: false)])
        joined.enforce(.ok(MachineRun.health))
        #expect(replies(joined.output) == [.control(second, .applied(.split), close: true), .control(ClientID(raw: 3), .applied(.split), close: true)])
        joined.tunnel(MachineRun.reconnecting)
        joined.request(.full, 1)
        joined.enforce(.ok(MachineRun.health))
        #expect(joined.machine.pending?.deferral != nil)
        #expect(replies(joined.request(.split, 2)) == [.control(second, .pendingCancelled(current: .split, connected: true), close: true)])
        #expect(joined.machine.pending == nil && joined.request(.split, 1) == [.control(first, .alreadyConnected(.split), close: true)])
    }

    @Test func repeatWaitsForSettlingAudit() throws {
        var run = try switching(rollback: false)
        run.request(.split, 2)
        run.enforce(.settling("x"))
        run.enforce(.settling("y"))
        run.elapse(3)
        try run.fire(.audit)
        run.enforce(.settling("z"))
        run.elapse(3)
        try run.fire(.audit)
        #expect(run.machine.transportHealth == .networkSettling && run.machine.work == .enforce(.audit))
        let client = ClientID(raw: 3)
        #expect(run.request(.split, 3).isEmpty && run.machine.pending?.waiters == [client])
        run.enforce(.ok(MachineRun.health))
        #expect(enforcements(run.output) == [.enforce(transaction: 6, .split, Fixtures.tunnel, signInPending: false)] && replies(run.output).isEmpty)
        #expect(replies(run.enforce(.ok(MachineRun.health))) == [.control(client, .applied(.split), close: true)])
    }

    @Test func reconsiderDeferralOnReplacementAndStableExpiry() throws {
        var run = MachineRun(mode: .full)
        try run.connect()
        run.request(.split, 1)
        run.enforce(.tunnelMissing)
        #expect(run.machine.pending?.deferral?.text.contains("utun3") == true)
        run.tunnel(.connected(MachineRun.newer))
        #expect(enforcements(run.output) == [.enforce(transaction: 3, .split, MachineRun.newer, signInPending: false)])
        #expect(run.machine.lastProjection?.pendingDetail == nil)
        let fresh = MachineRun.inputs(for: MachineRun.newer)
        run.enforce(.ok(fresh))
        #expect(enforcements(run.output) == [.enforce(transaction: 4, .split, MachineRun.newer, signInPending: false)])

        var stable = MachineRun(mode: .full)
        try stable.connect()
        stable.tunnel(MachineRun.reconnecting)
        stable.enforce(.ok(MachineRun.health))
        stable.tunnel(.connected(Fixtures.tunnel))
        stable.enforce(.ok(MachineRun.health))
        stable.elapse(59)
        stable.request(.split, 2)
        stable.enforce(.settling("x"))
        #expect(stable.machine.pending?.deferral != nil && stable.machine.work == nil)
        stable.elapse(1)
        try stable.fire(.stable)
        #expect(enforcements(stable.output) == [.enforce(transaction: 5, .split, Fixtures.tunnel, signInPending: false)])
        #expect(stable.machine.transportHealth == nil && stable.machine.lastProjection?.pendingDetail == nil)
    }

    @Test func publishAfterDegradedDispatch() throws {
        for purpose in [SessionMachine.Enforcement.applying, .rollback, .audit] {
            var run = MachineRun()
            try run.connect()
            if purpose == .audit { run.send(.networkChanged(.configuration)) }
            else {
                run.request(.full, 1)
                if purpose == .rollback { run.enforce(.failed("original")) }
            }
            run.tunnel(MachineRun.reconnecting)
            let target: AppTunnelMode = purpose == .applying ? .split : .full
            run.request(target, 2)
            var changed = MachineRun.health
            changed.transportAddresses = ["192.0.2.88"]
            run.enforce(.ok(changed))
            let reason: Message = "The switch to \(target.modeDescription) mode is queued because the VPN connection is recovering. It will apply automatically."
            #expect(run.machine.projection.pendingMode == target && run.machine.projection.pendingDetail == reason)
            #expect(run.machine.view.pendingMode == target)
            let displays = run.output.filter { switch $0 { case .publish, .ui(.status): true; default: false } }
            #expect(displays == (purpose == .applying ? [.publish(run.machine.projection), .ui(.status(run.machine.view))] : [.publish(run.machine.projection)]))
        }
    }
}

extension TransportAndSignInTests {
    @Test func signInDuringConfiguration() throws {
        let shown = SessionCommand.ui(.authenticate(url: try #require(URL(string: url + "?embedded=true")), ephemeral: false, generation: 1))
        var run = MachineRun()
        try run.start()
        run.tunnel(.connected(Fixtures.tunnel))
        #expect(enforcements(run.output) == [.enforce(transaction: 1, .split, Fixtures.tunnel, signInPending: false)])
        run.tunnel(.info("WEB_AUTH::" + url))
        #expect(run.output.contains(shown) && !run.output.contains(.launch(.authenticationPending)))
        #expect(run.machine.phase == .connecting(.configuring) && run.machine.timers[.signIn] == nil && run.machine.timers[.connecting] == nil)
        var invalidated = run
        invalidated.tunnel(MachineRun.assignIP)
        let connecting = try #require(invalidated.issued[.timer(.connecting)])
        #expect(invalidated.output.contains(.ui(.closeAuthentication)) && invalidated.output.contains(.arm(.connecting, token: connecting, invalidated.now + .seconds(60))))
        #expect(invalidated.deliver(.interface(.signInCancelled(generation: 1))).isEmpty)
        var reconnect = run
        reconnect.tunnel(MachineRun.reconnecting)
        #expect(reconnect.machine.presenting && !reconnect.output.contains(.ui(.closeAuthentication)))
        try reconnect.fire(.connecting)
        #expect(reconnect.machine.stop?.origin == .failure(event: "CONNECT_TIMEOUT"))
        var failed = run
        failed.enforce(.failed("x"))
        #expect(failed.machine.stop?.origin == .failure(event: "CONFIGURATION_FAILED") && failed.output.contains(.ui(.closeAuthentication)))

        var committed = run
        committed.enforce(.ok(MachineRun.health))
        #expect(committed.output.contains(.launch(.outcome(.connected))) && !committed.output.contains(.ui(.closeAuthentication)) && committed.machine.presenting)
        #expect(enforcements(committed.send(.networkChanged(.configuration))) == [.enforce(transaction: 2, .split, Fixtures.tunnel, signInPending: true)])
        var closed = committed
        #expect(closed.tunnel(.connected(Fixtures.tunnel)).contains(.ui(.closeAuthentication)))
        var cancelled = committed
        cancelled.send(.interface(.signInCancelled(generation: 1)))
        #expect(cancelled.machine.stop?.failure == "Sign-in was cancelled.")
        for connected in [false, true] {
            var auth = connected ? committed : run
            try auth.auth("timeout 60", seconds: 60)
            let deadline = try #require(auth.issued[.timer(.signIn)])
            #expect(auth.machine.phase == (connected ? .connected : .connecting(.authPending)) && auth.machine.presenting)
            #expect(auth.output.contains(.arm(.signIn, token: deadline, auth.now + .seconds(60))))
        }
    }

    @Test func signInLookupAcrossCommit() throws {
        let config = try AppConfig(data: Data(#"{"dnsBootstrapServers":["1.1.1.1"]}"#.utf8))
        var run = MachineRun(config: config)
        try run.start()
        run.send(.gatewayResolved(attempt: 1, sinkholed: false, address: nil))
        run.tunnel(.connected(Fixtures.tunnel))
        run.tunnel(.info("WEB_AUTH::" + url))
        #expect(run.output.contains(.checkSignInDNS(generation: 1, host: "cwru.openvpn.com")))
        let check = SessionEvent.signInDNSChecked(generation: 1, sinkholed: true)
        let shown = SessionCommand.ui(.authenticate(url: try #require(URL(string: url + "?embedded=true")), ephemeral: false, generation: 1))
        var early = run
        early.send(check)
        #expect(early.output.contains(shown) && !early.output.contains(.installBootstrap(generation: 1)))
        run.enforce(.ok(MachineRun.health))
        #expect(run.output.contains(.launch(.outcome(.connected))) && !run.output.contains {
            switch $0 { case .ui(.authenticate), .ui(.closeAuthentication): true; default: false }
        })
        #expect(run.send(check) == [.installBootstrap(generation: 1)])
        #expect(run.send(.bootstrapInstalled(generation: 1, error: nil)).contains(shown))
    }
}

private struct SwitchTrace {
    static let deferred: Message = "The switch to full-tunnel mode is queued because the VPN connection is recovering. It will apply automatically."
    static let deferredNote: Message = "Deferred mode switch to full-tunnel because the VPN connection is recovering."
    static let watchdog: Message = "The cleanup watchdog stopped unexpectedly. Disconnecting to restore normal network settings."
    static let failedRestore: Message = "Mode switch failed, and restoring split-tunnel mode also failed. Disconnecting to avoid inconsistent routing or DNS. Switch error: original. Restore error: new"
    static let menu = SessionEvent.interface(.selectMode(.full))
    static let fresh = MachineRun.inputs(for: MachineRun.newer)

    var run: MachineRun
    let start: Date, connectedAt: Date
    private var projection: StatusProjection?, view: StatusView?

    init(foreground: Bool = false) throws {
        run = MachineRun(foreground: foreground)
        start = run.wall
        connectedAt = try run.connect()
        check()
    }

    static func reply(_ id: UInt64, _ reply: ControlReply) -> SessionCommand {
        .control(ClientID(raw: id), reply, close: true)
    }

    mutating func check(phase: SessionPhase = .connected, mode: AppTunnelMode = .split, pending: AppTunnelMode? = nil,
                        pendingDetail: Message? = nil, transport: TransportHealth? = nil, gateway: String? = Fixtures.tunnel.serverHost,
                        health: HealthInputs = MachineRun.health, detail: Message? = nil, cleared: Bool = false,
                        notes: [Message] = [], warnings: [Message] = [], replies: [SessionCommand] = []) {
        let next: StatusProjection? = cleared ? nil : StatusProjection(
            session: run.session, controller: MachineRun.stamp, phase: phase, mode: mode, pendingMode: pending, pendingDetail: pendingDetail,
            transportHealth: transport, startedAt: start, connectedAt: connectedAt, gatewayHost: gateway, configFilePath: "/café",
            profilePath: "/profile", detail: detail, health: health)
        let helper = StatusView(phase: phase, mode: mode, pendingMode: pending, transportHealth: transport, connectedAt: connectedAt,
                                gatewayHost: gateway, canRetrySignIn: false)
        let frames = run.output.filter { switch $0 { case .publish, .ui(.status): true; default: false } }
        var expected: [SessionCommand] = []
        if next != projection { expected.append(.publish(next)) }
        if helper != view { expected.append(.ui(.status(helper))) }
        #expect(frames == expected)
        #expect(run.machine.lastProjection == next && run.machine.lastView == helper)
        projection = next
        view = helper
        let logged = run.output.filter { if case .log(.note) = $0 { return true }; return false }
        let alerts = run.output.filter { if case .ui(.alert) = $0 { return true }; return false }
        let controls = run.output.filter { if case .control = $0 { return true }; return false }
        let expectedNotes: [SessionCommand] = notes.map { .log(.note($0, phase: .connected)) }
        #expect(logged == expectedNotes)
        if expectedNotes.count == 2, let stop = run.output.firstIndex(of: expectedNotes[0]) {
            #expect(run.output[stop...].starts(with: expectedNotes))
        }
        #expect(alerts == warnings.map { .ui(.alert(Alert(style: .warning, message: $0))) })
        #expect(controls == replies)
    }

    mutating func startRollback(menu: Bool) throws {
        if menu { run.send(Self.menu) } else { run.request(.full, 1) }
        check(pending: .full)
        let applying = try run.issuedEnforcement(for: .full, on: Fixtures.tunnel)
        run.send(.enforced(transaction: applying, .failed("original")))
        check(notes: ["Mode switch failed: original"])
        _ = try run.issuedEnforcement(for: .split, on: Fixtures.tunnel)
    }

    mutating func reconnectAndDefer(menu: Bool, detail: Message?, transaction: UInt64) throws {
        run.tunnel(MachineRun.reconnecting)
        check(transport: .reconnecting, detail: detail)
        let audit = try run.issuedEnforcement(for: .split, on: Fixtures.tunnel)
        try #require(audit == transaction && run.machine.work == .enforce(.audit))
        if menu { run.send(Self.menu) } else { run.request(.full, 2) }
        check(pending: .full, transport: .reconnecting, detail: detail)
        try #require(run.networkCommands.isEmpty && run.machine.pending?.target == .full)
        run.send(.enforced(transaction: audit, .ok(MachineRun.health)))
        check(pending: .full, pendingDetail: Self.deferred, transport: .reconnecting, detail: detail, notes: [Self.deferredNote],
              replies: menu ? [] : [Self.reply(2, .deferred(Self.deferred))])
    }

    mutating func restart(detail: Message?, warnings: [Message] = []) throws {
        for failure in 1...5 {
            if failure > 1 { run.elapse(5) }
            try run.localFailure(failure)
            check(phase: failure == 5 ? .disconnecting : .connected, transport: failure == 1 ? nil : .reconnecting,
                  detail: failure == 5 ? nil : detail, warnings: failure == 5 ? warnings : [])
        }
    }

    mutating func finishStop(reason: Message?, alert: Alert?) throws {
        try run.stopWorkerAfterWithdrawal(1)
        check(phase: .disconnecting, detail: reason)
        run.tunnel(.stopped)
        #expect(run.output == [.cancel(.workerStop), .restore])
        check(phase: .disconnecting, detail: reason)
        run.send(.restored(nil))
        #expect(run.output == [.publish(nil), .retire(keepEmpty: false)])
        check(phase: .disconnecting, detail: reason, cleared: true)
        run.send(.retired(nil))
        #expect(run.output == [.finishInterface(alert), .retireWatchdog, .exit(reason == nil ? 0 : 1)])
        check(phase: .disconnecting, detail: reason, cleared: true)
    }
}

extension TransportAndSignInTests {
    @Test func rollbackAcrossSnapshotReplacement() throws {
        var trace = try SwitchTrace()
        let newer = MachineRun.newer, fresh = SwitchTrace.fresh
        try trace.startRollback(menu: false)
        trace.run.tunnel(MachineRun.assignIP)
        trace.check(transport: .reconnecting, gateway: nil)
        #expect(trace.run.output.filter { $0 == .cancelNetwork }.count == 1)
        trace.run.tunnel(.connected(newer))
        trace.check(transport: .stabilizing, gateway: newer.serverHost)
        trace.run.drain(.cancelled)
        #expect(trace.run.output == [.enforce(transaction: 4, .split, newer, signInPending: false)])
        trace.check(transport: .stabilizing, gateway: newer.serverHost)
        trace.run.request(.full, 2)
        trace.check(pending: .full, transport: .stabilizing, gateway: newer.serverHost)
        trace.run.send(.enforced(transaction: 4, .ok(fresh)))
        trace.check(pending: .full, transport: .stabilizing, gateway: newer.serverHost, health: fresh, detail: "original",
                    replies: [SwitchTrace.reply(1, .rolledBack("original"))])
        try #require(enforcements(trace.run.output) == [.enforce(transaction: 5, .full, newer, signInPending: false)])
        trace.run.send(.enforced(transaction: 5, .ok(fresh)))
        trace.check(mode: .full, transport: .stabilizing, gateway: newer.serverHost, health: fresh, notes: ["Mode switched to full-tunnel."],
                    replies: [SwitchTrace.reply(2, .applied(.full))])
        #expect(enforcements(trace.run.output) == [.enforce(transaction: 6, .full, newer, signInPending: false)])
        #expect(trace.run.machine.work == .enforce(.audit))
        trace.run.elapse(60)
        try trace.run.fire(.stable)
        trace.check(mode: .full, gateway: newer.serverHost, health: fresh)
    }

    @Test func rollbackReasonThroughRecoveryAndStop() throws {
        var original = try SwitchTrace()
        try original.startRollback(menu: false)
        original.run.send(.enforced(transaction: 3, .ok(MachineRun.health)))
        original.check(detail: "original", replies: [SwitchTrace.reply(1, .rolledBack("original"))])

        var rebuild = original
        let newer = MachineRun.newer, fresh = SwitchTrace.fresh
        rebuild.run.tunnel(MachineRun.assignIP)
        rebuild.check(transport: .reconnecting, gateway: nil, detail: "original")
        rebuild.run.tunnel(.connected(newer))
        rebuild.check(transport: .stabilizing, gateway: newer.serverHost, detail: "original")
        rebuild.run.send(.enforced(transaction: 4, .ok(fresh)))
        rebuild.check(transport: .stabilizing, gateway: newer.serverHost, health: fresh, detail: "original")
        rebuild.run.elapse(60)
        try rebuild.run.fire(.stable)
        rebuild.check(gateway: newer.serverHost, health: fresh, detail: "original")
        rebuild.run.request(.full, 2)
        rebuild.check(pending: .full, gateway: newer.serverHost, health: fresh, detail: "original")
        rebuild.run.send(.enforced(transaction: 5, .ok(fresh)))
        rebuild.check(mode: .full, gateway: newer.serverHost, health: fresh, notes: ["Mode switched to full-tunnel."],
                      replies: [SwitchTrace.reply(2, .applied(.full))])

        var deferred = original
        try deferred.reconnectAndDefer(menu: false, detail: "original", transaction: 4)
        deferred.run.tunnel(.connected(Fixtures.tunnel))
        deferred.check(pending: .full, transport: .stabilizing, detail: "original")
        #expect(deferred.run.output.contains(.enforce(transaction: 5, .full, Fixtures.tunnel, signInPending: false)))
        deferred.run.send(.enforced(transaction: 5, .ok(MachineRun.health)))
        deferred.check(mode: .full, transport: .stabilizing, notes: ["Mode switched to full-tunnel."])

        var stopped = original
        stopped.run.send(.signal(15))
        stopped.check(phase: .disconnecting, notes: ["Stopping VPN: signal 15."])
        var lost = original
        lost.run.send(.watchdogLost)
        lost.check(phase: .disconnecting, detail: SwitchTrace.watchdog, notes: ["Stopping VPN: WATCHDOG_LOST.", SwitchTrace.watchdog])
        var restart = original
        try restart.restart(detail: "original")

        var settling = original
        settling.run.send(.networkChanged(.configuration))
        settling.check(detail: "original")
        settling.run.send(.enforced(transaction: 4, .settling("x")))
        settling.check(transport: .networkSettling, detail: "original")
        settling.run.elapse(3)
        try settling.run.fire(.audit)
        settling.check(transport: .networkSettling, detail: "original")
        settling.run.send(.enforced(transaction: 5, .ok(MachineRun.health)))
        settling.check(transport: .stabilizing, detail: "original")
        settling.run.elapse(60)
        try settling.run.fire(.stable)
        settling.check(detail: "original")
    }

    @Test func probeRecoveryFrames() throws {
        var trace = try SwitchTrace()
        trace.run.send(.probed(generation: 1, reachableHost: nil))
        trace.check()
        trace.run.send(.probed(generation: 2, reachableHost: nil))
        trace.check(transport: .hostPathDegraded)
        #expect(trace.run.output.contains(.log(.event(name: "DATA_PATH_DEGRADED", isError: true, isFatal: false, phase: .connected))))
        #expect(trace.run.output.contains(.emit(.error, "CWRU data-path check failed for both fixed CWRU DNS endpoints. Reconnect after the network stabilizes.")))
        trace.run.elapse(30)
        try trace.run.fire(.probeRetry)
        trace.check(transport: .hostPathDegraded)
        trace.run.send(.probed(generation: 3, reachableHost: "192.0.2.8"))
        trace.check(transport: .stabilizing, notes: ["CWRU data-path check recovered via 192.0.2.8."])
        trace.run.elapse(60)
        try trace.run.fire(.stable)
        trace.check()
    }

    @Test func menuRollbackAndTeardown() throws {
        var rollback = try SwitchTrace()
        try rollback.startRollback(menu: true)
        var restored = rollback
        restored.run.send(.enforced(transaction: 3, .ok(MachineRun.health)))
        restored.check(detail: "original", warnings: ["Mode switch failed: original"])
        restored.run.send(SwitchTrace.menu)
        restored.check(pending: .full, detail: "original")
        restored.run.send(.enforced(transaction: 4, .ok(MachineRun.health)))
        restored.check(mode: .full, notes: ["Mode switched to full-tunnel."])

        var failed = rollback
        failed.run.send(.enforced(transaction: 3, .failed("new")))
        let reason = SwitchTrace.failedRestore
        failed.check(phase: .disconnecting, detail: reason, notes: ["Stopping VPN: MODE_SWITCH_FAILED.", reason])
        try failed.finishStop(reason: reason, alert: Alert(style: .critical, message: reason))

        for restarting in [false, true] {
            var teardown = rollback
            if restarting {
                try teardown.restart(detail: nil, warnings: ["Mode switch failed: original"])
                #expect(teardown.run.output.last == .cancelNetwork)
            } else {
                teardown.run.send(.signal(15))
                teardown.check(phase: .disconnecting, notes: ["Stopping VPN: signal 15."])
            }
            for result in MachineRun.obsoleteResults {
                var branch = teardown
                #expect(branch.run.drain(result) == [.withdrawDNS])
                branch.check(phase: .disconnecting, transport: restarting ? .reconnecting : nil)
            }
        }

        var joined = try SwitchTrace()
        joined.run.send(SwitchTrace.menu)
        joined.check(pending: .full)
        joined.run.request(.full, 1)
        joined.check(pending: .full)
        joined.run.send(.enforced(transaction: 2, .failed("original")))
        joined.check(notes: ["Mode switch failed: original"])
        joined.run.send(.enforced(transaction: 3, .ok(MachineRun.health)))
        joined.check(detail: "original", warnings: ["Mode switch failed: original"], replies: [SwitchTrace.reply(1, .rolledBack("original"))])
    }

    @Test func menuSwitchAfterWaitingForConnection() throws {
        enum Waiting: CaseIterable { case handshake, applyingAtRestart, deferredAtRestart }
        for waiting in Waiting.allCases {
            var run = MachineRun()
            func checkReports(_ batch: [SessionCommand], alerts: [SessionCommand] = []) {
                #expect(batch.filter { if case .ui(.alert) = $0 { return true }; return false } == alerts)
                #expect(replies(batch).isEmpty)
            }
            @discardableResult func send(_ event: SessionEvent) -> [SessionCommand] {
                let batch = run.send(event)
                checkReports(batch)
                return batch
            }

            try run.start()
            if waiting == .handshake {
                let queued = send(SwitchTrace.menu)
                try #require(enforcements(queued).isEmpty && run.machine.pending?.menuStarted == true && run.machine.pending?.target == .full)
            }
            let firstConfiguration = send(.tunnel(instance: 1, .connected(Fixtures.tunnel)))
            try #require(enforcements(firstConfiguration) == [.enforce(transaction: 1, .split, Fixtures.tunnel, signInPending: false)])
            let connected = send(.enforced(transaction: 1, .ok(MachineRun.health)))
            let dispatched: [SessionCommand], switchID: UInt64, snapshot: TunnelSnapshot
            if waiting == .handshake {
                dispatched = connected
                switchID = 2
                snapshot = Fixtures.tunnel
            } else {
                if waiting == .deferredAtRestart {
                    let audit = send(.tunnel(instance: 1, MachineRun.reconnecting))
                    try #require(enforcements(audit) == [.enforce(transaction: 2, .split, Fixtures.tunnel, signInPending: false)])
                    let queued = send(SwitchTrace.menu)
                    try #require(enforcements(queued).isEmpty && run.machine.pending?.menuStarted == true && run.machine.pending?.target == .full)
                    let deferred = send(.enforced(transaction: 2, .ok(MachineRun.health)))
                    try #require(deferred.contains(.log(.note(SwitchTrace.deferredNote, phase: .connected))))
                } else {
                    let applying = send(SwitchTrace.menu)
                    try #require(enforcements(applying) == [.enforce(transaction: 2, .full, Fixtures.tunnel, signInPending: false)])
                }
                for failure in 1...5 {
                    if failure > 1 { run.elapse(5) }
                    if failure == 5 && waiting == .deferredAtRestart {
                        try #require(run.machine.pending?.target == .full && run.machine.pending?.deferral == SwitchTrace.deferred)
                    }
                    checkReports(try run.localFailure(failure))
                }
                if waiting == .applyingAtRestart {
                    try #require(run.output.last == .cancelNetwork)
                    send(.enforced(transaction: 2, .cancelled))
                }
                try #require(run.output.last == .withdrawDNS)
                let handoff = try run.retireWorker(keepingEmpty: true, afterEach: { checkReports($0.output) })
                try #require(workerStarts(handoff) == [.startTunnel(instance: 2, serverOverride: nil)])
                snapshot = MachineRun.newer
                let configuration = send(.tunnel(instance: 2, .connected(snapshot)))
                try #require(enforcements(configuration) == [.enforce(transaction: 3, .split, snapshot, signInPending: false)])
                dispatched = send(.enforced(transaction: 3, .ok(MachineRun.inputs(for: snapshot))))
                switchID = 4
            }
            try #require(enforcements(dispatched) == [.enforce(transaction: switchID, .full, snapshot, signInPending: false)])
            let failed = send(.enforced(transaction: switchID, .failed("d")))
            try #require(enforcements(failed) == [.enforce(transaction: switchID + 1, .split, snapshot, signInPending: false)])
            let restored = run.send(.enforced(transaction: switchID + 1, .ok(MachineRun.inputs(for: snapshot))))
            checkReports(restored, alerts: [.ui(.alert(Alert(style: .warning, message: "Mode switch failed: d")))])
        }
    }

    @Test func deferredMenuSwitchOwnership() throws {
        var menu = try SwitchTrace()
        try menu.reconnectAndDefer(menu: true, detail: nil, transaction: 2)
        var cancelled = menu
        cancelled.run.request(.split, 1)
        cancelled.check(transport: .reconnecting, replies: [SwitchTrace.reply(1, .pendingCancelled(current: .split, connected: true))])
        cancelled.run.tunnel(.connected(Fixtures.tunnel))
        cancelled.check(transport: .stabilizing)

        for replace in [false, true] {
            var trace = menu
            if replace {
                trace.run.request(.full, 1)
                trace.check(pending: .full, pendingDetail: SwitchTrace.deferred, transport: .reconnecting, notes: [SwitchTrace.deferredNote],
                            replies: [SwitchTrace.reply(1, .deferred(SwitchTrace.deferred))])
            }
            trace.run.tunnel(.connected(Fixtures.tunnel))
            trace.check(pending: .full, transport: .stabilizing)
            trace.run.send(.enforced(transaction: 3, .failed("late")))
            trace.check(transport: .stabilizing, notes: ["Mode switch failed: late"])
            trace.run.send(.enforced(transaction: 4, .ok(MachineRun.health)))
            trace.check(transport: .stabilizing, detail: "late", warnings: replace ? [] : ["Mode switch failed: late"])
        }
    }

    @Test func watchdogAndSignalReports() throws {
        for foreground in [false, true] {
            for watchdog in [true, false] {
                var trace = try SwitchTrace(foreground: foreground)
                let reason = watchdog ? SwitchTrace.watchdog : nil
                trace.run.send(watchdog ? .watchdogLost : .signal(15))
                trace.check(phase: .disconnecting, detail: reason, notes: watchdog ? ["Stopping VPN: WATCHDOG_LOST.", SwitchTrace.watchdog] : ["Stopping VPN: signal 15."])
                #expect(trace.run.output.last == .withdrawDNS)
                let errors = trace.run.output.filter { if case .emit(.error, _) = $0 { return true }; return false }
                #expect(errors == (foreground && watchdog ? [.emit(.error, SwitchTrace.watchdog)] : []))
                try trace.finishStop(reason: reason, alert: watchdog && !foreground ? Alert(style: .critical, message: SwitchTrace.watchdog) : nil)
            }
        }
    }
}
