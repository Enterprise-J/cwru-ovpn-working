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

    @Test func signInFailures() {
        let cases: [(String, SignInURLError, String)] = [
            ("OPEN_URL:x", .unsupportedURLMethod, "UNSUPPORTED_AUTH_METHOD"),
            ("CR_TEXT:x", .unsupportedPrompt, "UNSUPPORTED_AUTH_CHALLENGE"),
            ("WEB_AUTH:broken", .invalidRequest, "INVALID_AUTH_REQUEST")
        ]
        for app in [false, true] {
            for (text, error, event) in cases {
                for phase in [SessionMachine.Phase.connecting(.handshake), .connecting(.authPending), .connected] {
                    var run = MachineRun()
                    if phase == .connected { run.connect() } else { run.start() }
                    if phase == .connecting(.authPending) { run.auth() }
                    let generation = run.machine.signInGeneration
                    run.tunnel(information(text, app: app))
                    #expect(run.machine.stop?.failure == error.message && run.machine.stop?.origin == .failure(event: event))
                    #expect(run.machine.signInGeneration == generation)
                    #expect(!run.output.contains { if case .ui(.authenticate) = $0 { return true }; return false })
                    run.retireWorker()
                    if phase == .connected {
                        #expect(run.output.contains(.finishInterface(Alert(style: .critical, message: error.message))))
                    } else { #expect(run.output.contains(.launch(.outcome(.failed(error.message))))) }
                }
            }
            var run = MachineRun()
            run.start()
            run.auth()
            let timers = run.machine.timers
            for text in ["hello", " OPEN_URL:x"] { #expect(run.tunnel(information(text, app: app)).isEmpty) }
            #expect(run.tunnel(.appControl("OPEN_URL:x")).isEmpty)
            #expect(run.machine.timers == timers)
            run.send(.timer(.signIn, token: timers[.signIn]!))
            #expect(run.machine.stop?.failure == "The sign-in request expired before the VPN connection completed. Reconnect to start a new request.")
        }
    }

    @Test func signInDuringTeardown() {
        for restart in [false, true] {
            var run = MachineRun()
            run.start()
            run.auth()
            run.tunnel(.info("WEB_AUTH::" + url))
            if restart { run.send(.interface(.retrySignIn)) }
            else { run.tunnel(.info("OPEN_URL:x")) }
            let first = run.machine.stop?.failure
            let generation = run.machine.signInGeneration
            for event in [SessionEvent.dnsWithdrawn(nil), .tunnel(instance: 1, .stopped), .restored(nil), .retired(nil)] {
                for text in ["OPEN_URL:x", "CR_TEXT:x", "WEB_AUTH::" + url] {
                    for app in [false, true] { #expect(run.tunnel(information(text, app: app)).isEmpty) }
                }
                #expect(run.machine.stop?.failure == first && run.machine.signInGeneration == generation)
                run.send(event)
            }
        }
    }

    @Test func signInURLBound() throws {
        for app in [false, true] {
            for n in [8192, 8193] {
                let text = url + String(repeating: "a", count: n - url.utf8.count)
                var run = MachineRun()
                run.start()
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
        run.start()
        run.tunnel(.appControl("p:WEB_AUTH::https://evil.example/?secret=private"))
        #expect(run.machine.stop?.failure == SignInURLError.invalidRequest.message)
    }

    @Test func authDeadlinesAndRetry() throws {
        for (info, seconds) in [("", 300), ("timeout 0", 300), ("timeout -1", 300), ("timeout 99999999999", 900),
                                ("timeout 12,timeout 14", 300), ("other,timeout 42", 42)] {
            var run = MachineRun()
            run.start()
            run.auth(info)
            let token = try #require(run.machine.timers[.signIn])
            #expect(run.output.contains(.arm(.signIn, token: token, run.now + .seconds(seconds))))
            #expect(run.output.contains(.launch(.authenticationPending)) && run.machine.timers[.connecting] == nil)
            run.auth("timeout 1")
            #expect(run.machine.timers[.signIn] == token && !run.output.contains(.launch(.authenticationPending)))
        }

        var run = MachineRun()
        run.start()
        run.auth()
        run.tunnel(.info("WEB_AUTH::" + url))
        let old = run.machine.signInGeneration
        run.tunnel(.info("WEB_AUTH::" + url))
        #expect(run.send(.interface(.signInCancelled(generation: old))).isEmpty)
        #expect(run.send(.interface(.signInFailed(generation: old))).isEmpty)
        run.send(.power(.willSleep))
        #expect(run.send(.interface(.retrySignIn)).isEmpty)
        run.send(.power(.didWake))
        #expect(run.machine.canRetrySignIn)
        run.send(.interface(.retrySignIn))
        run.retireWorker()
        #expect(run.machine.instance == 2 && run.machine.retryUsed)
        for stale in [TunnelEvent.connected(Fixtures.tunnel), .endpoint(request: 7, address: "192.0.2.9"), .stopped] {
            let commands = run.send(.tunnel(instance: 1, stale))
            #expect(commands.count == 1 && commands.contains { if case .log = $0 { return true }; return false })
            #expect(run.machine.phase == .connecting(.handshake) && run.machine.workerLive)
        }
        let staleFatal = TunnelEvent.state(.other, name: "OLD_FATAL", info: "private", isError: true, isFatal: true)
        #expect(run.send(.tunnel(instance: 1, staleFatal)) == [.log(.event(name: "OLD_FATAL", isError: true, isFatal: true, phase: .connecting))])
        run.auth()
        run.tunnel(.info("WEB_AUTH::" + url))
        #expect(run.send(.interface(.retrySignIn)).isEmpty)
        for cancel in [true, false] {
            var branch = run
            let g = branch.machine.signInGeneration
            branch.send(.interface(cancel ? .signInCancelled(generation: g) : .signInFailed(generation: g)))
            #expect(branch.machine.stop?.failure == (cancel ? "Sign-in was cancelled." : "The sign-in session failed."))
        }
    }

    @Test func bootstrapDecisions() throws {
        let config = try AppConfig(data: Data(#"{"dnsBootstrapServers":["1.1.1.1"],"webAuthSession":"system"}"#.utf8))
        for host in ["192.0.2.9", "2001:db8::1"] {
            var literal = MachineRun(config: config, host: host)
            literal.start()
            #expect(literal.output.contains(.startTunnel(instance: 1, serverOverride: nil)))
            #expect(try literal.fire(.bootstrapRetry).isEmpty)
        }
        var run = MachineRun(config: config)
        run.start()
        #expect(run.output.contains(.resolveGateway(attempt: 1, host: "vpn.case.edu", checkSinkhole: true)))
        #expect(run.send(.gatewayResolved(attempt: 8, sinkholed: true, address: "192.0.2.7")).isEmpty)
        run.send(.gatewayResolved(attempt: 1, sinkholed: true, address: "192.0.2.7"))
        #expect(run.output.contains(.startTunnel(instance: 1, serverOverride: "192.0.2.7")))
        var retry = run
        #expect(try retry.fire(.bootstrapRetry) == [.resolveGateway(attempt: 1, host: "vpn.case.edu", checkSinkhole: false)])
        var unresolved = retry
        unresolved.send(.gatewayResolved(attempt: 1, sinkholed: false, address: nil))
        #expect(unresolved.machine.phase == .connecting(.handshake))
        retry.send(.gatewayResolved(attempt: 1, sinkholed: false, address: "192.0.2.8"))
        #expect(retry.output.contains(.withdrawDNS))
        retry.retireWorker()
        #expect(retry.output.contains(.startTunnel(instance: 2, serverOverride: "192.0.2.8")))
        run.tunnel(.state(.getConfig, name: "GET_CONFIG", info: "", isError: false, isFatal: false))
        #expect(try run.fire(.bootstrapRetry).isEmpty)
        run.auth()
        run.tunnel(.info("WEB_AUTH::" + url))
        let g = run.machine.signInGeneration
        #expect(run.output.contains(.checkSignInDNS(generation: g, host: "cwru.openvpn.com")))
        #expect(run.send(.signInDNSChecked(generation: g - 1, sinkholed: true)).isEmpty)
        var clear = run
        clear.send(.signInDNSChecked(generation: g, sinkholed: false))
        #expect(clear.machine.presenting)
        #expect(run.send(.signInDNSChecked(generation: g, sinkholed: true)) == [.installBootstrap(generation: g)])
        #expect(run.send(.bootstrapInstalled(generation: g - 1, error: nil)).isEmpty)
        for error in [nil, Message("bootstrap failed")] {
            var branch = run
            branch.send(.bootstrapInstalled(generation: g, error: error))
            let expected = try #require(URL(string: url + "?embedded=true"))
            #expect(branch.output.contains(.ui(.authenticate(url: expected, ephemeral: true, generation: g))))
            branch.send(.interface(.retrySignIn))
            branch.retireWorker()
            #expect(branch.output.contains(.startTunnel(instance: 2, serverOverride: "192.0.2.7")))
            #expect(branch.machine.timers[.bootstrapRetry] != nil && !branch.machine.handshakeObserved)
        }
        var replaced = run
        replaced.tunnel(.info("WEB_AUTH::" + url))
        replaced.send(.signInDNSChecked(generation: g + 1, sinkholed: true))
        #expect(replaced.machine.presenting)
        replaced.send(.bootstrapInstalled(generation: g, error: nil))
        #expect(!replaced.output.contains(.emit(.info, "Opening sign-in window.")))
        replaced.tunnel(.state(.assignIP, name: "ASSIGN_IP", info: "", isError: false, isFatal: false))
        #expect(replaced.output.contains(.ui(.closeAuthentication)) && !replaced.machine.presenting)
    }

    @Test func requestDispositions() {
        var run = MachineRun()
        let id = ClientID(raw: 1), other = ClientID(raw: 2)
        #expect(run.request(.split, 1) == [.control(id, .alreadyConnecting(.split), close: true)])
        #expect(run.send(.control(id, .connect(mode: .full, configPath: "/cafe\u{301}"))) == [.control(id, .configMismatch, close: true)])
        run.send(.control(id, .connect(mode: .full, configPath: "/café")))
        #expect(run.output.contains(.control(id, .queuedUntilConnected(.full), close: true)))
        #expect(run.request(.full, 2).contains(.control(other, .queuedUntilConnected(.full), close: true)))
        #expect(run.request(.split, 1).contains(.control(id, .pendingCancelled(current: .split, connected: false), close: true)))
        run.connect()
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

    @Test func rollbackAndDeferral() {
        let id = ClientID(raw: 1)
        for mode in AppTunnelMode.allCases {
            var run = MachineRun(mode: mode)
            run.connect()
            run.request(mode.opposite, 1)
            #expect(run.machine.lastProjection?.pendingMode == mode.opposite)
            var deferred = run
            for result in [EnforceResult.settling("unavailable"), .tunnelMissing] {
                var branch = deferred
                branch.enforce(result)
                #expect(branch.machine.lastProjection?.pendingMode == mode.opposite && branch.machine.lastView?.pendingMode == mode.opposite)
                #expect(branch.machine.pending?.deferral != nil && branch.machine.pending?.waiters == [])
                #expect(branch.output.contains { if case .control(id, .deferred, close: true) = $0 { return true }; return false })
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
            #expect(rolledBack.machine.mode == mode && rolledBack.machine.detail == "switch failure")
            for failure in [EnforceResult.failed("rollback failure"), .tunnelMissing, .settling("settling"), .cancelled] {
                var branch = run
                branch.enforce(failure)
                #expect(branch.machine.stop?.failure != nil && branch.output.contains(.withdrawDNS))
                #expect(branch.output.contains { if case .control(id, .failed, close: true) = $0 { return true }; return false })
            }
        }
    }

    @Test func endpointOrdering() throws {
        var run = MachineRun()
        run.connect()
        run.send(.networkChanged(.configuration))
        let address = "192.0.2.9"
        #expect(run.tunnel(.endpoint(request: 41, address: address)).isEmpty)
        run.request(.full, 1)
        run.send(.networkChanged(.configuration))
        run.enforce(.ok(MachineRun.health))
        #expect(run.output.last == .protectTransport(request: 41, address: address))
        #expect(run.send(.transportProtected(request: 40, ready)).isEmpty)
        run.send(.transportProtected(request: 41, ready))
        let bind = try #require(run.output.firstIndex(of: .setTransportInterface(4)))
        let allow = try #require(run.output.firstIndex(of: .resolveEndpoint(instance: 1, request: 41, allowed: true)))
        let change = try #require(run.output.firstIndex(of: .enforce(transaction: 3, .full, Fixtures.tunnel, signInPending: false)))
        #expect(bind < allow && allow < change && run.machine.health?.transportAddresses == [address])
        #expect(run.enforce(.ok(MachineRun.health)).contains(.enforce(transaction: 4, .full, Fixtures.tunnel, signInPending: false)))
        for result in [TransportProtection.refused("protected by another route"), .ready(MachineRun.physical, transportAddresses: [], migrated: true)] {
            var idle = MachineRun()
            idle.connect()
            idle.tunnel(.endpoint(request: 4, address: address))
            idle.send(.transportProtected(request: 4, result))
            #expect(idle.output.last == .enforce(transaction: 2, .split, Fixtures.tunnel, signInPending: false))
            #expect(idle.output.contains(.resolveEndpoint(instance: 1, request: 4, allowed: result != .refused("protected by another route"))))
        }
        for restart in [false, true] {
            var branch = MachineRun()
            branch.start()
            branch.auth()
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
            run.connect()
            run.tunnel(.localTransportFailure)
            run.elapse(2)
            #expect(!run.tunnel(.localTransportFailure).contains(.reconnectTunnel(instance: 1)))
            run.elapse(1)
            run.tunnel(.localTransportFailure)
            #expect(run.output.contains(.reconnectTunnel(instance: 1)))
            let outage = try #require(run.machine.timers[.outage])
            #expect(run.output.contains(.arm(.outage, token: outage, run.now + .seconds(600))))
            run.elapse(9)
            #expect(!run.tunnel(.localTransportFailure).contains(.reconnectTunnel(instance: 1)))
            run.elapse(1)
            #expect(run.tunnel(.localTransportFailure).contains(.reconnectTunnel(instance: 1)))
            run.elapse(7)
            run.tunnel(.localTransportFailure)
            #expect(run.machine.restart == .managed)
            run.retireWorker()
            run.tunnel(.connected(Fixtures.tunnel))
            run.enforce(.ok(MachineRun.health))
            #expect(run.machine.transportHealth == .stabilizing)
            #expect(!run.output.contains(.launch(.outcome(.connected))))
            var stable = run
            try stable.fire(.stable)
            #expect(stable.machine.budget == nil && stable.machine.transportHealth == nil && stable.machine.timers[.outage] == nil)
            for attempt in 2...3 {
                for n in 0..<5 {
                    if n > 0 { run.elapse(5) }
                    run.tunnel(.localTransportFailure)
                }
                if attempt == 2 {
                    #expect(run.machine.restart == .managed)
                    run.retireWorker()
                    run.tunnel(.connected(Fixtures.tunnel))
                    run.enforce(.ok(MachineRun.health))
                } else {
                    #expect(run.machine.stop?.failure == "VPN recovery failed repeatedly. Automatic reconnect stopped to restore normal network settings. Reconnect when the network is stable.")
                }
            }
        }
        var run = MachineRun()
        run.connect()
        run.send(.power(.willSleep))
        for n in 0..<5 {
            if n > 0 { run.elapse(5) }
            run.tunnel(.localTransportFailure)
        }
        #expect(run.machine.phase == .connected && run.machine.budget == nil)
        run.elapse(61)
        #expect(run.tunnel(.localTransportFailure).isEmpty)
        #expect(run.machine.localFailures?.count == 1)
        #expect(try run.fire(.outage).contains(.withdrawDNS))
        #expect(run.machine.stop?.failure == "VPN recovery did not complete within 10 minutes. Disconnecting to restore normal network settings. Reconnect when the network is stable.")
    }

    @Test func budgetWindowExpires() {
        var run = MachineRun()
        run.connect()
        for i in 1...3 {
            for j in 0..<5 {
                if j > 0 { run.elapse(5) }
                run.tunnel(.localTransportFailure)
            }
            #expect(run.machine.restart == .managed)
            #expect(run.machine.budget?.count == (i == 2 ? 2 : 1))
            run.retireWorker()
            run.tunnel(.connected(Fixtures.tunnel))
            run.enforce(.ok(MachineRun.health))
            if i == 2 { run.elapse(860) }
        }
    }

    @Test func probeConfirmationAndThrottling() throws {
        var run = MachineRun()
        run.connect()
        #expect(run.output.contains(.probe(generation: 1, Fixtures.tunnel)))
        #expect(run.send(.probed(generation: 0, reachableHost: nil)).isEmpty)
        let alert: SessionCommand = .emit(.error, "CWRU data-path check failed for both fixed CWRU DNS endpoints. Reconnect after the network stabilizes.")
        for elapsed in [0, 30, 270] {
            run.elapse(elapsed)
            if elapsed > 0 { try run.fire(.probeRetry) }
            #expect(run.send(.probed(generation: run.machine.probeGeneration, reachableHost: nil)).contains(.probe(generation: run.machine.probeGeneration, Fixtures.tunnel)))
            run.send(.probed(generation: run.machine.probeGeneration, reachableHost: nil))
            #expect(run.output.contains(alert) == (elapsed != 30))
            #expect(run.machine.transportHealth == .hostPathDegraded)
            let token = try #require(run.machine.timers[.probeRetry])
            #expect(run.output.contains(.arm(.probeRetry, token: token, run.now + .seconds(30))))
        }
        run.request(.full, 9)
        #expect(run.machine.pending?.waiters == [] && run.machine.pending?.deferral != nil)
        try run.fire(.probeRetry)
        run.send(.probed(generation: run.machine.probeGeneration, reachableHost: "192.0.2.8"))
        #expect(run.machine.transportHealth == .stabilizing)
        #expect(run.output.contains(.enforce(transaction: 2, .full, Fixtures.tunnel, signInPending: false)))
        run.enforce(.ok(MachineRun.health))
        #expect(!run.machine.probeOutstanding && run.machine.mode == .full)
    }

    @Test func auditDeadlinesAndResults() throws {
        var run = MachineRun()
        run.connect()
        run.send(.networkChanged(.routes))
        let token = try #require(run.machine.timers[.audit])
        #expect(run.output == [.arm(.audit, token: token, run.now + .seconds(1))])
        #expect(run.send(.networkChanged(.routes)).isEmpty)
        run.send(.networkChanged(.configuration))
        #expect(run.send(.timer(.audit, token: token)).isEmpty)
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
        #expect(run.machine.transportHealth == .stabilizing && run.output.contains(.setTransportInterface(8)))
        #expect(run.output.contains(.reconnectTunnel(instance: 1)))
        run.send(.networkChanged(.configuration))
        run.enforce(.migrated(MachineRun.health, physicalIndex: 9, transportAffecting: true))
        #expect(run.output.contains(.setTransportInterface(9)) && !run.output.contains(.reconnectTunnel(instance: 1)))
        let stable = try #require(run.machine.timers[.stable])
        run.auth()
        #expect(run.machine.transportHealth == .reconnecting)
        #expect(run.send(.timer(.stable, token: stable)).isEmpty)
    }

    @Test func endpointAcrossModeSlots() {
        let protect = SessionCommand.protectTransport(request: 3, address: "192.0.2.9")
        for duringRollback in [false, true] {
            var run = MachineRun()
            run.connect()
            run.request(.full, 1)
            if duringRollback { run.enforce(.failed("switch error")) }
            #expect(run.tunnel(.endpoint(request: 3, address: "192.0.2.9")).isEmpty)
            #expect(run.enforce(.ok(MachineRun.health)).contains(protect))
            #expect(run.send(.transportProtected(request: 3, ready)).contains(.resolveEndpoint(instance: 1, request: 3, allowed: true)))
        }
        for fails in [false, true] {
            var run = MachineRun()
            run.connect()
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
                #expect(run.output.last == protect)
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
        run.start()
        run.tunnel(.endpoint(request: 7, address: "192.0.2.9"))
        run.tunnel(.connected(Fixtures.tunnel))
        #expect(!run.output.contains(.enforce(transaction: 1, .split, Fixtures.tunnel, signInPending: false)))
        run.send(.transportProtected(request: 7, ready))
        #expect(run.output.last == .enforce(transaction: 1, .split, Fixtures.tunnel, signInPending: false))
    }
}


extension TransportAndSignInTests {
    @Test func endpointInPreparationAndTeardown() {
        let endpoint = TunnelEvent.endpoint(request: 5, address: "192.0.2.9")
        var run = MachineRun()
        #expect(run.tunnel(endpoint) == [.resolveEndpoint(instance: 0, request: 5, allowed: false)])
        run.start()
        #expect(run.tunnel(endpoint) == [.protectTransport(request: 5, address: "192.0.2.9")])
        run.send(.transportProtected(request: 5, .cancelled))
        run.auth()
        run.tunnel(.info("WEB_AUTH::" + url))
        for restart in [false, true] {
            var branch = run
            branch.send(restart ? .interface(.retrySignIn) : .signal(2))
            for event in [SessionEvent.dnsWithdrawn(nil), .tunnel(instance: 1, .stopped), .restored(nil), .retired(nil)] {
                #expect(branch.tunnel(endpoint) == [.resolveEndpoint(instance: 1, request: 5, allowed: false)])
                branch.send(event)
            }
        }
    }

    @Test func lateProbeForPreviousSnapshot() {
        var run = MachineRun()
        run.connect()
        let generation = run.machine.probeGeneration
        run.tunnel(.connected(Fixtures.tunnel))
        #expect(run.send(.probed(generation: generation, reachableHost: nil)).isEmpty)
        run.enforce(.ok(MachineRun.health))
        #expect(run.output.contains(.probe(generation: generation + 1, Fixtures.tunnel)))
    }

    @Test func currentRequestWhileCheckingDNS() throws {
        let config = try AppConfig(data: Data(#"{"dnsBootstrapServers":["1.1.1.1"]}"#.utf8))
        var run = MachineRun(config: config, host: "192.0.2.12")
        run.start()
        run.auth()
        run.tunnel(.info("WEB_AUTH::" + url))
        let generation = run.machine.signInGeneration
        run.send(.interface(.signInFailed(generation: generation)))
        #expect(run.machine.stop?.failure == "The sign-in session failed.")
        #expect(run.send(.signInDNSChecked(generation: generation, sinkholed: true)).isEmpty)
    }
}

extension TransportAndSignInTests {
    @Test func gatewayRetryAndAuthenticationAttempt() throws {
        let config = try AppConfig(data: Data(#"{"dnsBootstrapServers":["1.1.1.1"]}"#.utf8))
        var base = MachineRun(config: config)
        base.start()
        base.send(.gatewayResolved(attempt: 1, sinkholed: false, address: nil))
        var early = base
        let connectToken = try #require(early.machine.timers[.connecting])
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
        early.auth("timeout 60")
        let deadline = try #require(early.machine.timers[.signIn])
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
        run.start()
        run.send(.gatewayResolved(attempt: 1, sinkholed: false, address: nil))
        run.tunnel(.connected(Fixtures.tunnel))
        run.enforce(.ok(MachineRun.health))
        run.tunnel(MachineRun.reconnecting)
        run.enforce(.ok(MachineRun.health))
        run.auth("timeout 60")
        let token = try #require(run.machine.timers[.signIn])
        #expect(run.machine.phase == .connected && run.output.contains(.arm(.signIn, token: token, run.now + .seconds(60))))
        run.tunnel(.info("WEB_AUTH::" + url))
        run.send(.signInDNSChecked(generation: 1, sinkholed: false))
        var expired = run
        expired.elapse(60)
        expired.send(.timer(.signIn, token: token))
        let expiry: Message = "The sign-in request expired before the VPN connection completed. Reconnect to start a new request."
        #expect(expired.machine.stop?.failure == expiry)
        expired.retireWorker()
        #expect(expired.output.contains(.finishInterface(Alert(style: .critical, message: expiry))))
        run.tunnel(.connected(Fixtures.tunnel))
        #expect(run.output.contains(.ui(.closeAuthentication)) && run.output.contains(.cancel(.signIn)))
        #expect(run.send(.timer(.signIn, token: token)).isEmpty && run.machine.stop == nil)
        run.auth()
        let newToken = try #require(run.machine.timers[.signIn])
        #expect(newToken != token && run.output.contains(.arm(.signIn, token: newToken, run.now + .seconds(300))))
    }

    @Test func phaseSpecificTransportEvents() throws {
        for auth in [false, true] {
            var run = MachineRun()
            run.start()
            if auth {
                run.auth("timeout 900")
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
        run.connect()
        run.auth()
        run.tunnel(.info("WEB_AUTH::" + url))
        #expect(run.tunnel(.state(.assignIP, name: "ASSIGN_IP", info: "", isError: false, isFatal: false))
                == [.log(.event(name: "ASSIGN_IP", isError: false, isFatal: false, phase: .connected))])
        #expect(run.machine.presenting)
    }

    private func replies(_ commands: [SessionCommand]) -> [SessionCommand] {
        commands.filter { if case .control = $0 { return true }; return false }
    }

    @Test func retainedReverseRequest() {
        let first = ClientID(raw: 1), second = ClientID(raw: 2)
        for degraded in [false, true] {
            for result in [EnforceResult.failed("switch error"), .settling("settling"), .tunnelMissing] {
                var run = MachineRun()
                run.connect()
                run.request(.full, 1)
                run.request(.split, 2)
                if degraded {
                    run.tunnel(.localTransportFailure)
                    run.elapse(3)
                    run.tunnel(.localTransportFailure)
                }
                run.enforce(result)
                if result == .failed("switch error") {
                    run.enforce(.ok(MachineRun.health))
                    #expect(replies(run.output) == [.control(first, .rolledBack("switch error"), close: true),
                                                    .control(second, .applied(.split), close: true)])
                    #expect(!run.output.contains { if case .enforce = $0 { return true }; return false })
                    #expect(run.machine.applying == nil && run.machine.pending == nil)
                    #expect(run.machine.lastProjection?.pendingDetail == nil && run.machine.lastView?.detail == "switch error")
                } else {
                    let deferred: Message = "The switch to split-tunnel mode is queued because the VPN connection is recovering. It will apply automatically."
                    var expected: [SessionCommand] = [.control(first, .superseded, close: true)]
                    if degraded { expected.append(.control(second, .deferred(deferred), close: true)) }
                    #expect(replies(run.output) == expected)
                    if degraded {
                        #expect(run.machine.pending?.deferral == deferred && run.machine.pending?.waiters == [])
                        #expect(run.machine.lastProjection?.pendingDetail == nil && run.machine.lastView?.detail == nil)
                        run.tunnel(.connected(Fixtures.tunnel))
                    }
                    #expect(run.machine.applying?.target == .split)
                    #expect(run.output.contains(.enforce(transaction: run.machine.transaction, .split, Fixtures.tunnel, signInPending: false)))
                    run.enforce(.ok(MachineRun.health))
                    #expect(replies(run.output) == (degraded ? [] : [.control(second, .applied(.split), close: true)]))
                }
                #expect(run.machine.lastProjection?.pendingMode == nil && run.machine.lastView?.pendingMode == nil)
            }
        }
    }

    @Test func restartAnswersModeWaiters() {
        let first = ClientID(raw: 1), second = ClientID(raw: 2)
        enum Slots: CaseIterable { case applying, reverse, deferredFull, deferredSplit }
        for slots in Slots.allCases {
            var run = MachineRun()
            run.connect()
            if slots == .deferredFull {
                run.tunnel(MachineRun.reconnecting)
                run.request(.full, 1)
                run.enforce(.ok(MachineRun.health))
            } else {
                run.request(.full, 1)
                if slots != .applying { run.request(.split, 2) }
                if slots == .deferredSplit {
                    run.tunnel(MachineRun.reconnecting)
                    run.enforce(.settling("settling"))
                }
            }
            run.managedRestart()
            let retained = slots == .applying || slots == .deferredFull
            let expected: [SessionCommand] = switch slots {
            case .applying: [.control(first, .queuedUntilConnected(.full), close: true)]
            case .reverse: [.control(first, .superseded, close: true), .control(second, .alreadyConnecting(.split), close: true)]
            case .deferredFull, .deferredSplit: []
            }
            #expect(replies(run.output) == expected)
            #expect(run.machine.applying == nil && run.machine.pending?.target == (retained ? .full : nil))
            #expect(run.machine.pending?.waiters.isEmpty != false && run.machine.pending?.deferral == nil)
            let detail: Message? = retained ? SessionPresentation.queuedUntilConnectedDetail(for: .full) : nil
            #expect(run.machine.lastProjection?.pendingDetail == detail && run.machine.lastView?.detail == detail)
            if case .enforce = run.machine.work { #expect(replies(run.enforce(.cancelled)).isEmpty) }
            run.send(.dnsWithdrawn(nil))
            run.tunnel(.stopped)
            for restore in [true, false] {
                var failed = run
                failed.send(.restored(restore ? "restore failed" : nil))
                if !restore { failed.send(.retired("retire failed")) }
                #expect(replies(failed.output).isEmpty && failed.output.last == .exit(1))
            }
            run.send(.restored(nil))
            run.send(.retired(nil))
            run.tunnel(.connected(Fixtures.tunnel))
            run.enforce(.ok(MachineRun.health))
            #expect(run.machine.applying?.target == (retained ? .full : nil))
        }
    }

    @Test func restartDuringRollback() {
        let first = ClientID(raw: 1)
        for result in [EnforceResult.ok(MachineRun.health), .migrated(MachineRun.health, physicalIndex: 6, transportAffecting: true),
                       .failed("rollback failure"), .tunnelMissing, .settling("settling"), .cancelled] {
            var run = MachineRun()
            run.connect()
            run.request(.full, 1)
            run.enforce(.failed("original"))
            run.managedRestart()
            #expect(replies(run.output).isEmpty && run.machine.applying?.waiters == [first])
            run.enforce(result)
            let success: Bool
            switch result {
            case .ok, .migrated:
                success = true
                #expect(replies(run.output) == [.control(first, .rolledBack("original"), close: true)])
            default:
                success = false
                let text = run.machine.stop?.failure
                #expect(text != nil && replies(run.output) == text.map { [.control(first, .failed($0), close: true)] })
                if result == .cancelled {
                    #expect(text == "Mode switch failed, and restoring split-tunnel mode also failed. Disconnecting to avoid inconsistent routing or DNS. Switch error: original. Restore error: The network transaction was cancelled.")
                }
            }
            #expect(run.output.last == .withdrawDNS && run.machine.pending == nil && run.machine.applying == nil)
            run.retireWorker()
            #expect(replies(run.output).isEmpty)
            #expect(run.output.contains(.startTunnel(instance: 2, serverOverride: nil)) == success)
            if !success { #expect(run.output.last == .exit(1)) }
        }
    }
}

extension TransportAndSignInTests {
    @Test func fullSwitchRetiresSplitProbes() throws {
        for confirming in [false, true] {
            var run = MachineRun()
            run.connect()
            if confirming { run.send(.probed(generation: 1, reachableHost: nil)) }
            let stale = run.machine.probeGeneration
            run.request(.full, 1)
            #expect(run.send(.probed(generation: stale, reachableHost: nil)).isEmpty)
            run.enforce(.ok(MachineRun.health))
            run.send(.networkChanged(.configuration))
            run.enforce(.ok(MachineRun.health))
            #expect(run.send(.probed(generation: stale, reachableHost: nil)).isEmpty)
            #expect(run.machine.transportHealth == nil && run.machine.timers[.outage] == nil && run.machine.timers[.probeRetry] == nil)
            run.elapse(600)
            run.request(.split, 2)
            #expect(run.output.contains(.enforce(transaction: 4, .split, Fixtures.tunnel, signInPending: false)))
        }
        var independent = MachineRun()
        independent.connect()
        independent.request(.full, 1)
        independent.tunnel(MachineRun.reconnecting)
        let outage = try #require(independent.machine.timers[.outage])
        independent.enforce(.ok(MachineRun.health))
        independent.enforce(.ok(MachineRun.health))
        #expect(independent.machine.transportHealth == .reconnecting && independent.machine.timers[.outage] == outage)
        independent.elapse(600)
        #expect(try independent.fire(.outage).contains(.withdrawDNS))
    }

    @Test func probeThrottleAcrossRestart() throws {
        let alert = SessionCommand.emit(.error, "CWRU data-path check failed for both fixed CWRU DNS endpoints. Reconnect after the network stabilizes.")
        var run = MachineRun()
        func confirm(_ run: inout MachineRun) -> [SessionCommand] {
            run.send(.probed(generation: run.machine.probeGeneration, reachableHost: nil))
            return run.send(.probed(generation: run.machine.probeGeneration, reachableHost: nil))
        }
        run.connect()
        #expect(confirm(&run).contains(alert))
        let old = run.machine.probeGeneration
        run.managedRestart()
        run.retireWorker()
        run.tunnel(.connected(Fixtures.tunnel))
        run.enforce(.ok(MachineRun.health))
        #expect(run.send(.probed(generation: old, reachableHost: nil)).isEmpty)
        #expect(!confirm(&run).contains(alert))
        run.elapse(280)
        try run.fire(.probeRetry)
        #expect(confirm(&run).contains(alert))
    }

    @Test func diagnosticOwnership() throws {
        var run = MachineRun()
        run.connect()
        run.tunnel(MachineRun.reconnecting)
        run.enforce(.ok(MachineRun.health))
        run.tunnel(.connected(Fixtures.tunnel))
        let stable = try #require(run.machine.timers[.stable])
        let verified: Message = "The VPN path was verified again. Checking that it remains stable."
        #expect(run.machine.lastProjection?.detail == verified && run.machine.lastView?.detail == verified)
        var degraded = run
        degraded.tunnel(MachineRun.reconnecting)
        #expect(degraded.machine.lastProjection?.detail == nil && degraded.machine.lastView?.detail == nil)
        run.enforce(.ok(MachineRun.health))
        run.request(.full, 1)
        run.enforce(.failed("policy failure"))
        run.enforce(.ok(MachineRun.health))
        run.send(.timer(.stable, token: stable))
        #expect(run.machine.transportHealth == nil && run.machine.timers[.outage] == nil)
        #expect(run.machine.lastProjection?.detail == "policy failure" && run.machine.lastView?.detail == "policy failure")
        run.managedRestart()
        #expect(run.machine.lastProjection?.phase == .disconnecting && run.machine.lastProjection?.detail == nil && run.machine.lastView?.detail == nil)
        run.retireWorker()
        #expect(run.machine.lastProjection?.phase == .connecting && run.machine.lastProjection?.detail == nil && run.machine.lastView?.detail == nil)
    }

    @Test func deferralSurvivesAuditAndProbe() throws {
        var run = MachineRun()
        run.connect()
        run.tunnel(MachineRun.reconnecting)
        run.request(.full, 1)
        run.enforce(.ok(MachineRun.health))
        let reason = try #require(run.machine.pending?.deferral)
        #expect(run.machine.lastProjection?.pendingDetail == reason && run.machine.lastView?.detail == reason)
        run.send(.networkChanged(.configuration))
        run.tunnel(.endpoint(request: 3, address: "192.0.2.9"))
        run.enforce(.migrated(MachineRun.health, physicalIndex: 8, transportAffecting: false))
        #expect(run.output.contains(.protectTransport(request: 3, address: "192.0.2.9")))
        var emitted = run.output
        emitted += run.send(.probed(generation: run.machine.probeGeneration, reachableHost: "192.0.2.8"))
        emitted += run.send(.transportProtected(request: 3, ready))
        for command in emitted {
            switch command {
            case .publish(let projection?): #expect(projection.pendingMode == .full && projection.pendingDetail == reason)
            case .ui(.status(let view)): #expect(view.pendingMode == .full && view.detail == reason)
            case .enforce: Issue.record("Dispatched a deferred request during reconnect")
            default: break
            }
        }
        #expect(run.machine.pending?.deferral == reason && run.machine.lastProjection?.pendingDetail == reason && run.machine.lastView?.detail == reason)
        run.tunnel(.connected(Fixtures.tunnel))
        #expect(run.output.filter { if case .enforce(_, .full, _, _) = $0 { return true }; return false }.count == 1)
        #expect(run.machine.pending == nil && run.machine.applying?.target == .full)
    }
}
