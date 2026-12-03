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

    @Test func signInURLBound() {
        for n in [8192, 8193] {
            let text = url + String(repeating: "a", count: n - url.utf8.count)
            var run = MachineRun()
            run.start()
            run.tunnel(.info("WEB_AUTH::" + text))
            if n == 8192 { #expect(run.machine.presenting) }
            else { #expect(run.machine.stop?.failure == SignInURLError.invalidRequest.message) }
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
        for rollback in [false, true] {
            for result in [EnforceResult.ok(MachineRun.health), .failed("apply failed")] {
                var run = MachineRun()
                run.connect()
                run.request(.full, 1)
                if rollback { run.enforce(.failed("initial failure")) }
                run.tunnel(.endpoint(request: 3, address: "192.0.2.9"))
                run.enforce(result)
                if rollback && result == .failed("apply failed") {
                    #expect(run.output.contains(.resolveEndpoint(instance: 1, request: 3, allowed: false)) && run.output.contains(.withdrawDNS))
                } else {
                    #expect(run.output.contains(.protectTransport(request: 3, address: "192.0.2.9")))
                    run.send(.transportProtected(request: 3, ready))
                    #expect(run.output.contains(.resolveEndpoint(instance: 1, request: 3, allowed: true)))
                }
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
