import Foundation
import Model
import Networking
import SystemAccess
import Tunnel

package struct SessionMachine: Sendable {
    typealias Instant = ContinuousClock.Instant
    enum Substate { case handshake, authPending, configuring }
    enum Step { case withdrawingDNS, stoppingWorker, restoring, retiring }
    enum Phase: Equatable { case preparing, connecting(Substate), connected, tearingDown(Step), finished }
    enum Enforcement { case configuration, audit, applying, rollback }
    enum Work: Equatable {
        case enforce(Enforcement), bootstrap(UInt64), endpoint(UInt64), withdraw, restore, retire(keepEmpty: Bool)
    }

    let session: UUID, intent: ConnectIntent, foreground: Bool, stamp: ProcessStamp, startedAt: Date
    var phase = Phase.preparing
    var preparingProfile = true, armed = false, interfaceReady = false
    var preparation: Preparation?
    var mode: AppTunnelMode
    var stop: (origin: StopOrigin, failure: Message?)?
    var restart: RestartKind?
    var workerOverrun = false, workerLive = false
    var startupOutcome: StartupOutcome?, pendingAlert: Alert?
    var instance: UInt64 = 0, transaction: UInt64 = 0
    var work: Work?, cancelling = false
    var tunnel: TunnelSnapshot?, health: HealthInputs?, detail: Message?
    var pending: Request?, applying: Request?, rollback: Message?
    var stopWaiters: [ClientID] = []
    var pendingEndpoint: (request: UInt64, address: String)?
    var timers: [TimerID: UInt64] = [:], nextToken: UInt64 = 0
    var connectedAt: Date?, countdownDeadline: Instant?, countdownShown = false
    var transportHealth: TransportHealth?, degradedSince: Instant?, auditDeadline: Instant?, auditDue = false
    var localFailures: (start: Instant, count: Int)?, lastCoreReconnect: Instant?, budget: (start: Instant, count: Int)?
    var lastProbeHealthy = true
    var probeGeneration: UInt64 = 0, probeOutstanding = false, probeConfirming = false, lastProbeAlert: Instant?
    var asleep = false
    var signInGeneration: UInt64 = 0, signInURL: URL?, presenting = false, retryUsed = false, authReported = false
    var handshakeObserved = false, bootstrapRetryUsed = false, serverOverride: String?
    var gatewayLookup: Bool?
    var commands: [SessionCommand] = []
    var lastProjection: StatusProjection?, lastView: StatusView?

    package init(session: UUID, intent: ConnectIntent, foreground: Bool, stamp: ProcessStamp, startedAt: Date) {
        self.session = session
        self.intent = intent
        self.foreground = foreground
        self.stamp = stamp
        self.startedAt = startedAt
        mode = intent.tunnelMode
        commands.append(.prepare)
        publish()
        commands.append(.emit(.info, "Starting VPN in \(mode.modeDescription) mode."))
    }

    mutating func takeCommands() -> [SessionCommand] {
        defer { commands = [] }
        return commands
    }

    var liveTunnelPhase: Bool {
        switch phase {
        case .connected, .connecting: true
        default: false
        }
    }

    mutating func arm(_ id: TimerID, at deadline: Instant) {
        nextToken += 1
        timers[id] = nextToken
        commands.append(.arm(id, token: nextToken, deadline))
    }

    mutating func cancel(_ id: TimerID) {
        if timers.removeValue(forKey: id) != nil { commands.append(.cancel(id)) }
    }

    mutating func note(_ message: Message) {
        commands.append(.log(.note(message, phase: displayedPhase)))
    }

    package mutating func handle(_ event: SessionEvent, at now: ContinuousClock.Instant, wallNow: Date) -> [SessionCommand] {
        guard phase != .finished else { return [] }
        switch event {
        case .prepared(let result):
            preparingProfile = false
            if phase == .preparing {
                preparation = result
                commands += [.startWatchdog, .startInterface]
            } else { advance() }
        case .preparationFailed(let message):
            preparingProfile = false
            fail("PREPARATION_FAILED", message)
            advance()
        case .watchdogArmed:
            armed = true
            beginIfReady(at: now)
        case .interfaceReady(let error):
            if let error { fail("INTERFACE_FAILED", error) }
            else { interfaceReady = true; beginIfReady(at: now) }
        case .watchdogLost:
            fail("WATCHDOG_LOST", "The cleanup watchdog stopped unexpectedly. Disconnecting to restore normal network settings.")
        case .interfaceLost:
            fail("UI_EXIT", "The VPN menu and sign-in process exited.")
        case .interface(let action):
            switch action {
            case .disconnect: latch(.user)
            case .selectMode(let target): request(target, from: nil)
            default: signInAction(action)
            }
        case .launcherCancel:
            if startupOutcome == nil { latch(.launcherCancel, failure: "The VPN did not connect in time, so the attempt was cancelled.") }
        case .launcherGone: break
        case .control(let id, let input):
            receive(input, from: id)
        case .controlGone(let id):
            pending?.waiters.removeAll { $0 == id }
            applying?.waiters.removeAll { $0 == id }
            stopWaiters.removeAll { $0 == id }
        case .signal(let number): latch(.signal(number))
        case .power(let power):
            asleep = power == .willSleep
            if !asleep && phase == .connected {
                pendingAlert = Alert(style: .critical, message: "VPN disconnected because your Mac slept. Reconnect when you are back online.")
                latch(.wake)
            } else if liveTunnelPhase { updateView() }
        case .tunnel(let source, let input):
            receiveTunnel(input, from: source, at: now)
        case .gatewayResolved(let attempt, let sinkholed, let address):
            finishLookup(attempt: attempt, sinkholed: sinkholed, address: address, at: now)
        case .signInDNSChecked(let generation, let sinkholed):
            checkedDNS(generation, sinkholed: sinkholed)
        case .bootstrapInstalled(let generation, let error):
            if work == .bootstrap(generation) {
                completeWork()
                if let error { note("Could not install scoped resolver files for the sign-in host: \(error)") }
                present(generation)
                advance()
            }
        case .transportProtected(let request, let result):
            protected(request, result, at: now)
        case .networkChanged(let change):
            if phase == .connected {
                scheduleAudit(at: now + (change == .routes ? .seconds(1) : .zero), now: now)
                advance()
            }
        case .enforced(let id, let result):
            guard id == transaction, case .enforce(let purpose) = work else { break }
            let superseded = cancelling
            completeWork()
            if liveTunnelPhase {
                switch (purpose, superseded, result) {
                case (.configuration, true, .ok), (.configuration, true, .migrated), (.configuration, true, .cancelled): break
                default: enforced(result, for: purpose, at: now, wallNow: wallNow)
                }
            }
            advance()
        case .probed(let generation, let host): probed(generation, host: host, at: now)
        case .dnsWithdrawn(let error):
            guard work == .withdraw else { break }
            completeWork()
            if let error { note("Could not withdraw VPN DNS: \(error)") }
            if workerLive {
                phase = .tearingDown(.stoppingWorker)
                commands.append(.stopTunnel(instance: instance))
                arm(.workerStop, at: now + .seconds(5))
            } else { restore() }
        case .restored(let error):
            guard work == .restore else { break }
            completeWork()
            if let error {
                commands.append(.publish(StatusProjection(session: session, phase: .recoveryRequired, recoveryMessage: error)))
                commands.append(.log(.event(name: "CLEANUP_FAILED", isError: true, isFatal: true, phase: .recoveryRequired)))
                finish(recovery: error)
            } else { retire(keepEmpty: restart != nil && !workerOverrun) }
        case .retired(let error):
            guard case .retire(let kept) = work else { break }
            completeWork()
            if let error { finish(recovery: "Could not retire the session record: \(error)") }
            else if kept, let restart {
                self.restart = nil
                switch restart {
                case .bootstrap(let address): serverOverride = address; bootstrapRetryUsed = true
                case .managed, .signInRetry: bootstrapRetryUsed = false
                }
                health = nil
                tunnel = nil
                handshakeObserved = false
                phase = .connecting(.handshake)
                instance += 1
                startWorker(at: now)
                publishStatus()
            } else if kept { retire(keepEmpty: false) }
            else { finish(recovery: nil) }
        case .timer(let id, let token):
            guard timers[id] == token else { break }
            timers[id] = nil
            timerFired(id, at: now)
        }
        if case .tearingDown = phase { advance() }
        return takeCommands()
    }

    private mutating func beginIfReady(at now: Instant) {
        guard phase == .preparing, armed, interfaceReady, let preparation else { return }
        phase = .connecting(.handshake)
        instance = 1
        commands += [.setTransportInterface(preparation.physical.index), .log(.sessionStart(profilePath: intent.profilePath))]
        if let host = preparation.profile.firstRemoteHost, !NetworkValidation.isValidIPAddress(host), hasBootstrap {
            resolveGateway(host, initial: true)
        } else { startWorker(at: now) }
        updateView()
    }

    mutating func startWorker(at now: Instant) {
        workerLive = true
        commands.append(.startTunnel(instance: instance, serverOverride: serverOverride))
        arm(.connecting, at: now + .seconds(60))
        if hasBootstrap && !bootstrapRetryUsed { arm(.bootstrapRetry, at: now + .seconds(3)) }
    }

    private mutating func receiveTunnel(_ event: TunnelEvent, from source: UInt64, at now: Instant) {
        if case .state(_, let name, _, let isError, let fatal) = event {
            commands.append(.log(.event(name: name, isError: isError, isFatal: fatal, phase: displayedPhase)))
        } else if source != instance {
            note("Ignored an event from retired OpenVPN instance \(source).")
        }
        guard source == instance else { return }
        switch event {
        case .stopped:
            workerLive = false
            if phase == .tearingDown(.stoppingWorker) { cancel(.workerStop); restore() }
            else if liveTunnelPhase { fail("CORE_EXIT", Self.workerExit) }
        case .endpoint(let request, let address):
            if liveTunnelPhase {
                pendingEndpoint = (request, address)
                advance()
            } else { commands.append(.resolveEndpoint(instance: instance, request: request, allowed: false)) }
        case .state(let state, let name, let info, _, let fatal):
            if fatal {
                let message: Message = switch state {
                case .sessionExpired: "VPN disconnected because the server-side session expired. Reconnect to sign in again."
                case .authFailed: "VPN disconnected because authentication failed. Reconnect to sign in again."
                default: name == "CORE_EXIT" ? Self.workerExit : "VPN disconnected after fatal OpenVPN event \(name)."
                }
                fail(name.text, message)
                return
            }
            guard liveTunnelPhase else { return }
            switch state {
            case .disconnected: latch(.failure(event: "DISCONNECTED"))
            case .authPending: beginSignIn(info, at: now)
            case .assignIP, .getConfig, .addRoutes:
                handshakeObserved = true
                if state == .assignIP {
                    closeSignIn(force: true)
                    commands.append(.emit(.info, "Sign-in complete. Finalizing connection."))
                    updateView()
                }
            case .reconnecting:
                degrade(.reconnecting, at: now)
                if phase == .connected { scheduleAudit(at: now, now: now); advance() }
            default: break
            }
        case .rejected(let reason):
            fail("INVALID_TUNNEL_EVENT", reason)
        case .connected(let snapshot):
            guard liveTunnelPhase else { return }
            tunnel = snapshot
            closeSignIn()
            cancel(.signIn)
            if phase == .connected {
                invalidateProbe()
                stabilize(at: now)
                scheduleAudit(at: now, now: now)
                advance()
            } else {
                phase = .connecting(.configuring)
                cancel(.connecting)
                cancel(.bootstrapRetry)
                if work == .enforce(.configuration) { cancelWork() }
                advance()
            }
        case .info(let text):
            if liveTunnelPhase { signInInformation(text, appControl: false) }
        case .appControl(let text):
            if liveTunnelPhase { signInInformation(text, appControl: true) }
        case .localTransportFailure:
            if liveTunnelPhase { localFailure(at: now) }
        }
    }

    static let workerExit: Message = "VPN disconnected because the OpenVPN worker stopped unexpectedly. Reconnect to try again."
    static let missingTunnel: Message = "The VPN tunnel interface is no longer available. Disconnecting to restore normal network settings."

    mutating func fail(_ event: String, _ message: Message) { latch(.failure(event: event), failure: message) }

    mutating func latch(_ origin: StopOrigin, failure: Message? = nil) {
        guard stop == nil else { return }
        stop = (origin, failure)
        let reason: Message = switch origin {
        case .user: "user request"
        case .wake: "system wake"
        case .signal(let number): "signal \(number)"
        case .launcherCancel: "launcher cancellation"
        case .failure(let event): "\(event: event)"
        }
        note("Stopping VPN: \(reason).")
        if let failure {
            detail = failure
            if foreground { commands.append(.emit(.error, failure)) }
            else if startupOutcome != nil { pendingAlert = Alert(style: .critical, message: failure) }
        }
        stopRequests()
        beginTeardown(restart: nil)
    }

    mutating func beginTeardown(restart reason: RestartKind?) {
        restart = reason
        if case .tearingDown = phase {
            cancel(.outage)
            publishStatus()
            return
        }
        if reason != nil, let request = applying {
            if pending == nil { pending = Request(target: request.target, waiters: request.waiters) }
            else { reply(request.waiters, .superseded) }
            applying = nil
            rollback = nil
        }
        let wasPreparing = phase == .preparing && stop?.failure != nil
        phase = .tearingDown(armed ? (wasPreparing ? .restoring : .withdrawingDNS) : .retiring)
        for id in TimerID.allCases where id != .workerStop && !(reason != nil && id == .outage) { cancel(id) }
        auditDeadline = nil
        auditDue = false
        resetProbe()
        gatewayLookup = nil
        commands.append(.sleepAssertion(false))
        closeSignIn(force: true)
        publishStatus()
        if work != nil { cancelWork() }
        else { denyEndpoint() }
    }

    mutating func cancelWork() {
        if !cancelling { cancelling = true; commands.append(.cancelNetwork) }
    }

    mutating func completeWork() { work = nil; cancelling = false }

    mutating func advance() {
        guard work == nil else { return }
        if case .tearingDown(let step) = phase {
            denyEndpoint()
            switch step {
            case .withdrawingDNS: work = .withdraw; commands.append(.withdrawDNS)
            case .restoring: restore()
            case .retiring: if !preparingProfile { retire(keepEmpty: false) }
            case .stoppingWorker: break
            }
        } else if let endpoint = pendingEndpoint {
            work = .endpoint(endpoint.request)
            commands.append(.protectTransport(request: endpoint.request, address: endpoint.address))
        } else if phase == .connecting(.configuring) {
            enforce(mode, for: .configuration)
        } else if phase == .connected {
            dispatchRequest()
            if work == nil && auditDue {
                auditDue = false
                enforce(mode, for: .audit)
            }
        }
    }

    mutating func enforce(_ target: AppTunnelMode, for purpose: Enforcement) {
        transaction += 1
        work = .enforce(purpose)
        commands.append(.enforce(transaction: transaction, target, tunnel!, signInPending: purpose != .configuration && presenting))
    }

    private mutating func enforced(_ result: EnforceResult, for purpose: Enforcement, at now: Instant, wallNow: Date) {
        switch result {
        case .ok(let inputs), .migrated(let inputs, _, _):
            health = inputs
            if case .migrated(_, let index, let affectsTransport) = result {
                commands.append(.setTransportInterface(index))
                if affectsTransport { reconnect(at: now) }
            }
            switch purpose {
            case .configuration:
                guard phase == .connecting(.configuring) else { return }
                phase = .connected
                if connectedAt == nil {
                    connectedAt = wallNow
                    countdownDeadline = now + .seconds(SessionPresentation.estimatedSessionCountdownInterval)
                }
                if transportHealth != nil { stabilize(at: now, publish: false) }
                publish()
                if startupOutcome == nil {
                    startupOutcome = .connected
                    commands.append(.launch(.outcome(.connected)))
                }
                updateView()
                commands.append(.sleepAssertion(intent.configuration.preventSleep))
                scheduleAudit(at: now + .seconds(60), now: now)
                if !countdownShown, let countdownDeadline { arm(.countdown, at: countdownDeadline) }
                startProbe()
                commands.append(.emit(.info, "Connected."))
            case .applying, .rollback: switchSucceeded(at: now)
            case .audit:
                if transportHealth == .networkSettling { stabilize(at: now) }
                pending?.deferral = nil
                scheduleAudit(at: now + .seconds(60), now: now)
                startProbe()
                publishStatus()
            }
        case .cancelled, .failed, .settling, .tunnelMissing:
            let reason: Message = switch result {
            case .settling(let text), .failed(let text): text
            case .tunnelMissing: Self.missingTunnel
            default: "The network transaction was cancelled."
            }
            switch purpose {
            case .configuration: fail("CONFIGURATION_FAILED", "Could not complete the \(mode.modeDescription) configuration: \(reason)")
            case .applying, .rollback: switchFailed(result, reason: reason, at: now)
            case .audit:
                if case .settling = result {
                    degrade(.networkSettling, at: now)
                    scheduleAudit(at: now + .seconds(3), now: now)
                } else if result == .tunnelMissing { fail("TUNNEL_MISSING", reason) }
                else { fail("ROUTE_HEALTH_FAILED", "The route health check failed: \(reason). Disconnecting to restore normal network settings.") }
            }
        }
    }

    private mutating func restore() {
        phase = .tearingDown(.restoring)
        work = .restore
        commands.append(.restore)
    }

    private mutating func retire(keepEmpty: Bool) {
        phase = .tearingDown(.retiring)
        work = .retire(keepEmpty: keepEmpty)
        if !keepEmpty { commands.append(.publish(nil)) }
        commands.append(.retire(keepEmpty: keepEmpty))
    }

    private mutating func finish(recovery: Message?) {
        for id in stopWaiters { commands.append(.control(id, .stopped(recovery: recovery), close: true)) }
        stopWaiters = []
        let failure = recovery ?? stop?.failure
        if startupOutcome == nil {
            let outcome: StartupOutcome = if stop?.origin == .launcherCancel { .cancelled }
                else if let failure { .failed(failure) } else { .stopped }
            startupOutcome = outcome
            commands.append(.launch(.outcome(outcome)))
        }
        let alert = recovery.map {
            Alert(style: .critical, message: SessionPresentation.recoveryMessage($0, executable: StateRoot.system.executable.path(percentEncoded: false)))
        } ?? pendingAlert
        commands += [.finishInterface(alert), .retireWatchdog, .exit(failure == nil && !workerOverrun ? 0 : 1)]
        phase = .finished
    }

    private mutating func timerFired(_ id: TimerID, at now: Instant) {
        switch id {
        case .connecting:
            fail("CONNECT_TIMEOUT", "The VPN did not finish connecting in time. On public Wi-Fi, finish any captive-portal sign-in and wait for the network to stabilize, then try again.")
        case .bootstrapRetry: retryGateway()
        case .signIn:
            if phase == .connecting(.authPending) {
                fail("AUTH_TIMEOUT", "The sign-in request expired before the VPN connection completed. Reconnect to start a new request.")
            }
        case .workerStop:
            workerOverrun = true
            if restart != nil { fail("WORKER_OVERRUN", "The previous OpenVPN worker did not stop, so the VPN could not reconnect.") }
            restore()
        case .audit:
            auditDeadline = nil
            auditDue = true
            advance()
        case .probeRetry: startProbe()
        case .outage:
            fail("TRANSPORT_OUTAGE", "VPN recovery did not complete within 10 minutes. Disconnecting to restore normal network settings. Reconnect when the network is stable.")
        case .stable:
            transportHealth = nil
            detail = nil
            degradedSince = nil
            cancel(.outage)
            budget = nil
            localFailures = nil
            publishStatus()
            advance()
        case .countdown:
            countdownShown = true
            commands.append(.ui(.alert(Alert(style: .informational, message: "The estimated session time has elapsed. The server may end the connection soon."))))
        }
    }
}
