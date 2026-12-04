import Foundation
import Model
import Networking
import Tunnel

package struct SessionMachine: Sendable {
    typealias Instant = ContinuousClock.Instant
    enum Substate { case handshake, authPending, configuring }
    enum Step { case withdrawingDNS, stoppingWorker, restoring, retiring }
    enum Phase: Equatable { case preparing, connecting(Substate), connected, tearingDown(Step), finished }
    enum Enforcement { case configuration, audit, applying, rollback }
    enum Work: Equatable {
        case enforce(Enforcement), obsoleteEnforcement, bootstrap(UInt64), endpoint(UInt64), withdraw, restore, retire(keepEmpty: Bool)
    }

    enum Diagnostic: Sendable {
        case transport(Message), session(Message)
        var message: Message {
            switch self { case .transport(let text), .session(let text): text }
        }
    }

    let installedExecutable: String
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
    var work: Work?
    var tunnel: TunnelSnapshot?, health: HealthInputs?, diagnostic: Diagnostic?
    var detail: Message? { diagnostic?.message }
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

    package init(session: UUID, intent: ConnectIntent, foreground: Bool, stamp: ProcessStamp, startedAt: Date, installedExecutable: String) {
        self.installedExecutable = installedExecutable
        self.session = session
        self.intent = intent
        self.foreground = foreground
        self.stamp = stamp
        self.startedAt = startedAt
        mode = intent.tunnelMode
        commands.append(.prepare)
        publish(projection)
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
            }
        case .preparationFailed(let message):
            preparingProfile = false
            fail("PREPARATION_FAILED", message)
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
            }
        case .tunnelStartFailed(let source, let message):
            guard source == instance && workerLive else { break }
            workerLive = false
            cancel(.workerStop)
            fail("CORE_START_FAILED", message)
            if phase == .tearingDown(.stoppingWorker) { restore() }
        case .tunnel(let source, let input):
            receiveTunnel(input, from: source, at: now)
        case .gatewayResolved(let attempt, let sinkholed, let address):
            finishLookup(attempt: attempt, sinkholed: sinkholed, address: address, at: now)
        case .signInDNSChecked(let generation, let sinkholed):
            checkedDNS(generation, sinkholed: sinkholed)
        case .bootstrapInstalled(let generation, let error):
            if work == .bootstrap(generation) {
                work = nil
                if let error { note("Could not install scoped resolver files for the sign-in host: \(error)") }
                if generation == signInGeneration, let url = signInURL { present(url, generation: generation) }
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
            completeEnforcement(id, result, at: now, wallNow: wallNow)
        case .probed(let generation, let host): probed(generation, host: host, at: now)
        case .dnsWithdrawn(let error):
            guard work == .withdraw else { break }
            work = nil
            if let error { note("Could not withdraw VPN DNS: \(error)") }
            if workerLive {
                phase = .tearingDown(.stoppingWorker)
                commands.append(.stopTunnel(instance: instance))
                arm(.workerStop, at: now + .seconds(5))
            } else { restore() }
        case .restored(let error):
            guard work == .restore else { break }
            work = nil
            if let error {
                publish(StatusProjection(session: session, phase: .recoveryRequired, recoveryMessage: error))
                commands.append(.log(.event(name: "CLEANUP_FAILED", isError: true, isFatal: true, phase: .recoveryRequired)))
                finish(recovery: error)
            } else { retire(keepEmpty: restart != nil) }
        case .retired(let error):
            guard case .retire(let kept) = work else { break }
            work = nil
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
            } else if kept { retire(keepEmpty: false) }
            else { finish(recovery: nil) }
        case .timer(let id, let token):
            guard timers[id] == token else { break }
            timers[id] = nil
            timerFired(id, at: now)
        }
        if case .tearingDown = phase { advance() }
        if phase != .finished { publishStatus() }
        return takeCommands()
    }

    private mutating func beginIfReady(at now: Instant) {
        guard phase == .preparing, armed, interfaceReady else { return }
        let preparation = preparation!
        phase = .connecting(.handshake)
        instance = 1
        commands += [.setTransportInterface(preparation.physical.index), .log(.sessionStart(profilePath: intent.profilePath))]
        if let host = preparation.profile.firstRemoteHost, !NetworkValidation.isValidIPAddress(host), hasBootstrap {
            resolveGateway(host, initial: true)
        } else { startWorker(at: now) }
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
            if phase == .connecting(.configuring) && (state == .assignIP || state == .reconnecting) {
                invalidateSnapshot()
                phase = .connecting(.handshake)
                arm(.connecting, at: now + .seconds(60))
            }
            switch state {
            case .disconnected: latch(.failure(event: "DISCONNECTED"))
            case .authPending: beginSignIn(info, at: now)
            case .assignIP where phase == .connected:
                if tunnel != nil {
                    invalidateSnapshot()
                    degrade(.reconnecting, at: now)
                }
            case .assignIP, .getConfig, .addRoutes:
                guard case .connecting = phase else { return }
                handshakeObserved = true
                if state == .assignIP {
                    closeSignIn(force: true)
                    commands.append(.emit(.info, "Sign-in complete. Finalizing connection."))
                }
            case .reconnecting:
                if phase == .connected {
                    degrade(.reconnecting, at: now)
                    scheduleAudit(at: now, now: now)
                    advance()
                }
            default: break
            }
        case .rejected(let reason):
            fail("INVALID_TUNNEL_EVENT", reason)
        case .connected(let snapshot):
            guard liveTunnelPhase else { return }
            tunnel = snapshot
            invalidateProbe()
            closeSignIn()
            cancel(.signIn)
            if phase == .connected {
                supersede()
                stabilize(Self.nativeRecovery, at: now)
                scheduleAudit(at: now, now: now)
                advance()
            } else {
                phase = .connecting(.configuring)
                cancel(.connecting)
                cancel(.bootstrapRetry)
                publishStatus()
                supersede()
                advance()
            }
        case .info(let text):
            if liveTunnelPhase { signInInformation(text, appControl: false) }
        case .appControl(let text):
            if liveTunnelPhase { signInInformation(text, appControl: true) }
        case .localTransportFailure:
            if phase == .connected { localFailure(at: now) }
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
            diagnostic = .session(failure)
            if foreground { commands.append(.emit(.error, failure)) }
            else if startupOutcome != nil { pendingAlert = Alert(style: .critical, message: failure) }
        }
        stopRequests()
        beginTeardown(restart: nil)
    }

    mutating func beginTeardown(restart reason: RestartKind?) {
        restart = reason
        if case .tearingDown = phase {
            if work == .enforce(.rollback) { commands.append(.cancelNetwork) }
            cancel(.outage)
            publishStatus()
            return
        }
        if reason != nil {
            prepareRequestsForRestart()
            diagnostic = nil
        }
        let wasPreparing = phase == .preparing && stop?.failure != nil
        phase = .tearingDown(armed ? (wasPreparing ? .restoring : .withdrawingDNS) : .retiring)
        for id in TimerID.allCases where id != .workerStop && id != .probeRetry && !(reason != nil && id == .outage) { cancel(id) }
        auditDeadline = nil
        auditDue = false
        resetProbe()
        gatewayLookup = nil
        commands.append(.sleepAssertion(false))
        closeSignIn(force: true)
        publishStatus()
        if work != nil && work != .obsoleteEnforcement && !(reason != nil && work == .enforce(.rollback)) {
            commands.append(.cancelNetwork)
        }
    }

    mutating func invalidateSnapshot() {
        tunnel = nil
        invalidateProbe()
        supersede()
    }

    private mutating func supersede() {
        if case .enforce = work {
            work = .obsoleteEnforcement
            commands.append(.cancelNetwork)
        }
    }

    private mutating func consumeMigration(_ result: EnforceResult, at now: Instant) {
        if case .migrated(_, let index, let affectsTransport) = result {
            commands.append(.setTransportInterface(index))
            if affectsTransport { reconnect(at: now) }
        }
    }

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
        } else if let applying, tunnel != nil {
            if rollback == nil { enforce(applying.target, for: .applying) }
            else { enforce(mode, for: .rollback) }
        } else if let endpoint = pendingEndpoint {
            work = .endpoint(endpoint.request)
            commands.append(.protectTransport(request: endpoint.request, address: endpoint.address))
        } else if phase == .connecting(.configuring) {
            enforce(mode, for: .configuration)
        } else if phase == .connected {
            dispatchRequest()
            if work == nil && auditDue && tunnel != nil {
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

    private mutating func completeEnforcement(_ id: UInt64, _ result: EnforceResult, at now: Instant, wallNow: Date) {
        guard id == transaction else { return }
        let purpose: Enforcement?
        switch work {
        case .enforce(let active): purpose = active
        case .obsoleteEnforcement: purpose = nil
        default: return
        }
        work = nil
        if liveTunnelPhase { consumeMigration(result, at: now) }
        if let purpose, liveTunnelPhase || (purpose == .rollback && restart != nil) {
            enforced(result, for: purpose, at: now, wallNow: wallNow)
        }
        advance()
    }

    private mutating func enforced(_ result: EnforceResult, for purpose: Enforcement, at now: Instant, wallNow: Date) {
        switch result {
        case .ok(let inputs), .migrated(let inputs, _, _):
            if liveTunnelPhase { health = inputs }
            switch purpose {
            case .configuration:
                phase = .connected
                if connectedAt == nil {
                    connectedAt = wallNow
                    countdownDeadline = now + .seconds(SessionPresentation.estimatedSessionCountdownInterval)
                }
                stabilize(Self.nativeRecovery, at: now)
                publish(projection)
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
                if transportHealth == .networkSettling { stabilize(Self.verifiedRecovery, at: now) }
                else { reconsiderDeferral() }
                scheduleAudit(at: now + .seconds(60), now: now)
                startProbe()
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
        if !keepEmpty { publish(nil) }
        commands.append(.retire(keepEmpty: keepEmpty))
    }

    private mutating func finish(recovery: Message?) {
        for id in stopWaiters { commands.append(.control(id, .stopped(recovery: recovery), close: true)) }
        stopWaiters = []
        let failure = stop?.failure ?? recovery
        if startupOutcome == nil {
            let outcome: StartupOutcome = if stop?.origin == .launcherCancel { .cancelled }
                else if let failure { .failed(failure) } else { .stopped }
            startupOutcome = outcome
            commands.append(.launch(.outcome(outcome)))
        }
        let alert = recovery.map {
            Alert(style: .critical, message: SessionPresentation.recoveryMessage($0, executable: installedExecutable))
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
            fail("AUTH_TIMEOUT", "The sign-in request expired before the VPN connection completed. Reconnect to start a new request.")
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
            clearTransportDetail()
            degradedSince = nil
            cancel(.outage)
            budget = nil
            localFailures = nil
            advance()
        case .countdown:
            guard !asleep else { return }
            countdownShown = true
            commands.append(.ui(.alert(Alert(style: .informational, message: "The estimated session time has elapsed. The server may end the connection soon."))))
        }
    }
}
