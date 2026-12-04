import Model
import Networking

extension SessionMachine {
    struct Request: Sendable {
        let target: AppTunnelMode
        let menuStarted: Bool
        var waiters: [ClientID]
        var deferral: Message?
    }

    var displayedPhase: SessionPhase {
        switch phase {
        case .preparing, .connecting(.handshake), .connecting(.configuring): .connecting
        case .connecting(.authPending): .authPending
        case .connected: .connected
        case .tearingDown, .finished: .disconnecting
        }
    }

    var pendingMode: AppTunnelMode? {
        let intended = pending?.target ?? (rollback == nil ? applying?.target : nil)
        return intended == mode ? nil : intended
    }

    var pendingDetail: Message? {
        guard let target = pendingMode else { return nil }
        return pending?.deferral ?? (phase != .connected ? SessionPresentation.queuedUntilConnectedDetail(for: target) : nil)
    }

    var projection: StatusProjection {
        StatusProjection(session: session, controller: stamp, phase: displayedPhase, mode: mode, pendingMode: pendingMode,
                         pendingDetail: pendingDetail, transportHealth: transportHealth, startedAt: startedAt,
                         connectedAt: connectedAt, gatewayHost: tunnel?.serverHost, configFilePath: intent.configFilePath,
                         profilePath: intent.profilePath, detail: detail, health: health)
    }

    mutating func publish(_ value: StatusProjection?) {
        if value != lastProjection {
            lastProjection = value
            commands.append(.publish(value))
        }
    }

    var view: StatusView {
        StatusView(phase: displayedPhase, mode: mode, pendingMode: pendingMode,
                   transportHealth: transportHealth, connectedAt: connectedAt, gatewayHost: tunnel?.serverHost,
                   canRetrySignIn: canRetrySignIn)
    }

    mutating func updateView() {
        guard interfaceReady else { return }
        let view = self.view
        if view != lastView {
            lastView = view
            commands.append(.ui(.status(view)))
        }
    }

    mutating func publishStatus() {
        if lastProjection != nil { publish(projection) }
        updateView()
    }

    mutating func receive(_ input: ControlRequest, from id: ClientID) {
        switch input {
        case .connect(let target, let path):
            if let path, intent.configFilePath?.utf8.elementsEqual(path.utf8) != true {
                reply([id], .configMismatch)
            } else { request(target, from: id) }
        case .stop:
            stopWaiters.append(id)
            commands.append(.control(id, .stopping, close: false))
            latch(.user)
        case .watchdogHello: break
        }
    }

    mutating func reply(_ waiters: [ClientID], _ result: ControlReply) {
        for id in waiters { commands.append(.control(id, result, close: true)) }
    }

    mutating func request(_ target: AppTunnelMode, from id: ClientID?) {
        let waiters = id.map { [$0] } ?? []
        if case .tearingDown = phase { reply(waiters, .stopping); return }
        let connected = phase == .connected
        if applying == nil && pending == nil && target == mode {
            reply(waiters, connected ? .alreadyConnected(mode) : .alreadyConnecting(mode))
        } else if applying?.target == target && rollback == nil {
            reply(pending?.waiters ?? [], .superseded)
            pending = nil
            applying?.waiters += waiters
        } else if pending?.target == target && pending?.deferral == nil {
            if connected { pending?.waiters += waiters } else { reply(waiters, .queuedUntilConnected(target)) }
        } else {
            reply(pending?.waiters ?? [], .superseded)
            if applying == nil && target == mode && pending?.target != mode {
                pending = nil
                reply(waiters, .pendingCancelled(current: mode, connected: connected))
            } else {
                pending = Request(target: target, menuStarted: id == nil, waiters: connected ? waiters : [])
                if !connected { reply(waiters, .queuedUntilConnected(target)) }
            }
        }
        advance()
    }

    var transportBlocksSwitch: Bool {
        transportHealth.map { $0.precedence > TransportHealth.stabilizing.precedence } ?? false
    }

    mutating func reconsiderDeferral() {
        if !transportBlocksSwitch { pending?.deferral = nil }
    }

    mutating func dispatchRequest() {
        guard applying == nil, let request = pending, request.deferral == nil else { return }
        if transportBlocksSwitch {
            deferRequest(request, because: "the VPN connection is recovering")
        } else {
            applying = request
            pending = nil
            if request.target == .full { invalidateProbe() }
            enforce(request.target, for: .applying)
        }
    }

    private mutating func deferRequest(_ request: Request, because reason: Message) {
        let text: Message = "The switch to \(request.target.modeDescription) mode is queued because \(reason). It will apply automatically."
        note("Deferred mode switch to \(request.target.modeDescription) because \(reason).")
        reply(request.waiters, .deferred(text))
        pending = Request(target: request.target, menuStarted: request.menuStarted, waiters: [], deferral: text)
    }

    private static func switchFailureMessage(_ reason: Message) -> Message { "Mode switch failed: \(reason)" }

    private mutating func reportRollback(_ request: Request, reason: Message) {
        reply(request.waiters, .rolledBack(reason))
        if request.menuStarted { commands.append(.ui(.alert(Alert(style: .warning, message: Self.switchFailureMessage(reason))))) }
    }

    mutating func switchSucceeded(at now: Instant) {
        let request = applying!
        applying = nil
        if let rollback {
            self.rollback = nil
            reportRollback(request, reason: rollback)
            if let reverse = pending, reverse.target == mode {
                reply(reverse.waiters, .applied(mode))
                pending = nil
            }
            detail = rollback
        } else {
            mode = request.target
            detail = nil
            reply(request.waiters, .applied(mode))
            note("Mode switched to \(mode.modeDescription).")
            resetProbe()
            startProbe()
        }
        scheduleAudit(at: now + .seconds(60), now: now)
    }

    mutating func switchFailed(_ result: EnforceResult, reason: Message, at now: Instant) {
        let request = applying!
        if let rollback {
            let text: Message = "Mode switch failed, and restoring \(mode.modeDescription) mode also failed. Disconnecting to avoid inconsistent routing or DNS. Switch error: \(rollback). Restore error: \(reason)"
            applying = nil
            self.rollback = nil
            reply(request.waiters, .failed(text))
            fail("MODE_SWITCH_FAILED", text)
        } else if case .failed = result {
            note(Self.switchFailureMessage(reason))
            rollback = reason
        } else {
            applying = nil
            if pending != nil { reply(request.waiters, .superseded) }
            else {
                let why: Message = result == .tunnelMissing ? "tunnel interface \(interface: tunnel!.name) is unavailable" : "the physical network is still settling"
                deferRequest(request, because: why)
            }
            scheduleAudit(at: now + .seconds(3), now: now)
        }
    }

    mutating func prepareRequestsForRestart() {
        if let request = applying {
            if let rollback {
                reportRollback(request, reason: rollback)
                self.rollback = nil
            } else if pending == nil { pending = request }
            else { reply(request.waiters, .superseded) }
            applying = nil
        }
        if let request = pending {
            if request.target == mode {
                reply(request.waiters, .alreadyConnecting(mode))
                pending = nil
            } else {
                reply(request.waiters, .queuedUntilConnected(request.target))
                pending = Request(target: request.target, menuStarted: request.menuStarted, waiters: [])
            }
        }
    }

    mutating func stopRequests() {
        reply(pending?.waiters ?? [], .stopping)
        reply(applying?.waiters ?? [], .stopping)
        pending = nil
        applying = nil
        rollback = nil
    }
}
