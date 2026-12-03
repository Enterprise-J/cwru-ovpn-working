import Foundation
import Model
import Networking

extension SessionMachine {
    struct Request: Sendable {
        let target: AppTunnelMode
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
        if let pending {
            return pending.deferral ?? (phase != .connected ? SessionPresentation.queuedUntilConnectedDetail(for: pending.target) : nil)
        }
        return nil
    }

    mutating func publish() {
        let value = StatusProjection(session: session, controller: stamp, phase: displayedPhase, mode: mode, pendingMode: pendingMode,
                                     pendingDetail: pendingDetail, transportHealth: transportHealth, startedAt: startedAt,
                                     connectedAt: connectedAt, gatewayHost: tunnel?.serverHost, configFilePath: intent.configFilePath,
                                     profilePath: intent.profilePath, detail: detail, health: health)
        if value != lastProjection {
            lastProjection = value
            commands.append(.publish(value))
        }
    }

    mutating func updateView() {
        guard interfaceReady else { return }
        let view = StatusView(phase: displayedPhase, mode: mode, pendingMode: pendingMode, detail: pendingDetail ?? detail,
                              transportHealth: transportHealth, connectedAt: connectedAt, gatewayHost: tunnel?.serverHost,
                              canRetrySignIn: canRetrySignIn)
        if view != lastView {
            lastView = view
            commands.append(.ui(.status(view)))
        }
    }

    mutating func publishStatus() { publish(); updateView() }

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
            if applying == nil && target == mode {
                pending = nil
                reply(waiters, .pendingCancelled(current: mode, connected: connected))
            } else {
                pending = Request(target: target, waiters: connected ? waiters : [])
                if !connected { reply(waiters, .queuedUntilConnected(target)) }
            }
        }
        advance()
        publishStatus()
    }

    mutating func dispatchRequest() {
        if rollback != nil { enforce(mode, for: .rollback); return }
        guard applying == nil, let request = pending, request.deferral == nil else { return }
        if let transportHealth, transportHealth.precedence > TransportHealth.stabilizing.precedence {
            deferRequest(request, because: "the VPN connection is recovering")
        } else if request.target == mode {
            pending = nil
            reply(request.waiters, .alreadyConnected(mode))
        } else {
            applying = request
            pending = nil
            enforce(request.target, for: .applying)
        }
        publishStatus()
    }

    private mutating func deferRequest(_ request: Request, because reason: Message) {
        let text: Message = "The switch to \(request.target.modeDescription) mode is queued because \(reason). It will apply automatically."
        reply(request.waiters, .deferred(text))
        pending = Request(target: request.target, waiters: [], deferral: text)
    }

    mutating func switchSucceeded(at now: Instant) {
        let request = applying!
        applying = nil
        if let rollback {
            self.rollback = nil
            detail = rollback
            reply(request.waiters, .rolledBack(rollback))
        } else {
            mode = request.target
            detail = nil
            reply(request.waiters, .applied(mode))
            note("Mode switched to \(mode.modeDescription).")
            resetProbe()
            startProbe()
        }
        pending?.deferral = nil
        scheduleAudit(at: now + .seconds(60), now: now)
        publishStatus()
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
            rollback = reason
            publishStatus()
        } else {
            applying = nil
            if pending != nil { reply(request.waiters, .superseded) }
            else {
                let why: Message = result == .tunnelMissing ? "tunnel interface \(interface: tunnel!.name) is unavailable" : "the physical network is still settling"
                deferRequest(request, because: why)
            }
            scheduleAudit(at: now + .seconds(3), now: now)
            publishStatus()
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
