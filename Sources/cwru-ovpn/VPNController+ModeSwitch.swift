import Foundation

extension VPNController {
    func handlePendingModeSwitch(trigger: String) {
        guard !isCleanupComplete, !isStopRequested else {
            return
        }
        do {
            try applyPendingModeSwitchIfNeeded(trigger: trigger)
        } catch {
            reportModeSwitchFailure(error, alert: false)
        }
    }

    func handleSessionLedgerChange(remainingRetries: Int = VPNController.ledgerReadRetries) {
        guard !isCleanupComplete else {
            return
        }
        switch SessionState.loadResult() {
        case .missing:
            return
        case .invalid(let message):
            EventLog.append(note: "Could not read the session record after it changed: \(message)", phase: sessionState.phase)
            guard remainingRetries > 0 else {
                return
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 1) { [weak self] in
                self?.handleSessionLedgerChange(remainingRetries: remainingRetries - 1)
            }
            return
        case .loaded(let persisted):
            sessionState = Self.sessionStateForSave(currentState: sessionState, persistedState: persisted)
        }
        updateMenuBar()
        if sessionState.stopRequestedByUser {
            requestStop(reason: "disconnect requested")
        } else if let request = sessionState.modeRequest, request.deferral == nil {
            handlePendingModeSwitch(trigger: "mode request")
        }
    }

    func requestMenuBarModeSwitch(to targetMode: AppTunnelMode) {
        guard [.connected, .connecting, .authPending].contains(sessionState.phase) else {
            return
        }
        do {
            try saveState { $0 = $0.requestingModeSwitch(to: targetMode) }
            updateMenuBar()
            try applyPendingModeSwitchIfNeeded(trigger: "menu bar")
        } catch {
            reportModeSwitchFailure(error, alert: !isStopRequested)
        }
    }

    private func reportModeSwitchFailure(_ error: Error, alert: Bool) {
        let message = "Mode switch failed: \(error.localizedDescription)"
        emit(message, level: .error)
        EventLog.append(note: message, phase: sessionState.phase)
        if alert {
            UserAlert.present(message, style: .warning)
        }
    }

    func applyPendingModeSwitchIfNeeded(trigger: String) throws {
        let transportRecovering = (sessionState.transportHealth?.precedence ?? 0) > TransportRecoveryState.stabilizing.precedence
        guard sessionState.phase == .connected,
              let pending = Self.sessionStateForSave(currentState: sessionState, persistedState: SessionState.load()).modeRequest,
              !(transportRecovering && pending.deferral != nil) else {
            return
        }
        var claimed: ModeRequest?
        try saveState { state in
            if let request = state.modeRequest, state.claim(request) { claimed = request }
        }
        guard let claimed else { return }
        if transportRecovering {
            deferModeSwitch(to: claimed.mode, reason: "the VPN connection is recovering", trigger: trigger)
        } else {
            try applyModeSwitch(claimed, trigger: trigger)
        }
    }

    private func applyModeSwitch(_ request: ModeRequest,
                                 trigger: String) throws {
        let requestedMode = request.mode
        if requestedMode == tunnelMode {
            if sessionState.lastEventName == "MODE_SWITCH_DEFERRED" {
                sessionState.lastEventName = nil
                sessionState.diagnosticDetail = nil
            }
            guard recordAppliedModeSwitch(request) else { return }
            continuePendingModeSwitchIfNeeded()
            updateMenuBar()
            return
        }

        if let tunnelName = sessionState.tunnelName,
           !routeManager.tunnelInterfaceIsPresent(named: tunnelName) {
            deferModeSwitch(to: requestedMode,
                            reason: "tunnel interface \(tunnelName) is unavailable",
                            trigger: trigger)
            return
        }
        emit("Switching to \(requestedMode.modeDescription) mode.")
        EventLog.append(note: "Applying in-place mode switch to \(requestedMode.modeDescription) (trigger: \(trigger)).",
                        phase: sessionState.phase)

        let previousMode = tunnelMode
        routeMonitor.generation += 1
        routeMonitor.deadline = nil
        invalidateReachabilityProbe()

        var updatedState: SessionState
        do {
            let migration = try migratePhysicalNetworkStateIfNeeded(
                reason: "mode switch to \(requestedMode.modeDescription)",
                rescheduleIfSettling: true
            )
            if case .deferred = migration {
                deferModeSwitch(to: requestedMode,
                                reason: "the physical network is still settling",
                                trigger: trigger)
                return
            }
            updatedState = sessionState

            switch requestedMode {
            case .split:
                try routeManager.applySplitTunnel(
                    using: &updatedState,
                    persistPreparedState: persistPreparedNetworkState
                )
            case .full:
                try routeManager.switchToFullTunnel(
                    using: &updatedState,
                    persistPreparedState: persistPreparedNetworkState
                )
            }
        } catch {
            let modeSwitchError = error
            var rollbackState = sessionState
            rollbackState.lastEventName = "MODE_SWITCH_FAILED"
            rollbackState.diagnosticDetail = "The switch to \(requestedMode.modeDescription) mode failed: \(modeSwitchError.localizedDescription)"

            var rollbackError: Error?
            do {
                sessionState = rollbackState
                try saveState()
                rollbackState = sessionState
                if previousMode == .split {
                    try routeManager.applySplitTunnel(
                        using: &rollbackState,
                        persistPreparedState: persistPreparedNetworkState
                    )
                } else {
                    try routeManager.switchToFullTunnel(
                        using: &rollbackState,
                        persistPreparedState: persistPreparedNetworkState
                    )
                }
                rollbackState.tunnelMode = previousMode
                sessionState = rollbackState
                tunnelMode = previousMode
                try saveState { $0.finish(request, outcome: .rolledBack, detail: rollbackState.diagnosticDetail) }
            } catch {
                rollbackError = error
            }

            if let rollbackError {
                let detail = "Mode switch failed, and restoring \(previousMode.modeDescription) mode also failed. Disconnecting to avoid inconsistent routing or DNS. Switch error: \(modeSwitchError.localizedDescription). Restore error: \(rollbackError.localizedDescription)"
                tunnelMode = previousMode
                sessionState.lastEventName = "MODE_SWITCH_ROLLBACK_FAILED"
                sessionState.diagnosticDetail = detail
                let recorded = Result { try saveState { $0.finish(request, outcome: .recoveryRequired, detail: detail) } }
                requestStop(reason: "mode switch rollback failed", failure: detail)
                try recorded.get()
                throw VPNControllerError.modeSwitchRollbackFailed(detail)
            }

            updateMenuBar()
            scheduleRouteHealthCheck(reason: "mode switch rollback")
            continuePendingModeSwitchIfNeeded()
            throw modeSwitchError
        }

        tunnelMode = requestedMode
        updatedState.tunnelMode = requestedMode
        updatedState.lastEventName = "MODE_SWITCHED"
        updatedState.diagnosticDetail = nil
        sessionState = updatedState

        if requestedMode == .split {
            scheduleReachabilityProbeIfNeeded(reason: "mode switch")
        } else {
            invalidateReachabilityProbe()
        }

        routeMonitor.resetControlChannelSettling()
        armRouteAudit()
        guard recordAppliedModeSwitch(request) else { return }
        continuePendingModeSwitchIfNeeded()
        updateMenuBar()

        EventLog.append(note: "Mode switched to \(requestedMode.modeDescription).",
                        phase: sessionState.phase)
        emit("Switched to \(requestedMode.modeDescription) mode.")
    }

    private func recordAppliedModeSwitch(_ request: ModeRequest) -> Bool {
        do {
            try saveState { $0.finish(request, outcome: .applied) }
            return true
        } catch {
            failUnrecordedModeSwitch(error)
            return false
        }
    }

    private func failUnrecordedModeSwitch(_ error: Error) {
        failSession(event: "MODE_SWITCH_UNRECORDED",
                    message: "Could not record the mode switch state: \(error.localizedDescription). Disconnecting to keep the recovery record consistent.")
    }

    private func deferModeSwitch(to requestedMode: AppTunnelMode, reason: String, trigger: String) {
        let message = "The switch to \(requestedMode.modeDescription) mode is queued because \(reason). It will apply automatically."
        var superseded = false
        do {
            try saveState { state in
                guard var request = state.applyingModeRequest else { return }
                guard state.modeRequest == nil else {
                    state.finish(request, outcome: .superseded)
                    superseded = true
                    return
                }
                request.deferral = message
                state.modeRequest = request
                state.applyingModeRequest = nil
                state.lastEventName = "MODE_SWITCH_DEFERRED"
                state.diagnosticDetail = message
            }
        } catch {
            failUnrecordedModeSwitch(error)
            return
        }
        updateMenuBar()
        guard !superseded else {
            continuePendingModeSwitchIfNeeded()
            return
        }
        EventLog.append(note: "Deferred mode switch to \(requestedMode.modeDescription) because \(reason) (trigger: \(trigger)).",
                        phase: sessionState.phase)
        emit(message)
    }

    func continuePendingModeSwitchIfNeeded() {
        guard sessionState.requestedTunnelMode != nil else {
            return
        }
        DispatchQueue.main.async { [weak self] in
            self?.handlePendingModeSwitch(trigger: "pending request")
        }
    }
}
