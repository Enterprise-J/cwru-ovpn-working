import Foundation

enum SessionControl {
    enum ExistingSessionDisposition: Equatable {
        case live
        case refuse
        case stale
    }

    enum ModeSwitchWaitState {
        case pending
        case deferred(String)
        case succeeded
        case failed(String)
    }

    static func disconnectExistingSession(force: Bool,
                                          sessionStore: StateDirectory = StateDirectory(),
                                          routeManager: RouteManager = RouteManager()) throws {
        let session: SessionState
        switch SessionState.loadResult(from: sessionStore) {
        case .missing:
            throw VPNControllerError.missingSession
        case .loaded(let loadedSession):
            session = loadedSession
        case .invalid(let message):
            throw VPNControllerError.unsafeSessionState(
                "Could not read the saved session: \(message). The network settings have been retained."
            )
        }

        let expectedExecutablePath = session.executablePath

        let identityAssessment = processIdentityAssessment(
            session.pid,
            expectedExecutablePath: expectedExecutablePath,
            expectedStartTime: session.processStartTime
        )
        switch existingSessionDisposition(identityAssessment: identityAssessment) {
        case .live:
            _ = try updateActiveSessionRequest(expectedSession: session, sessionStore: sessionStore) { current in
                var updated = current
                updated.stopRequestedByUser = true
                return updated
            }
            print("Disconnecting.")
            try reportControllerShutdown(pid: session.pid,
                                         expectedExecutablePath: expectedExecutablePath,
                                         expectedStartTime: session.processStartTime,
                                         sessionStore: sessionStore)
            return
        case .refuse:
            let message = processIdentityRefusalMessage(pid: session.pid,
                                                        assessment: identityAssessment,
                                                        operation: "disconnect")
                ?? "Refusing to disconnect PID \(session.pid) because its process identity could not be verified."
            throw VPNControllerError.unsafeSessionState(message)
        case .stale:
            break
        }

        try recoverStaleSession(session, force: force, sessionStore: sessionStore, routeManager: routeManager)
    }

    static func recoverStaleSession(_ expectedSession: SessionState,
                                    force: Bool,
                                    sessionStore: StateDirectory,
                                    routeManager: RouteManager) throws {
        let recoveryLock = try ControllerLock(in: sessionStore)
        defer { withExtendedLifetime(recoveryLock) {} }
        try recoverUnderLifecycleLock(expectedSession, force: force, sessionStore: sessionStore, routeManager: routeManager)
    }

    static func recoverUnderLifecycleLock(_ expectedSession: SessionState, force: Bool,
                                          sessionStore: StateDirectory, routeManager: RouteManager) throws {
        var session = expectedSession
        switch SessionState.loadResult(from: sessionStore) {
        case .missing:
            return
        case .invalid(let message):
            throw VPNControllerError.unsafeSessionState(message)
        case .loaded(let current):
            guard current.pid == session.pid,
                  current.executablePath == session.executablePath,
                  current.processStartTime == session.processStartTime else {
                throw VPNControllerError.unsafeSessionState("The VPN session changed before recovery. Retry the command.")
            }
            session = current
        }

        switch try NetworkRecovery.recover(session, in: sessionStore, routeManager: routeManager, renewDHCP: force) {
        case .restored:
            print("Removed stale recovery state.")
        case .recoveryRequired(let message):
            throw VPNControllerError.cleanupFailed(SessionPresentation.recoveryMessage(message))
        }
    }

    private static let controllerShutdownWaitSeconds = 20.0
    private static let modeSwitchReportWaitSeconds = 8.0

    private static func reportControllerShutdown(pid: Int32,
                                                 expectedExecutablePath: String,
                                                 expectedStartTime: ProcessStartTime,
                                                 sessionStore: StateDirectory) throws {
        let monitor = try BlockingEventMonitor(directoryURLs: [sessionStore.url], processIDs: [pid])
        let deadline = DispatchTime.now() + controllerShutdownWaitSeconds
        while true {
            switch SessionState.loadResult(from: sessionStore) {
            case .missing:
                if processIdentityAssessment(pid, expectedExecutablePath: expectedExecutablePath,
                                             expectedStartTime: expectedStartTime).indicatesStaleOwner {
                    print("Disconnected.")
                    return
                }
            case .invalid(let message):
                throw VPNControllerError.cleanupFailed("Disconnect requested, but the saved session is unreadable: \(message)")
            case .loaded(let remaining):
                if remaining.pid != pid
                    || remaining.executablePath != expectedExecutablePath
                    || remaining.processStartTime != expectedStartTime {
                    print("The previous VPN session ended. A different session is active.")
                    return
                }
                if remaining.phase == .failed {
                    throw VPNControllerError.cleanupFailed(
                        SessionPresentation.recoveryDetail(for: remaining, stale: true)
                            ?? "Disconnect did not complete. Run \"$CWRU_OVPN_BIN\" doctor for recovery guidance.")
                }
            }
            guard DispatchTime.now() < deadline else {
                switch processIdentityAssessment(pid, expectedExecutablePath: expectedExecutablePath,
                                                 expectedStartTime: expectedStartTime) {
                case .matched:
                    throw VPNControllerError.cleanupFailed("The VPN controller is still shutting down. Check ovpnstatus in a moment.")
                case .notRunning, .mismatched:
                    throw VPNControllerError.cleanupFailed(SessionPresentation.recoveryMessage("The VPN controller stopped, but recovery state remains."))
                case .unavailable:
                    throw VPNControllerError.cleanupFailed("The VPN controller identity is unavailable and recovery state remains. Run \"$CWRU_OVPN_BIN\" doctor.")
                }
            }
            _ = monitor.wait(until: deadline)
        }
    }

    static func existingSessionDisposition(identityAssessment: ProcessIdentityAssessment) -> ExistingSessionDisposition {
        switch identityAssessment {
        case .matched:
            return .live
        case .unavailable:
            return .refuse
        case .mismatched, .notRunning:
            return .stale
        }
    }

    static func handleConnectRequestForActiveSession(targetMode: AppTunnelMode,
                                                     configFilePath: String?,
                                                     sessionStore: StateDirectory = StateDirectory(),
                                                     routeManager: RouteManager = RouteManager()) throws -> Bool {
        var session: SessionState
        switch SessionState.loadResult(from: sessionStore) {
        case .missing:
            return false
        case .loaded(let loadedSession):
            session = loadedSession
        case .invalid(let message):
            throw VPNControllerError.operationFailed(
                "Could not read the saved session: \(message). Run \"$CWRU_OVPN_BIN\" doctor before reconnecting."
            )
        }

        let expectedExecutablePath = session.executablePath
        let identityAssessment = processIdentityAssessment(session.pid,
                                                           expectedExecutablePath: expectedExecutablePath,
                                                           expectedStartTime: session.processStartTime)
        switch existingSessionDisposition(identityAssessment: identityAssessment) {
        case .stale:
            if session.cleanupNeeded {
                print("Restoring routes and DNS from the previous session before reconnecting.")
            }
            try recoverStaleSession(session, force: false, sessionStore: sessionStore, routeManager: routeManager)
            return false
        case .refuse:
            throw VPNControllerError.unsafeSessionState(
                processIdentityRefusalMessage(pid: session.pid, assessment: identityAssessment, operation: "reconnect to")
                    ?? "Refusing to reconnect to PID \(session.pid) because its process identity could not be verified."
            )
        case .live:
            break
        }

        if let configFilePath {
            let requestedConfigFilePath = URL(fileURLWithPath: AppConfig.expandUserPath(configFilePath)).standardized.path
            if requestedConfigFilePath != session.configFilePath {
                throw VPNControllerError.operationFailed(
                    "A VPN session is already running with a different config file. Disconnect first to switch config files."
                )
            }
        }

        enum ModeRequestOutcome {
            case report(String)
            case awaiting(ModeRequest)
        }
        var outcome = ModeRequestOutcome.report(SessionPresentation.queuedUntilConnectedDetail(for: targetMode))
        session = try updateActiveSessionRequest(expectedSession: session, sessionStore: sessionStore) { current in
            if current.phase == .disconnecting || current.stopRequestedByUser {
                throw VPNControllerError.operationFailed("A VPN session is disconnecting. Wait a moment and retry.")
            }
            guard [.connected, .connecting, .authPending].contains(current.phase) else {
                throw VPNControllerError.operationFailed(
                    "An active VPN controller is in \(current.phase.rawValue) state. Run ovpnd, then retry."
                )
            }
            let connected = current.phase == .connected
            if connected, current.tunnelMode == targetMode, current.requestedTunnelMode == nil {
                outcome = .report("Already connected in \(targetMode.modeDescription) mode.")
                return current
            }
            if !connected, current.modeRequest == nil, current.tunnelMode == targetMode {
                outcome = .report("A VPN session is already connecting in \(targetMode.modeDescription) mode.")
                return current
            }
            let next = current.requestingModeSwitch(to: targetMode)
            if let request = next.modeRequest ?? next.applyingModeRequest, request.mode == targetMode {
                if connected {
                    outcome = .awaiting(request)
                }
            } else {
                outcome = .report(connected
                    ? "Cancelled the pending mode switch. Staying in \(current.tunnelMode.modeDescription) mode."
                    : "Cancelled the pending mode switch. The VPN is connecting in \(current.tunnelMode.modeDescription) mode.")
            }
            return next
        }
        switch outcome {
        case .report(let message):
            print(message)
        case .awaiting(let request):
            if try waitForModeSwitch(pid: session.pid,
                                     expectedExecutablePath: session.executablePath,
                                     expectedStartTime: session.processStartTime,
                                     request: request,
                                     sessionStore: sessionStore) {
                print("Switched to \(targetMode.modeDescription) mode.")
            }
        }
        return true
    }

    static func updateActiveSessionRequest(expectedSession: SessionState,
                                           sessionStore: StateDirectory = StateDirectory(),
                                           _ transform: (SessionState) throws -> SessionState) throws -> SessionState {
        try SessionState.saveAtomically(in: sessionStore) { persistedState in
            guard let current = persistedState,
                  current.pid == expectedSession.pid,
                  current.executablePath == expectedSession.executablePath,
                  current.processStartTime == expectedSession.processStartTime else {
                throw VPNControllerError.operationFailed(
                    "The active VPN session changed while recording the request. Retry the command."
                )
            }
            return try transform(current)
        }
    }

    static func waitForModeSwitch(pid: Int32,
                                  expectedExecutablePath: String,
                                  expectedStartTime: ProcessStartTime,
                                  request: ModeRequest,
                                  sessionStore: StateDirectory = StateDirectory()) throws -> Bool {
        let monitor = try BlockingEventMonitor(directoryURLs: [sessionStore.url],
                                           processIDs: [pid])
        let deadline = DispatchTime.now() + modeSwitchReportWaitSeconds

        while true {
            guard processMatchesExecutable(pid,
                                           expectedExecutablePath: expectedExecutablePath,
                                           expectedStartTime: expectedStartTime) else {
                throw VPNControllerError.operationFailed(
                    "The active VPN session identity changed or became unavailable while applying the mode switch."
                )
            }

            switch evaluateModeSwitchWaitState(session: SessionState.load(from: sessionStore),
                                               pid: pid,
                                               expectedExecutablePath: expectedExecutablePath,
                                               expectedStartTime: expectedStartTime,
                                               request: request) {
            case .deferred(let detail):
                print(detail)
                return false
            case .pending: break
            case .succeeded: return true
            case .failed(let message):
                throw VPNControllerError.operationFailed(message)
            }

            guard DispatchTime.now() < deadline else {
                throw VPNControllerError.operationFailed("Timed out waiting for mode request \(request.id). Check ovpnstatus for the pending mode.")
            }
            _ = monitor.wait(until: deadline)
        }
    }

    static func evaluateModeSwitchWaitState(session: SessionState?,
                                            pid: Int32,
                                            expectedExecutablePath: String,
                                            expectedStartTime: ProcessStartTime,
                                            request: ModeRequest) -> ModeSwitchWaitState {
        guard let session, session.pid == pid, session.executablePath == expectedExecutablePath,
              session.processStartTime == expectedStartTime else { return .failed("The session ended before the request was confirmed.") }
        if let receipt = session.modeReceipts.last(where: { $0.id == request.id }) {
            return receipt.outcome == .applied ? .succeeded : .failed(receipt.detail ?? "Mode request \(receipt.outcome.rawValue).")
        }
        if session.applyingModeRequest?.id == request.id { return .pending }
        guard session.modeRequest?.id == request.id else { return .failed("The mode request has been superseded.") }
        if session.phase == .failed || session.phase == .disconnecting { return .failed("The session is stopping.") }
        if let detail = session.modeRequest?.deferral { return .deferred(detail) }
        return .pending
    }

    static func processIdentityRefusalMessage(pid: Int32,
                                              assessment: ProcessIdentityAssessment,
                                              operation: String) -> String? {
        switch assessment {
        case .mismatched:
            return "Refusing to \(operation) PID \(pid) because it does not match the expected \(AppIdentity.executableName) controller identity."
        case .unavailable:
            return "Refusing to \(operation) PID \(pid) because its process identity is unavailable to the current user. Retry the command with sudo."
        case .matched, .notRunning:
            return nil
        }
    }

    static func printStatus() {
        let loadResult = SessionState.statusResult()
        if case .invalid(let message) = loadResult {
            print("Status: Recovery Needed")
            print("Version: \(AppIdentity.version)")
            print("Saved session error: \(message)")
            return
        }
        guard let session = loadResult.loadedSession else {
            print(SessionPresentation.statusLine(for: .disconnected, stale: false, recoveryNeeded: false))
            print("Version: \(AppIdentity.version)")
            return
        }

        let identityAssessment = processIdentityAssessment(
            session.pid,
            expectedExecutablePath: session.executablePath,
            expectedStartTime: session.processStartTime
        )
        let sessionMayBeActive = identityAssessment.permitsReadOnlyStatus
        print(SessionPresentation.statusLine(title: SessionPresentation.readOnlyStatusTitle(
            for: session,
            identityAssessment: identityAssessment
        )))
        print("Version: \(AppIdentity.version)")
        print(SessionPresentation.readOnlyControllerPIDLine(pid: session.pid,
                                                            identityAssessment: identityAssessment))
        print("Mode: \(session.tunnelMode.displayName)")
        if let configFilePath = session.configFilePath {
            print("Config: \(configFilePath)")
        }
        print("Profile: \(session.profilePath)")
        print("Started: \(session.startedAt.formatted(.iso8601))")
        if sessionMayBeActive, let requestedTunnelMode = session.requestedTunnelMode {
            print("Pending mode switch: \(requestedTunnelMode.displayName)")
        }
        if let detail = SessionPresentation.recoveryDetail(for: session, stale: !sessionMayBeActive) {
            print("Recovery: \(detail)")
        }
        if sessionMayBeActive,
           let countdownText = SessionPresentation.estimatedSessionCountdownText(for: session) {
            print(countdownText)
        }
        if sessionMayBeActive,
           session.phase == .connected,
           let gatewayLine = SessionPresentation.gatewayLine(for: session.serverHost) {
            print(gatewayLine)
        }
        if sessionMayBeActive {
            printTunnelHealthIfNeeded(for: session)
        }
    }

    static func printTunnelHealthIfNeeded(for session: SessionState) {
        guard session.connectedAt != nil || session.phase == .connected,
              ![.disconnecting, .disconnected, .failed].contains(session.phase) else { return }
        let manager = RouteManager()
        let checks: [TunnelHealthCheck]
        switch session.tunnelMode {
        case .split: checks = manager.splitTunnelHealthChecks(using: session)
        case .full: checks = [manager.fullTunnelHealthCheck(using: session)]
        }
        print("\(session.tunnelMode.displayName) health at \(Date.now.formatted(.iso8601)):")
        for check in checks {
            print("  \(check.status.rawValue) \(check.name): \(check.detail)")
        }
    }
}
