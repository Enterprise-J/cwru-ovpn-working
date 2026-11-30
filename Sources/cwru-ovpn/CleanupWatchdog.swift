import Foundation

enum CleanupWatchdog {
    enum CleanupOutcome: Equatable {
        case lockBusy
        case finished(criticalAlert: String?)
    }

    enum LedgerOwnership: Equatable {
        case owned
        case unreadable
        case released
    }

    private static let fallbackPollSeconds = 60

    @MainActor
    static func run(parentPID: Int32, parentStartTime: ProcessStartTime) -> Never {
        signal(SIGTERM, SIG_IGN)
        let store = StateDirectory()
        guard let monitor = try? BlockingEventMonitor(directoryURLs: [store.url], processIDs: [parentPID]),
              let executable = try? ExecutionIdentity.currentExecutablePath() else { exit(1) }
        guard ledgerOwnership(in: store, parentPID: parentPID, parentStartTime: parentStartTime) == .owned else {
            exit(0)
        }
        let controller = try? LaunchChannel.connect(to: LaunchChannel.socketPath(named: LaunchChannel.watchdogSocketName, in: store))
        try? controller?.send(.ready)
        return withExtendedLifetime(controller) { () -> Never in
            while true {
                guard ledgerOwnership(in: store, parentPID: parentPID, parentStartTime: parentStartTime) != .released else {
                    exit(0)
                }
                let stale = processIdentityAssessment(parentPID, expectedExecutablePath: executable,
                                                       expectedStartTime: parentStartTime).indicatesStaleOwner
                if stale,
                   case .finished(let criticalAlert) = performCleanup(parentPID: parentPID,
                                                                      parentStartTime: parentStartTime,
                                                                      sessionStore: store) {
                    if let criticalAlert {
                        UserAlert.present(criticalAlert)
                    }
                    exit(0)
                }
                _ = monitor.wait(until: .now() + .seconds(stale ? 1 : fallbackPollSeconds))
            }
        }
    }

    static func ledgerOwnership(in sessionStore: StateDirectory,
                                parentPID: Int32,
                                parentStartTime: ProcessStartTime) -> LedgerOwnership {
        switch SessionState.loadResult(from: sessionStore) {
        case .missing:
            return .released
        case .loaded(let session):
            return session.pid == parentPID && session.processStartTime == parentStartTime && !session.isRecoveryRequired
                ? .owned : .released
        case .invalid:
            return .unreadable
        }
    }

    @MainActor
    static func performCleanup(parentPID: Int32,
                               parentStartTime: ProcessStartTime,
                               sessionStore: StateDirectory = StateDirectory(),
                               routeManager: RouteManager = RouteManager()) -> CleanupOutcome {
        let eventLogDirectory = routeManager.eventLogDirectory
        let recoveryLock: ControllerLock
        do {
            recoveryLock = try ControllerLock(in: sessionStore)
        } catch ControllerLockError.busy {
            return .lockBusy
        } catch {
            let detail = "Cleanup could not lock the saved session file: \(error.localizedDescription)"
            EventLog.append(note: detail, phase: .failed, in: eventLogDirectory)
            return .finished(criticalAlert: SessionPresentation.recoveryMessage(detail))
        }
        defer { withExtendedLifetime(recoveryLock) {} }

        var session: SessionState
        switch SessionState.loadResult(from: sessionStore) {
        case .missing:
            return .finished(criticalAlert: nil)
        case .loaded(let loadedSession):
            session = loadedSession
        case .invalid(let message):
            let detail = "Cleanup could not read the saved session file: \(message)"
            EventLog.append(note: detail, phase: .failed, in: eventLogDirectory)
            fputs("\(AppIdentity.executableName): \(detail)\n", stderr)
            return .finished(criticalAlert: "Could not read the saved session. Run \"$CWRU_OVPN_BIN\" doctor before reconnecting.")
        }

        let watchdogExecutablePath: String
        do {
            watchdogExecutablePath = try ExecutionIdentity.currentExecutablePath()
        } catch {
            EventLog.append(note: "Cleanup watchdog could not verify its executable identity: \(error.localizedDescription)",
                            phase: .failed,
                            in: eventLogDirectory)
            return .finished(criticalAlert: nil)
        }

        guard sessionMatchesParent(session,
                                   parentPID: parentPID,
                                   parentStartTime: parentStartTime,
                                   watchdogExecutablePath: watchdogExecutablePath) else {
            EventLog.append(note: "Cleanup watchdog ignored session state for an unexpected process identity.",
                            phase: .failed,
                            in: eventLogDirectory)
            return .finished(criticalAlert: nil)
        }

        guard !session.isRecoveryRequired else {
            return .finished(criticalAlert: nil)
        }

        do {
            switch try NetworkRecovery.recover(session, in: sessionStore, routeManager: routeManager, renewDHCP: false) {
            case .restored:
                EventLog.append(note: "Cleanup watchdog restored pre-connection configuration after unexpected process exit.",
                                phase: .disconnected,
                                in: eventLogDirectory)
                return .finished(criticalAlert: nil)
            case .recoveryRequired(let message):
                EventLog.append(note: message, phase: .failed, in: eventLogDirectory)
                return .finished(criticalAlert: SessionPresentation.recoveryMessage(message))
            }
        } catch {
            let detail = "Cleanup watchdog could not record the recovery state: \(error.localizedDescription)"
            EventLog.append(note: detail, phase: .failed, in: eventLogDirectory)
            return .finished(criticalAlert: SessionPresentation.recoveryMessage(detail))
        }
    }

    static func sessionMatchesParent(_ session: SessionState,
                                     parentPID: Int32,
                                     parentStartTime: ProcessStartTime,
                                     watchdogExecutablePath: String) -> Bool {
        guard session.pid == parentPID,
              session.processStartTime == parentStartTime else {
            return false
        }

        let normalizedSessionPath = URL(fileURLWithPath: session.executablePath)
            .resolvingSymlinksInPath()
            .standardized.path
        let normalizedWatchdogPath = URL(fileURLWithPath: watchdogExecutablePath)
            .resolvingSymlinksInPath()
            .standardized.path
        return normalizedSessionPath == normalizedWatchdogPath
    }
}
