import Darwin
import Foundation

enum ControllerOutcome {
    case finished(exitStatus: Int32)
    case reconnect(mode: AppTunnelMode, previous: SessionState)
}

@MainActor
final class ControllerRuntime {
    private let lock: ControllerLock
    private let watchdog = CleanupWatchdogLink()
    private var controller: VPNController?
    private var signalSources: [DispatchSourceSignal] = []
    private var ledgerSource: DispatchSourceFileSystemObject?

    init(lock: ControllerLock) {
        self.lock = lock
    }

    func run(intent: PrivilegedConnectIntent, executionMode: DaemonExecutionMode, startupReporter: StartupReporter?) throws {
        EventLog.configure(privacyMode: intent.configuration.privacyMode)
        installSignalHandlers(handlesHangup: executionMode == .foreground)
        try observeSessionLedger()
        try makeController(intent: intent, executionMode: executionMode, startupReporter: startupReporter).start()
        CFRunLoopRun()
    }

    private func makeController(intent: PrivilegedConnectIntent,
                                executionMode: DaemonExecutionMode,
                                startupReporter: StartupReporter?) throws -> VPNController {
        let controller = try VPNController(intent: intent, executionMode: executionMode,
                                           startupReporter: startupReporter, watchdog: watchdog) { [unowned self] finished, outcome in
            self.finish(finished, outcome: outcome)
        }
        self.controller = controller
        return controller
    }

    private func finish(_ finished: VPNController, outcome: ControllerOutcome) {
        switch outcome {
        case .finished(let exitStatus):
            DispatchQueue.main.async { exit(exitStatus) }
        case .reconnect(let mode, let previous):
            var intent = finished.intent
            intent.tunnelMode = mode
            do {
                try makeController(intent: intent, executionMode: finished.executionMode, startupReporter: nil).start(replacing: previous)
            } catch {
                let cancelled = (error as? POSIXError)?.code == .ECANCELED
                var exitStatus = cancelled ? EXIT_SUCCESS : EXIT_FAILURE
                if let remaining = SessionState.load(), !remaining.cleanupNeeded {
                    do { try SessionState.remove() } catch { exitStatus = EXIT_FAILURE }
                }
                if !cancelled {
                    EventLog.append(note: "Automatic reconnect failed: \(error.localizedDescription)", phase: previous.phase)
                    UserAlert.present("Could not restart the VPN: \(error.localizedDescription)")
                }
                DispatchQueue.main.async { exit(exitStatus) }
            }
        }
    }

    private func installSignalHandlers(handlesHangup: Bool) {
        let handledSignals = [SIGINT, SIGTERM] + (handlesHangup ? [SIGHUP] : [])
        for signalNumber in [SIGINT, SIGTERM, SIGHUP] {
            signal(signalNumber, SIG_IGN)
        }
        for signalNumber in handledSignals {
            let source = DispatchSource.makeSignalSource(signal: signalNumber, queue: .main)
            source.setEventHandler { [unowned self] in
                self.controller?.requestStop(reason: "signal \(VPNController.signalName(signalNumber))")
            }
            source.resume()
            signalSources.append(source)
        }
    }

    private func observeSessionLedger() throws {
        let descriptor = try StateDirectory().withAnchor { directoryFD, _, _ in
            let descriptor = fcntl(directoryFD, F_DUPFD_CLOEXEC, 0)
            guard descriptor >= 0 else {
                throw FileIO.failure("Could not observe the VPN session state", errno)
            }
            return descriptor
        }
        let source = DispatchSource.makeFileSystemObjectSource(fileDescriptor: descriptor, eventMask: .write, queue: .main)
        source.setEventHandler { [unowned self] in
            self.controller?.handleSessionLedgerChange()
        }
        source.setCancelHandler {
            close(descriptor)
        }
        source.resume()
        ledgerSource = source
    }
}

@MainActor
final class StartupReporter {
    private static let maximumReasonBytes = 4096
    private static let reportTimeout: Duration = .seconds(2)

    private var channel: LaunchChannel?
    private var cancellationSource: DispatchSourceRead?

    init(channel: LaunchChannel) {
        self.channel = channel
    }

    func onCancel(_ handler: @escaping @MainActor () -> Void) {
        guard let channel, cancellationSource == nil else { return }
        let source = DispatchSource.makeReadSource(fileDescriptor: channel.fileDescriptor, queue: .main)
        source.setEventHandler { [weak self] in
            MainActor.assumeIsolated {
                guard let self, let channel = self.channel else { return }
                guard let messages = try? channel.receiveAvailable() else {
                    self.cancellationSource?.cancel()
                    self.cancellationSource = nil
                    return
                }
                if messages.contains(.cancel) {
                    handler()
                }
            }
        }
        source.setCancelHandler {
            withExtendedLifetime(channel) {}
        }
        source.resume()
        cancellationSource = source
    }

    @discardableResult
    func report(_ message: LaunchMessage) -> Bool {
        guard let channel else { return false }
        let delivered: Bool
        if case .failed(let reason) = message {
            let bounded = String(decoding: redactSensitiveText(reason).utf8.prefix(Self.maximumReasonBytes), as: UTF8.self)
            delivered = (try? channel.send(.failed(bounded), until: .now + Self.reportTimeout)) != nil
            finish()
        } else {
            delivered = (try? channel.send(message, until: .now + Self.reportTimeout)) != nil
            if message == .connected || !delivered {
                finish()
            }
        }
        return delivered
    }

    private func finish() {
        cancellationSource?.cancel()
        cancellationSource = nil
        channel = nil
    }
}
