import Foundation

enum DetachedConnectLauncher {
    private static let connectSeconds: TimeInterval = 90
    private static let cancellationSeconds: TimeInterval = 15

    static func launch(intent: PrivilegedConnectIntent, store: StateDirectory = StateDirectory()) throws {
        if intent.verbosity.includes(.info) {
            print("Starting VPN in \(intent.tunnelMode.modeDescription) mode.")
        }
        if intent.verbosity.includes(.debug) {
            print("Event log: \(try RuntimePaths.eventLogFile.path)")
        }
        try reportStartup(from: try handOff(intent: intent, store: store), verbosity: intent.verbosity)
    }

    static func authenticationWaitDeadline(from instant: ContinuousClock.Instant) -> ContinuousClock.Instant {
        instant + .seconds(WebAuthRecovery.maximumWaitSeconds + 2 * connectSeconds)
    }

    private static func handOff(intent: PrivilegedConnectIntent, store: StateDirectory) throws -> LaunchChannel {
        let executablePath = try ExecutionIdentity.currentExecutablePath()
        let lock = try ControllerLock(in: store)
        try LaunchdJob.controller.remove()
        let listener = try LaunchListener(socketName: LaunchChannel.controllerSocketName, in: store)
        do {
            try LaunchdJob.controller.submit(arguments: [executablePath, "controller"],
                                             environment: ChildProcess.sanitizedPrivilegedEnvironment(
                                                 sudoIdentity: try ExecutionIdentity.validatedSudoUserIfAvailable()),
                                             in: store)
            let deadline = ContinuousClock.now + LaunchChannel.handOffTimeout
            let channel = try listener.accept(until: deadline, expectedExecutablePath: executablePath)
            try channel.send(descriptor: lock.fileDescriptor)
            try channel.send(.intent(intent), until: deadline)
            guard try channel.receive(until: deadline) == .ready else {
                throw LaunchChannelError.closed
            }
            return channel
        } catch {
            do {
                try LaunchdJob.controller.remove()
            } catch let removalError {
                throw VPNControllerError.operationFailed(
                    "\(error.localizedDescription) The controller job could not be removed: \(removalError.localizedDescription)"
                )
            }
            throw error
        }
    }

    private static func reportStartup(from channel: LaunchChannel, verbosity: AppVerbosity) throws {
        let unconfirmed = VPNControllerError.operationFailed("The VPN controller did not confirm that the attempt was cancelled. Check ovpnstatus.")
        var deadline = ContinuousClock.now + .seconds(connectSeconds)
        var cancelling = false
        var authenticationDeadlineSet = false
        while true {
            let message: LaunchMessage?
            do {
                message = try channel.receive(until: deadline)
            } catch LaunchChannelError.timedOut where !cancelling {
                try? channel.send(.cancel)
                cancelling = true
                deadline = .now + .seconds(cancellationSeconds)
                continue
            } catch where cancelling {
                throw unconfirmed
            }
            switch message {
            case .authenticationPending?:
                guard !cancelling, !authenticationDeadlineSet else {
                    continue
                }
                if verbosity.includes(.info) {
                    print("Waiting for browser sign-in.")
                }
                authenticationDeadlineSet = true
                deadline = authenticationWaitDeadline(from: .now)
            case .connected?:
                if verbosity.includes(.info) {
                    print("Connected.")
                }
                return
            case .failed(let reason)?:
                throw VPNControllerError.operationFailed(reason)
            case nil:
                throw cancelling ? unconfirmed : VPNControllerError.operationFailed("Lost contact with the VPN controller before it reported a result. Check ovpnstatus.")
            default:
                throw LaunchChannelError.malformedMessage
            }
        }
    }
}
