import Darwin
import Foundation

@MainActor
final class CleanupWatchdogLink {
    private var channel: LaunchChannel?
    private var source: DispatchSourceRead?
    private var lossHandler: (@MainActor () -> Void)?

    func ensureRunning(for session: SessionState,
                       privacyMode: Bool,
                       onLoss: @escaping @MainActor () -> Void) throws {
        lossHandler = onLoss
        if let channel, Self.isConnected(channel) {
            return
        }
        retire()
        let store = StateDirectory()
        let startTime = session.processStartTime
        try LaunchdJob.watchdog.remove()
        let listener = try LaunchListener(socketName: LaunchChannel.watchdogSocketName, in: store)
        try LaunchdJob.watchdog.submit(arguments: [session.executablePath, "cleanup-watchdog",
                                                   "--parent-pid", String(session.pid),
                                                   "--parent-start-seconds", String(startTime.seconds),
                                                   "--parent-start-microseconds", String(startTime.microseconds),
                                                   "--privacy-mode", privacyMode ? "on" : "off"],
                                       environment: ChildProcess.sanitizedPrivilegedEnvironment(
                                           sudoIdentity: try ExecutionIdentity.validatedSudoUserIfAvailable()),
                                       in: store)
        let deadline = ContinuousClock.now + LaunchChannel.handOffTimeout
        let channel = try listener.accept(until: deadline, expectedExecutablePath: session.executablePath)
        guard try channel.receive(until: deadline) == .ready else {
            throw LaunchChannelError.closed
        }
        let source = DispatchSource.makeReadSource(fileDescriptor: channel.fileDescriptor, queue: .main)
        source.setEventHandler { [weak self] in
            MainActor.assumeIsolated {
                guard let self, let channel = self.channel, !Self.isConnected(channel) else { return }
                self.retire()
                self.lossHandler?()
            }
        }
        source.setCancelHandler {
            withExtendedLifetime(channel) {}
        }
        source.resume()
        self.channel = channel
        self.source = source
    }

    private func retire() {
        source?.cancel()
        source = nil
        channel = nil
    }

    private static func isConnected(_ channel: LaunchChannel) -> Bool {
        var byte: UInt8 = 0
        while true {
            let count = recv(channel.fileDescriptor, &byte, 1, MSG_PEEK | MSG_DONTWAIT)
            if count > 0 {
                return (try? channel.receiveAvailable()) != nil
            }
            if count < 0, errno == EINTR {
                continue
            }
            return count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)
        }
    }
}
