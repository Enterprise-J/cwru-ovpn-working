import Darwin
import Foundation

#if !arch(arm64)
#error("cwru-ovpn requires Apple Silicon.")
#endif

@main
enum CWRUOVPNMain {
    @MainActor
    private static func runDetachedController() throws {
        let channel = try LaunchChannel.connect(to: LaunchChannel.socketPath(named: LaunchChannel.controllerSocketName, in: StateDirectory()))
        guard try channel.peerUserID == 0 else {
            throw LaunchChannelError.unexpectedPeer
        }
        let deadline = ContinuousClock.now + LaunchChannel.handOffTimeout
        let lock = try ControllerLock(adopting: try channel.receiveDescriptor(until: deadline))
        guard case .intent(let intent)? = try channel.receive(until: deadline) else {
            throw LaunchChannelError.malformedMessage
        }
        try channel.send(.ready, until: deadline)
        let reporter = StartupReporter(channel: channel)
        do {
            try ControllerRuntime(lock: lock).run(intent: intent, executionMode: .detached, startupReporter: reporter)
        } catch {
            reporter.report(.failed(error.localizedDescription))
            throw error
        }
    }

    static func main() {
        do {
            if ExecutionIdentity.isPrivileged { setenv("HOME", "/var/empty", 1) }
            switch try CLI.parse(arguments: Array(CommandLine.arguments.dropFirst())) {
            case .connect(let configFilePath, let verbosityOverride, let tunnelModeOverride, let foregroundRequested):
                try requireRoot(for: "connect")
                let resolved = try AppConfig.resolve(explicitConfigPath: configFilePath)
                let tunnelMode = tunnelModeOverride ?? resolved.configuration.tunnelMode
                if try SessionControl.handleConnectRequestForActiveSession(targetMode: tunnelMode,
                                                                           configFilePath: configFilePath) {
                    break
                }
                let intent = try PrivilegedConnectIntent(configFileURL: resolved.url,
                                                         configuration: resolved.configuration,
                                                         verbosity: verbosityOverride ?? .daily,
                                                         tunnelMode: tunnelMode)
                if foregroundRequested {
                    try ControllerRuntime(lock: try ControllerLock()).run(intent: intent, executionMode: .foreground, startupReporter: nil)
                } else {
                    try DetachedConnectLauncher.launch(intent: intent)
                }
            case .controller:
                try requireRoot(for: "controller")
                try runDetachedController()
            case .disconnect(let force):
                try requireRoot(for: "disconnect")
                try SessionControl.disconnectExistingSession(force: force)
            case .status:
                SessionControl.printStatus()
            case .logs(let tailCount):
                try Diagnostics.printLogs(tailCount: tailCount)
            case .doctor:
                Diagnostics.printDoctor()
            case .userInterface:
                try ChildProcess.enterUserInterface()
                try UserInterfaceAgent.run()
            case .verifyBundle(let path):
                try AppIdentity.verifyApplication(at: URL(fileURLWithPath: path, isDirectory: true))
            case .version:
                print("\(AppIdentity.executableName) \(AppIdentity.version)")
            case .setup(let profileSourcePath):
                try requireRoot(for: "setup")
                try Setup.install(profileSourcePath: profileSourcePath)
            case .uninstall(let purge):
                try requireRoot(for: "uninstall")
                try Setup.uninstall(purge: purge)
            case .installShellIntegration(let preferredShellPath):
                for file in try ShellIntegration.install(preferredShellPath: preferredShellPath) {
                    print("Installed cwru-ovpn shell shortcuts in \(file.path).")
                }
            case .cleanupWatchdog(let parentPID, let parentStartTime, let privacyMode):
                try requireRoot(for: "cleanup-watchdog")
                EventLog.configure(privacyMode: privacyMode)
                CleanupWatchdog.run(parentPID: parentPID, parentStartTime: parentStartTime)
            case .showAlert(let message, let style):
                try ChildProcess.enterUserInterface()
                UserAlert.showInCurrentProcess(message, style: style)
            case .help:
                CLI.printHelp()
            }
        } catch {
            fputs("\(redactSensitiveText(error.localizedDescription))\n", stderr)
            exit(1)
        }
    }

    private static func requireRoot(for command: String) throws {
        guard ExecutionIdentity.isPrivileged else {
            throw CLIError.requiresRoot(command)
        }
    }
}
