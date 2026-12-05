import Darwin
import Dispatch
import Foundation
import Installation
import Interface
import Model
import Networking
import Session
import SystemAccess
import Tunnel

@main @MainActor struct Main {
    let root: StateRoot
    private let clock = SystemClock(), runner = CommandRunner()
    private var system: DarwinNetwork { DarwinNetwork(root: root, runner: runner) }
    private var jobs: SystemJobLauncher { SystemJobLauncher(root: root, runner: runner) }
    private static var runtime: SessionRuntime?

    nonisolated private static func write(_ line: String, to descriptor: Int32) throws {
        try FileIO.writeAll(Data((line + "\n").utf8), to: descriptor)
    }

    nonisolated private static func writeOutput(_ line: Message) throws { try write(line.text, to: STDOUT_FILENO) }
    nonisolated static func output(_ line: Message) { try? writeOutput(line) }
    nonisolated static func errorOutput(_ line: Message) { try? write(line.text, to: STDERR_FILENO) }

    static func main() {
        signal(SIGPIPE, SIG_IGN)
        do {
            if Invoker.isPrivileged, setenv("HOME", "/var/empty", 1) != 0 { throw SystemFailure() }
            let operation = try Main(root: .system).prepare(Array(CommandLine.arguments.dropFirst()), privileged: Invoker.isPrivileged)
            Task { @MainActor in
                let status = await result(of: operation)
                if runtime == nil { exit(status) }
            }
            dispatchMain()
        } catch { errorOutput(Message(error)); exit(1) }
    }

    static func result(of operation: @MainActor () async throws -> Int32) async -> Int32 {
        do { return try await operation() }
        catch let failure as UninstallFailure {
            failure.completed.forEach(output)
            errorOutput(failure.message)
        } catch { errorOutput(Message(error)) }
        return 1
    }

    private func start(_ intent: ConnectIntent, owner: Account, lock: LifecycleLock, executable: String,
                          launch: MessageChannel<LaunchRequest, LaunchReply>?) throws {
        let dependencies = SessionDependencies(root: root, clock: clock, signals: SystemSignals(),
                                              network: NetworkEngine(system: system, root: root, policy: .fixed, clock: clock, holding: lock),
                                              makeTunnel: { TunnelClient(coreLogToStandardError: $0, deliver: $1) },
                                              interface: UserInterfaceHost(root: root, jobs: jobs, clock: clock, executable: executable),
                                              jobs: jobs, executable: executable)
        let session = try SessionRuntime(intent: intent, owner: owner, lock: lock, launch: launch, foreground: launch == nil, dependencies: dependencies)
        Self.runtime = session
        session.start()
    }
    private func launcher() throws -> LauncherEnvironment {
        let executable = try Invoker.executablePath()
        return LauncherEnvironment(root: root, clock: clock, signals: SystemSignals(), system: system, jobs: jobs, policy: .fixed, executable: executable,
                            output: Self.output, errorOutput: Self.errorOutput) { intent, owner, lock in
            do { try await start(intent, owner: owner, lock: lock, executable: executable, launch: nil); return 0 }
            catch { Self.errorOutput(Message(error)); return 1 }
        }
    }
    private func diagnostics() throws -> Diagnostics {
        Diagnostics(owner: try Invoker.current(), root: root, system: system, clock: clock, liveness: Invoker.liveness)
    }

    func prepare(_ args: [String], privileged: Bool) throws -> @MainActor () async throws -> Int32 {
        let command = try CLI.parse(args)
        if let name = command.privilegedName, !privileged { throw CLIError("Run \(name) with sudo.") }
        switch command {
        case .ui(let id): try InterfaceAgent.run(session: id)
        case .help: return { try CLI.help.forEach(Self.writeOutput); return 0 }
        case .version: return { try Self.writeOutput(AppIdentity.reportedClientVersion); return 0 }
        case .verifyBundle(let path): return { try BundleVerifier.verify(URL(filePath: path, directoryHint: .isDirectory)); return 0 }
        case .controller: return {
            let (intent, lock, launch) = try await Launcher.adopt(in: root)
            try start(intent, owner: Invoker.account(uid: intent.owner), lock: lock, executable: Invoker.executablePath(), launch: launch)
            return 0
        }
        case .watchdog(let id): return {
            await Watchdog.run(session: id, root: root, system: system, jobs: jobs, policy: .fixed, clock: clock, executable: try Invoker.executablePath())
        }
        case .connect(let path, let mode, let verbosity, let foreground): return {
            let owner = try Invoker.current()
            let (url, config) = try CLI.configuration(path: path, for: owner, in: root)
            let tunnelMode = mode ?? config.tunnelMode
            let present: Bool
            do {
                present = try root.withUserState(of: owner, create: false) {
                    try AnchoredFileIO.containsEntry(in: $0, name: StateRoot.profileName)
                }
            } catch let error as SystemFailure where error.code == ENOENT { present = false }
            guard present else { throw CLIError("No VPN profile was found at ~/.cwru-ovpn/profile.ovpn. Install one with setup --profile PATH.") }
            let profile = root.userState(of: owner).appending(path: StateRoot.profileName, directoryHint: .notDirectory)
            let configPath = url?.path(percentEncoded: false)
            let intent = ConnectIntent(owner: owner.uid, profilePath: profile.path(percentEncoded: false), configFilePath: configPath,
                                       configuration: config, verbosity: verbosity, tunnelMode: tunnelMode)
            return await Launcher.connect(intent, explicitConfigPath: path == nil ? nil : configPath, invoker: owner, foreground: foreground, environment: try launcher())
        }
        case .disconnect(let force): return {
            await Launcher.disconnect(force: force, invoker: try Invoker.current(), environment: try launcher())
        }
        case .setup(let profile): return {
            let owner = try Invoker.current()
            let guardValue = try await InstallationGuard(operation: "setup", root: root, system: system, jobs: jobs, clock: clock)
            try Setup.install(profile: profile, owner: owner, holding: guardValue, root: root, runner: runner, clock: clock).forEach(Self.writeOutput)
            return 0
        }
        case .uninstall(let purge): return {
            let owner = try Invoker.current()
            let guardValue = try await InstallationGuard(operation: "uninstall", root: root, system: system, jobs: jobs, clock: clock)
            try Setup.uninstall(purge: purge, owner: owner, holding: guardValue, root: root, system: system).forEach(Self.writeOutput)
            return 0
        }
        case .status: return { try diagnostics().status().forEach(Self.writeOutput); return 0 }
        case .doctor: return { try diagnostics().doctor(privileged: privileged).forEach(Self.writeOutput); return 0 }
        case .logs(let count): return {
            var failure: (any Error)?
            func emit(_ line: String) {
                guard failure == nil else { return }
                do { try Self.write(line, to: STDOUT_FILENO) }
                catch { failure = error }
            }
            do { try diagnostics().logs(tail: count, output: { emit($0.text) }, stored: emit) }
            catch { throw failure ?? error }
            if let failure { throw failure }
            return 0
        }
        }
    }
}
