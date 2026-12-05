import Darwin
import Dispatch
import Foundation
import Installation
import Model
import Networking
import Session
import Synchronization
import SystemAccess
import TestSupport
import Tunnel

struct HarnessFailure: MessageError { let message: Message }

private struct Options: Sendable {
    let role: String, base: URL, scenario: String?, killAt: Int?, mode: AppTunnelMode, session: UUID?
    init(_ args: [String]) throws {
        guard let role = args.first else { throw SystemFailure(EINVAL) }
        var values: [String: String] = [:]
        var rest = args.dropFirst().makeIterator()
        while let key = rest.next() {
            guard let value = rest.next() else { throw SystemFailure(EINVAL) }
            values[key] = value
        }
        guard let path = values["--root"] else { throw SystemFailure(EINVAL) }
        self.role = role
        base = URL(filePath: path, directoryHint: .isDirectory)
        scenario = values["--scenario"]
        killAt = values["--kill-at"].flatMap(Int.init)
        mode = values["--mode"].flatMap(AppTunnelMode.init(rawValue:)) ?? .split
        session = values["--session"].flatMap(UUID.init(uuidString:))
    }

    var inherited: [String] {
        ["--root", directoryPath(base)] + (scenario.map { ["--scenario", $0] } ?? []) + (killAt.map { ["--kill-at", String($0)] } ?? [])
    }
}

private func printLine(_ text: String, to fd: Int32 = STDOUT_FILENO) {
    do { try FileIO.writeAll(Data((text + "\n").utf8), to: fd) } catch { _exit(1) }
}

private func mark(_ base: URL, _ name: String, _ value: String = "") throws {
    try Fixtures.write(Data(value.utf8), to: base.appending(path: name, directoryHint: .notDirectory))
}

private final class HarnessJobs: JobLaunching, Sendable {
    let options: Options
    private let children = Mutex([String: Process]())
    init(_ options: Options) { self.options = options }

    private func spawn(_ args: [String], role: String, output: Any? = nil) throws -> Process {
        let process = Process()
        process.executableURL = URL(filePath: args[0], directoryHint: .notDirectory)
        process.arguments = Array(args.dropFirst()) + options.inherited
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = output ?? FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        children.withLock { $0[role] = process }
        return process
    }

    func submit(_ job: LaunchdJob, arguments: [String], holding lock: LifecycleLock, until deadline: ContinuousClock.Instant) throws {
        let process = try spawn(arguments, role: job.rawValue)
        if job == .controller && options.scenario == "before-accept" {
            printLine(String(process.processIdentifier))
            kill(getpid(), SIGKILL)
        }
    }

    func submitInterface(for uid: uid_t, arguments: [String], holding lock: LifecycleLock, until deadline: ContinuousClock.Instant) throws {
        if options.scenario == "before-ui-accept" {
            try mark(options.base, "ui-bound")
            kill(getpid(), SIGKILL)
        }
        if options.scenario == "wrong-hello" {
            let pipe = Pipe()
            var wrong = arguments
            wrong[wrong.count - 1] = UUID().uuidString
            try mark(options.base, "wrong-session", wrong.last!)
            _ = try spawn(wrong, role: "other-ui", output: pipe)
            try pipe.fileHandleForWriting.close()
            guard try pipe.fileHandleForReading.read(upToCount: 1)?.count == 1 else { throw SystemFailure(EPIPE) }
        }
        _ = try spawn(arguments, role: "ui")
    }

    func removeAll(holding lock: LifecycleLock, until deadline: ContinuousClock.Instant) throws {
        for role in ["controller", "watchdog"] {
            if let process = children.withLock({ $0.removeValue(forKey: role) }), process.isRunning {
                try Fixtures.waitForExit(process.processIdentifier) { process.terminate() }
            } else {
                let file = options.base.appending(path: role + ".stamp", directoryHint: .notDirectory)
                if try !Fixtures.entryIsAbsent(at: file.path(percentEncoded: false)) {
                    let stamp = try StrictJSON.decode(ProcessStamp.self, from: Data(contentsOf: file))
                    if Invoker.liveness(of: stamp) == .alive {
                        try Fixtures.waitForExit(stamp.pid) { if kill(stamp.pid, SIGTERM) == -1 && errno != ESRCH { throw SystemFailure() } }
                    }
                }
            }
        }
    }
}

@MainActor private func ui(_ options: Options, root: StateRoot, session: UUID) async throws -> Int32 {
    let fd = try LocalSocket.connectInterface(in: root)
    let channel = try MessageChannel<UIUpdate, UIRequest>(owning: fd, maximumFrameBytes: 16384, queue: .main)
    defer { channel.close() }
    channel.send(.hello(session: session))
    if options.scenario == "wrong-hello" { printLine("hello") }
    for await frame in channel.frames() {
        if let fd = frame.descriptor { Darwin.close(fd); return 1 }
        switch frame.message {
        case .terminal: return 0
        default: break
        }
    }
    if options.scenario == "wrong-hello" { try mark(options.base, "closed-" + session.uuidString) }
    return 0
}

private var activeRuntime: SessionRuntime?

@MainActor private func controller(_ options: Options, root: StateRoot, exe: String, jobs: HarnessJobs) async throws {
    let (intent, lock, launch) = try await Launcher.adopt(in: root)
    if options.scenario == "after-adopt" {
        let parent = getppid()
        try Fixtures.waitForExit(parent) { guard kill(parent, SIGKILL) == 0 else { throw SystemFailure() } }
        guard getppid() != parent else { throw SystemFailure(ECHILD) }
    }
    if options.scenario == "adopt-only" {
        await withCheckedContinuation { done in launch.finish(until: .now + .seconds(2)) { done.resume() } }
        fflush(nil)
        _exit(0)
    }
    try startSession(options, intent: intent, owner: Invoker.account(uid: intent.owner), lock: lock, launch: launch, root: root, exe: exe, jobs: jobs)
}

@MainActor private func startSession(_ options: Options, intent: ConnectIntent, owner: Account, lock: LifecycleLock,
                                     launch: MessageChannel<LaunchRequest, LaunchReply>?, root: StateRoot, exe: String, jobs: HarnessJobs) throws {
    try Fixtures.write(StrictJSON.encode(Invoker.currentStamp()), to: options.base.appending(path: "controller.stamp"))
    let system = try FileNetwork(root: root, base: options.base, counting: true, killAt: options.killAt, endpointKill: options.scenario)
    try system.resetCount()
    let clock = SystemClock()
    let engine = NetworkEngine(system: system, root: root, policy: .fixed, clock: clock, holding: lock)
    let changes = system.changes()
    let network = ScriptedNetwork(open: { session, uid, mode in
        if options.scenario == "foreground-stop" {
            try mark(options.base, "preparing")
            try await Fixtures.waitForFile(options.base.appending(path: "release-prepare"))
        }
        return try await engine.open(session: session, owner: uid, mode: mode)
    },
        changes: { changes }, install: { try await engine.installBootstrapResolvers($0) },
        protect: { await engine.protectTransport($0) }, apply: { mode, snapshot, pending in
            if options.scenario == "stop-enforce" || (options.scenario == "mode-eof" && mode != intent.tunnelMode) {
                do {
                    try mark(options.base, "enforcing")
                    try await Task.sleep(for: .seconds(120))
                } catch is CancellationError { return .cancelled }
                catch { return .failed(Message(error)) }
            }
            if options.scenario == "two-requests" && mode != intent.tunnelMode {
                do {
                    try mark(options.base, "mode-request")
                    try await Fixtures.waitForFile(options.base.appending(path: "complete-mode"))
                } catch { return .failed(Message(error)) }
            }
            return await engine.enforce(mode, tunnel: snapshot, signInPending: pending)
        }, withdraw: {
            if options.scenario == "stop-enforce" {
                do {
                    try mark(options.base, "withdrawing")
                    try await Fixtures.waitForFile(options.base.appending(path: "release-withdrawal"))
                } catch { return Message(error) }
            }
            return await engine.withdrawDNS()
        }, restore: { await engine.restore(renewDHCP: $0) },
        retire: { try await engine.retire(keepingEmptyJournal: $0) }, probe: { _ in CampusNetworkPolicy.fixedHealthCheckHosts.first })
    let host: any UserInterfaceHosting, sessionClock: any SessionClock
    let restartClock: ManualClock?
    if options.scenario == "restart" {
        let manual = ManualClock()
        sessionClock = manual
        restartClock = manual
        var action: (@MainActor (SessionEvent) -> Void)?
        host = ScriptedInterface(start: { _, _, _, deliver in
            action = deliver
            deliver(.interfaceReady(nil))
        }, send: { update in
            if case .status(let view) = update, view.phase == .disconnecting, let deliver = action {
                action = nil
                deliver(.interface(.disconnect))
            }
        }, finish: { _, _, done in DispatchQueue.main.async { done() } })
    } else {
        restartClock = nil
        sessionClock = clock
        host = UserInterfaceHost(root: root, jobs: jobs, clock: clock, executable: exe)
    }
    let deps = SessionDependencies(root: root, clock: sessionClock, signals: SystemSignals(), network: network, makeTunnel: { _, deliver in
        ScriptedTunnel(start: { instance, _, _ in
            let record = options.base.appending(path: "worker-" + String(instance), directoryHint: .notDirectory)
            let previous = try Fixtures.entryIsAbsent(at: record.path(percentEncoded: false)) ? Data() : Data(contentsOf: record)
            try Fixtures.write(previous + Data([10]), to: record)
            if options.scenario == "stop-enforce" {
                Task { @MainActor in
                    do {
                        try await Fixtures.waitForFile(options.base.appending(path: "withdrawing"))
                        deliver(instance, .state(.other, name: "WITHDRAWAL_BARRIER", info: "", isError: false, isFatal: false))
                    } catch { _exit(1) }
                }
            }
            if options.scenario == "throw-start" { throw HarnessFailure(message: "The OpenVPN client could not start.") }
            DispatchQueue.main.async { deliver(instance, .endpoint(request: instance, address: Fixtures.tunnel.serverIP)) }
        }, perform: { call in
            switch call {
            case .resolve(let instance, _, true):
                DispatchQueue.main.async { deliver(instance, .connected(Fixtures.tunnel)) }
                if let restartClock {
                    Task { @MainActor in
                        do {
                            try await Fixtures.waitForFile(options.base.appending(path: "allow-restart"))
                            for _ in 0..<4 { deliver(instance, .localTransportFailure) }
                            restartClock.advance(by: .seconds(21))
                            deliver(instance, .localTransportFailure)
                        } catch { _exit(1) }
                    }
                }
            case .stop(let instance):
                do { try mark(options.base, "stop-" + String(instance)); try system.stoppedTunnel() }
                catch { _exit(1) }
                DispatchQueue.main.async { deliver(instance, .stopped) }
            default: break
            }
        })
    }, interface: host, jobs: jobs, executable: exe)
    let runtime = try SessionRuntime(intent: intent, owner: owner, lock: lock, launch: launch, foreground: launch == nil, dependencies: deps)
    runtime.start()
    activeRuntime = runtime
}

@MainActor private func run() async throws -> Int32? {
    let options = try Options(Array(CommandLine.arguments.dropFirst()))
    let root = try Fixtures.harnessRoot(at: options.base)
    let exe = try Invoker.executablePath(), jobs = HarnessJobs(options)
    if options.scenario == "concurrent", ["connect", "disconnect", "setup"].contains(options.role) {
        try mark(options.base, "ready-" + options.role)
        try await Fixtures.waitForFile(options.base.appending(path: options.role == "setup" ? "release" : "setup-holds-lock"))
    }
    if options.role == "ui", let session = options.session { return try await ui(options, root: root, session: session) }
    if options.role == "controller" { try await controller(options, root: root, exe: exe, jobs: jobs); return nil }
    let system = try FileNetwork(root: root, base: options.base, endpointKill: options.role == "watchdog" ? options.scenario : nil)
    if options.role == "watchdog", let session = options.session {
        try Fixtures.write(StrictJSON.encode(Invoker.currentStamp()), to: options.base.appending(path: "watchdog.stamp"))
        return await Watchdog.run(session: session, root: root, system: system, jobs: jobs, policy: .fixed, clock: SystemClock(), executable: exe)
    }
    if options.role == "setup" {
        let guardValue = try await InstallationGuard(operation: "setup", root: root, system: system, jobs: jobs, clock: SystemClock())
        if options.scenario == "concurrent" {
            try mark(options.base, "setup-holds-lock")
            try await Fixtures.waitForFile(options.base.appending(path: "finish-setup"))
        }
        withExtendedLifetime(guardValue) {}
        return 0
    }
    let owner = try Invoker.account(uid: getuid())
    let env = LauncherEnvironment(root: root, clock: SystemClock(), signals: SystemSignals(), system: system, jobs: jobs, policy: .fixed, executable: exe,
                                  output: { printLine($0.text) }, errorOutput: { printLine($0.text, to: STDERR_FILENO) },
                                  runForeground: { intent, owner, lock in
                                      do {
                                          try await startSession(options, intent: intent, owner: owner, lock: lock, launch: nil, root: root, exe: exe, jobs: jobs)
                                          return 0
                                      } catch { printLine(Message(error).text, to: STDERR_FILENO); return 1 }
                                  })
    switch options.role {
    case "connect", "foreground":
        let file = root.userState(of: owner).appending(path: StateRoot.profileName, directoryHint: .notDirectory)
        let intent = ConnectIntent(owner: owner.uid, profilePath: file.path(percentEncoded: false), configFilePath: nil,
                                   configuration: .defaults, verbosity: .daily, tunnelMode: options.mode)
        let status = await Launcher.connect(intent, explicitConfigPath: nil, invoker: owner, foreground: options.role == "foreground", environment: env)
        return activeRuntime == nil ? status : nil
    case "disconnect": return await Launcher.disconnect(force: false, invoker: owner, environment: env)
    default: throw SystemFailure(EINVAL)
    }
}

signal(SIGPIPE, SIG_IGN)
Task { @MainActor in
    let status: Int32
    do { guard let completed = try await run() else { return }; status = completed }
    catch { printLine(Message(error).text, to: STDERR_FILENO); status = 1 }
    fflush(nil)
    _exit(status)
}
dispatchMain()
