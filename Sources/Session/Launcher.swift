import Darwin
import Dispatch
import Foundation
import Model
import Networking
import SystemAccess

package struct LauncherEnvironment: Sendable {
    package let root: StateRoot, clock: any SessionClock, system: any SystemNetwork, jobs: any JobLaunching
    package let policy: CampusNetworkPolicy, executable: String, output: @Sendable (Message) -> Void, errorOutput: @Sendable (Message) -> Void
    package let runForeground: @Sendable (ConnectIntent, Account, LifecycleLock) async -> Int32

    package init(root: StateRoot, clock: any SessionClock, system: any SystemNetwork, jobs: any JobLaunching,
                 policy: CampusNetworkPolicy, executable: String, output: @escaping @Sendable (Message) -> Void,
                 errorOutput: @escaping @Sendable (Message) -> Void,
                 runForeground: @escaping @Sendable (ConnectIntent, Account, LifecycleLock) async -> Int32) {
        self.root = root
        self.clock = clock
        self.system = system
        self.jobs = jobs
        self.policy = policy
        self.executable = executable
        self.output = output
        self.errorOutput = errorOutput
        self.runForeground = runForeground
    }
}

struct LaunchFailure: MessageError {
    let message: Message
    init(_ message: Message) { self.message = message }
    static let closed = Self("The VPN launch channel closed unexpectedly.")
    static let invalid = Self("The VPN launch channel received an invalid message.")
    static let timeout = Self("The VPN controller did not respond in time.")
}

func deadlineTask(clock: any SessionClock, until deadline: ContinuousClock.Instant, _ expired: @escaping @MainActor @Sendable () -> Void) -> Task<Void, Never> {
    Task { @MainActor in
        do { try await clock.sleep(until: deadline) } catch { return }
        if !Task.isCancelled { expired() }
    }
}

@MainActor final class StartupObservation {
    typealias Channel = MessageChannel<LaunchReply, LaunchRequest>
    private let env: LauncherEnvironment, verbosity: AppVerbosity
    private var signals: SessionSignals?, channel: Channel?, pendingSignals: [Int32] = []
    private var timer: Task<Void, Never>?, expires: ContinuousClock.Instant?
    private var signIn = false, cancellation: Int32?, result: Int32?, observer: CheckedContinuation<Int32, Never>?

    init(env: LauncherEnvironment, verbosity: AppVerbosity) {
        self.env = env
        self.verbosity = verbosity
        signals = SessionSignals([SIGINT, SIGHUP, SIGTERM]) { [weak self] in self?.signalReceived($0) }
    }

    func begin(on channel: Channel) {
        self.channel = channel
        setDeadline(.seconds(90))
        channel.activate { [weak self] frame in
            MainActor.assumeIsolated {
                if let fd = frame.descriptor { Darwin.close(fd); self?.endError(LaunchFailure.invalid.message) }
                else { self?.received(frame.message) }
            }
        } onClose: { [weak self] in MainActor.assumeIsolated { self?.closed() } }
        for signal in pendingSignals { signalReceived(signal) }
        pendingSignals = []
    }

    private func received(_ reply: LaunchReply) {
        if let expires, env.clock.now >= expires { expired() }
        guard result == nil else { return }
        switch reply {
        case .adopted: endError(LaunchFailure.invalid.message)
        case .authenticationPending:
            if !signIn && cancellation == nil {
                signIn = true
                if verbosity.includes(.info) { env.output("Waiting for browser sign-in.") }
                setDeadline(.seconds(1980))
            }
        case .outcome(let outcome):
            switch outcome {
            case .connected:
                if verbosity.includes(.info) { env.output("Connected.") }
                finish(0)
            case .cancelled: endError(cancellation == SIGINT ? "The connection attempt was cancelled." : "The VPN did not connect in time, so the attempt was cancelled.")
            case .stopped: endError("The VPN session ended before connecting.")
            case .failed(let reason): endError(reason)
            }
        }
    }

    private func closed() {
        if result == nil {
            endError(cancellation == nil ? "Lost contact with the VPN controller before it reported a result. Check ovpnstatus."
                     : "The VPN controller did not confirm that the attempt was cancelled. Check ovpnstatus.")
        }
    }

    private func setDeadline(_ interval: Duration) {
        timer?.cancel()
        let end = env.clock.now + interval
        expires = end
        timer = deadlineTask(clock: env.clock, until: end) { [weak self] in self?.expired() }
    }

    private func expired() {
        if cancellation == nil { cancel(0) }
        else { endError("The VPN controller did not confirm that the attempt was cancelled. Check ovpnstatus.") }
    }

    private func signalReceived(_ signal: Int32) {
        guard result == nil else { return }
        if channel == nil {
            if !pendingSignals.contains(signal) { pendingSignals.append(signal) }
        } else if signal != SIGINT { finish(0) }
        else if cancellation == nil { cancel(signal) }
    }

    private func cancel(_ signal: Int32) {
        cancellation = signal
        channel?.send(.cancel)
        setDeadline(.seconds(15))
    }

    private func endError(_ message: Message) {
        env.errorOutput(message)
        finish(1)
    }

    private func finish(_ status: Int32) {
        result = status
        timer?.cancel()
        channel?.close()
        observer?.resume(returning: status)
        observer = nil
    }

    func observe() async -> Int32 {
        if let result { return result }
        return await withCheckedContinuation { observer = $0 }
    }
}

@MainActor private final class DetachedLaunch {
    private let env: LauncherEnvironment, intent: ConnectIntent, lock: LifecycleLock, deadline: ContinuousClock.Instant
    private var listener: SocketListener?, channel: StartupObservation.Channel?, timer: Task<Void, Never>?
    private var handshake: CheckedContinuation<Void, any Error>?

    init(_ intent: ConnectIntent, lock: LifecycleLock, env: LauncherEnvironment) {
        self.intent = intent
        self.env = env
        self.lock = lock
        deadline = env.clock.now + .seconds(30)
    }

    func handOff() async throws -> StartupObservation {
        let observation = StartupObservation(env: env, verbosity: intent.verbosity)
        let fd = try LocalSocket.listen(name: StateRoot.launchSocketName, in: env.root, holding: lock)
        listener = SocketListener(fd) { [weak self] in self?.accept($0, observation: observation) }
        listener?.pause()
        let submit = Task.detached { [env, deadline, lock] in
            try env.jobs.submit(.controller, arguments: [env.executable, "controller"], holding: lock, until: deadline)
        }
        do {
            try await withCheckedThrowingContinuation { handshake in
                self.handshake = handshake
                timer = deadlineTask(clock: env.clock, until: deadline) { [weak self] in self?.fail(LaunchFailure.timeout) }
                Task {
                    do {
                        try await submit.value
                        listener?.resume()
                    } catch { fail(error) }
                }
            }
        } catch {
            _ = await submit.result
            throw error
        }
        return observation
    }

    private func accept(_ fd: Int32, observation: StartupObservation) {
        do {
            guard let peer = try LocalSocket.accept(fd, in: env.root) else { return }
            listener = nil
            let channel = try StartupObservation.Channel(owning: peer, maximumFrameBytes: 65536, queue: .main)
            guard try channel.peer().executablePath?.utf8.elementsEqual(env.executable.utf8) == true else {
                throw LaunchFailure("The VPN launch channel was opened by an unexpected process.")
            }
            self.channel = channel
            var bytes: Int32 = 0, size = socklen_t(MemoryLayout<Int32>.size)
            guard getsockopt(peer, SOL_SOCKET, SO_NREAD, &bytes, &size) == 0 else { throw SystemFailure() }
            guard bytes == 0 else { throw LaunchFailure.invalid }
            guard env.clock.now < deadline else { throw LaunchFailure.timeout }
            try LocalSocket.unlink(name: StateRoot.launchSocketName, in: env.root)
            channel.send(.handoff(intent), descriptor: lock.descriptor)
            Task {
                var it = channel.frames().makeAsyncIterator()
                let frame = await it.next()
                if let extra = frame?.descriptor { Darwin.close(extra); fail(LaunchFailure.invalid); return }
                guard let handshake else { return }
                guard env.clock.now < deadline else { fail(LaunchFailure.timeout); return }
                guard let frame else { fail(LaunchFailure.closed); return }
                guard frame.message == .adopted else { fail(LaunchFailure.invalid); return }
                self.handshake = nil
                timer?.cancel()
                observation.begin(on: channel)
                handshake.resume()
            }
        } catch { fail(error) }
    }

    private func fail(_ error: any Error) {
        guard let handshake else { return }
        self.handshake = nil
        timer?.cancel()
        listener = nil
        channel?.close()
        handshake.resume(throwing: error)
    }
}

@MainActor package enum Launcher {
    typealias Client = MessageChannel<ControlReply, ControlRequest>
    private enum Admission { case done(Int32), observe(StartupObservation) }

    package static func adopt(in root: StateRoot) async throws -> (ConnectIntent, LifecycleLock, MessageChannel<LaunchRequest, LaunchReply>) {
        let fd = try LocalSocket.connect(name: StateRoot.launchSocketName, in: root)
        return try await adopt(on: MessageChannel(owning: fd, maximumFrameBytes: 65536, queue: .main), in: root)
    }

    static func adopt(on channel: MessageChannel<LaunchRequest, LaunchReply>, in root: StateRoot) async throws -> (ConnectIntent, LifecycleLock, MessageChannel<LaunchRequest, LaunchReply>) {
        do {
            var iterator = channel.frames().makeAsyncIterator()
            guard let frame = await iterator.next() else { throw LaunchFailure.closed }
            guard case .handoff(let intent) = frame.message, let fd = frame.descriptor else {
                if let fd = frame.descriptor { Darwin.close(fd) }
                throw LaunchFailure.invalid
            }
            let lock = try LifecycleLock(adopting: fd, in: root)
            channel.send(.adopted)
            return (intent, lock, channel)
        } catch { channel.close(); throw error }
    }

    package static func connect(_ intent: ConnectIntent, explicitConfigPath: String?, invoker: Account, foreground: Bool,
                                environment env: LauncherEnvironment) async -> Int32 {
        do {
            switch try await admit(intent, path: explicitConfigPath, owner: invoker, foreground: foreground, env: env) {
            case .done(let status): return status
            case .observe(let launch): return await launch.observe()
            }
        } catch { env.errorOutput(Message(error)); return 1 }
    }

    private enum Access { case lock(LifecycleLock), client(Client) }

    private static func access(_ env: LauncherEnvironment) async throws -> Access {
        do { return .lock(try LifecycleLock(in: env.root)) } catch LifecycleLockError.busy {}
        let fd: Int32
        do { fd = try LocalSocket.connect(name: StateRoot.controlSocketName, in: env.root) }
        catch let failure as SystemFailure where failure.code == ENOENT || failure.code == ECONNREFUSED {
            let deadline = env.clock.now + .milliseconds(500)
            do {
                let changes = try directoryChanges(env.root)
                await withTaskGroup(of: Void.self) { group in
                    group.addTask { var iterator = changes.makeAsyncIterator(); _ = await iterator.next() }
                    group.addTask { try? await env.clock.sleep(until: deadline) }
                    _ = await group.next()
                    group.cancelAll()
                }
            } catch let missing as SystemFailure where missing.code == ENOENT { try await env.clock.sleep(until: deadline) }
            return .lock(try LifecycleLock(in: env.root))
        }
        return .client(try Client(owning: fd, maximumFrameBytes: 4096, queue: .main))
    }

    private static func directoryChanges(_ root: StateRoot) throws -> AsyncStream<Void> {
        try root.withStateDirectory(create: false) { SystemEvents.directoryChanges($0, queue: .global()) }
    }

    private static func admit(_ intent: ConnectIntent, path: String?, owner: Account, foreground: Bool,
                              env: LauncherEnvironment) async throws -> Admission {
        switch try await access(env) {
        case .client(let channel):
            defer { channel.close() }
            let deadline = env.clock.now + .seconds(8)
            let timer = deadlineTask(clock: env.clock, until: deadline) { channel.close() }
            defer { timer.cancel() }
            channel.send(.connect(mode: intent.tunnelMode, configPath: path))
            var iterator = channel.frames().makeAsyncIterator()
            let frame = await iterator.next()
            guard env.clock.now < deadline else {
                if let fd = frame?.descriptor { Darwin.close(fd) }
                throw LaunchFailure("Timed out waiting for the mode switch. Check ovpnstatus for the pending mode.")
            }
            guard let frame else { throw LaunchFailure.closed }
            if let fd = frame.descriptor { Darwin.close(fd); throw LaunchFailure.invalid }
            return .done(try modeReply(frame.message, target: intent.tunnelMode, env: env))
        case .lock(let lock):
            StatusStore.remove(for: owner, in: env.root)
            if case .absent = JournalStore.read(in: env.root) {} else {
                env.output("Restoring routes and DNS from the previous session before reconnecting.")
                _ = try await recover(lock, force: false, env: env)
            }
            try await removeJobs(lock, env)
            if foreground {
                try LocalSocket.unlink(name: StateRoot.launchSocketName, in: env.root)
                return .done(await env.runForeground(intent, owner, lock))
            }
            if intent.verbosity.includes(.info) { env.output("Starting VPN in \(intent.tunnelMode.modeDescription) mode.") }
            let launch = DetachedLaunch(intent, lock: lock, env: env)
            do { return .observe(try await launch.handOff()) }
            catch {
                var errors = [Message(error)]
                do {
                    try await removeJobs(lock, env)
                    if case .absent = JournalStore.read(in: env.root) {} else { _ = try await recover(lock, force: false, env: env) }
                } catch { errors.append(Message(error)) }
                do { try LocalSocket.unlink(name: StateRoot.launchSocketName, in: env.root) }
                catch { errors.append(Message(error)) }
                errors.forEach(env.errorOutput)
                return .done(1)
            }
        }
    }

    private static func removeJobs(_ lock: LifecycleLock, _ env: LauncherEnvironment) async throws {
        let deadline = env.clock.now + .seconds(10)
        try await Task.detached { try env.jobs.removeAll(holding: lock, until: deadline) }.value
    }

    private static func modeReply(_ reply: ControlReply, target: AppTunnelMode, env: LauncherEnvironment) throws -> Int32 {
        let text: Message
        switch reply {
        case .alreadyConnected(let mode): text = "Already connected in \(mode.modeDescription) mode."
        case .alreadyConnecting(let mode): text = "A VPN session is already connecting in \(mode.modeDescription) mode."
        case .queuedUntilConnected(let mode): text = SessionPresentation.queuedUntilConnectedDetail(for: mode)
        case .pendingCancelled(let mode, let connected):
            text = connected ? "Cancelled the pending mode switch. Staying in \(mode.modeDescription) mode."
                : "Cancelled the pending mode switch. The VPN is connecting in \(mode.modeDescription) mode."
        case .applied(let mode): text = "Switched to \(mode.modeDescription) mode."
        case .deferred(let detail): text = detail
        case .rolledBack(let detail): throw LaunchFailure("The switch to \(target.modeDescription) mode failed: \(detail)")
        case .superseded: throw LaunchFailure("The mode request has been superseded.")
        case .configMismatch: throw LaunchFailure("A VPN session is already running with a different config file. Disconnect first to switch config files.")
        case .stopping: throw LaunchFailure("A VPN session is disconnecting. Wait a moment and retry.")
        case .failed(let detail): throw LaunchFailure(detail)
        default: throw LaunchFailure.invalid
        }
        env.output(text)
        return 0
    }

    package static func disconnect(force: Bool, invoker: Account, environment env: LauncherEnvironment) async -> Int32 {
        do {
            let lock: LifecycleLock, lostReply: Bool
            switch try await access(env) {
            case .lock(let acquired): lock = acquired; lostReply = false
            case .client(let channel):
                defer { channel.close() }
                channel.send(.stop)
                var iterator = channel.frames().makeAsyncIterator()
                var stopping = false, stopped = false, recovery: Message?
                while let frame = await iterator.next() {
                    if let fd = frame.descriptor { Darwin.close(fd); throw LaunchFailure.invalid }
                    switch frame.message {
                    case .stopping where !stopping: stopping = true; env.output("Disconnecting.")
                    case .stopped(let detail) where stopping && !stopped: stopped = true; recovery = detail
                    default: throw LaunchFailure.invalid
                    }
                }
                if stopped {
                    if let recovery { throw LaunchFailure(SessionPresentation.recoveryMessage(recovery, executable: env.root.executable.path(percentEncoded: false))) }
                    env.output("Disconnected.")
                    return 0
                }
                let deadline = env.clock.now + .seconds(20)
                lock = try await waitForLock(env, until: deadline)
                lostReply = true
            }
            StatusStore.remove(for: invoker, in: env.root)
            let outcome = try await recover(lock, force: force, env: env)
            try await removeJobs(lock, env)
            try LocalSocket.unlink(name: StateRoot.launchSocketName, in: env.root)
            switch outcome {
            case .nothing where lostReply: env.output("Disconnected.")
            case .nothing: throw LaunchFailure("No active cwru-ovpn session was found.")
            case .restored: env.output("Removed stale recovery state.")
            default: break
            }
            return 0
        } catch { env.errorOutput(Message(error)); return 1 }
    }

    private static func waitForLock(_ env: LauncherEnvironment, until deadline: ContinuousClock.Instant) async throws -> LifecycleLock {
        let stream = try directoryChanges(env.root)
        return try await withThrowingTaskGroup(of: LifecycleLock.self) { group in
            group.addTask {
                var iterator = stream.makeAsyncIterator()
                repeat {
                    do { return try LifecycleLock(in: env.root) } catch LifecycleLockError.busy {}
                } while await iterator.next() != nil
                throw LifecycleLockError.busy
            }
            group.addTask {
                try await env.clock.sleep(until: deadline)
                do { return try LifecycleLock(in: env.root) } catch LifecycleLockError.busy {
                    throw LaunchFailure("The VPN controller is still shutting down. Check ovpnstatus in a moment.")
                }
            }
            defer { group.cancelAll() }
            return try await group.next()!
        }
    }

    private static func recover(_ lock: LifecycleLock, force: Bool, env: LauncherEnvironment) async throws -> RecoveryOutcome {
        let outcome = await Recovery.run(holding: lock, renewDHCP: force, in: env.root, system: env.system, policy: env.policy, clock: env.clock)
        switch outcome {
        case .nothing, .restored: return outcome
        case .recoveryRequired(_, let reason):
            if force, case .loaded(_, let invalid) = JournalStore.read(in: env.root), invalid > 0 { break }
            throw LaunchFailure(SessionPresentation.recoveryMessage(reason, executable: env.root.executable.path(percentEncoded: false)))
        case .unreadable(let reason):
            guard force else { throw LaunchFailure("Could not read the recovery record: \(reason). Run sudo \"\(path: env.root.executable.path(percentEncoded: false))\" disconnect --force to remove managed resolver files and IPv6 blocks.") }
        }
        try Recovery.sweep(holding: lock, in: env.root, system: env.system)
        env.output("Removed managed resolver files, IPv6 blocks and the unreadable recovery record. DNS and IPv6 settings of the network service could not be verified. Check them in System Settings.")
        return outcome
    }
}

