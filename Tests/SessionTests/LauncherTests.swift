import Darwin
import Dispatch
import Foundation
import Model
@testable import Networking
@testable import Session
import Synchronization
import SystemAccess
import TestSupport
import Testing

private final class Locked<Value: Sendable>: Sendable {
    private let storage: Mutex<Value>
    init(_ value: Value) { storage = Mutex(value) }
    func withLock<R>(_ body: (inout Value) -> R) -> R { storage.withLock { body(&$0) } }
}

private final class Inbox<Value: Sendable>: Sendable {
    let stream: AsyncStream<Value>, sink: AsyncStream<Value>.Continuation
    init() { (stream, sink) = AsyncStream.makeStream() }
    func put(_ value: Value) { sink.yield(value) }
    func next() async throws -> Value {
        try await withThrowingTaskGroup(of: Value.self) { group in
            group.addTask { [stream] in
                var iterator = stream.makeAsyncIterator()
                guard let value = await iterator.next() else { throw CancellationError() }
                return value
            }
            group.addTask { try await Task.sleep(for: .seconds(5)); throw SystemFailure(ETIMEDOUT) }
            defer { group.cancelAll() }
            return try await group.next()!
        }
    }
}

private func signalAction(_ number: Int32) throws -> sigaction {
    var value = sigaction()
    guard sigaction(number, nil, &value) == 0 else { throw SystemFailure() }
    return value
}
private func signalHandler(_ action: sigaction) -> UInt { unsafeBitCast(action.__sigaction_u.__sa_handler, to: UInt.self) }

@MainActor private func finish(_ server: ControlServer) async throws {
    let done = Inbox<Void>()
    server.finish(until: .now + .seconds(2)) { done.put(()) }
    try await done.next()
}

private func flush<I, O>(_ channel: MessageChannel<I, O>) async {
    await withCheckedContinuation { done in channel.finish(until: .now + .seconds(2)) { done.resume() } }
}

private func intent(_ uid: uid_t) -> ConnectIntent {
    ConnectIntent(owner: uid, profilePath: "/approved/profile.ovpn", configFilePath: nil,
                  configuration: .defaults, verbosity: .daily, tunnelMode: .split)
}

@MainActor private final class HostFixture {
    typealias Peer = MessageChannel<UIUpdate, UIRequest>
    enum Event: Equatable, Sendable { case ready(Message?), lost, action(UIAction), finished }
    let root: StateRoot, owner: Account, lock: LifecycleLock, session = UUID(), clock = ManualClock()
    let submissions = Inbox<Void>(), events = Inbox<Event>(), jobCount = Locked(0)
    let host: UserInterfaceHost
    private(set) var transcript: [Event] = []

    init(_ root: StateRoot, _ owner: Account, timerClock: (any SessionClock)? = nil, job: @escaping @Sendable () throws -> Void = {}) throws {
        self.root = root
        self.owner = owner
        lock = try LifecycleLock(in: root)
        let jobs = ScriptedJobs { [jobCount, submissions, session] call, _, _ in
            guard case .submitInterface(let uid, let args) = call else { throw SystemFailure(EINVAL) }
            #expect(uid == owner.uid && args == ["/fixture/controller", "ui", "--session", session.uuidString])
            jobCount.withLock { $0 += 1 }
            submissions.put(())
            try job()
        }
        host = UserInterfaceHost(root: root, jobs: jobs, clock: timerClock ?? clock, executable: "/fixture/controller")
    }

    func start(as account: Account? = nil) {
        host.start(for: account ?? owner, session: session, holding: lock) { [self] event in
            switch event {
            case .interfaceReady(let m): record(.ready(m))
            case .interfaceLost: record(.lost)
            case .interface(let a): record(.action(a))
            default: Issue.record("Unexpected interface event")
            }
        }
    }

    func record(_ event: Event) { transcript.append(event); events.put(event) }
    func peer() throws -> Peer { try Peer(owning: LocalSocket.connectInterface(in: root), maximumFrameBytes: 16384, queue: .main) }
    func isAbsent() throws -> Bool { try Fixtures.entryIsAbsent(at: root.interfaceSocket.path(percentEncoded: false)) }

    func connected() async throws -> Peer {
        start()
        let channel = try peer()
        channel.send(.hello(session: session))
        try #require(try await events.next() == .ready(nil))
        #expect(try isAbsent())
        return channel
    }

    func finish(_ alert: Alert?) { host.finish(alert, until: .now + .seconds(2)) { [self] in record(.finished) } }
    nonisolated static let alert = Alert(style: .critical, message: "Recovery needed.")
}

private func socketOption(_ fd: Int32, _ option: Int32, _ value: Int32) throws {
    var value = value
    guard setsockopt(fd, SOL_SOCKET, option, &value, socklen_t(MemoryLayout.size(ofValue: value))) == 0 else { throw SystemFailure() }
}

private func pollEvents(_ fd: Int32, _ events: Int16, until deadline: ContinuousClock.Instant) async throws -> Int16 {
    try await Task.detached {
        var item = pollfd(fd: fd, events: events, revents: 0)
        while true {
            let remaining = ContinuousClock.now.duration(to: deadline)
            guard remaining > .zero else { throw SystemFailure(ETIMEDOUT) }
            let parts = remaining.components
            let ms = Int32(parts.seconds * 1000 + (parts.attoseconds + 999_999_999_999_999) / 1_000_000_000_000_000)
            let count = poll(&item, 1, ms)
            if count == 1 {
                guard ContinuousClock.now < deadline else { throw SystemFailure(ETIMEDOUT) }
                return item.revents
            }
            if count == 0 { throw SystemFailure(ETIMEDOUT) }
            if errno != EINTR { throw SystemFailure() }
        }
    }.value
}

private func awaitWritable(_ fd: Int32) async throws {
    let events = try await pollEvents(fd, Int16(POLLOUT), until: .now + .seconds(5))
    guard events & Int16(POLLOUT) != 0, events & Int16(POLLHUP | POLLERR | POLLNVAL) == 0 else { throw SystemFailure(EIO) }
}

private func requireEmptySendBufferForWritability(_ fd: Int32) throws {
    var capacity: Int32 = 0, length = socklen_t(MemoryLayout<Int32>.size)
    try #require(getsockopt(fd, SOL_SOCKET, SO_SNDBUF, &capacity, &length) == 0)
    try socketOption(fd, SO_SNDLOWAT, capacity)
}

@Suite(.serialized) @MainActor struct LauncherTests {
    @Test func greetingsAndTerminal() async throws {
        try await Fixtures.withSessionRoot { root, owner in
            let bootstrap = DispatchSemaphore(value: 0)
            let f = try await HostFixture(root, owner) {
                guard bootstrap.wait(timeout: .now() + .seconds(5)) == .success else { throw SystemFailure(ETIMEDOUT) }
            }
            await f.start()
            let early = try await f.peer()
            early.close()
            bootstrap.signal()
            for bad in ["UUID", "action", "right"] {
                let ch = try await f.peer()
                switch bad {
                case "UUID": ch.send(.hello(session: UUID()))
                case "action": ch.send(.action(.disconnect))
                default: ch.send(.hello(session: f.session), descriptor: f.lock.descriptor)
                }
                #expect(try await readReply(ch) == nil)
            }
            let fd = try LocalSocket.connectInterface(in: root)
            let connected = try HostFixture.Peer(owning: fd, maximumFrameBytes: 16384, queue: .main)
            connected.send(.hello(session: f.session))
            try #require(try await f.events.next() == .ready(nil))
            #expect(try await f.isAbsent())
            connected.send(.action(.retrySignIn))
            #expect(try await f.events.next() == .action(.retrySignIn))
            try requireEmptySendBufferForWritability(fd)
            try socketOption(fd, SO_RCVBUF, 4096)
            let alerts = (0..<24).map { i in
                Alert(style: .warning, message: "\(i) \(path: String(repeating: "x", count: 900))")
            }
            try await MainActor.run {
                for alert in alerts { f.host.send(.alert(alert)) }
                f.finish(HostFixture.alert)
                try Fixtures.sendPacket(packet(UIRequest.action(.disconnect)), to: fd)
                var writable = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                try #require(poll(&writable, 1, 0) == 0)
            }
            try await awaitWritable(fd)
            #expect(await f.transcript == [.ready(nil), .action(.retrySignIn)])
            for alert in alerts { try #require(try await readReply(connected) == .alert(alert)) }
            #expect(try await readReply(connected) == .terminal(HostFixture.alert))
            #expect(try await readReply(connected) == nil)
            #expect(try await f.events.next() == .finished)
            #expect(await f.transcript == [.ready(nil), .action(.retrySignIn), .finished])
        }
    }

    @Test(arguments: ["replace", "nil", "silent"]) func lostHelper(_ action: String) async throws {
        try await Fixtures.withSessionRoot { root, owner in
            let f = try await HostFixture(root, owner)
            if action == "replace" { f.clock.advance(by: .seconds(-60)) }
            let first = try await f.connected()
            first.send(.hello(session: f.session))
            try #require(try await f.events.next() == .lost)
            #expect(try await readReply(first) == nil)
            await f.host.send(.alert(HostFixture.alert))
            await f.finish(action == "nil" ? nil : HostFixture.alert)
            if action != "nil" {
                let replacement = try await f.peer()
                if action == "silent" { f.clock.advance(by: .seconds(10)) }
                else {
                    replacement.send(.hello(session: f.session))
                    #expect(try await readReply(replacement) == .terminal(HostFixture.alert))
                }
                #expect(try await readReply(replacement) == nil)
            }
            #expect(try await f.events.next() == .finished)
            #expect(f.jobCount.withLock { $0 } == (action == "nil" ? 1 : 2))
            #expect(try await f.isAbsent())
            #expect(await f.transcript == [.ready(nil), .lost, .finished])
        }
    }

    @Test(arguments: [true, false]) func neverStarted(alert: Bool) async throws {
        try await Fixtures.withSessionRoot { root, owner in
            let f = try await HostFixture(root, owner)
            await f.host.send(.alert(HostFixture.alert))
            await f.finish(alert ? HostFixture.alert : nil)
            #expect(try await f.events.next() == .finished)
            #expect(await f.transcript == [.finished] && f.jobCount.withLock { $0 } == 0)
            #expect(try await f.isAbsent())

        }
    }

    @Test(arguments: [true, false]) func finishDuringStart(alert: Bool) async throws {
        try await Fixtures.withSessionRoot { root, owner in
            let gate = DispatchSemaphore(value: 0)
            let f = try await HostFixture(root, owner) {
                guard gate.wait(timeout: .now() + .seconds(5)) == .success else { throw SystemFailure(ETIMEDOUT) }
            }
            await f.start()
            let candidate = try await f.peer()
            try await f.submissions.next()
            await f.host.send(.alert(HostFixture.alert))
            await f.finish(alert ? HostFixture.alert : nil)
            #expect(try await f.isAbsent())
            #expect(throws: SystemFailure(ENOENT)) { try OwnedSocket(LocalSocket.connectInterface(in: root)) }
            #expect(try await readReply(candidate) == nil)
            #expect(await f.transcript.isEmpty)
            gate.signal()
            #expect(try await f.events.next() == .finished)
            #expect(await f.transcript == [.finished] && f.jobCount.withLock { $0 } == 1)
        }
    }

    @Test(arguments: ["uid", "bootstrap", "silent"]) func startFailure(_ reason: String) async throws {
        try await Fixtures.withSessionRoot { root, owner in
            let f = try await HostFixture(root, owner) { if reason == "bootstrap" { throw SystemFailure(EACCES) } }
            let rootOwner = Account(uid: 0, gid: 0, name: "root", home: owner.home, shell: owner.shell)
            await f.start(as: reason == "uid" ? rootOwner : nil)
            let expected: Message
            if reason == "uid" { expected = "The VPN user interface requires a logged-in macOS user." }
            else if reason == "silent" {
                let silent = try await f.peer()
                try await f.submissions.next()
                f.clock.advance(by: .seconds(10))
                #expect(try await readReply(silent) == nil)
                expected = "The VPN menu and sign-in process did not connect in time."
            } else { expected = "The VPN menu and sign-in process could not start: \(Message(SystemFailure(EACCES))) It needs the desktop login session of the user who runs the command." }
            #expect(try await f.events.next() == .ready(expected))
            #expect(try await f.isAbsent())
            await f.finish(HostFixture.alert)
            #expect(try await f.events.next() == .finished)
            #expect(f.jobCount.withLock { $0 } == (reason == "uid" ? 0 : 1))
        }
    }
}

private final class ObservedClock: SessionClock, Sendable {
    let manual = ManualClock(), sleeps = Inbox<ContinuousClock.Instant>()
    let gate = Locked<AsyncStream<Void>?>(nil)
    private let realTimeOffset = Mutex<Duration?>(nil)
    var now: ContinuousClock.Instant { realTimeOffset.withLock { offset in offset.map { .now + $0 } ?? manual.now } }
    var wallNow: Date { manual.wallNow }

    func resumeTime() {
        realTimeOffset.withLock { $0 = ContinuousClock.now.duration(to: manual.now + .seconds(1)) }
        manual.advance(by: .seconds(1))
    }

    func sleep(until deadline: ContinuousClock.Instant) async throws {
        let held = gate.withLock { $0 }
        sleeps.put(deadline)
        if let held { for await _ in held {} }
        if let offset = realTimeOffset.withLock({ $0 }) {
            try await ContinuousClock().sleep(until: deadline - offset)
        } else {
            try await manual.sleep(until: deadline)
        }
    }
    func armed(for seconds: Int) async throws {
        let expected = now + .seconds(seconds)
        while try await sleeps.next() != expected {}
    }
}

private final class LaunchFixture: Sendable {
    typealias Peer = MessageChannel<LaunchRequest, LaunchReply>
    enum Activity: Sendable { case peer(Peer), ended(Int32) }
    let observations = Inbox<ScriptedSignals.Observation>()
    let clock: ObservedClock, activities: Inbox<Activity>, transcript = Locked([String]())
    let token = Locked<UUID?>(nil), foreign = Locked<Process?>(nil), loadedJobs = Locked(Set<LaunchdJob>())
    let peerFD = Locked<Int32>(-1), completed = Locked<Int32?>(nil)
    let removals = Mutex(0), root: StateRoot, owner: Account, system: FakeSystemNetwork, exe: String

    init(_ root: StateRoot, _ owner: Account) throws {
        self.root = root
        self.owner = owner
        activities = Inbox()
        clock = ObservedClock()
        system = try FakeSystemNetwork(root: root)
        exe = try Invoker.executablePath()
    }

    func environment(jobs: any JobLaunching, foreground: @escaping @Sendable (ConnectIntent, Account, LifecycleLock) async -> Int32 = { _, _, _ in preconditionFailure() }) -> LauncherEnvironment {
        LauncherEnvironment(root: root, clock: clock, signals: ScriptedSignals { [observations] in observations.put($0) }, system: system, jobs: jobs, policy: .fixed, executable: exe,
                            output: { [transcript] message in transcript.withLock { $0.append(message.text) } },
                            errorOutput: { [transcript] message in transcript.withLock { $0.append(message.text) } },
                            runForeground: foreground)
    }

    func jobs(_ variant: String, onSubmit: @escaping @Sendable () throws -> Void = {}) -> ScriptedJobs {
        ScriptedJobs { [self] call, lock, _ in
            switch call {
            case .submit(.controller, let args):
                try onSubmit()
                #expect(args == [exe, "controller"])
                _ = loadedJobs.withLock { $0.insert(.controller) }
                if variant == "foreign" {
                    let p = Process()
                    p.executableURL = URL(filePath: "/usr/bin/nc")
                    p.arguments = ["-U", root.stateDirectory.appending(path: StateRoot.launchSocketName, directoryHint: .notDirectory).path(percentEncoded: false)]
                    p.standardInput = Pipe()
                    p.standardOutput = FileHandle.nullDevice
                    try p.run()
                    foreign.withLock { $0 = p }
                    return
                }
                let socket = try OwnedSocket(LocalSocket.connect(name: StateRoot.launchSocketName, in: root))
                peerFD.withLock { $0 = socket.descriptor }
                if variant == "early" {
                    try Fixtures.sendPacket(packet(LaunchReply.adopted(token: UUID())), to: socket.descriptor)
                }
                let ch = try Peer(owning: socket.take(), maximumFrameBytes: 65536, queue: .main)
                if variant == "wrong" { _ = try projection(root, owner) }
                if variant == "late" {
                    _ = loadedJobs.withLock { $0.insert(.watchdog) }
                    try JournalStore.write(Journal(session: UUID(), owner: owner.uid), durable: true, in: root, holding: lock)
                }
                activities.put(.peer(ch))
            case .removeAll:
                loadedJobs.withLock { $0.removeAll() }
                removals.withLock { $0 += 1 }
            default: throw SystemFailure(EINVAL)
            }
        }
    }

    func launch(_ variant: String, onSubmit: @escaping @Sendable () throws -> Void = {}) {
        let env = environment(jobs: jobs(variant, onSubmit: onSubmit))
        Task { [self] in
            let status = await Launcher.connect(intent(owner.uid), explicitConfigPath: nil, invoker: owner, foreground: false, environment: env)
            completed.withLock { $0 = status }
            activities.put(.ended(status))
        }
    }

    @discardableResult func ready() async throws -> ScriptedSignals.Observation {
        let source = try await observations.next()
        await source.ready()
        return source
    }

    func checkHeld() throws {
        #expect(completed.withLock { $0 } == nil && removals.withLock { $0 } == 1)
        var readiness = pollfd(fd: peerFD.withLock { $0 }, events: Int16(POLLIN), revents: 0)
        try #require(poll(&readiness, 1, 0) == 0)
    }

    func peer() async throws -> Peer {
        guard case .peer(let peer) = try await activities.next() else { throw LaunchFailure("Launcher ended before handoff.") }
        return peer
    }
    func status() async throws -> Int32 {
        guard case .ended(let status) = try await activities.next() else { throw SystemFailure(EINVAL) }
        return status
    }
    func handoff() async throws -> Peer {
        let channel = try await peer()
        let frame = try #require(try await readFrame(channel))
        let fd = try #require(frame.descriptor)
        defer { close(fd) }
        guard case .handoff(let value, let issued) = frame.message else { throw SystemFailure(EINVAL) }
        token.withLock { $0 = issued }
        #expect(value == intent(owner.uid))
        return channel
    }
}

extension LauncherTests {
    @Test(arguments: ["partial", "none", "cancel", "no-right", "bad-right"]) func adoptionByState(_ variant: String) async throws {
        try await Fixtures.withSessionRoot { root, owner in
            var lock: LifecycleLock? = try LifecycleLock(in: root)
            let listener = try LocalSocket.listen(name: StateRoot.launchSocketName, in: root, holding: lock!)
            defer { close(listener) }
            let controllerFD = try LocalSocket.connect(name: StateRoot.launchSocketName, in: root)
            let channel = try MessageChannel<LaunchRequest, LaunchReply>(owning: controllerFD, maximumFrameBytes: 65536, queue: .main)
            let peer = try OwnedSocket(#require(try LocalSocket.accept(listener, in: root)))
            let token = UUID()
            let request: LaunchRequest = variant == "cancel" ? .cancel : .handoff(intent(owner.uid), token: token)
            var bytes = try packet(request)
            if variant == "partial" { bytes = bytes.prefix(4 + (bytes.count - 4) / 2) }
            if variant != "none" {
                let rights = variant == "no-right" ? [] : [variant == "bad-right" ? listener : lock!.descriptor]
                try Fixtures.sendPacket(bytes, to: peer.descriptor, rights: rights)
            }
            close(peer.take())
            lock = nil
            await #expect(throws: (any Error).self) { try await Launcher.adopt(on: channel, in: root) }
            let released = try await Fixtures.releasedLock(in: root)
            defer { withExtendedLifetime(released) {} }
            #expect(try FileManager.default.contentsOfDirectory(atPath: directoryPath(root.stateDirectory)) == [StateRoot.launchSocketName])
        }
    }

    @Test(arguments: ["early", "foreign", "late", "wrong"]) func rejectedHandoffs(_ variant: String) async throws {
        try await Fixtures.withSessionRoot { root, owner in
            let f = try LaunchFixture(root, owner)
            defer {
                if let process = f.foreign.withLock({ $0 }) {
                    process.terminate()
                    process.waitUntilExit()
                }
            }
            let (gate, release) = AsyncStream<Void>.makeStream()
            if variant == "late" { f.clock.gate.withLock { $0 = gate } }
            defer { release.finish() }
            f.launch(variant)
            try await f.ready()
            if variant == "early" {
                let peer = try await f.peer()
                while let frame = try await readFrame(peer) { if let fd = frame.descriptor { close(fd) } }
            }
            if variant == "wrong" {
                let peer = try await f.handoff()
                peer.send(.adopted(token: UUID()))
                await flush(peer)
            }
            if variant == "late" {
                let peer = try await f.handoff()
                try await f.clock.armed(for: 30)
                f.clock.manual.advance(by: .seconds(30))
                let token = try #require(f.token.withLock { $0 })
                try Fixtures.sendPacket(packet(LaunchReply.adopted(token: token)) + packet(LaunchReply.outcome(.connected)), to: f.peerFD.withLock { $0 })
                #expect(try await readReply(peer) == nil)
            }
            #expect(try await f.status() == 1)
            #expect(f.removals.withLock { $0 } == 2)
            #expect(f.loadedJobs.withLock { $0.isEmpty })
            if variant == "wrong" { #expect(try status(root, owner) == nil) }
            let error = variant == "foreign" ? "The VPN launch channel was opened by an unexpected process." :
                (variant == "late" ? "The VPN controller did not respond in time." : "The VPN launch channel received an invalid message.")
            #expect(f.transcript.withLock { $0.last } == error)
            #expect(try Fixtures.entryIsAbsent(at: root.stateDirectory.appending(path: StateRoot.launchSocketName, directoryHint: .notDirectory).path(percentEncoded: false)))
            if case .absent = JournalStore.read(in: root) {} else { Issue.record("Failed transaction left a journal") }
        }
    }

    @Test(arguments: ["ordinary", "extended", "unconfirmed", "interrupt", "hangup"])
    func observationAndSignals(_ action: String) async throws {
        for variant in action == "interrupt" ? ["failed-interrupt", "interrupt"] : [action] {
            try await Fixtures.withSessionRoot { root, owner in
                let f = try LaunchFixture(root, owner)
                let inHandoff = ["interrupt", "hangup", "failed-interrupt"].contains(variant)
                let ch: LaunchFixture.Peer
                if inHandoff {
                    f.launch(variant)
                    let source = try await f.ready()
                    ch = try await f.handoff()
                    await source.deliver(variant == "hangup" ? SIGHUP : SIGINT)
                    try f.checkHeld()
                } else {
                    let (local, remote) = try OwnedSocket.pair()
                    let channel = try StartupObservation.Channel(owning: local.take(), maximumFrameBytes: 65536, queue: .main)
                    ch = try LaunchFixture.Peer(owning: remote.take(), maximumFrameBytes: 65536, queue: .main)
                    let observer = await StartupObservation(env: f.environment(jobs: ScriptedJobs { _, _, _ in Issue.record("Unexpected observer job") }), verbosity: .daily)
                    await observer.begin(on: channel)
                    Task { f.activities.put(.ended(await observer.observe())) }
                }
                if variant == "failed-interrupt" {
                    ch.close()
                    #expect(try await f.status() == 1)
                    #expect(f.removals.withLock { $0 } == 2)
                    #expect(f.transcript.withLock { $0.last } == "The VPN launch channel closed unexpectedly.")
                    return
                }
                if inHandoff { ch.send(.adopted(token: try #require(f.token.withLock { $0 }))) }
                if variant == "hangup" {
                    #expect(try await f.status() == 0)
                    #expect(try await readReply(ch) == nil)
                    return
                }
                if !inHandoff {
                    try await f.clock.armed(for: 90)
                    if variant == "extended" {
                        ch.send(.authenticationPending)
                        try await f.clock.armed(for: 1980)
                        f.clock.manual.advance(by: .seconds(100))
                        ch.send(.authenticationPending)
                        f.clock.manual.advance(by: .seconds(1880))
                    } else { f.clock.manual.advance(by: .seconds(90)) }
                }
                let cancel = try #require(try await readReply(ch))
                if case .cancel = cancel {} else { Issue.record("Missing cancel") }
                if variant == "unconfirmed" {
                    try await f.clock.armed(for: 15)
                    f.clock.manual.advance(by: .seconds(15))
                } else { ch.send(.outcome(variant == "ordinary" ? .connected : .cancelled)) }
                #expect(try await f.status() == (variant == "ordinary" ? 0 : 1))
                let lines = f.transcript.withLock { $0 }
                if variant == "extended" { #expect(lines.filter { $0 == "Waiting for browser sign-in." }.count == 1) }
                if variant == "interrupt" { #expect(lines.last == "The connection attempt was cancelled.") }
                if variant == "unconfirmed" { #expect(lines.last == "The VPN controller did not confirm that the attempt was cancelled. Check ovpnstatus.") }
            }
        }
    }
}


extension LauncherTests {
    @Test(arguments: [false, true]) func controlServerBoundAndWatchdog(crossing: Bool) async throws {
        try await Fixtures.withSessionRoot { root, _ in
            let lock = try LifecycleLock(in: root), session = UUID(), events = Locked([SessionEvent]())
            let server = try await ControlServer(root: root, lock: lock, session: session, executable: Invoker.executablePath()) { event in events.withLock { $0.append(event) } }
            func requireOnlyArmed() throws {
                let sequence = events.withLock { $0 }
                try #require(sequence.count == 1, "Expected only watchdogArmed, received \(sequence)")
                guard case .watchdogArmed = sequence[0] else { Issue.record("Expected watchdogArmed"); return }
            }
            func client() throws -> MessageChannel<ControlReply, ControlRequest> {
                try .init(owning: LocalSocket.connect(name: StateRoot.controlSocketName, in: root), maximumFrameBytes: 4096, queue: .main)
            }
            let wrong = try client()
            wrong.send(.watchdogHello(session: UUID()))
            #expect(try await readReply(wrong) == nil)
            let fd = try LocalSocket.connect(name: StateRoot.controlSocketName, in: root)
            let watchdog = try MessageChannel<ControlReply, ControlRequest>(owning: fd, maximumFrameBytes: 4096, queue: .main)
            watchdog.send(.watchdogHello(session: session))
            try #require(try await readReply(watchdog) == .armed)
            try requireOnlyArmed()
            let second = try client()
            second.send(.watchdogHello(session: session))
            #expect(try await readReply(second) == nil)
            let silent = try (0..<63).map { _ in
                try OwnedSocket(LocalSocket.connect(name: StateRoot.controlSocketName, in: root))
            }
            defer { withExtendedLifetime(silent) {} }
            let overflow = try client()
            try #require(try await readReply(overflow) == nil)
            var slots = silent.map { pollfd(fd: $0.descriptor, events: Int16(POLLOUT), revents: 0) }
            let count = nfds_t(slots.count)
            let ready = poll(&slots, count, 0)
            try #require(ready == count && slots.allSatisfy { $0.revents == Int16(POLLOUT) })
            await server.retireWatchdog()
            try #require(try await readReply(watchdog) == .retired)
            try await MainActor.run {
                var item = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                let count = poll(&item, 1, 0)
                try #require(count == 1 && item.revents == Int16(POLLOUT))
                if crossing { try Fixtures.sendPacket(packet(ControlRequest.stop), to: fd) }
            }
            if crossing { try #require(try await readReply(watchdog) == nil) }
            try await finish(server)
            if !crossing { try #require(try await readReply(watchdog) == nil) }
            try requireOnlyArmed()
            try LocalSocket.unlink(name: StateRoot.controlSocketName, in: root)
        }
    }

    @Test(arguments: [true, false]) func disconnectCompletion(replied: Bool) async throws {
        try await Fixtures.withSessionRoot { root, owner in
            var lock: LifecycleLock? = try LifecycleLock(in: root)
            let peers = Inbox<ControlPeer>()
            let listener = try await controlListener(root, lock!, peers)
            let f = try LaunchFixture(root, owner), jobs = ScriptedJobs { _, _, _ in }
            let task = Task { await Launcher.disconnect(force: false, invoker: owner, environment: f.environment(jobs: jobs)) }
            let channel = try await peers.next()
            let req = try #require(try await readReply(channel))
            if case .stop = req {} else { Issue.record("Missing stop") }
            channel.send(.stopping)
            if replied { channel.send(.stopped(recovery: nil)) }
            else { try JournalStore.write(Journal(session: UUID(), owner: owner.uid), durable: true, in: root, holding: lock!) }
            lock = nil
            f.clock.resumeTime()
            await flush(channel)
            #expect(await task.value == 0)
            #expect(f.transcript.withLock { $0 } == ["Disconnecting.", replied ? "Disconnected." : "Removed stale recovery state."])
            if case .absent = JournalStore.read(in: root) {} else { Issue.record("Lost reply left the journal behind") }
            withExtendedLifetime(listener) {}
        }
    }
}

extension LauncherTests {
    @Test(arguments: [true, false]) func abandonStartBeforeHello(withCandidate: Bool) async throws {
        try await Fixtures.withSessionRoot { root, owner in
            let f = try await HostFixture(root, owner)
            await f.start()
            try #require(try await !f.isAbsent())
            try await f.submissions.next()
            let peer = try await withCandidate ? f.peer() : nil
            await f.finish(HostFixture.alert)
            #expect(try await f.events.next() == .finished)
            #expect(try await f.isAbsent())
            if let peer { #expect(try await readReply(peer) == nil) }
            #expect(await f.transcript == [.finished] && f.jobCount.withLock { $0 } == 1)
        }
    }
}

private typealias ControlPeer = MessageChannel<ControlRequest, ControlReply>

@MainActor private func controlListener(_ root: StateRoot, _ lock: LifecycleLock, _ peers: Inbox<ControlPeer>) throws -> SocketListener {
    let listener = try LocalSocket.listen(name: StateRoot.controlSocketName, in: root, holding: lock)
    return SocketListener(listener) { fd in
        do {
            if let accepted = try LocalSocket.accept(fd, in: root) {
                peers.put(try ControlPeer(owning: accepted, maximumFrameBytes: 4096, queue: .main))
            }
        } catch { Issue.record("Control accept failed: \(error)") }
    }
}

private func projection(_ root: StateRoot, _ owner: Account) throws -> StatusProjection {
    _ = try root.withUserState(of: owner, create: true) { _ in () }
    let value = StatusProjection(session: UUID(), phase: .connected)
    try StatusStore.write(value, for: owner, in: root)
    return value
}

private func status(_ root: StateRoot, _ owner: Account) throws -> StatusProjection? {
    switch StatusStore.read(for: owner, in: root) {
    case .loaded(let value): return value
    case .absent: return nil
    case .invalid(let reason): throw LaunchFailure(reason)
    }
}

private func unreadableTranscript(_ root: StateRoot, connect: Bool) throws -> [String] {
    guard case .unreadable(let detail) = JournalStore.read(in: root) else { throw SystemFailure(EINVAL) }
    let error = "Could not read the recovery record: \(detail.text). Run sudo \"$CWRU_OVPN_BIN\" disconnect --force to remove managed resolver files and IPv6 blocks."
    return connect ? ["Restoring routes and DNS from the previous session before reconnecting.", error] : [error]
}

private func recoveryOnly(_ session: UUID) -> StatusProjection {
    StatusProjection(session: session, phase: .recoveryRequired, recoveryMessage: "The recovery record holds entries that are not valid.")
}

private func journal(_ kind: String, session: UUID, owner: uid_t, in root: StateRoot, holding lock: LifecycleLock) throws {
    if kind == "none" { return }
    var record = Journal(session: session, owner: owner)
    record.ipv6Rejects = [Journal.halves[0]]
    try JournalStore.write(record, durable: true, in: root, holding: lock)
    let file = root.stateDirectory.appending(path: StateRoot.journalName, directoryHint: .notDirectory)
    if kind == "invalid" {
        var fields = try #require(try JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any])
        fields["resolverDomains"] = ["../invalid"]
        try Fixtures.write(JSONSerialization.data(withJSONObject: fields), to: file)
    } else if kind == "unreadable" {
        try Fixtures.write(Data("{".utf8), to: file)
    }
}

extension LauncherTests {
    @Test(arguments: ["none", "journal", "unreadable", "busy", "silent", "directory-absent", "reply-right"])
    func modeRequestDisposition(_ variant: String) async throws {
        try await Fixtures.withSessionRoot { root, owner in
            var held: LifecycleLock? = try LifecycleLock(in: root)
            let peers = Inbox<ControlPeer>()
            let listener = try await controlListener(root, held!, peers)
            defer { withExtendedLifetime(listener) {} }
            let original = try projection(root, owner)
            let f = try LaunchFixture(root, owner), baseline = f.system.snapshot.routes
            if variant == "journal" || variant == "unreadable" {
                try journal(variant, session: original.session, owner: owner.uid, in: root, holding: held!)
                try f.system.add(.reject(Journal.halves[0]))
            }
            f.launch("valid") {
                #expect(f.system.snapshot.routes == baseline)
                let stored = try status(root, owner)
                #expect(stored == nil)
                guard case .absent = JournalStore.read(in: root) else { Issue.record("Controller submitted before journal retirement"); return }
            }
            let peer = try await peers.next()
            let request = try #require(try await readReply(peer))
            guard case .connect(.split, nil) = request else { Issue.record("Missing mode request"); return }
            try await f.clock.armed(for: 8)
            if variant == "silent" {
                f.clock.manual.advance(by: .seconds(8))
                #expect(try await f.status() == 1 && f.removals.withLock { $0 } == 0)
                #expect(f.transcript.withLock { $0 } == ["Timed out waiting for the mode switch. Check ovpnstatus for the pending mode."])
                return
            }
            if variant == "reply-right" {
                let (right, other) = try OwnedSocket.pair()
                peer.send(.applied(.split), descriptor: right.descriptor)
                close(right.take())
                #expect(try await f.status() == 1)
                #expect(f.transcript.withLock { $0 } == [LaunchFailure.invalid.message.text])
                try await Fixtures.awaitSocketClose(other.descriptor)
                return
            }
            let unreadable = variant == "unreadable" ? try unreadableTranscript(root, connect: true) : []
            if variant == "directory-absent" { try FileManager.default.removeItem(at: root.stateDirectory) }
            peer.close()
            try await f.clock.armed(for: 1)
            if variant == "busy" {
                f.clock.manual.advance(by: .seconds(20))
                #expect(try await f.status() == 1 && f.removals.withLock { $0 } == 0)
                #expect(f.transcript.withLock { $0 } == ["The VPN controller is still shutting down. Check ovpnstatus in a moment."])
                return
            }
            held = nil
            f.clock.resumeTime()
            if variant == "unreadable" {
                #expect(try await f.status() == 1)
                #expect(f.transcript.withLock { $0 } == unreadable)
                #expect(try status(root, owner) == original)
            } else {
                try await f.ready()
                let channel = try await f.handoff()
                if variant == "journal" { #expect(f.transcript.withLock { $0.first } == "Restoring routes and DNS from the previous session before reconnecting.") }
                channel.send(.adopted(token: try #require(f.token.withLock { $0 })))
                channel.send(.outcome(.connected))
                #expect(try await f.status() == 0)
            }
        }
    }

    private nonisolated static let admissionKinds = ["none", "journal", "unreadable", "invalid"]

    @Test(arguments: [false, true], LauncherTests.admissionKinds)
    func projectionAtAdmission(connect: Bool, kind: String) async throws {
        let test = "LauncherTests/projectionAtAdmission", name = connect ? "connect-" + kind : "disconnect-" + kind
        let modes = Self.admissionKinds.flatMap { ["connect-" + $0, "disconnect-" + $0] }
        guard let (selected, _) = ChildCheck.selected(test: test, modes: modes) else {
            try ChildCheck.run(name, test: test)
            return
        }
        guard selected == name else { return }
        try await Fixtures.withSessionRoot { root, owner in
            let original = try projection(root, owner), f = try LaunchFixture(root, owner)
            try journal(kind, session: original.session, owner: owner.uid, in: root, holding: LifecycleLock(in: root))
            let unreadable = kind == "unreadable" ? try unreadableTranscript(root, connect: connect) : []
            let failed = kind == "invalid" || kind == "unreadable"
            let jobs = ScriptedJobs { call, _, _ in
                guard case .removeAll = call else { throw SystemFailure(EINVAL) }
                #expect(!failed)
                #expect(try status(root, owner) == nil)
            }
            let env = f.environment(jobs: jobs) { _, _, _ in 0 }
            let code = connect ? await Launcher.connect(intent(owner.uid), explicitConfigPath: nil, invoker: owner, foreground: true, environment: env)
                : await Launcher.disconnect(force: false, invoker: owner, environment: env)
            #expect(code == (failed || (!connect && kind == "none") ? 1 : 0))
            if kind == "unreadable" {
                #expect(try status(root, owner) == original)
                #expect(f.transcript.withLock { $0 } == unreadable)
            } else if kind == "invalid" {
                let stored = try #require(try status(root, owner))
                #expect(stored == recoveryOnly(original.session))
                #expect(f.transcript.withLock { $0.last } == SessionPresentation.recoveryMessage("The recovery record holds entries that are not valid.").text)
            } else { #expect(try status(root, owner) == nil) }
        }
        try ChildCheck.completed(name)
    }

    private nonisolated static let sweepOperations = ["ordinary", "forced", "failed-sweep"]

    @Test(arguments: ["unreadable", "invalid"], LauncherTests.sweepOperations)
    func forceSweepDisposition(kind: String, operation: String) async throws {
        let test = "LauncherTests/forceSweepDisposition", name = kind + "-" + operation
        let modes = Self.sweepOperations.flatMap { ["unreadable-" + $0, "invalid-" + $0] }
        guard let (selected, _) = ChildCheck.selected(test: test, modes: modes) else {
            try ChildCheck.run(name, test: test)
            return
        }
        guard selected == name else { return }
        try await Fixtures.withSessionRoot { root, owner in
            let f = try LaunchFixture(root, owner), original = try projection(root, owner)
            let invoker = kind == "invalid" ? try Invoker.account(uid: owner.uid == 0 ? 1 : 0) : owner
            try journal(kind, session: original.session, owner: owner.uid, in: root, holding: LifecycleLock(in: root))
            let file = root.stateDirectory.appending(path: StateRoot.journalName, directoryHint: .notDirectory)
            let unreadable = kind == "unreadable" ? try unreadableTranscript(root, connect: false) : []
            let before = try Data(contentsOf: file)
            let dir = ResolverDirectory(root: root), baseline = f.system.snapshot.routes
            _ = try dir.install(["case.edu"], nameServers: ["::1"])
            try f.system.add(.reject(Journal.halves[1]))
            if operation == "failed-sweep" { f.system.edit { $0.preserveDeletes = true } }
            let result = await Launcher.disconnect(force: operation != "ordinary", invoker: invoker, environment: f.environment(jobs: ScriptedJobs { _, _, _ in }))
            let removed = operation == "forced"
            #expect(result == (removed ? 0 : 1))
            let log = f.transcript.withLock { $0 }
            if removed {
                #expect(log == ["Removed managed resolver files, IPv6 blocks and the unreadable recovery record. DNS and IPv6 settings of the network service could not be verified. Check them in System Settings. A route to the former VPN server on the physical network interface may remain until the network changes or the Mac restarts."])
                #expect(try status(root, owner) == nil)
                #expect(f.system.snapshot.routes == baseline)
                guard case .absent = JournalStore.read(in: root) else { Issue.record("Sweep left a journal"); return }
            } else {
                #expect(try Data(contentsOf: file) == before)
                let stored = try #require(try status(root, owner))
                #expect(stored == (kind == "invalid" ? recoveryOnly(original.session) : original))
                #expect(f.system.snapshot.routes.contains { $0.matches(.reject(Journal.halves[1])) })
                if operation == "failed-sweep" { #expect(log == ["Failed to restore full-tunnel default routes."]) }
                else if kind == "invalid" { #expect(log == [SessionPresentation.recoveryMessage("The recovery record holds entries that are not valid.").text]) }
                else { #expect(log == unreadable) }
            }
            let scan = dir.scan()
            #expect(scan.failure == nil && scan.managed.isEmpty == (kind == "invalid" || operation != "ordinary"))
        }
        try ChildCheck.completed(name)
    }
}

private final class HeldDeadlineClock: SessionClock {
    let manual = ManualClock(), waiting = Inbox<CheckedContinuation<Void, Never>>(), returned = Inbox<Void>()
    var now: ContinuousClock.Instant { manual.now }
    var wallNow: Date { manual.wallNow }
    func sleep(until deadline: ContinuousClock.Instant) async throws {
        await withCheckedContinuation { waiting.put($0) }
        returned.put(())
    }
}

extension LauncherTests {
    @Test func retiredStartDeadlineDuringReplacement() async throws {
        try await Fixtures.withSessionRoot { root, owner in
            let clock = HeldDeadlineClock(), f = try await HostFixture(root, owner, timerClock: clock)
            let first = try await f.connected()
            let original = try await clock.waiting.next()
            clock.manual.advance(by: .seconds(8))
            first.close()
            try #require(try await f.events.next() == .lost)
            await f.finish(HostFixture.alert)
            let replacement = try await clock.waiting.next()
            defer { replacement.resume() }
            clock.manual.advance(by: .seconds(2))
            original.resume()
            try await clock.returned.next()
            let peer = try await f.peer()
            peer.send(.hello(session: f.session))
            #expect(try await readReply(peer) == .terminal(HostFixture.alert))
            #expect(try await readReply(peer) == nil)
            #expect(try await f.events.next() == .finished)
            #expect(await f.transcript == [.ready(nil), .lost, .finished])
        }
    }

    @Test(arguments: [false, true]) func oneShotPresentation(silent: Bool) async throws {
        try await Fixtures.withSessionRoot { root, owner in
            let lock = try LifecycleLock(in: root), session = UUID(), submit = Inbox<Void>(), clock = ObservedClock()
            let jobs = ScriptedJobs { call, _, _ in
                guard case .submitInterface(let uid, let args) = call else { throw SystemFailure(EINVAL) }
                #expect(uid == owner.uid && args == ["/controller", "ui", "--session", session.uuidString])
                submit.put(())
            }
            let task = Task { await UserInterfaceHost.presentOnce(HostFixture.alert, for: owner, session: session, holding: lock,
                                                                   root: root, jobs: jobs, clock: clock, executable: "/controller") }
            try await submit.next()
            let fd = try LocalSocket.connectInterface(in: root)
            let peer = try HostFixture.Peer(owning: fd, maximumFrameBytes: 16384, queue: .main)
            if silent {
                try await clock.armed(for: 10)
                clock.manual.advance(by: .seconds(10))
            } else {
                peer.send(.hello(session: session))
                #expect(try await readReply(peer) == .terminal(HostFixture.alert))
            }
            #expect(try await readReply(peer) == nil)
            await task.value
            #expect(try Fixtures.entryIsAbsent(at: root.interfaceSocket.path(percentEncoded: false)))
        }
    }

    private nonisolated static let recoveryVariants = ["foreign", "changed", "matching", "unreadable", "required", "armed-timeout"]

    @Test(arguments: LauncherTests.recoveryVariants)
    func watchdogRecoveryAuthority(_ variant: String) async throws {
        let test = "LauncherTests/watchdogRecoveryAuthority"
        guard let (selected, _) = ChildCheck.selected(test: test, modes: Self.recoveryVariants) else {
            try ChildCheck.run(variant, test: test)
            return
        }
        guard selected == variant else { return }
        try await Fixtures.withSessionRoot { root, owner in
            var lock: LifecycleLock? = try LifecycleLock(in: root)
            let session = UUID(), first = variant == "foreign" ? UUID() : session
            let kind = variant == "unreadable" ? "unreadable" : variant == "required" ? "invalid" : "journal"
            try journal(kind, session: first, owner: owner.uid, in: root, holding: lock!)
            let file = root.stateDirectory.appending(path: StateRoot.journalName, directoryHint: .notDirectory)
            var evidence = try Data(contentsOf: file)
            let system = try FakeSystemNetwork(root: root), baseline = system.snapshot.routes
            try system.add(.reject(Journal.halves[0]))
            system.record { point in
                if !point.after && point.operation == .delete(.reject(Journal.halves[0])) {
                    #expect(throws: LifecycleLockError.busy) { try LifecycleLock(in: root) }
                }
            }
            let submits = Inbox<Void>(), clock = ObservedClock(), peers = Inbox<ControlPeer>()
            let jobs = ScriptedJobs { call, _, _ in
                guard case .submitInterface = call, variant == "required" else {
                    Issue.record("Unexpected watchdog job"); throw SystemFailure(EINVAL)
                }
                submits.put(())
            }
            var listener: SocketListener?
            if variant == "armed-timeout" { listener = try await controlListener(root, lock!, peers) }
            defer { withExtendedLifetime(listener) {} }
            if !["matching", "changed"].contains(variant) { lock = nil }
            let task = Task { await Watchdog.run(session: session, root: root, system: system, jobs: jobs,
                                                 policy: .fixed, clock: clock, executable: "/probe/controller") }
            if variant == "armed-timeout" {
                let peer = try await peers.next(), hello = try #require(try await readReply(peer))
                guard case .watchdogHello(let id) = hello, id == session else { Issue.record("Missing watchdog hello"); return }
                try await clock.armed(for: 10)
                try #require(try signalAction(SIGTERM).__sigaction_u.__sa_handler == nil)
                #expect(system.log.isEmpty)
                clock.manual.advance(by: .seconds(10))
                #expect(try await readReply(peer) == nil)
            }
            if variant == "changed" || variant == "matching" {
                try await clock.armed(for: 1)
                var ignored = sigaction()
                ignored.__sigaction_u.__sa_handler = SIG_IGN
                try #require(try signalHandler(signalAction(SIGTERM)) == signalHandler(ignored))
                #expect(system.log.isEmpty)
                if variant == "changed" {
                    try journal("journal", session: UUID(), owner: owner.uid, in: root, holding: lock!)
                    evidence = try Data(contentsOf: file)
                }
                lock = nil
                clock.manual.advance(by: .seconds(1))
            }
            if variant == "required" {
                try await submits.next()
                let peer = try HostFixture.Peer(owning: LocalSocket.connectInterface(in: root), maximumFrameBytes: 16384, queue: .main)
                peer.send(.hello(session: session))
                let reason: Message = "The recovery record holds entries that are not valid."
                let alert = Alert(style: .critical, message: SessionPresentation.recoveryMessage(reason, executable: root.executable.path(percentEncoded: false)))
                #expect(try await readReply(peer) == .terminal(alert))
                #expect(try await readReply(peer) == nil)
            }
            #expect(await task.value == (["required", "unreadable"].contains(variant) ? 1 : 0))
            if ["foreign", "changed", "unreadable"].contains(variant) {
                #expect(try Data(contentsOf: file) == evidence && system.log.isEmpty)
                #expect(system.snapshot.routes.contains { $0.matches(.reject(Journal.halves[0])) })
            } else {
                #expect(system.snapshot.routes == baseline)
                if variant == "required" { #expect(try Data(contentsOf: file) == evidence) }
                else { #expect(try Fixtures.entryIsAbsent(at: file.path(percentEncoded: false))) }
            }
        }
        try ChildCheck.completed(variant)
    }

    @Test func controlRequestBoundaries() async throws {
        try await Fixtures.withSessionRoot { root, _ in
            let lock = try LifecycleLock(in: root), events = Inbox<SessionEvent>()
            let server = try await ControlServer(root: root, lock: lock, session: UUID(), executable: Invoker.executablePath()) { events.put($0) }
            func client() throws -> MessageChannel<ControlReply, ControlRequest> {
                try .init(owning: LocalSocket.connect(name: StateRoot.controlSocketName, in: root), maximumFrameBytes: 4096, queue: .main)
            }
            let bad = try client(), (fd, other) = try OwnedSocket.pair()
            bad.send(.stop, descriptor: fd.descriptor)
            close(fd.take())
            #expect(try await readReply(bad) == nil)
            try await Fixtures.awaitSocketClose(other.descriptor)

            let two = try client()
            two.send(.connect(mode: .split, configPath: nil))
            guard case .control(let id, .connect(.split, nil)) = try await events.next() else { Issue.record("First request missing"); return }
            two.send(.stop)
            #expect(try await readReply(two) == nil)
            guard case .controlGone(id) = try await events.next() else { Issue.record("Second request dispatched"); return }

            let ordinary = try client()
            ordinary.send(.connect(mode: .full, configPath: nil))
            guard case .control(let mode, .connect(.full, nil)) = try await events.next() else { Issue.record("Lost valid client"); return }
            await server.reply(.applied(.full), to: mode, close: true)
            #expect(try await readReply(ordinary) == .applied(.full))
            #expect(try await readReply(ordinary) == nil)
            guard case .controlGone(mode) = try await events.next() else { Issue.record("Client still registered"); return }

            let stop = try client()
            stop.send(.stop)
            guard case .control(let stopping, .stop) = try await events.next() else { Issue.record("Missing stop request"); return }
            await server.reply(.stopped(recovery: nil), to: stopping, close: true)
            #expect(try await readReply(stop) == .stopped(recovery: nil))
            await server.reply(.stopping, to: stopping, close: false)
            #expect(try await readReply(stop) == .stopping)
            try await finish(server)
            #expect(try await readReply(stop) == nil)
        }
    }
}

extension LauncherTests {
    @Test(arguments: [true, false], [true, false])
    func orderedCancelAndDetach(held: Bool, interruptFirst: Bool) async throws {
        try await Fixtures.withSessionRoot { root, owner in
            let f = try LaunchFixture(root, owner)
            if held && interruptFirst { f.clock.manual.advance(by: .seconds(-60)) }
            f.launch("signals")
            let source = try await f.ready(), peer = try await f.handoff()
            let token = try #require(f.token.withLock { $0 })
            if !held {
                peer.send(.adopted(token: token))
                try await f.clock.armed(for: 90)
            }
            for number in interruptFirst ? [SIGINT, SIGHUP] : [SIGHUP, SIGINT] {
                await source.deliver(number)
                if held { try f.checkHeld() }
            }
            if held { peer.send(.adopted(token: token)) }
            #expect(try await f.status() == 0)
            if interruptFirst {
                let cancel = try #require(try await readReply(peer))
                guard case .cancel = cancel else { Issue.record("Expected cancel before detach"); return }
            }
            #expect(try await readReply(peer) == nil)
        }
    }

    @Test func adoptionEchoesToken() async throws {
        try await Fixtures.withSessionRoot { root, owner in
            let lock = try LifecycleLock(in: root), token = UUID(), (fd, other) = try OwnedSocket.pair()
            let sender = try StartupObservation.Channel(owning: other.take(), maximumFrameBytes: 65536, queue: .main)
            let channel = try LaunchFixture.Peer(owning: fd.take(), maximumFrameBytes: 65536, queue: .main)
            sender.send(.handoff(intent(owner.uid), token: token), descriptor: lock.descriptor)
            let (adopted, held, launch) = try await Launcher.adopt(on: channel, in: root)
            #expect(adopted == intent(owner.uid))
            #expect(try await readReply(sender) == .adopted(token: token))
            withExtendedLifetime((held, launch)) {}
        }
    }
}

extension LauncherTests {
    @Test func completeHandoffBeforeConstruction() async throws {
        try await Fixtures.withSessionRoot { root, owner in
            var lock: LifecycleLock? = try LifecycleLock(in: root)
            let queue = DispatchQueue(label: "test.complete.handoff"), closed = Inbox<Void>(), transcript = Locked([String]())
            do {
                let (fd, peer) = try OwnedSocket.pair()
                try Fixtures.sendPacket(packet(LaunchRequest.handoff(intent(owner.uid), token: UUID())), to: peer.descriptor, rights: [lock!.descriptor])
                close(peer.take())
                lock = nil
                let channel = try LaunchFixture.Peer(owning: fd.take(), maximumFrameBytes: 65536, queue: queue)
                let (received, held, launch) = try await Launcher.adopt(on: channel, in: root)
                defer { withExtendedLifetime(held) {} }
                #expect(received == intent(owner.uid))
                #expect(throws: LifecycleLockError.busy) { try LifecycleLock(in: root) }
                guard case .absent = JournalStore.read(in: root) else { Issue.record("Adoption wrote the journal"); return }
                launch.activate { _ in
                    transcript.withLock { $0.append("frame") }
                } onClose: { transcript.withLock { $0.append("close") }; closed.put(()) }
                try await closed.next()
            }
            queue.sync {}
            #expect(transcript.withLock { $0 } == ["close"])
        }
    }

    @Test(arguments: [false, true]) func controlClosedBeforeConstruction(connect: Bool) async throws {
        try await Fixtures.withSessionRoot { root, owner in
            let f = try LaunchFixture(root, owner), baseline = f.system.snapshot.routes
            var lock: LifecycleLock? = try LifecycleLock(in: root)
            let original = try projection(root, owner)
            try journal("journal", session: original.session, owner: owner.uid, in: root, holding: lock!)
            try f.system.add(.reject(Journal.halves[0]))
            let env = f.environment(jobs: f.jobs("valid") {
                let stored = try status(root, owner)
                #expect(stored == nil && f.system.snapshot.routes == baseline)
                guard case .absent = JournalStore.read(in: root) else { Issue.record("Submission before recovery"); return }
            })
            let (fd, peer) = try OwnedSocket.pair()
            close(peer.take())
            let channel = try Launcher.Client(owning: fd.take(), maximumFrameBytes: 4096, queue: .main)
            let task = Task {
                if connect { return try await Launcher.connect(on: channel, intent: intent(owner.uid), path: nil, owner: owner, foreground: false, env: env).result() }
                return try await Launcher.disconnect(on: channel, force: false, invoker: owner, env: env)
            }
            try await f.clock.armed(for: 1)
            #expect(f.removals.withLock { $0 } == 0 && f.loadedJobs.withLock { $0.isEmpty })
            #expect(f.system.snapshot.routes != baseline)
            #expect(try status(root, owner) == original)
            guard case .loaded(let record, _) = JournalStore.read(in: root), record.session == original.session else { Issue.record("Journal lost while lock held"); return }
            lock = nil
            f.clock.resumeTime()
            if connect {
                try await f.ready()
                let controller = try await f.handoff()
                controller.send(.adopted(token: try #require(f.token.withLock { $0 })))
                controller.send(.outcome(.connected))
                #expect(try await task.value == 0)
                #expect(f.transcript.withLock { $0 } == ["Restoring routes and DNS from the previous session before reconnecting.", "Starting VPN in split-tunnel mode.", "Connected."])
            } else {
                #expect(try await task.value == 0)
                #expect(f.transcript.withLock { $0 } == ["Removed stale recovery state."])
            }
            #expect(f.system.snapshot.routes == baseline)
            #expect(try status(root, owner) == nil)
            guard case .absent = JournalStore.read(in: root) else { Issue.record("Journal survived recovery"); return }
        }
    }

    @Test(arguments: [false, true]) func registeredExitAtDeadline(expired: Bool) throws {
        let child = Process(), input = Pipe()
        child.executableURL = URL(filePath: "/bin/cat")
        child.standardInput = input
        child.standardOutput = FileHandle.nullDevice
        try child.run()
        defer { if child.isRunning { child.terminate(); child.waitUntilExit() } }
        let start = ContinuousClock.now
        var samples = 0, registrations = 0
        func wait() throws {
            try Fixtures.waitForExit(child.processIdentifier, afterRegistration: {
                registrations += 1
                try input.fileHandleForWriting.close()
                child.waitUntilExit()
            }, now: {
                samples += 1
                if samples == 1 { return start }
                if samples == 2 { return start + .seconds(expired ? 30 : 29) }
                return start + .seconds(32)
            })
        }
        if expired { #expect(throws: SystemFailure(ETIMEDOUT)) { try wait() } }
        else { try wait() }
        #expect(samples == 2 && registrations == 1)
    }

    @Test(arguments: [false, true]) func rejectedReplyReleasesDescriptor(timeout: Bool) async throws {
        if !timeout {
            try await rejectRight(on: UIUpdate.alert(HostFixture.alert))
            try await rejectRight(on: ControlReply.armed)
            try await rejectRight(on: LaunchReply.adopted(token: UUID()))
        }
        try await rejectRight(on: ControlReply.stopping, atExpiry: timeout)
    }

    private func rejectRight<T: Codable & Sendable>(on payload: T, atExpiry: Bool = false) async throws {
        let (fd, peer) = try OwnedSocket.pair(), (right, witness) = try OwnedSocket.pair()
        let channel = try MessageChannel<T, Int>(owning: fd.take(), maximumFrameBytes: 4096, queue: .main)
        try Fixtures.sendPacket(packet(payload), to: peer.descriptor, rights: [right.descriptor])
        close(right.take())
        defer { withExtendedLifetime((peer, witness)) {} }
        if atExpiry {
            let start = ContinuousClock.now
            let now = Locked(start)
            await #expect(throws: SystemFailure(ETIMEDOUT)) {
                let frame = try await readFrame(channel, now: {
                    now.withLock { instant in defer { instant = start + .seconds(5) }; return instant }
                })
                if let right = frame?.descriptor { close(right) }
            }
            _ = try channel.peer()
        } else {
            await #expect(throws: SystemFailure(EPROTO)) { try await readReply(channel) }
            try await Fixtures.awaitSocketClose(peer.descriptor)
        }
        try await Fixtures.awaitSocketClose(witness.descriptor)
    }
}

extension LauncherTests {
    @Test func systemSignals() async throws {
        func fields(_ action: sigaction) -> (handler: UInt, mask: sigset_t, flags: Int32) {
            (signalHandler(action), action.sa_mask, action.sa_flags)
        }
        let numbers = [SIGUSR1, SIGUSR2], prior = try numbers.map(signalAction), events = Inbox<Int32>()
        var transcript = [Int32](), atReadiness = [UInt](), ignored = sigaction()
        ignored.__sigaction_u.__sa_handler = SIG_IGN
        defer {
            for (number, var original) in zip(numbers, prior) { #expect(sigaction(number, &original, nil) == 0) }
        }
        let empty: @convention(c) (Int32) -> Void = { @Sendable _ in }
        for (number, other) in zip(numbers, numbers.reversed()) {
            var own = sigaction()
            own.__sigaction_u.__sa_handler = empty
            sigemptyset(&own.sa_mask)
            sigaddset(&own.sa_mask, other)
            own.sa_flags = SA_NODEFER
            try #require(sigaction(number, &own, nil) == 0)
        }
        let references = try numbers.map(signalAction)
        for (var reference, other) in zip(references, numbers.reversed()) {
            try #require(reference.__sigaction_u.__sa_handler != nil && signalHandler(reference) != signalHandler(ignored))
            try #require(sigismember(&reference.sa_mask, other) == 1 && reference.sa_flags & SA_NODEFER != 0)
        }
        do {
            let token = SystemSignals().observe(numbers, ready: {
                do { atReadiness = try numbers.map { signalHandler(try signalAction($0)) } }
                catch { Issue.record(error) }
                transcript.append(0)
                events.put(0)
            }, deliver: { number in transcript.append(number); events.put(number) })
            defer { withExtendedLifetime(token) {} }
            for (number, reference) in zip(numbers, references) {
                let observed = fields(try signalAction(number))
                #expect(observed == fields(reference))
            }
            #expect(transcript.isEmpty)
            try #require(try await events.next() == 0)
            try #require(atReadiness == numbers.map { _ in signalHandler(ignored) })
            for number in numbers {
                try #require(kill(getpid(), number) == 0)
                try #require(try await events.next() == number)
            }
        }
        for (number, reference) in zip(numbers, references) {
            let restored = fields(try signalAction(number))
            #expect(restored == fields(reference))
        }
        #expect(transcript == [0, SIGUSR1, SIGUSR2])
    }

    @Test func submissionUsesHandoffDeadline() async throws {
        try await Fixtures.withSessionRoot { root, owner in
            let f = try LaunchFixture(root, owner), ended = Inbox<Int32>()
            let submissions = Locked([(arguments: [String], deadline: ContinuousClock.Instant, submittedAt: ContinuousClock.Instant)]())
            let jobs = ScriptedJobs { call, _, deadline in
                switch call {
                case .submit(.controller, let args):
                    submissions.withLock { $0.append((args, deadline, f.clock.now)) }
                    throw SystemFailure(EIO)
                case .removeAll: break
                default: throw SystemFailure(EINVAL)
                }
            }
            Task {
                ended.put(await Launcher.connect(intent(owner.uid), explicitConfigPath: nil, invoker: owner, foreground: false, environment: f.environment(jobs: jobs)))
            }
            let source = try await f.observations.next(), deadline = try await f.clock.sleeps.next()
            f.clock.manual.advance(by: .seconds(10))
            await source.ready()
            #expect(try await ended.next() == 1)
            let calls = submissions.withLock { $0 }
            try #require(calls.count == 1)
            let call = calls[0]
            #expect(call.arguments == [f.exe, "controller"])
            #expect(call.deadline == deadline)
            #expect(call.submittedAt.duration(to: call.deadline) == .seconds(20))
        }
    }

    @Test(arguments: [false, true]) func handoffDeadline(readyAtExpiry: Bool) async throws {
        try await Fixtures.withSessionRoot { root, owner in
            let f = try LaunchFixture(root, owner), submitted = Locked(0), ended = Inbox<Int32>()
            let socket = root.stateDirectory.appending(path: StateRoot.launchSocketName, directoryHint: .notDirectory)
            let jobs = ScriptedJobs { call, _, _ in
                switch call {
                case .submit(let job, _):
                    submitted.withLock { $0 += 1 }
                    _ = f.loadedJobs.withLock { $0.insert(job) }
                    throw SystemFailure(EIO)
                case .removeAll:
                    let count = f.removals.withLock { $0 += 1; return $0 }
                    if count == 2 {
                        #expect(throws: LifecycleLockError.busy) { try LifecycleLock(in: root) }
                        #expect(try Fixtures.entryIsAbsent(at: socket.path(percentEncoded: false)))
                    }
                    f.loadedJobs.withLock { $0.removeAll() }
                default: throw SystemFailure(EINVAL)
                }
            }
            Task { ended.put(await Launcher.connect(intent(owner.uid), explicitConfigPath: nil, invoker: owner, foreground: false, environment: f.environment(jobs: jobs))) }
            let source = try await f.observations.next()
            try await f.clock.armed(for: 30)
            #expect(try Fixtures.entryIsAbsent(at: socket.path(percentEncoded: false)))
            #expect(submitted.withLock { $0 } == 0 && f.removals.withLock { $0 } == 1)
            await MainActor.run {
                f.clock.manual.advance(by: .seconds(30))
                if readyAtExpiry { source.ready() }
            }
            #expect(try await ended.next() == 1)
            func checkFailure() throws {
                #expect(f.transcript.withLock { $0.last } == LaunchFailure.timeout.message.text)
                #expect(submitted.withLock { $0 } == 0 && f.removals.withLock { $0 } == 2 && f.loadedJobs.withLock { $0.isEmpty })
                #expect(try Fixtures.entryIsAbsent(at: socket.path(percentEncoded: false)))
                guard case .absent = JournalStore.read(in: root) else { Issue.record("Journal survived the handoff failure"); return }
            }
            try checkFailure()
            if !readyAtExpiry { await source.ready(); try checkFailure() }
        }
    }

    @Test(arguments: [false, true]) func suspendedNetworkCancellation(enforce: Bool) async throws {
        let network = ScriptedNetwork.suspended, started = Inbox<Void>(), completed = Inbox<Bool>()
        let operation = Task {
            started.put(())
            let cancelled: Bool
            if enforce {
                cancelled = await network.enforce(.split, tunnel: Fixtures.tunnel, signInPending: false) == .cancelled
            } else {
                do {
                    _ = try await network.open(session: UUID(), owner: getuid(), mode: .split)
                    cancelled = false
                } catch { cancelled = error is CancellationError }
            }
            completed.put(cancelled && Task.isCancelled)
        }
        try await started.next()
        operation.cancel()
        #expect(try await completed.next())
    }

    @Test(arguments: [SIGINT, SIGTERM], [false, true]) func controllerStart(stop: Int32, hangup: Bool) async throws {
        try await Fixtures.withSessionRoot { root, owner in
            _ = try root.withUserState(of: owner, create: true) { _ in () }
            let lock = try LifecycleLock(in: root), (fd, peer) = try OwnedSocket.pair()
            let launch = try LaunchFixture.Peer(owning: fd.take(), maximumFrameBytes: 65536, queue: .main)
            defer { withExtendedLifetime(peer) {} }
            @Sendable func phase() throws -> SessionPhase? { try SessionOutput.queue.sync { try status(root, owner)?.phase } }
            let source = try await MainActor.run {
                var observations = [ScriptedSignals.Observation]()
                let deps = SessionDependencies(root: root, clock: ManualClock(), signals: ScriptedSignals { observations.append($0) },
                    network: ScriptedNetwork.suspended, makeTunnel: { _, _ in ScriptedTunnel(start: { _, _, _ in }, perform: { _ in }) },
                    interface: ScriptedInterface(start: { _, _, _, _ in }, send: { _ in }, finish: { _, _, done in done() }),
                    jobs: ScriptedJobs { _, _, _ in Issue.record("Unexpected job") }, executable: try Invoker.executablePath())
                let runtime = try SessionRuntime(intent: intent(owner.uid), owner: owner, lock: lock, launch: launch, foreground: false, dependencies: deps)
                runtime.start()
                try #require(observations.count == 1)
                let numbers = observations[0].numbers
                try #require(numbers.count == 3 && Set(numbers) == [SIGINT, SIGTERM, SIGHUP])
                #expect(try phase() == nil)
                return observations[0]
            }
            try await Task { @MainActor () throws -> Void in
                source.ready()
                #expect(try phase() == .connecting)
                if hangup {
                    source.deliver(SIGHUP)
                    #expect(try phase() == .connecting)
                }
                source.deliver(stop)
                #expect(try phase() != .connecting)
            }.value
        }
    }

    @Test func processTermination() throws {
        for (script, expected) in [("exit 9", Termination.exit(9)), ("kill -KILL $$", .signal(SIGKILL))] {
            let process = Process()
            process.executableURL = URL(filePath: "/bin/sh")
            process.arguments = ["-c", script]
            try process.run()
            process.waitUntilExit()
            #expect(Termination(process) == expected)
        }
    }

    @Test func throwingFixtureSendClosesEndpoints() async throws {
        let probes = try (0..<4).map { _ in try OwnedSocket.pair() }
        defer { withExtendedLifetime(probes) {} }
        try #require(throws: SystemFailure(EBADF)) {
            let (fd, peer) = try OwnedSocket.pair(), (right, other) = try OwnedSocket.pair()
            defer { withExtendedLifetime((fd, peer, right, other)) {} }
            for (sender, (marker, _)) in zip([peer, fd, other, right], probes) {
                try Fixtures.sendPacket(Data([0]), to: sender.descriptor, rights: [marker.descriptor])
                close(marker.take())
            }
            try Fixtures.sendPacket(packet(ControlReply.stopping), to: peer.descriptor, rights: [right.descriptor, -1])
        }
        for (_, witness) in probes { try await Fixtures.awaitSocketClose(witness.descriptor) }
    }

    @Test func watcherOpenErrors() async throws {
        try await Fixtures.withSessionRoot { root, _ in
            await #expect(throws: SystemFailure(ENOENT)) {
                try await Fixtures.waitForChange(in: root.stateDirectory) { Issue.record("Started a directory watcher"); return true }
            }
            await #expect(throws: SystemFailure(ENOENT)) {
                try await Fixtures.waitForAppend(to: root.interfaceSocket) { Issue.record("Started a file watcher"); return true }
            }
        }
    }

    @Test(arguments: [false, true]) func exceptionalWritability(invalid: Bool) async throws {
        let (fd, peer) = try OwnedSocket.pair()
        let watched = invalid ? Int32.max : fd.descriptor
        close(peer.take())
        await #expect(throws: SystemFailure(EIO)) { try await awaitWritable(watched) }
        withExtendedLifetime(fd) {}
    }
}
