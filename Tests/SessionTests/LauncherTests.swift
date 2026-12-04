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

private func readFrame<I, O>(_ channel: MessageChannel<I, O>) async throws -> MessageChannel<I, O>.Frame? {
    let clock = ContinuousClock(), deadline = clock.now + .seconds(5)
    let timer = Task {
        do { try await clock.sleep(until: deadline) } catch { return }
        channel.close()
    }
    defer { timer.cancel() }
    var it = channel.frames().makeAsyncIterator()
    let frame = await it.next()
    guard clock.now < deadline else { throw SystemFailure(ETIMEDOUT) }
    return frame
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

    init(_ root: StateRoot, _ owner: Account, job: @escaping @Sendable () throws -> Void = {}) throws {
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
        host = UserInterfaceHost(root: root, jobs: jobs, clock: clock, executable: "/fixture/controller")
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

    func finish(_ alert: Alert?) { host.finish(alert, until: clock.now + .seconds(2)) { [self] in record(.finished) } }
    nonisolated static let alert = Alert(style: .critical, message: "Recovery needed.")
}

@Suite(.serialized) @MainActor struct LauncherTests {
    @Test func greetingsAndTerminal() async throws {
        try await Fixtures.withSessionRoot { root, owner in
            let f = try await HostFixture(root, owner)
            await f.start()
            for bad in ["UUID", "action", "right"] {
                let ch = try await f.peer()
                switch bad {
                case "UUID": ch.send(.hello(session: UUID()))
                case "action": ch.send(.action(.disconnect))
                default: ch.send(.hello(session: f.session), descriptor: f.lock.descriptor)
                }
                #expect(try await readFrame(ch) == nil)
            }
            let connected = try await f.peer()
            connected.send(.hello(session: f.session))
            try #require(try await f.events.next() == .ready(nil))
            #expect(try await f.isAbsent())
            connected.send(.action(.retrySignIn))
            #expect(try await f.events.next() == .action(.retrySignIn))
            await f.finish(HostFixture.alert)
            #expect(try await readFrame(connected)?.message == .terminal(HostFixture.alert))
            #expect(try await readFrame(connected) == nil)
            #expect(try await f.events.next() == .finished)
            #expect(await f.transcript == [.ready(nil), .action(.retrySignIn), .finished])
        }
    }

    @Test(arguments: ["replace", "nil", "silent"]) func lostHelper(_ action: String) async throws {
        try await Fixtures.withSessionRoot { root, owner in
            let f = try await HostFixture(root, owner)
            let first = try await f.connected()
            first.send(.hello(session: f.session))
            try #require(try await f.events.next() == .lost)
            #expect(try await readFrame(first) == nil)
            await f.host.send(.alert(HostFixture.alert))
            await f.finish(action == "nil" ? nil : HostFixture.alert)
            if action != "nil" {
                let replacement = try await f.peer()
                if action == "silent" { f.clock.advance(by: .seconds(10)) }
                else {
                    replacement.send(.hello(session: f.session))
                    #expect(try await readFrame(replacement)?.message == .terminal(HostFixture.alert))
                }
                #expect(try await readFrame(replacement) == nil)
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
            #expect(throws: SystemFailure(ENOENT)) { try LocalSocket.connectInterface(in: root) }
            #expect(try await readFrame(candidate) == nil)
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
                #expect(try await readFrame(silent) == nil)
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
    var now: ContinuousClock.Instant { manual.now }
    var wallNow: Date { manual.wallNow }
    func sleep(until deadline: ContinuousClock.Instant) async throws {
        sleeps.put(deadline)
        try await manual.sleep(until: deadline)
    }
    func armed(for seconds: Int) async throws {
        let expected = now + .seconds(seconds)
        while try await sleeps.next() != expected {}
    }
}

private final class LaunchFixture: Sendable {
    typealias Peer = MessageChannel<LaunchRequest, LaunchReply>
    enum Activity: Sendable { case peer(Peer), ended(Int32) }
    let clock: ObservedClock, activities: Inbox<Activity>, transcript = Locked([String]())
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

    func environment(jobs: any JobLaunching) -> LauncherEnvironment {
        LauncherEnvironment(root: root, clock: clock, system: system, jobs: jobs, policy: .fixed, executable: exe,
                            output: { [transcript] message in transcript.withLock { $0.append(message.text) } },
                            errorOutput: { [transcript] message in transcript.withLock { $0.append(message.text) } },
                            runForeground: { _, _, _ in preconditionFailure() })
    }

    func launch(_ variant: String) {
        let jobs = ScriptedJobs { [self] call, lock, deadline in
            switch call {
            case .submit(.controller, let args):
                #expect(args == [exe, "controller"] && deadline == clock.now + .seconds(30))
                if variant == "foreign" {
                    let p = Process()
                    p.executableURL = URL(filePath: "/usr/bin/nc")
                    p.arguments = ["-U", root.stateDirectory.appending(path: StateRoot.launchSocketName, directoryHint: .notDirectory).path(percentEncoded: false)]
                    p.standardInput = Pipe()
                    p.standardOutput = FileHandle.nullDevice
                    try p.run()
                    return
                }
                let fd = try LocalSocket.connect(name: StateRoot.launchSocketName, in: root)
                peerFD.withLock { $0 = fd }
                let ch = try Peer(owning: fd, maximumFrameBytes: 65536, queue: .main)
                if variant == "early" {
                    let bytes = try StrictJSON.encode(LaunchReply.adopted)
                    var length = UInt32(bytes.count).bigEndian
                    try FileIO.writeAll(withUnsafeBytes(of: &length) { Data($0) } + bytes, to: fd)
                }
                if variant == "late" {
                    try JournalStore.write(Journal(session: UUID(), owner: owner.uid), durable: true, in: root, holding: lock)
                }
                activities.put(.peer(ch))
            case .removeAll: removals.withLock { $0 += 1 }
            default: throw SystemFailure(EINVAL)
            }
        }
        let env = environment(jobs: jobs)
        Task { [self] in
            let status = await Launcher.connect(intent(owner.uid), explicitConfigPath: nil, invoker: owner, foreground: false, environment: env)
            completed.withLock { $0 = status }
            activities.put(.ended(status))
        }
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
        guard case .handoff(let value) = frame.message else { throw SystemFailure(EINVAL) }
        #expect(value == intent(owner.uid))
        return channel
    }
}

extension LauncherTests {
    @Test(arguments: ["complete", "partial", "none", "cancel", "no-right", "bad-right"]) func adoptionByState(_ variant: String) async throws {
        try await Fixtures.withSessionRoot { root, owner in
            var lock: LifecycleLock? = try LifecycleLock(in: root)
            let listener = try LocalSocket.listen(name: StateRoot.launchSocketName, in: root, holding: lock!)
            defer { close(listener) }
            let controllerFD = try LocalSocket.connect(name: StateRoot.launchSocketName, in: root)
            let channel = try MessageChannel<LaunchRequest, LaunchReply>(owning: controllerFD, maximumFrameBytes: 65536, queue: .main)
            let peer = try #require(try LocalSocket.accept(listener, in: root))
            let request: LaunchRequest = variant == "cancel" ? .cancel : .handoff(intent(owner.uid))
            let bytes = try StrictJSON.encode(request)
            var length = UInt32(bytes.count).bigEndian
            var packet = withUnsafeBytes(of: &length) { Data($0) }
            packet += variant == "partial" ? Data(bytes.prefix(bytes.count / 2)) : bytes
            if variant != "none" {
                let rights = variant == "no-right" ? [] : [variant == "bad-right" ? listener : lock!.descriptor]
                try Fixtures.sendPacket(packet, to: peer, rights: rights)
            }
            close(peer)
            lock = nil
            if variant == "complete" {
                let (value, held, launch) = try await Launcher.adopt(on: channel, in: root)
                #expect(value == intent(owner.uid))
                #expect(throws: LifecycleLockError.busy) { try LifecycleLock(in: root) }
                let closed = Inbox<Void>(), count = Mutex(0)
                launch.activate { frame in
                    if let fd = frame.descriptor { close(fd) }
                    Issue.record("Unexpected launch frame")
                } onClose: { count.withLock { $0 += 1 }; closed.put(()) }
                try await closed.next()
                #expect(count.withLock { $0 } == 1)
                withExtendedLifetime(held) {}
            } else {
                await #expect(throws: (any Error).self) { try await Launcher.adopt(on: channel, in: root) }
                _ = try LifecycleLock(in: root)
            }
            #expect(try FileManager.default.contentsOfDirectory(atPath: directoryPath(root.stateDirectory)) == [StateRoot.launchSocketName])
        }
    }

    @Test(arguments: ["early", "foreign", "late"]) func rejectedHandoffs(_ variant: String) async throws {
        try await Fixtures.withSessionRoot { root, owner in
            let f = try LaunchFixture(root, owner)
            f.launch(variant)
            if variant == "early" { let peer = try await f.peer(); #expect(try await readFrame(peer) == nil) }
            if variant == "late" {
                let peer = try await f.handoff()
                f.clock.manual.advance(by: .seconds(30))
                peer.send(.adopted)
            }
            #expect(try await f.status() == 1)
            #expect(f.removals.withLock { $0 } == 2)
            let error = variant == "foreign" ? "The VPN launch channel was opened by an unexpected process." :
                (variant == "late" ? "The VPN controller did not respond in time." : "The VPN launch channel received an invalid message.")
            #expect(f.transcript.withLock { $0.last } == error)
            #expect(try Fixtures.entryIsAbsent(at: root.stateDirectory.appending(path: StateRoot.launchSocketName, directoryHint: .notDirectory).path(percentEncoded: false)))
            if case .absent = JournalStore.read(in: root) {} else { Issue.record("Failed transaction left a journal") }
        }
    }

    @Test(arguments: ["ordinary", "extended", "unconfirmed", "interrupt", "hangup", "failed-interrupt"])
    func observationAndSignals(_ variant: String) async throws {
        try await Fixtures.withSessionRoot { root, owner in
            let f = try LaunchFixture(root, owner)
            let inHandoff = ["interrupt", "hangup", "failed-interrupt"].contains(variant)
            let ch: LaunchFixture.Peer
            if inHandoff {
                f.launch(variant)
                ch = try await f.handoff()
            } else {
                let (local, remote) = try Fixtures.socketPair()
                let channel = try StartupObservation.Channel(owning: local, maximumFrameBytes: 65536, queue: .main)
                ch = try LaunchFixture.Peer(owning: remote, maximumFrameBytes: 65536, queue: .main)
                let env = f.environment(jobs: ScriptedJobs { _, _, _ in Issue.record("Observer submitted a job") })
                let observer = await StartupObservation(env: env, verbosity: .daily)
                await observer.begin(on: channel)
                Task { f.activities.put(.ended(await observer.observe())) }
            }
            if inHandoff {
                let number = variant == "hangup" ? SIGHUP : SIGINT
                let seen = Inbox<Void>()
                let source = DispatchSource.makeSignalSource(signal: number, queue: .main)
                source.setEventHandler { seen.put(()) }
                source.activate()
                defer { source.cancel() }
                try #require(kill(getpid(), number) == 0)
                try await seen.next()
                #expect(f.removals.withLock { $0 } == 1 && f.completed.withLock { $0 } == nil)
                var bytes: Int32 = -1, size = socklen_t(MemoryLayout<Int32>.size)
                try #require(getsockopt(f.peerFD.withLock { $0 }, SOL_SOCKET, SO_NREAD, &bytes, &size) == 0)
                #expect(bytes == 0)
            }
            if variant == "failed-interrupt" {
                ch.close()
                #expect(try await f.status() == 1)
                #expect(f.removals.withLock { $0 } == 2)
                #expect(f.transcript.withLock { $0.last } == "The VPN launch channel closed unexpectedly.")
                return
            }
            if inHandoff { ch.send(.adopted) }
            if variant == "hangup" {
                #expect(try await f.status() == 0)
                #expect(try await readFrame(ch) == nil)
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
            let cancel = try #require(try await readFrame(ch))
            if case .cancel = cancel.message {} else { Issue.record("Missing cancel") }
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


extension LauncherTests {
    @Test func controlServerBoundAndWatchdog() async throws {
        try await Fixtures.withSessionRoot { root, _ in
            let lock = try LifecycleLock(in: root), session = UUID(), events = Inbox<SessionEvent>()
            let server = try await ControlServer(root: root, lock: lock, session: session, executable: Invoker.executablePath()) { events.put($0) }
            func client() throws -> MessageChannel<ControlReply, ControlRequest> {
                try .init(owning: LocalSocket.connect(name: StateRoot.controlSocketName, in: root), maximumFrameBytes: 4096, queue: .main)
            }
            let wrong = try client()
            wrong.send(.watchdogHello(session: UUID()))
            #expect(try await readFrame(wrong) == nil)
            let watchdog = try client()
            watchdog.send(.watchdogHello(session: session))
            #expect(try await readFrame(watchdog)?.message == .armed)
            let second = try client()
            second.send(.watchdogHello(session: session))
            #expect(try await readFrame(second) == nil)
            var silent = [MessageChannel<ControlReply, ControlRequest>]()
            defer { for ch in silent { ch.close() } }
            for _ in 0..<63 { silent.append(try client()) }
            let overflow = try client()
            #expect(try await readFrame(overflow) == nil)
            await server.retireWatchdog()
            #expect(try await readFrame(watchdog)?.message == .retired)
            await withCheckedContinuation { done in
                Task { @MainActor in server.finish(until: .now + .seconds(2)) { done.resume() } }
            }
            try LocalSocket.unlink(name: StateRoot.controlSocketName, in: root)
        }
    }

    @Test(arguments: [true, false]) func disconnectCompletion(replied: Bool) async throws {
        try await Fixtures.withSessionRoot { root, owner in
            var lock: LifecycleLock? = try LifecycleLock(in: root)
            let fd = try LocalSocket.listen(name: StateRoot.controlSocketName, in: root, holding: lock!)
            let peers = Inbox<MessageChannel<ControlRequest, ControlReply>>()
            let listener = await SocketListener(fd) { fd in
                do {
                    if let peer = try LocalSocket.accept(fd, in: root) {
                        peers.put(try .init(owning: peer, maximumFrameBytes: 4096, queue: .main))
                    }
                } catch { Issue.record("Accept failed: \(error)") }
            }
            let f = try LaunchFixture(root, owner), jobs = ScriptedJobs { _, _, _ in }
            let task = Task { await Launcher.disconnect(force: false, invoker: owner, environment: f.environment(jobs: jobs)) }
            let channel = try await peers.next()
            let req = try #require(try await readFrame(channel))
            if case .stop = req.message {} else { Issue.record("Missing stop") }
            channel.send(.stopping)
            if replied { channel.send(.stopped(recovery: nil)) }
            else { try JournalStore.write(Journal(session: UUID(), owner: owner.uid), durable: true, in: root, holding: lock!) }
            lock = nil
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
            if let peer { #expect(try await readFrame(peer) == nil) }
            #expect(await f.transcript == [.finished] && f.jobCount.withLock { $0 } == 1)
        }
    }
}
