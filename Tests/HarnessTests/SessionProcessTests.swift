import Darwin
import Foundation
import Installation
import Model
import Networking
import os
import Session
import SystemAccess
import TestSupport
import Testing

private struct RunResult {
    let termination: Termination, bytes: Data
    var output: String { String(decoding: bytes, as: UTF8.self) }
}

private final class Child: @unchecked Sendable {
    let process = Process()
    private let pipe = Pipe()
    private let ended = AsyncThrowingStream<Termination, any Error>.makeStream(bufferingPolicy: .bufferingNewest(1))

    init(_ executable: URL, _ args: [String], stdout: Pipe? = nil) throws {
        process.executableURL = executable
        process.arguments = args
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = stdout ?? pipe
        process.standardError = pipe
        process.terminationHandler = { [sink = ended.continuation] child in
            sink.yield(Termination(child))
            sink.finish()
        }
        try process.run()
    }

    func result() async throws -> RunResult {
        let timeout = Task { [sink = ended.continuation] in
            do { try await Task.sleep(for: .seconds(50)) } catch { return }
            sink.finish(throwing: SystemFailure(ETIMEDOUT))
        }
        defer { timeout.cancel() }
        var iterator = ended.stream.makeAsyncIterator()
        do {
            guard let termination = try await iterator.next() else { throw CancellationError() }
            return RunResult(termination: termination, bytes: try pipe.fileHandleForReading.readToEnd() ?? Data())
        } catch {
            if process.isRunning { kill(process.processIdentifier, SIGKILL) }
            process.waitUntilExit()
            throw error
        }
    }
}

private struct Harness: Sendable {
    private let releasedLock = OSAllocatedUnfairLock<LifecycleLock?>(initialState: nil)
    let root: StateRoot, owner: Account, base: URL, exe: URL
    init(_ root: StateRoot, _ owner: Account) throws {
        self.root = root
        self.owner = owner
        base = root.home(of: owner)
        exe = URL(filePath: try #require(ProcessInfo.processInfo.environment["CWRU_OVPN_HARNESS"]), directoryHint: .notDirectory)
        _ = try root.withUserState(of: owner, create: true) { _ in () }
        let profile = root.userState(of: owner).appending(path: StateRoot.profileName, directoryHint: .notDirectory)
        let bytes = Data(Fixtures.profile.utf8)
        try Fixtures.write(bytes, to: profile)
        guard chmod(profile.path(percentEncoded: false), 0o600) == 0 else { throw SystemFailure() }
        try Fixtures.makeDirectory(root.helperDirectory)
        try Fixtures.write(Data((ProfileApproval.digest(of: bytes) + "\n").utf8), to: root.approvedProfileDigest)
    }

    func child(_ role: String, _ args: [String] = []) throws -> Child {
        try Child(exe, [role, "--root", directoryPath(base)] + args)
    }
    func run(_ role: String, _ args: [String] = []) async throws -> RunResult { try await child(role, args).result() }

    func controlReply(to request: ControlRequest) async throws -> ControlReply? {
        let fd = try LocalSocket.connect(name: StateRoot.controlSocketName, in: root)
        let channel = try MessageChannel<ControlReply, ControlRequest>(owning: fd, maximumFrameBytes: 4096, queue: .main)
        defer { channel.close() }
        channel.send(request)
        let first = try await readReply(channel)
        if case .stop = request, first == .stopping { return try await readReply(channel) }
        return first
    }

    func connected(_ args: [String] = []) async throws {
        let result = try await run("connect", args)
        try #require(result.termination == .exit(0) && result.output.contains("Connected."), "\(result.output)")
        try await Fixtures.waitForChange(in: root.userState(of: owner)) {
            if case .loaded(let status) = StatusStore.read(for: owner, in: root) { return status.phase == .connected }
            return false
        }
    }

    func stop() async throws {
        try await stopped(child("disconnect"))
    }

    func stopped(_ child: Child) async throws {
        let result = try await child.result()
        try #require(result.termination == .exit(0) && result.output.contains("Disconnected."), "\(result.output)")
        try cleanNames()
        try await baseline()
        try Fixtures.waitForExit(stamp("controller").pid)
        let lock = try await Fixtures.releasedLock(in: root)
        releasedLock.withLock { $0 = lock }
    }

    struct Snapshot: Decodable {
        struct Route: Decodable, Equatable { let name: String, destination: String, gateway: String?, index: UInt32?, flags: Int32, writer: ProcessStamp? }
        let routes: [Route], configs: [String: [ServiceProtocol: ProtocolConfiguration]], count: Int
    }
    func snapshot() throws -> Snapshot {
        try JSONDecoder().decode(Snapshot.self, from: Data(contentsOf: base.appending(path: "network.json")))
    }

    func baseline() async throws {
        try await Fixtures.waitForChange(in: root.stateDirectory) { if case .absent = JournalStore.read(in: root) { true } else { false } }
        try checkBaseline()
    }

    func checkBaseline() throws {
        guard case .absent = StatusStore.read(for: owner, in: root) else { Issue.record("Status file survived retirement"); return }
        let state = try snapshot()
        #expect(state.routes == [.init(name: "en0", destination: "0.0.0.0/0", gateway: "192.168.1.1", index: nil,
                                       flags: RouteFlags([.gateway, .isStatic]).rawValue, writer: nil)])
        #expect(try state.configs == FakeSystemNetwork(root: root).snapshot.configs)
        let scan = ResolverDirectory(root: root).scan()
        try #require(scan.failure == nil)
        if try !Fixtures.entryIsAbsent(at: directoryPath(root.resolverDirectory)) {
            #expect(try FileManager.default.contentsOfDirectory(atPath: directoryPath(root.resolverDirectory)).isEmpty)
        }
    }

    func stamp(_ role: String) throws -> ProcessStamp {
        try StrictJSON.decode(ProcessStamp.self, from: Data(contentsOf: base.appending(path: role + ".stamp")))
    }
    func signal(_ role: String, _ number: Int32) throws {
        let who = try stamp(role)
        guard Invoker.liveness(of: who) == .alive, kill(who.pid, number) == 0 else { throw SystemFailure() }
    }

    func cleanNames() throws {
        for name in [StateRoot.launchSocketName, StateRoot.controlSocketName, StateRoot.journalName,
                     "controller.plist", "watchdog.plist", "interface.plist"] {
            #expect(try Fixtures.entryIsAbsent(at: root.stateDirectory.appending(path: name, directoryHint: .notDirectory).path(percentEncoded: false)))
        }
        #expect(try Fixtures.entryIsAbsent(at: root.interfaceSocket.path(percentEncoded: false)))
    }

    func cleanupChildren() {
        for role in ["controller", "watchdog"] {
            if let child = try? stamp(role), Invoker.liveness(of: child) == .alive { kill(child.pid, SIGKILL) }
        }
    }

    static func fixture<T: Sendable>(_ body: @escaping @Sendable (Harness) async throws -> T) async throws -> T {
        try await Fixtures.withSessionRoot { root, owner in
            let h = try Harness(root, owner)
            defer { h.cleanupChildren() }
            return try await body(h)
        }
    }
}

@Suite(.serialized) struct SessionProcessTests {
    @Test func cancelledChildResult() async throws {
        let child = try Child(URL(filePath: "/bin/sh"), ["-c", "exec 1>&- 2>&-; kill -STOP $$"])
        defer {
            if child.process.isRunning { kill(child.process.processIdentifier, SIGKILL); child.process.waitUntilExit() }
        }
        let result = Task { try await child.result() }
        result.cancel()
        await #expect(throws: CancellationError.self) { try await result.value }
        #expect(!child.process.isRunning)
    }

    @Test func operationBoundaries() async throws {
        for first in [AppTunnelMode.split, .full] {
            let second = first.opposite
            let limits = try await Harness.fixture { h in
                try await h.connected(["--mode", first.rawValue])
                let connected = try h.snapshot().count
                let switched = try await h.run("connect", ["--mode", second.rawValue])
                try #require(switched.termination == .exit(0))
                let applied = try h.snapshot().count
                try await h.stop()
                return (connected, applied, try h.snapshot().count)
            }
            for point in 1...limits.2 {
                try await Harness.fixture { h in
                    let start = try await h.run("connect", ["--mode", first.rawValue, "--kill-at", String(point)])
                    if point > limits.0 {
                        try #require(start.termination == .exit(0))
                        let change = try await h.controlReply(to: .connect(mode: second, configPath: nil))
                        if point > limits.1 {
                            try #require(change == .applied(second))
                            try #require(try await h.controlReply(to: .stop) == nil)
                        } else { try #require(change == nil) }
                    }
                    try await h.baseline()
                    #expect(try h.snapshot().count == point)
                    try await h.connected()
                    try await h.stop()
                }
            }
        }
    }

    @Test func launcherDeath() async throws {
        for scenario in ["before-accept", "after-adopt"] {
            try await Harness.fixture { h in
                let killed = try await h.run("connect", ["--scenario", scenario])
                try #require(killed.termination == .signal(SIGKILL), "\(killed.output)")
                if scenario == "before-accept" {
                    let pid = try #require(killed.output.split(separator: "\n").last.flatMap { Int32($0) })
                    try Fixtures.waitForExit(pid)
                    if case .absent = JournalStore.read(in: h.root) {} else { Issue.record("Uncommitted controller wrote a journal") }
                    if case .absent = StatusStore.read(for: h.owner, in: h.root) {} else { Issue.record("Uncommitted controller wrote status") }
                    _ = try LifecycleLock(in: h.root)
                    #expect(try Fixtures.entryIsAbsent(at: h.base.appending(path: "network.json", directoryHint: .notDirectory).path(percentEncoded: false)))
                    try await h.connected()
                } else {
                    try await Fixtures.waitForChange(in: h.root.userState(of: h.owner)) {
                        if case .loaded(let p) = StatusStore.read(for: h.owner, in: h.root) { return p.phase == .connected }
                        return false
                    }
                }
                try await h.stop()
            }
        }
    }

    @Test func concurrentAdmission() async throws {
        try await Harness.fixture { h in
            let options = ["--scenario", "concurrent"]
            let connect = try h.child("connect", options), stop = try h.child("disconnect", options), setup = try h.child("setup", options)
            for role in ["connect", "disconnect", "setup"] { try await Fixtures.waitForFile(h.base.appending(path: "ready-" + role)) }
            try Fixtures.write(Data(), to: h.base.appending(path: "release"))
            try await Fixtures.waitForFile(h.base.appending(path: "setup-holds-lock"))
            #expect(throws: LifecycleLockError.busy) { try LifecycleLock(in: h.root) }
            let a = try await connect.result(), b = try await stop.result()
            let busy = LifecycleLockError.busy.message.text + "\n"
            #expect(a.termination == .exit(1) && a.output == busy)
            #expect(b.termination == .exit(1) && b.output == busy)
            try Fixtures.write(Data(), to: h.base.appending(path: "finish-setup"))
            #expect(try await setup.result().termination == .exit(0))
            _ = try LifecycleLock(in: h.root)
            try h.cleanNames()
        }
    }

    @Test func stopDuringEnforcement() async throws {
        try await Harness.fixture { h in
            let start = try h.child("connect", ["--scenario", "stop-enforce"])
            try await Fixtures.waitForFile(h.base.appending(path: "enforcing"))
            try await Fixtures.waitForChange(in: h.root.userState(of: h.owner)) {
                if case .loaded = StatusStore.read(for: h.owner, in: h.root) { true } else { false }
            }
            if case .loaded(let p) = StatusStore.read(for: h.owner, in: h.root) { #expect(p.phase == .connecting) }
            let stop = try h.child("disconnect")
            try await Fixtures.waitForFile(h.base.appending(path: "withdrawing"))
            let log = h.root.userState(of: h.owner).appending(path: StateRoot.eventLogName, directoryHint: .notDirectory)
            try await Fixtures.waitForFile(log)
            try await Fixtures.waitForAppend(to: log) {
                try EventLog.tail(for: h.owner, count: 10, in: h.root).contains {
                    $0.contains(#""kind":"vpn_event""#) && $0.contains(#""name":"WITHDRAWAL_BARRIER""#)
                }
            }
            guard case .loaded(let p) = StatusStore.read(for: h.owner, in: h.root) else {
                Issue.record("Missing projection during withdrawal"); return
            }
            #expect(p.phase == .disconnecting)
            try Fixtures.write(Data(), to: h.base.appending(path: "release-withdrawal"))
            try await h.stopped(stop)
            let result = try await start.result()
            #expect(result.termination == .exit(1) && result.output.contains("ended before connecting") && !result.output.contains("Connected."))
        }
    }

    @Test func menuStopDuringRestart() async throws {
        try await Harness.fixture { h in
            try await h.connected(["--scenario", "restart"])
            try Fixtures.write(Data(), to: h.base.appending(path: "allow-restart"))
            try await Fixtures.waitForFile(h.base.appending(path: "stop-1"))
            try Fixtures.waitForExit(h.stamp("controller").pid)
            #expect(try Fixtures.entryIsAbsent(at: h.base.appending(path: "worker-2", directoryHint: .notDirectory).path(percentEncoded: false)))
            try await h.baseline()
            try h.cleanNames()
        }
    }

    @Test func watchdogDeath() async throws {
        try await Harness.fixture { h in
            try await h.connected()
            try h.signal("watchdog", SIGKILL)
            try Fixtures.waitForExit(h.stamp("controller").pid)
            try await h.baseline()
            let notes = try EventLog.tail(for: h.owner, count: 200, in: h.root)
            #expect(notes.contains { $0.contains("cleanup watchdog stopped unexpectedly") })
            try h.cleanNames()
        }
    }

    @Test func bothProcessesDie() async throws {
        for next in ["connect", "disconnect"] {
            try await Harness.fixture { h in
                try await h.connected()
                try h.signal("controller", SIGSTOP)
                try h.signal("watchdog", SIGKILL)
                try h.signal("controller", SIGKILL)
                let result = try await h.run(next)
                try #require(result.termination == .exit(0), "\(result.output)")
                if next == "connect" { try await h.stop() } else { try await h.baseline(); try await h.connected(); try await h.stop() }
            }
        }
    }

    @Test func hostileControlClients() async throws {
        try await Harness.fixture { h in
            try await h.connected(["--scenario", "two-requests"])
            func connect() throws -> OwnedSocket {
                try OwnedSocket(LocalSocket.connect(name: StateRoot.controlSocketName, in: h.root))
            }
            func replies(_ endpoint: OwnedSocket) throws -> MessageChannel<ControlReply, ControlRequest> {
                try MessageChannel(owning: endpoint.take(), maximumFrameBytes: 4096, queue: .main)
            }
            let oversized = try connect()
            try FileIO.writeAll(Data([0,0,16,1]), to: oversized.descriptor)
            try #require(try await readReply(replies(oversized)) == nil)
            let request = try packet(ControlRequest.connect(mode: .full, configPath: nil))
            let two = try connect()
            try FileIO.writeAll(request, to: two.descriptor)
            try await Fixtures.waitForFile(h.base.appending(path: "mode-request"))
            try FileIO.writeAll(packet(ControlRequest.stop), to: two.descriptor)
            try #require(try await readReply(replies(two)) == nil)
            try Fixtures.write(Data(), to: h.base.appending(path: "complete-mode"))
            try await Fixtures.waitForChange(in: h.root.userState(of: h.owner)) {
                if case .loaded(let p) = StatusStore.read(for: h.owner, in: h.root) { return p.mode == .full && p.phase == .connected }
                return false
            }
            let silent = try connect()
            try FileIO.writeAll(request, to: silent.descriptor)
            let other = try await h.run("connect", ["--mode", "full"])
            try #require(other.termination == .exit(0) && other.output.contains("Already connected"))
            try await Fixtures.awaitSocketClose(silent.descriptor)
            let buffered = try replies(silent)
            try #require(try await readReply(buffered) == .alreadyConnected(.full))
            try #require(try await readReply(buffered) == nil)
            try await h.stop()
        }
    }

    @Test func transportRouteKillPoints() async throws {
        for point in ["claim", "route"] {
            try await Harness.fixture { h in
                let start = try await h.run("connect", ["--scenario", point])
                try #require(start.termination == .exit(1) && start.output.contains("Lost contact"), "\(start.output)")
                try await h.baseline()
                let evidence = try String(contentsOf: h.base.appending(path: "transport-" + point), encoding: .utf8)
                #expect(evidence == (point == "route" ? "claimed present" : "claimed absent"))
                try await h.connected()
                try await h.stop()
            }
        }
    }

    @Test func interfaceGreetingAndStaleNode() async throws {
        try await Harness.fixture { h in
            try await h.connected(["--scenario", "wrong-hello"])
            let wrong = try String(contentsOf: h.base.appending(path: "wrong-session"), encoding: .utf8)
            try await Fixtures.waitForFile(h.base.appending(path: "closed-" + wrong))
            #expect(try Fixtures.entryIsAbsent(at: h.root.interfaceSocket.path(percentEncoded: false)))
            try await h.stop()
        }
        try await Harness.fixture { h in
            let interrupted = try await h.run("connect", ["--scenario", "before-ui-accept"])
            try #require(interrupted.termination == .exit(1))
            #expect(try !Fixtures.entryIsAbsent(at: h.root.interfaceSocket.path(percentEncoded: false)))
            try await h.connected()
            try await h.stop()
        }
    }

    @Test func controllerDiesDuringModeRequest() async throws {
        for killWatchdog in [false, true] {
            try await Harness.fixture { h in
                try await h.connected(["--scenario", "mode-eof"])
                guard case .loaded(let first) = StatusStore.read(for: h.owner, in: h.root) else {
                    Issue.record("Missing initial session"); return
                }
                let change = try h.child("connect", ["--mode", "full"])
                try await Fixtures.waitForFile(h.base.appending(path: "enforcing"))
                if killWatchdog {
                    try h.signal("controller", SIGSTOP)
                    try h.signal("watchdog", SIGKILL)
                }
                try h.signal("controller", SIGKILL)
                let result = try await change.result()
                try #require(result.termination == .exit(0) && result.output.contains("Connected."), "\(result.output)")
                try await Fixtures.waitForChange(in: h.root.userState(of: h.owner)) {
                    guard case .loaded(let status) = StatusStore.read(for: h.owner, in: h.root) else { return false }
                    return status.phase == .connected && status.mode == .full && status.session != first.session
                }
                try await h.stop()
            }
        }
    }

    @Test func throwingTunnelStart() async throws {
        try await Harness.fixture { h in
            let start = try await h.run("connect", ["--scenario", "throw-start"])
            try #require(start.termination == .exit(1) && start.output.contains("The OpenVPN client could not start."), "\(start.output)")
            #expect(try Data(contentsOf: h.base.appending(path: "worker-1")) == Data([10]))
            #expect(try Fixtures.entryIsAbsent(at: h.base.appending(path: "stop-1", directoryHint: .notDirectory).path(percentEncoded: false)))
            try Fixtures.waitForExit(h.stamp("controller").pid)
            try await h.baseline()
            try h.cleanNames()
        }
    }
}

extension SessionProcessTests {
    @Test func foregroundHangupAfterConnect() async throws {
        try await Harness.fixture { h in
            let child = try h.child("foreground")
            try await Fixtures.waitForChange(in: h.root.userState(of: h.owner)) {
                if case .loaded(let status) = StatusStore.read(for: h.owner, in: h.root) { return status.phase == .connected }
                return false
            }
            try #require(try h.stamp("controller").pid == child.process.processIdentifier)
            try h.signal("controller", SIGHUP)
            let result = try await child.result()
            #expect(result.termination == .exit(0))
            _ = try LifecycleLock(in: h.root)
            try h.cleanNames()
            try h.checkBaseline()
        }
    }

    @Test(arguments: [false, true]) func foregroundWithStalledOutput(cleanStop: Bool) async throws {
        try await Harness.fixture { h in
            let output = Pipe(), fd = output.fileHandleForWriting.fileDescriptor
            let flags = fcntl(fd, F_GETFL)
            try #require(flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0)
            for size in [4096, 1] {
                try Data(repeating: 97, count: size).withUnsafeBytes { bytes in
                    while true {
                        if write(fd, bytes.baseAddress, bytes.count) >= 0 { continue }
                        if errno == EINTR { continue }
                        guard errno == EAGAIN else { throw SystemFailure() }
                        break
                    }
                }
            }
            try #require(fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) == 0)
            if !cleanStop { try Fixtures.write(Data("unapproved\n".utf8), to: h.root.approvedProfileDigest) }
            var start = ContinuousClock.now
            let child = try Child(h.exe, ["foreground", "--root", directoryPath(h.base), "--scenario", cleanStop ? "foreground-stop" : "foreground-failure"], stdout: output)
            if cleanStop {
                try await Fixtures.waitForFile(h.base.appending(path: "preparing"))
                try h.signal("controller", SIGTERM)
                try await Fixtures.waitForChange(in: h.root.userState(of: h.owner)) {
                    if case .loaded(let p) = StatusStore.read(for: h.owner, in: h.root) { return p.phase == .disconnecting }
                    return false
                }
                start = .now
                try Fixtures.write(Data(), to: h.base.appending(path: "release-prepare"))
            }
            let result = try await child.result()
            withExtendedLifetime(output) {}
            #expect(start.duration(to: .now) >= .seconds(2))
            let failure = #"The VPN profile was not approved by setup, or it changed since setup. Run sudo "$CWRU_OVPN_BIN" setup --profile /path/to/profile.ovpn to approve the current profile."# + "\n"
            #expect(result.termination == .exit(cleanStop ? 0 : 1))
            #expect(result.bytes == (cleanStop ? Data() : Data(failure.utf8)))
            _ = try LifecycleLock(in: h.root)
            try h.cleanNames()
            try h.checkBaseline()
        }
    }
}
