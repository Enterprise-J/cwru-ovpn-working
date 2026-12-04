import Darwin
import Foundation
import Installation
import Model
import Networking
import Session
import SystemAccess
import TestSupport
import Testing

private struct RunResult {
    let status: Int32, output: String
}

private final class Child: @unchecked Sendable {
    let process = Process()
    private let pipe = Pipe()
    private let ended: AsyncStream<Void>

    init(_ executable: URL, _ args: [String]) throws {
        let (events, sink) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
        ended = events
        process.executableURL = executable
        process.arguments = args
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = pipe
        process.standardError = pipe
        process.terminationHandler = { _ in sink.yield(()); sink.finish() }
        try process.run()
        try pipe.fileHandleForWriting.close()
    }

    func result() async throws -> RunResult {
        try await withThrowingTaskGroup(of: Void.self) { group in
            group.addTask { [ended] in var iterator = ended.makeAsyncIterator(); _ = await iterator.next() }
            group.addTask {
                try await Task.sleep(for: .seconds(50))
                throw SystemFailure(ETIMEDOUT)
            }
            defer { group.cancelAll() }
            do { try await group.next() } catch {
                if process.isRunning { kill(process.processIdentifier, SIGKILL) }
                throw error
            }
        }
        return RunResult(status: process.terminationStatus, output: String(decoding: try pipe.fileHandleForReading.readToEnd() ?? Data(), as: UTF8.self))
    }
}

private struct Harness: Sendable {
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

    func connected(_ args: [String] = []) async throws {
        let result = try await run("connect", args)
        try #require(result.status == 0 && result.output.contains("Connected."), "\(result.output)")
        try await Fixtures.waitForChange(in: root.userState(of: owner)) {
            if case .loaded(let status) = StatusStore.read(for: owner, in: root) { return status.phase == .connected }
            return false
        }
    }

    func stop() async throws {
        let result = try await run("disconnect")
        try #require(result.status == 0 && result.output.contains("Disconnected."), "\(result.output)")
        try Fixtures.waitForExit(stamp("controller").pid)
        try await baseline()
    }

    struct Snapshot: Decodable {
        struct Route: Decodable { let name: String, destination: String, gateway: String? }
        let routes: [Route], configs: [String: [ServiceProtocol: ProtocolConfiguration]], count: Int
    }
    func snapshot() throws -> Snapshot {
        try JSONDecoder().decode(Snapshot.self, from: Data(contentsOf: base.appending(path: "network.json")))
    }

    func baseline() async throws {
        try await Fixtures.waitForChange(in: root.stateDirectory) { if case .absent = JournalStore.read(in: root) { true } else { false } }
        guard case .absent = StatusStore.read(for: owner, in: root) else { Issue.record("Status file survived retirement"); return }
        let state = try snapshot()
        #expect(state.routes.count == 1 && state.routes.first?.name == "en0" && state.routes.first?.destination == "0.0.0.0/0")
        #expect(try state.configs == FakeSystemNetwork(root: root).snapshot.configs)
        #expect(ResolverDirectory(root: root).scan().managed.isEmpty)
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
    @Test func operationBoundaries() async throws {
        for first in ["split", "full"] {
            let second = first == "split" ? "full" : "split"
            let limits = try await Harness.fixture { h in
                try await h.connected(["--mode", first])
                let connected = try h.snapshot().count
                let switched = try await h.run("connect", ["--mode", second])
                try #require(switched.status == 0)
                let applied = try h.snapshot().count
                try await h.stop()
                try h.cleanNames()
                return (connected, applied, try h.snapshot().count)
            }
            for point in 1...limits.2 {
                try await Harness.fixture { h in
                    let start = try await h.run("connect", ["--mode", first, "--kill-at", String(point)])
                    if point > limits.0 {
                        try #require(start.status == 0)
                        let change = try await h.run("connect", ["--mode", second])
                        if point > limits.1 {
                            try #require(change.status == 0)
                            _ = try await h.run("disconnect")
                        }
                    }
                    try await h.baseline()
                    #expect(try h.snapshot().count == point)
                    try await h.connected()
                    try await h.stop()
                    try h.cleanNames()
                }
            }
        }
    }

    @Test func launcherDeath() async throws {
        for scenario in ["before-accept", "after-adopt"] {
            try await Harness.fixture { h in
                let killed = try await h.run("connect", ["--scenario", scenario])
                try #require(killed.status == SIGKILL, "\(killed.output)")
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
                try h.cleanNames()
            }
        }
    }

    @Test func concurrentAdmission() async throws {
        try await Harness.fixture { h in
            let options = ["--scenario", "concurrent"]
            let connect = try h.child("connect", options), stop = try h.child("disconnect", options), setup = try h.child("setup", options)
            for role in ["connect", "disconnect", "setup"] { try await Fixtures.waitForFile(h.base.appending(path: "ready-" + role)) }
            try Fixtures.write(Data(), to: h.base.appending(path: "release"))
            let a = try await connect.result(), b = try await stop.result(), c = try await setup.result()
            let busy = LifecycleLockError.busy.message.text
            #expect(a.status == 0 || a.output.contains(busy) || a.output.contains("ended before connecting"))
            #expect(b.status == 0 || b.output.contains(busy) || b.output.contains("No active"))
            #expect(c.status == 0 || c.output.contains("running") || c.output.contains("active"))
            if case .loaded = JournalStore.read(in: h.root) {
                try await h.stop()
            } else if b.output.contains("Disconnected.") {
                try Fixtures.waitForExit(h.stamp("controller").pid)
            }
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
            try await h.stop()
            let result = try await start.result()
            #expect(result.status == 1 && result.output.contains("ended before connecting") && !result.output.contains("Connected."))
            try h.cleanNames()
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
                try #require(result.status == 0, "\(result.output)")
                if next == "connect" { try await h.stop() } else { try await h.baseline(); try await h.connected(); try await h.stop() }
                try h.cleanNames()
            }
        }
    }

    @Test func hostileControlClients() async throws {
        try await Harness.fixture { h in
            try await h.connected()
            let encode: (ControlRequest) throws -> Data = { request in
                let data = try StrictJSON.encode(request)
                var count = UInt32(data.count).bigEndian
                return withUnsafeBytes(of: &count) { Data($0) } + data
            }
            let request = try encode(.connect(mode: .split, configPath: nil))
            for bytes in [Data([0,0,16,1]), request + request] {
                let fd = try LocalSocket.connect(name: StateRoot.controlSocketName, in: h.root)
                defer { close(fd) }
                try FileIO.writeAll(bytes, to: fd)
                try await Fixtures.awaitSocketClose(fd)
            }
            let silent = try LocalSocket.connect(name: StateRoot.controlSocketName, in: h.root)
            defer { close(silent) }
            try FileIO.writeAll(request, to: silent)
            let other = try await h.run("connect")
            #expect(other.status == 0 && other.output.contains("Already connected"))
            try await Fixtures.awaitSocketClose(silent)
            try await h.stop()
            try h.cleanNames()
        }
    }

    @Test func transportRouteKillPoints() async throws {
        for point in ["claim", "route"] {
            try await Harness.fixture { h in
                let start = try await h.run("connect", ["--scenario", point])
                try #require(start.status == 1 && start.output.contains("Lost contact"), "\(start.output)")
                try await h.baseline()
                let evidence = try String(contentsOf: h.base.appending(path: "transport-" + point), encoding: .utf8)
                #expect(evidence == (point == "route" ? "claimed present" : "claimed absent"))
                try await h.connected()
                try await h.stop()
                try h.cleanNames()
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
            let interrupted = try await h.run("connect", ["--scenario", "before-ui-accept"])
            try #require(interrupted.status == 1)
            #expect(try !Fixtures.entryIsAbsent(at: h.root.interfaceSocket.path(percentEncoded: false)))
            try await h.connected()
            try await h.stop()
            try h.cleanNames()
        }
    }

    @Test func throwingTunnelStart() async throws {
        try await Harness.fixture { h in
            let start = try await h.run("connect", ["--scenario", "throw-start"])
            try #require(start.status == 1 && start.output.contains("The OpenVPN client could not start."), "\(start.output)")
            #expect(try Data(contentsOf: h.base.appending(path: "worker-1")) == Data([10]))
            #expect(try Fixtures.entryIsAbsent(at: h.base.appending(path: "stop-1", directoryHint: .notDirectory).path(percentEncoded: false)))
            try Fixtures.waitForExit(h.stamp("controller").pid)
            try await h.baseline()
            try h.cleanNames()
        }
    }
}
