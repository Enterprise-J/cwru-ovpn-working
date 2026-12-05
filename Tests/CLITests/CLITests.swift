import Darwin
import Foundation
import Model
import Networking
import SystemAccess
import TestSupport
import Testing
@testable import Interface
@testable import cwru_ovpn

struct CLITests {
    @Test func grammar() throws {
        let id = UUID()
        let rows: [([String], Command)] = [
            ([], .help), (["help"], .help), (["--help"], .help), (["-h"], .help),
            (["version"], .version), (["--version"], .version), (["status"], .status), (["doctor"], .doctor),
            (["connect"], .connect(config: nil, mode: nil, verbosity: .daily, foreground: false)),
            (["connect", "--foreground", "--config", "VPN config", "--verbosity", "debug", "--mode", "full"],
             .connect(config: "VPN config", mode: .full, verbosity: .debug, foreground: true)),
            (["connect", "--mode", "split", "--verbosity", "silent"], .connect(config: nil, mode: .split, verbosity: .silent, foreground: false)),
            (["disconnect"], .disconnect(force: false)), (["disconnect", "--force"], .disconnect(force: true)),
            (["logs"], .logs(tail: 40)), (["logs", "--tail", "1"], .logs(tail: 1)),
            (["setup"], .setup(profile: nil)), (["setup", "--profile", "p"], .setup(profile: "p")),
            (["uninstall"], .uninstall(purge: false)), (["uninstall", "--purge"], .uninstall(purge: true)),
            (["controller"], .controller), (["verify-bundle", "app"], .verifyBundle("app")),
            (["ui", "--session", id.uuidString], .ui(id)), (["watchdog", "--session", id.uuidString], .watchdog(id))
        ]
        for (args, result) in rows {
            #expect(try CLI.parse(args) == result)
            #expect(throws: CLIError.self) { try CLI.parse(args + ["extra"]) }
        }
        for name in ["controller", "watchdog", "verify-bundle", "ui --session"] {
            #expect(!CLI.help.contains { $0.text.contains(name) })
        }
    }

    @Test func invalidArguments() {
        let rows: [([String], String)] = [
            (["--marker"], "Unexpected argument."), (["connect", "--marker"], "Unexpected argument."),
            (["connect", "--config", "--mode"], "Missing value for --config."),
            (["connect", "--mode", "marker"], "Invalid tunnel mode. Use split or full."),
            (["connect", "--verbosity", "marker"], "Invalid verbosity. Use silent, daily, or debug."),
            (["logs", "--tail", "0"], "Invalid tail count. Use a positive integer."),
            (["disconnect", "--force", "--force"], "--force was given more than once."),
            (["ui"], "Missing value for --session."), (["ui", "--uid", "501"], "Unexpected argument."),
            (["ui", "--session", "marker"], "Invalid session ID."), (["watchdog", "--session"], "Missing value for --session.")
        ]
        for (args, message) in rows {
            let error = #expect(throws: CLIError.self) { try CLI.parse(args) }
            #expect(error?.message.text == message)
        }
    }

    @MainActor @Test func helperAdmission() throws {
        for ids: (uid_t, uid_t, gid_t, gid_t) in [(0, 0, 20, 20), (501, 0, 20, 20), (501, 501, 0, 0), (501, 501, 20, 0),
                                                  (501, 502, 20, 20), (501, 501, 20, 21)] {
            #expect(throws: InterfaceAgent.IdentityError.self) {
                try InterfaceAgent.checkIdentity(user: ids.0, effectiveUser: ids.1, group: ids.2, effectiveGroup: ids.3)
            }
        }
        try InterfaceAgent.checkIdentity(user: 501, effectiveUser: 501, group: 20, effectiveGroup: 20)
        var actions = [UIAction]()
        let helper = InterfaceConnection(open: { _, _, _, _ in
            Issue.record("Opened a hostile sign-in address")
            return nil
        }) { actions.append($0) }
        helper.receive(.authenticate(url: URL(string: "https://example.org/login")!, ephemeral: true, generation: 19))
        #expect(actions == [.signInFailed(generation: 19)])
    }

    @MainActor @Test func refusedBeforeLock() throws {
        try Fixtures.withRoot { (root, _) throws in
            let product = Main(root: root)
            let error = #expect(throws: CLIError.self) { try product.prepare(["connect", "--verbosity", "debug"], privileged: true) }
            #expect(error?.message == "--verbosity debug requires --foreground.")
            let id = UUID().uuidString
            for args in [["connect"], ["disconnect"], ["setup"], ["uninstall"], ["watchdog", "--session", id], ["controller"]] {
                let error = #expect(throws: CLIError.self) { try product.prepare(args, privileged: false) }
                #expect(error?.message.text == "Run \(args[0]) with sudo.")
            }
            #expect(try Fixtures.entryIsAbsent(at: root.lockFile.path(percentEncoded: false)))
        }
    }

    @Test func controllerWithoutHandoff() async throws {
        try await Fixtures.withSessionRoot { (root, _) async throws in
            let status = await Main.result { try await Main(root: root).prepare(["controller"], privileged: true)() }
            #expect(status == 1)
            #expect(try Fixtures.entryIsAbsent(at: directoryPath(root.stateDirectory)))
            #expect(try Fixtures.entryIsAbsent(at: root.lockFile.path(percentEncoded: false)))
        }
    }

    @MainActor @Test func wrongInterfaceListener() throws {
        try Fixtures.withRoot { root, owner in
            let lock = try LifecycleLock(in: root)
            let socket = try OwnedSocket(LocalSocket.listenForInterface(of: owner, in: root, holding: lock))
            defer { withExtendedLifetime(socket) {} }
            let wrong = StateRoot(stateDirectory: root.stateDirectory, lockFile: root.lockFile, helperDirectory: root.helperDirectory,
                                  sudoersFile: root.sudoersFile, resolverDirectory: root.resolverDirectory,
                                  systemOwner: FileOwner(uid: owner.uid == 0 ? 1 : 0, gid: owner.gid), homeOverride: owner.home)
            #expect(throws: SystemFailure(EPERM)) { try InterfaceAgent.connect(session: UUID(), in: wrong) }
        }
    }

    @MainActor @Test func menuRows() {
        for phase: SessionPhase in [.authPending, .connecting, .connected, .disconnecting, .recoveryRequired] {
            let view = StatusView(phase: phase, mode: .split, pendingMode: .full, transportHealth: .hostPathDegraded,
                                  connectedAt: Date(timeIntervalSince1970: 0), gatewayHost: "vpn.case.edu", canRetrySignIn: true)
            let model = SessionPresentation.menu(for: view, now: Date(timeIntervalSince1970: 0))
            let rows = MenuBarController.rows(model).compactMap { $0.0?.text }
            var expected = ["CWRU OpenVPN 2.0.0", model.status.text]
            if phase == .connected { expected += ["Mode: Split Tunnel", "Gateway: vpn.case.edu", "Estimated session: 11h59m left"] }
            let actionable = phase == .connected || phase == .connecting || phase == .authPending
            if actionable { expected.append("Cancel Switch to Full Tunnel") }
            expected.append("Retry Sign-In")
            if actionable { expected.append(phase == .connected ? "Disconnect" : "Cancel") }
            #expect(rows == expected)
        }
    }

    private func inventory(_ directory: URL) throws -> [String: Data] {
        let fm = FileManager.default
        var result = [String: Data]()
        for name in try fm.subpathsOfDirectory(atPath: directoryPath(directory)) {
            let path = directoryPath(directory) + "/" + name
            let attributes = try fm.attributesOfItem(atPath: path)
            var evidence = Data("\(attributes[.systemFileNumber]!) \(attributes[.posixPermissions]!) \(attributes[.modificationDate]!)".utf8)
            switch attributes[.type] as? FileAttributeType {
            case .typeRegular: evidence.append(try Data(contentsOf: URL(filePath: path)))
            case .typeSymbolicLink: evidence.append(contentsOf: try fm.destinationOfSymbolicLink(atPath: path).utf8)
            default: break
            }
            result[name] = evidence
        }
        return result
    }

    @Test func diagnostics() throws {
        try Fixtures.withRoot { root, owner in
            let system = try FakeSystemNetwork(root: root), clock = ManualClock()
            let base = root.home(of: owner)
            func check(_ live: DisplayLiveness, status expected: [String], doctor session: [String]) throws {
                let before = try inventory(base)
                let diagnostics = Diagnostics(owner: owner, root: root, system: system, clock: clock, liveness: { _ in live })
                #expect(diagnostics.status().map(\.text) == expected)
                let lines = diagnostics.doctor(privileged: false).map(\.text)
                let i = try #require(lines.firstIndex { $0.hasPrefix("Session status:") })
                #expect(Array(lines[i...]) == session)
                #expect(lines.contains("Live utun interfaces: utun3"))
                let privileged = diagnostics.doctor(privileged: true).map(\.text)
                #expect(privileged.contains("Recovery record: absent"))
                #expect(try inventory(base) == before)
            }
            try check(.dead, status: ["Status: Disconnected", "Version: 2.0.0"], doctor: ["Session status: Disconnected"])
            let state = root.userState(of: owner)
            try Fixtures.makeDirectory(state)
            try #require(chmod(directoryPath(state), 0o700) == 0)
            func publish(_ p: StatusProjection) throws { try StatusStore.write(p, for: owner, in: root) }
            let id = UUID(), stamp = ProcessStamp(pid: 17, startSeconds: 3, startMicroseconds: 0)
            try publish(StatusProjection(session: id, controller: stamp, phase: .connected, mode: .split, transportHealth: .hostPathDegraded))
            try check(.alive, status: ["Status: Degraded", "Version: 2.0.0", "Controller PID: 17", "Mode: Split Tunnel"],
                      doctor: ["Session status: Degraded", "Session PID: 17", "Session alive: yes", "Session identity: verified", "Mode: Split Tunnel"])
            try publish(StatusProjection(session: id, controller: stamp, phase: .connected, mode: .full, pendingMode: .split,
                                         gatewayHost: "vpn\u{1B}[0m", detail: "x"))
            try check(.alive, status: ["Status: Connected", "Version: 2.0.0", "Controller PID: 17", "Mode: Full Tunnel",
                                       "Pending mode switch: Split Tunnel", "Last info: x", "Gateway: ?"],
                      doctor: ["Session status: Connected", "Session PID: 17", "Session alive: yes", "Session identity: verified",
                               "Mode: Full Tunnel", "VPN gateway: ?", "Pending mode switch: Split Tunnel", "Last info: x"])
            try check(.unknown, status: ["Status: Connected (identity unavailable)", "Version: 2.0.0", "Controller PID: 17 (identity unavailable)",
                                         "Mode: Full Tunnel", "Pending mode switch: Split Tunnel", "Last info: x", "Gateway: ?"],
                      doctor: ["Session status: Connected (identity unavailable)", "Session PID: 17", "Session alive: unknown (identity unavailable)",
                               "Session identity: unavailable", "Mode: Full Tunnel", "VPN gateway: ?", "Pending mode switch: Split Tunnel", "Last info: x"])
            let stale = SessionPresentation.recoveryMessage("The previous session ended before restoring routes and DNS.").text
            try check(.dead, status: ["Status: Recovery Needed", "Version: 2.0.0", "Controller PID: 17 (not running)", "Mode: Full Tunnel", "Recovery: " + stale],
                      doctor: ["Session status: Recovery Needed", "Session PID: 17", "Session alive: no", "Session identity: process absent", "Mode: Full Tunnel", "VPN gateway: ?", "Recovery: " + stale])
            try publish(StatusProjection(session: id, phase: .recoveryRequired, recoveryMessage: "repair"))
            let recovery = "Recovery: " + SessionPresentation.recoveryMessage("repair").text
            try check(.dead, status: ["Status: Recovery Needed", "Version: 2.0.0", recovery], doctor: ["Session status: Recovery Needed", recovery])
        }
    }

    @Test func invalidProjections() throws {
        try Fixtures.withRoot { root, owner in
            let state = root.userState(of: owner)
            try Fixtures.makeDirectory(state)
            try #require(chmod(directoryPath(state), 0o700) == 0)
            let status = state.appending(path: StateRoot.statusName, directoryHint: .notDirectory)
            let diagnostics = try Diagnostics(owner: owner, root: root, system: FakeSystemNetwork(root: root), clock: ManualClock(), liveness: { _ in .alive })
            func check() throws {
                let before = try inventory(root.home(of: owner))
                let lines = diagnostics.status().map(\.text)
                #expect(lines.count == 3 && lines.prefix(2) == ["Status: Recovery Needed", "Version: 2.0.0"] && lines.last?.hasPrefix("Saved session error: ") == true)
                #expect(try inventory(root.home(of: owner)) == before)
            }
            for (key, value) in [("detail", String(repeating: "x", count: 1024 * 1024)), ("detail", String(repeating: "x", count: 1025)),
                                 ("detail", "x\ny"), ("unknown", "x")] {
                let json = try JSONSerialization.data(withJSONObject: ["session": UUID().uuidString, "phase": "connected", key: value])
                try Fixtures.write(json, to: status)
                try #require(chmod(status.path(percentEncoded: false), 0o600) == 0)
                try check()
            }
            try FileManager.default.removeItem(at: status)
            try FileManager.default.createSymbolicLink(atPath: status.path(percentEncoded: false), withDestinationPath: "absent")
            try check()
        }
    }

    @Test func healthRows() throws {
        try Fixtures.withRoot { root, owner in
            let system = try FakeSystemNetwork(root: root)
            let inputs = HealthInputs(tunnelName: "utun3", tunnelIndex: 9, vpnIPv4: "129.22.1.9", vpnIPv6: nil,
                                      physicalInterface: "en0", physicalGateway: "192.168.1.1", physicalServiceID: "service-A",
                                      baselineServers: [], baselineSearchDomains: [], baselineDefaultSearchDomains: [],
                                      pushedServers: [], pushedSearchDomains: [], fullServers: [], transportAddresses: ["198.51.100.9"])
            let user = root.userState(of: owner)
            try Fixtures.makeDirectory(user)
            try #require(chmod(directoryPath(user), 0o700) == 0)
            let id = UUID(), stamp = ProcessStamp(pid: 71, startSeconds: 1, startMicroseconds: 0)
            let clock = ManualClock()
            for mode in AppTunnelMode.allCases {
                try StatusStore.write(StatusProjection(session: id, controller: stamp, phase: .connected, mode: mode, health: inputs), for: owner, in: root)
                let diagnostics = Diagnostics(owner: owner, root: root, system: system, clock: clock, liveness: { _ in .alive })
                let before = try inventory(root.home(of: owner))
                let status = diagnostics.status(), doctor = diagnostics.doctor(privileged: false)
                let header: Message = "\(mode.displayName) health at \(clock.wallNow):"
                let first = try #require(status.firstIndex(of: header))
                let rows = Array(status[first...])
                #expect(rows.count > 1 && rows.dropFirst().contains { $0.text.hasPrefix("  FAIL ") })
                #expect(doctor.suffix(rows.count).elementsEqual(rows))
                let unknown = Diagnostics(owner: owner, root: root, system: system, clock: clock, liveness: { _ in .unknown })
                #expect(!unknown.status().contains(header))
                #expect(try inventory(root.home(of: owner)) == before)
            }
        }
    }

    @Test func configAndStoredLogs() throws {
        try Fixtures.withRoot { root, owner in
            let user = root.userState(of: owner)
            try Fixtures.makeDirectory(user)
            try #require(chmod(directoryPath(user), 0o700) == 0)
            let url = user.appending(path: StateRoot.configName, directoryHint: .notDirectory)
            try Fixtures.write(Data(#"{"unknown":1}"#.utf8), to: url)
            try #require(chmod(url.path(percentEncoded: false), 0o600) == 0)
            let system = try FakeSystemNetwork(root: root)
            let diagnostics = Diagnostics(owner: owner, root: root, system: system, clock: ManualClock(), liveness: Invoker.liveness)
            #expect(diagnostics.doctor(privileged: false).contains { $0.text.contains("Invalid configuration:") })
            system.record { point in if point.operation == .interfaces { throw SystemFailure(EIO) } }
            #expect(diagnostics.doctor(privileged: false).contains("Live utun interfaces: unavailable (\(Message(SystemFailure(EIO))))"))
            let log = user.appending(path: StateRoot.eventLogName, directoryHint: .notDirectory)
            let long = String(repeating: "x", count: 1400)
            try Fixtures.write(Data(("old\n" + long + "\nlast\n").utf8), to: log)
            try #require(chmod(log.path(percentEncoded: false), 0o600) == 0)
            var lines = [String]()
            try diagnostics.logs(tail: 2, output: { lines.append($0.text) }, stored: { lines.append($0) })
            #expect(lines == ["Event log: " + log.path(percentEncoded: false), long, "last"])
        }
    }
}
