import Darwin
import Foundation
@testable import Installation
import Model
@testable import Networking
@testable import Session
import Synchronization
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
            (["connect", "--mode", "split", "--mode", "full"], "--mode was given more than once."),
            (["logs", "--tail", "--\u{0301}"], "Missing value for --tail."),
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
        var starts = [String]()
        func start(_ u: uid_t, _ e: uid_t, _ g: gid_t, _ eg: gid_t) throws {
            let (fd, peer) = try OwnedSocket.pair()
            defer { withExtendedLifetime(peer) {} }
            try InterfaceAgent.start(user: u, effectiveUser: e, group: g, effectiveGroup: eg, connect: {
                starts.append("connect")
                return try InterfaceAgent.Channel(owning: fd.take(), maximumFrameBytes: 16384, queue: .main)
            }, startApplication: { _ in starts.append("application") })
        }
        for ids: (uid_t, uid_t, gid_t, gid_t) in [(0, 0, 20, 20), (0, 501, 20, 20), (501, 0, 20, 20), (501, 501, 0, 0),
                                                  (501, 501, 0, 20), (501, 501, 20, 0), (501, 502, 20, 20), (501, 501, 20, 21)] {
            #expect(throws: InterfaceAgent.IdentityError.self) { try start(ids.0, ids.1, ids.2, ids.3) }
            #expect(starts.isEmpty)
        }
        try start(501, 501, 20, 20)
        #expect(starts == ["connect", "application"])
    }

    @MainActor private final class HelperRecording {
        final class Menu: InterfaceMenu {
            private(set) var updates = [StatusView]()
            func update(_ view: StatusView) { updates.append(view) }
        }
        weak var menu: Menu?
        var made = [StatusView](), opened = [UInt64](), closed = [UInt64](), actions = [UIAction]()
        var blocks = [@MainActor @Sendable () -> Void](), shown = [Alert](), exits = 0
        func connection() -> InterfaceConnection {
            InterfaceConnection(makeMenu: { view, _ in
                self.made.append(view)
                let menu = Menu()
                self.menu = menu
                return menu
            }, open: { _, _, generation, _ in
                self.opened.append(generation)
                return { self.closed.append(generation) }
            }, schedule: { self.blocks.append($0) }, modal: { self.shown.append($0) },
            exit: { self.exits += 1 }, send: { self.actions.append($0) })
        }
        func dismiss() throws { try #require(!blocks.isEmpty); blocks.removeFirst()() }
    }

    @MainActor @Test func hostileSignIn() {
        let recording = HelperRecording()
        let helper = recording.connection()
        helper.receive(.authenticate(url: URL(string: "https://example.org/login")!, ephemeral: true, generation: 19))
        #expect(recording.opened.isEmpty && recording.actions == [.signInFailed(generation: 19)])
    }

    enum End: CaseIterable { case terminal, eof, finalAlert }

    @MainActor @Test(arguments: End.allCases, [true, false]) func helperAlerts(end: End, withWarnings: Bool) async throws {
        let r = HelperRecording(), connection = r.connection()
        let first = Alert(style: .warning, message: "First"), second = Alert(style: .warning, message: "Second")
        let final = Alert(style: .critical, message: "Final")
        func view(_ phase: SessionPhase) -> StatusView {
            StatusView(phase: phase, mode: .split, pendingMode: nil, transportHealth: nil, connectedAt: nil, gatewayHost: nil, canRetrySignIn: false)
        }
        let v1 = view(.connecting), v2 = view(.connected)
        if withWarnings {
            let url = URL(string: "https://cwru.openvpn.com/login")!
            connection.receive(.status(v1))
            #expect(r.made == [v1])
            connection.receive(.authenticate(url: url, ephemeral: true, generation: 1))
            #expect(r.opened == [1])
            connection.receive(.alert(first))
            #expect(r.blocks.count == 1 && r.shown.isEmpty && r.exits == 0)
            connection.receive(.closeAuthentication)
            #expect(r.closed == [1])
            connection.receive(.status(v2))
            #expect(r.made == [v1] && r.menu?.updates == [v2])
            connection.receive(.authenticate(url: url, ephemeral: true, generation: 2))
            #expect(r.opened == [1, 2])
            connection.receive(.alert(second))
            #expect(r.blocks.count == 2 && r.shown.isEmpty)
            try r.dismiss()
            #expect(r.shown == [first] && r.exits == 0)
        }
        switch end {
        case .terminal: connection.receive(.terminal(nil))
        case .eof:
            let (fd, peer) = try OwnedSocket.pair()
            defer { withExtendedLifetime(peer) {} }
            let channel = try InterfaceAgent.Channel(owning: fd.take(), maximumFrameBytes: 16384, queue: .main)
            connection.activate(on: channel)
            try #require(shutdown(peer.descriptor, SHUT_WR) == 0)
            try await Fixtures.awaitSocketClose(peer.descriptor)
            await withCheckedContinuation { done in DispatchQueue.main.async { done.resume() } }
        case .finalAlert: connection.receive(.terminal(final))
        }
        #expect(r.shown == (withWarnings ? [first] : []))
        #expect(r.menu == nil && r.closed == (withWarnings ? [1, 2] : []))
        #expect(r.blocks.count == (withWarnings ? 1 : 0) + (end == .finalAlert ? 1 : 0))
        #expect(r.exits == (withWarnings || end == .finalAlert ? 0 : 1))
        if withWarnings {
            try r.dismiss()
            #expect(r.shown == [first, second] && r.exits == (end == .finalAlert ? 0 : 1))
        }
        if end == .finalAlert { try r.dismiss() }
        let shown = (withWarnings ? [first, second] : []) + (end == .finalAlert ? [final] : [])
        #expect(r.shown == shown && r.exits == 1)
        connection.receive(.status(v1))
        connection.receive(.alert(first))
        connection.receive(.terminal(nil))
        #expect(r.made == (withWarnings ? [v1] : []) && r.menu == nil && r.blocks.isEmpty && r.shown == shown && r.exits == 1)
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
                                  systemOwner: FileOwner(uid: 0, gid: owner.gid), homeOverride: owner.home)
            #expect(throws: SystemFailure(EPERM)) { try InterfaceAgent.connect(session: UUID(), in: wrong) }
        }
    }

    @MainActor @Test func menuRows() {
        for phase: SessionPhase in [.authPending, .connecting, .connected, .disconnecting, .recoveryRequired] {
            let view = StatusView(phase: phase, mode: .split, pendingMode: .full, transportHealth: .hostPathDegraded,
                                  connectedAt: Date(timeIntervalSince1970: 0), gatewayHost: "vpn.case.edu", canRetrySignIn: true)
            let model = SessionPresentation.menu(for: view, now: Date(timeIntervalSince1970: 0))
            let items = MenuBarController.rows(model)
            if let target = model.selectableMode {
                let index = items.firstIndex { $0.1 == .selectMode(target) }
                #expect(index.map { $0 > 0 && items[$0 - 1].0 == nil } == true)
            }
            let rows = items.compactMap { $0.0?.text }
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
            let servers = CampusNetworkPolicy.fixed.dnsServers
            let inputs = HealthInputs(tunnelName: "utun3", tunnelIndex: 9, vpnIPv4: "129.22.1.9", vpnIPv6: nil,
                                      physicalInterface: "en0", physicalGateway: "192.168.1.1", physicalServiceID: "service-A",
                                      baselineServers: [], baselineSearchDomains: [], baselineDefaultSearchDomains: [],
                                      pushedServers: [], pushedSearchDomains: [], fullServers: servers, transportAddresses: [])
            try root.withUserState(of: owner, create: true) { _ in }
            let id = UUID(), stamp = ProcessStamp(pid: 71, startSeconds: 1, startMicroseconds: 0)
            let clock = ManualClock()
            let diagnostics = Diagnostics(owner: owner, root: root, system: system, clock: clock, liveness: { _ in .alive })
            func check(_ mode: AppTunnelMode, health: TransportHealth? = nil, rows: [String], managed: [String] = []) throws {
                try StatusStore.write(StatusProjection(session: id, controller: stamp, phase: .connected, mode: mode,
                                                     transportHealth: health, health: inputs), for: owner, in: root)
                let before = try inventory(root.home(of: owner))
                let header: Message = "\(mode.displayName) health at \(clock.wallNow):"
                for (lines, following) in [(diagnostics.status(), []), (diagnostics.doctor(privileged: false), managed)] {
                    let first = try #require(lines.firstIndex(of: header))
                    #expect(lines[first...].map(\.text) == [header.text] + rows + following)
                }
                let unknown = Diagnostics(owner: owner, root: root, system: system, clock: clock, liveness: { _ in .unknown })
                #expect(!unknown.status().contains(header))
                #expect(try inventory(root.home(of: owner)) == before)
            }
            try check(.full, rows: ["  FAIL policy: Failed to secure full-tunnel IPv4 traffic."])
            try check(.split, rows: ["  FAIL routes: missing on utun3: 129.22.0.0/16", "  PASS ipv6-routes: 0 split IPv6 routes on utun3",
                                     "  FAIL dns: The published resolvers do not cover the campus domains with VPN DNS.",
                                     "  FAIL resolvers: scoped files differ: case.edu", "  PASS ipv6: public IPv6 avoids the CWRU tunnel"])
            system.record { if $0.operation == .resolvers { throw SystemFailure(EIO) } }
            let error = Message(SystemFailure(EIO)).text
            try check(.split, rows: ["routes", "ipv6-routes", "dns", "resolvers", "ipv6"].map { "  WARN " + $0 + ": " + error })
            try check(.full, rows: ["  FAIL policy: " + error])
            system.record()
            for half in ["0.0.0.0/1", "128.0.0.0/1"] {
                try system.add(RouteSpec(destination: .ipv4(try #require(IPRoute.canonicalIPv4(half))), target: .interface("utun3"), scopedTo: nil))
            }
            for half in Journal.halves { try system.add(.reject(half)) }
            let domains = CampusNetworkPolicy.fixed.dnsDomains
            _ = try ResolverDirectory(root: root).install(domains, nameServers: servers)
            system.edit { state in
                state.publication = domains.map { ActiveDNSResolver(isScoped: false, port: 53, domain: $0, nameServers: servers, searchDomains: []) }
            }
            let managed = domains.sorted().map { "Managed resolver: " + $0 }
            for health in [TransportHealth.networkSettling, .reconnecting] {
                try check(.full, health: health, rows: ["  WARN policy: No default DNS resolver is published while the connection recovers. Routes and campus DNS match the full-tunnel policy."], managed: managed)
            }
            try check(.full, rows: ["  FAIL policy: No default DNS resolver is published."], managed: managed)
        }
    }

    @Test func configFiles() throws {
        try Fixtures.withRoot { root, owner in
            try root.withUserState(of: owner, create: true) { _ in }
            let installed = root.userState(of: owner).appending(path: StateRoot.configName, directoryHint: .notDirectory)
            let explicit = root.home(of: owner).appending(path: "explicit.json", directoryHint: .notDirectory)
            let path = explicit.path(percentEncoded: false), valid = Data(#"{"tunnelMode":"full"}"#.utf8)
            func write(_ bytes: Data, _ url: URL) throws {
                try Fixtures.write(bytes, to: url)
                try #require(chmod(url.path(percentEncoded: false), 0o600) == 0)
            }
            let diagnostics = try Diagnostics(owner: owner, root: root, system: FakeSystemNetwork(root: root), clock: ManualClock(), liveness: { _ in .alive })
            try StatusStore.write(StatusProjection(session: UUID(), phase: .connected, configFilePath: path), for: owner, in: root)
            func doctor(_ value: String) {
                for privileged in [false, true] {
                    let lines = diagnostics.doctor(privileged: privileged).map(\.text)
                    #expect(lines.filter { $0.hasPrefix("Config file:") } == ["Config file: " + value])
                    #expect(lines.filter { $0.hasPrefix("Session config:") } == ["Session config: " + path])
                }
            }
            let tooLarge = "Invalid configuration: Configuration exceeds 64 KiB."
            #expect(throws: SystemFailure(ENOENT)) { try CLI.configuration(path: path, for: owner, in: root) }
            for url in [installed, explicit] {
                let argument = url == explicit ? path : nil
                for size in [65536, 65537, 65538, 131072] {
                    try write(valid + Data(repeating: 32, count: size - valid.count), url)
                    if size == 65536 { #expect(try CLI.configuration(path: argument, for: owner, in: root).value.tunnelMode == .full) }
                    else {
                        let error = try #require(#expect(throws: (any Error).self) { try CLI.configuration(path: argument, for: owner, in: root) })
                        #expect(Message(error).text == tooLarge)
                        if url == installed && size == 65537 { doctor("unavailable (" + tooLarge + ")") }
                    }
                }
            }
            let invalid = Data(#"{"unknown":1}"#.utf8)
            try write(valid, installed)
            try write(invalid, explicit)
            doctor(installed.path(percentEncoded: false))
            try FileManager.default.removeItem(at: installed)
            try write(valid, explicit)
            doctor("not found")
            try write(invalid, installed)
            doctor("unavailable (Invalid configuration: The JSON text has a key or a case that is not supported.)")
            try #require(chmod(directoryPath(root.userState(of: owner)), 0o755) == 0)
            #expect(throws: SystemFailure(EPERM)) { try CLI.configuration(path: nil, for: owner, in: root) }
        }
    }

    @Test func liveInterfaceNames() throws {
        try Fixtures.withRoot { root, owner in
            let system = try FakeSystemNetwork(root: root)
            system.edit { $0.interfaces = [InterfaceInfo(name: "utun\u{0301}", index: 9, ipv4: [], hasIPv6: false)] }
            let diagnostics = Diagnostics(owner: owner, root: root, system: system, clock: ManualClock(), liveness: Invoker.liveness)
            let lines = diagnostics.doctor(privileged: false).map(\.text).filter { $0.hasPrefix("Live utun interfaces:") }
            #expect(lines == ["Live utun interfaces: ?"])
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

extension CLITests {
    @Test(arguments: [false, true], ["missing-directory", "missing-profile", "unsafe-directory"])
    func missingProfile(foreground: Bool, layout: String) async throws {
        try await Fixtures.withSessionRoot { root, owner in
            try root.withStateDirectory(create: true) { _ in }
            let journal = root.stateDirectory.appending(path: StateRoot.journalName, directoryHint: .notDirectory)
            let unreadable = Data("{".utf8)
            try Fixtures.write(unreadable, to: journal)
            try #require(chmod(journal.path(percentEncoded: false), 0o600) == 0)
            var args = foreground ? ["connect", "--foreground"] : ["connect"]
            if layout != "missing-directory" { try root.withUserState(of: owner, create: true) { _ in } }
            if layout == "unsafe-directory" {
                let config = root.home(of: owner).appending(path: "explicit.json", directoryHint: .notDirectory)
                try Fixtures.write(Data("{}".utf8), to: config)
                args += ["--config", config.path(percentEncoded: false)]
                try #require(chmod(directoryPath(root.userState(of: owner)), 0o755) == 0)
            }
            let operation = try await Main(root: root).prepare(args, privileged: true)
            if layout == "unsafe-directory" {
                await #expect(throws: SystemFailure(EPERM)) { try await operation() }
            } else {
                let refusal = await #expect(throws: CLIError.self) { try await operation() }
                #expect(refusal?.message == "No VPN profile was found at ~/.cwru-ovpn/profile.ovpn. Install one with setup --profile PATH.")
            }
            #expect(try Fixtures.entryIsAbsent(at: root.lockFile.path(percentEncoded: false)))
            #expect(try Data(contentsOf: journal) == unreadable)
        }
    }
}

extension CLITests {
    @MainActor private func redirect<T>(_ descriptor: Int32, to file: FileHandle, during body: () async throws -> T) async throws -> T {
        let saved = fcntl(descriptor, F_DUPFD_CLOEXEC, 3)
        guard saved >= 0 else { throw SystemFailure() }
        defer { close(saved) }
        try #require(dup2(file.fileDescriptor, descriptor) == descriptor)
        defer { #expect(dup2(saved, descriptor) == descriptor) }
        return try await body()
    }

    @MainActor @Test func failedUninstallOutput() async throws {
        let test = "CLITests/failedUninstallOutput", name = "uninstall"
        guard ChildCheck.selected(test: test, modes: [name]) != nil else {
            try await Task.detached { try ChildCheck.run(name, test: test) }.value
            return
        }
        signal(SIGPIPE, SIG_IGN)
        let broken = Pipe()
        try broken.fileHandleForReading.close()
        for failed in [false, true] {
            let stdout = failed ? broken : Pipe(), stderr = Pipe()
            let status = try await redirect(STDOUT_FILENO, to: stdout.fileHandleForWriting) {
                try await redirect(STDERR_FILENO, to: stderr.fileHandleForWriting) {
                    await Main.result { throw UninstallFailure(completed: ["First.", "Second."], message: "Removal failed.") }
                }
            }
            try stderr.fileHandleForWriting.close()
            #expect(status == 1)
            #expect(try stderr.fileHandleForReading.readToEnd() == Data("Removal failed.\n".utf8))
            if !failed {
                try stdout.fileHandleForWriting.close()
                #expect(try stdout.fileHandleForReading.readToEnd() == Data("First.\nSecond.\n".utf8))
            }
        }
        try await Fixtures.withSessionRoot { root, _ in
            try await redirect(STDOUT_FILENO, to: broken.fileHandleForWriting) {
                for args in [["version"], ["logs"]] {
                    let operation = try await Main(root: root).prepare(args, privileged: false)
                    await #expect(throws: SystemFailure(EPIPE)) { try await operation() }
                }
            }
        }
        try ChildCheck.completed(name)
    }

    enum ConsoleCase: String, CaseIterable {
        case connectRecovery, stopped, duplicateStopped, lostReply, forcedSweep
    }

    @MainActor @Test(arguments: ConsoleCase.allCases) func failedLauncherOutput(_ scenario: ConsoleCase) async throws {
        let test = "CLITests/failedLauncherOutput", name = scenario.rawValue
        guard let (selected, _) = ChildCheck.selected(test: test, modes: ConsoleCase.allCases.map(\.rawValue)) else {
            try await Task.detached { try ChildCheck.run(name, test: test) }.value
            return
        }
        guard selected == name else { return }
        signal(SIGPIPE, SIG_IGN)
        let broken = Pipe()
        try broken.fileHandleForReading.close()
        try await redirect(STDOUT_FILENO, to: broken.fileHandleForWriting) {
            try await Fixtures.withSessionRoot { root, owner in
                try await self.launcherWrite(scenario, root: root, owner: owner)
            }
        }
        try ChildCheck.completed(name)
    }

    private final class ReleaseOnWait: SessionClock {
        let holder: Mutex<LifecycleLock?>
        init(_ lock: LifecycleLock) { holder = Mutex(lock) }
        var now: ContinuousClock.Instant { .now }
        var wallNow: Date { .now }
        func sleep(until deadline: ContinuousClock.Instant) async throws {
            holder.withLock { $0 = nil }
            try await ContinuousClock().sleep(until: deadline)
        }
    }

    @MainActor private func launcherWrite(_ scenario: ConsoleCase, root: StateRoot, owner: Account) async throws {
        let system = try FakeSystemNetwork(root: root), notice = Mutex([Message]())
        let loaded = Mutex(Set(LaunchdJob.allCases))
        let jobs = ScriptedJobs { call, _, _ in
            guard case .removeAll = call else { Issue.record("Unexpected job submission"); return }
            loaded.withLock { $0.removeAll() }
        }
        try root.withStateDirectory(create: true) { _ in }
        try root.withUserState(of: owner, create: true) { _ in }
        var clock: any SessionClock = SystemClock()
        let journal = root.stateDirectory.appending(path: StateRoot.journalName, directoryHint: .notDirectory)
        let node = root.stateDirectory.appending(path: StateRoot.launchSocketName, directoryHint: .notDirectory)
        if scenario == .forcedSweep {
            try Fixtures.write(Data("{".utf8), to: journal)
            try #require(chmod(journal.path(percentEncoded: false), 0o600) == 0)
            try StatusStore.write(.init(session: UUID(), phase: .connected), for: owner, in: root)
            try Fixtures.write(Data(), to: node)
        } else if scenario == .connectRecovery || scenario == .lostReply {
            let lock = try LifecycleLock(in: root)
            var record = Journal(session: UUID(), owner: owner.uid)
            record.ipv6Rejects = [Journal.halves[0]]
            try system.add(.reject(Journal.halves[0]))
            try JournalStore.write(record, durable: true, in: root, holding: lock)
            if scenario == .lostReply { clock = ReleaseOnWait(lock) }
        }
        let env = LauncherEnvironment(root: root, clock: clock, signals: ScriptedSignals { _ in }, system: system, jobs: jobs,
                                      policy: .fixed, executable: "/fixture", output: { message in
            Main.output(message)
            notice.withLock { $0.append(message) }
        }, errorOutput: Main.errorOutput) { _, _, _ in
            #expect(loaded.withLock { $0.isEmpty })
            return 17
        }
        switch scenario {
        case .connectRecovery:
            let profile = root.userState(of: owner).appending(path: StateRoot.profileName, directoryHint: .notDirectory)
            try Fixtures.write(Data(Fixtures.profile.utf8), to: profile)
            try #require(chmod(profile.path(percentEncoded: false), 0o600) == 0)
            let intent = ConnectIntent(owner: owner.uid, profilePath: profile.path(percentEncoded: false), configFilePath: nil,
                                       configuration: .defaults, verbosity: .daily, tunnelMode: .split)
            #expect(await Launcher.connect(intent, explicitConfigPath: nil, invoker: owner, foreground: true, environment: env) == 17)
            #expect(notice.withLock { $0 } == ["Restoring routes and DNS from the previous session before reconnecting."])
        case .forcedSweep:
            #expect(await Launcher.disconnect(force: true, invoker: owner, environment: env) == 0)
            #expect(notice.withLock { $0.map(\.text) }.first?.hasPrefix("Removed managed resolver files, IPv6 blocks") == true)
            guard case .absent = StatusStore.read(for: owner, in: root) else { Issue.record("Sweep left the invoker’s projection"); return }
            #expect(loaded.withLock { $0.isEmpty })
            #expect(try Fixtures.entryIsAbsent(at: node.path(percentEncoded: false)))
        case .stopped, .duplicateStopped, .lostReply:
            let (fd, peer) = try OwnedSocket.pair()
            let client = try Launcher.Client(owning: fd.take(), maximumFrameBytes: 4096, queue: .main)
            let server = try MessageChannel<ControlRequest, ControlReply>(owning: peer.take(), maximumFrameBytes: 4096, queue: .main)
            defer { server.close() }
            let (results, sink) = AsyncStream<Result<Int32, any Error>>.makeStream()
            let task = Task {
                do { sink.yield(.success(try await Launcher.disconnect(on: client, force: false, invoker: owner, env: env))) }
                catch { sink.yield(.failure(error)) }
            }
            defer { task.cancel() }
            guard case .stop = try await readReply(server) else { Issue.record("Expected stop"); return }
            server.send(.stopping)
            if scenario != .lostReply { server.send(.stopped(recovery: nil)) }
            if scenario == .duplicateStopped { server.send(.stopped(recovery: nil)) }
            await withCheckedContinuation { done in server.finish(until: .now + .seconds(2)) { done.resume() } }
            let timeout = Task { try await Task.sleep(for: .seconds(5)); sink.finish() }
            defer { timeout.cancel() }
            var iterator = results.makeAsyncIterator()
            let result = try #require(await iterator.next(), "Disconnect did not finish after server EOF.")
            if scenario == .duplicateStopped {
                let error = #expect(throws: LaunchFailure.self) { try result.get() }
                #expect(error?.message == LaunchFailure.invalid.message)
            } else {
                #expect(try result.get() == 0)
            }
            let messages = notice.withLock { $0 }
            #expect(messages.first == "Disconnecting.")
            if scenario == .stopped { #expect(messages.last == "Disconnected.") }
            if scenario == .lostReply {
                #expect(messages.last == "Removed stale recovery state.")
                #expect(loaded.withLock { $0.isEmpty })
            }
        }
        if scenario == .connectRecovery || scenario == .lostReply || scenario == .forcedSweep {
            #expect(try Fixtures.entryIsAbsent(at: journal.path(percentEncoded: false)))
        }
        if scenario == .connectRecovery || scenario == .lostReply {
            #expect(!system.snapshot.routes.contains { $0.matches(.reject(Journal.halves[0])) })
        }
    }
}

extension CLITests {
    enum LogFailure: String, CaseIterable { case invalidUTF8, fullPipe }

    @MainActor @Test(arguments: LogFailure.allCases) func failedLogOutput(_ scenario: LogFailure) async throws {
        let test = "CLITests/failedLogOutput", name = scenario.rawValue
        guard let (selected, _) = ChildCheck.selected(test: test, modes: LogFailure.allCases.map(\.rawValue)) else {
            try await Task.detached { try ChildCheck.run(name, test: test) }.value
            return
        }
        guard selected == name else { return }
        signal(SIGPIPE, SIG_IGN)
        try await Fixtures.withSessionRoot { root, owner in
            try root.withUserState(of: owner, create: true) { _ in }
            let log = root.userState(of: owner).appending(path: StateRoot.eventLogName, directoryHint: .notDirectory)
            let tail = Data("tail\n".utf8)
            let bytes = scenario == .invalidUTF8 ? Data([0xff, 0x0a]) : Data(repeating: 97, count: 400) + Data([0x0a]) + tail
            try Fixtures.write(bytes, to: log)
            try #require(chmod(log.path(percentEncoded: false), 0o600) == 0)
            let operation = try await Main(root: root).prepare(["logs", "--tail", "2"], privileged: false)
            switch scenario {
            case .invalidUTF8:
                for broken in [true, false] {
                    let pipe = Pipe()
                    if broken { try pipe.fileHandleForReading.close() }
                    try await redirect(STDOUT_FILENO, to: pipe.fileHandleForWriting) {
                        if broken { await #expect(throws: SystemFailure(EPIPE)) { try await operation() } }
                        else { await #expect(throws: JSONFault.encoding) { try await operation() } }
                    }
                }
            case .fullPipe:
                let pipe = Pipe(), header = Data(("Event log: " + log.path(percentEncoded: false) + "\n").utf8)
                let fd = pipe.fileHandleForWriting.fileDescriptor
                let flags = fcntl(fd, F_GETFL)
                try #require(flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0)
                let block = Data(repeating: 0, count: 256)
                var filled = 0
                do {
                    while true {
                        try FileIO.writeAll(block, to: fd)
                        filled += block.count
                    }
                } catch let error as SystemFailure where error.code == EAGAIN {}
                let room = header.count + tail.count
                try #require(filled >= room)
                let drained = try pipe.fileHandleForReading.read(upToCount: room)
                try #require(drained?.count == room)
                try await redirect(STDOUT_FILENO, to: pipe.fileHandleForWriting) {
                    _ = await #expect(throws: SystemFailure(EAGAIN)) { try await operation() }
                }
                try pipe.fileHandleForWriting.close()
                #expect(try pipe.fileHandleForReading.readToEnd() == Data(repeating: 0, count: filled - room) + header)
            }
        }
        try ChildCheck.completed(name)
    }
}
