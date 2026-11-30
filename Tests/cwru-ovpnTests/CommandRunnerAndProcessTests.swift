import COpenVPN3Wrapper
import Darwin
import Foundation
import Testing

@testable import cwru_ovpn

@Suite
struct CommandRunnerAndProcessTests {
    @Test
    func reachabilityProbeReturnsOnFirstSuccess() throws {
        let blocker = DispatchSemaphore(value: 0)
        let slowProbeCompletion = DispatchSemaphore(value: 0)
        let result = ReachabilityProbe.run(
            hosts: ["reachable", "slow-a", "slow-b"],
            timeout: 2
        ) { host, _ in
            if host == "reachable" {
                return true
            }
            _ = blocker.wait(timeout: .now() + 30)
            slowProbeCompletion.signal()
            return false
        }
        let waitedForSlowProbe = slowProbeCompletion.wait(timeout: .now()) == .success
        blocker.signal()
        blocker.signal()
        #expect(
            result.reachableHost == "reachable",
            "The reachability race should return the first host that succeeds.")
        #expect(
            !waitedForSlowProbe,
            "A successful reachability probe should not wait for slower hosts to time out.")

        let failed = ReachabilityProbe.run(hosts: ["a", "b"], timeout: 1) { _, _ in false }
        #expect(
            failed.reachableHost == nil && failed.checkedHosts == ["a", "b"],
            "The reachability race should report all configured hosts when every probe fails.")
    }

    @Test
    func openVPNBridgeLivenessSurface() throws {
        let client = try #require(
            cwru_ovpn_client_create(),
            "The OpenVPN bridge client could not be created.")
        defer { cwru_ovpn_client_destroy(client) }
        #expect(
            !cwru_ovpn_client_is_running(client),
            "A newly created OpenVPN bridge must not report a running worker before start.")
    }

    @Test
    func subprocessEnvironment() throws {
        var invocation: CommandInvocation?
        let commandRunner = CommandRunner(handler: {
            invocation = $0
            return CommandResult(exitCode: 0, stdout: "", stderr: "")
        })
        let fixedEnvironment = [
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            "LANG": "C",
            "LC_ALL": "C",
        ]

        _ = try commandRunner.run("/bin/echo", arguments: ["ok"])
        #expect(
            invocation?.environment == fixedEnvironment,
            "Every subprocess should run with the deterministic minimal environment.")

        _ = try commandRunner.run("/bin/echo", arguments: ["ok"], environmentOverrides: ["HOME": "/var/empty"])
        #expect(
            invocation?.environment == fixedEnvironment.merging(["HOME": "/var/empty"]) { $1 },
            "Environment overrides should extend the minimal environment without inheriting the caller's.")
    }

    @Test
    func shellTimeout() throws {
        for index in 0..<40 {
            let result = try CommandRunner().run("/bin/echo", arguments: [String(index)])
            #expect(
                result.stdout == "\(index)\n" && result.stderr.isEmpty,
                "Rapid pipe cancellation and descriptor reuse must preserve command output.")
        }

        for _ in 0..<20 {
            do {
                _ = try CommandRunner().run("/nonexistent/cwru-ovpn-command-runner-test", arguments: [])
                try #require(Bool(false), "CommandRunner.run should reject a missing executable.")
            } catch let error as POSIXError {
                #expect(
                    error.code == .ENOENT,
                    "A spawn failure should preserve the underlying POSIX error.")
            }
        }

        let largeOutput = try CommandRunner().run(
            "/bin/sh",
            arguments: ["-c", "/usr/bin/yes x | /usr/bin/head -c 2097152"])
        #expect(
            largeOutput.stdout.utf8.count == 2 * 1024 * 1024,
            "CommandRunner.run should continuously drain output larger than the pipe buffer.")

        let overriddenEnvironment = try CommandRunner().run(
            "/bin/sh",
            arguments: ["-c", "printf %s \"$CWRU_OVPN_SHELL_TEST\""],
            environmentOverrides: ["CWRU_OVPN_SHELL_TEST": "preserved"])
        #expect(
            overriddenEnvironment.stdout == "preserved",
            "The process-group spawn path should preserve explicit environment overrides.")

        let nonzero = try CommandRunner().run("/bin/sh", arguments: ["-c", "exit 7"], allowNonZero: true)
        #expect(
            nonzero.termination == .exited(7),
            "The process-group spawn path should preserve normal nonzero exit status.")
        let signaled = try CommandRunner().run(
            "/bin/sh", arguments: ["-c", "kill -TERM $$"], allowNonZero: true)
        #expect(
            signaled.termination == .signaled(SIGTERM),
            "The process-group spawn path should restore child signal defaults and report termination signals."
        )

        let startedAt = Date()
        do {
            _ = try CommandRunner().run("/bin/sleep", arguments: ["1"], timeout: 0.1)
            try #require(
                Bool(false), "CommandRunner.run should time out a command that exceeds its deadline.")
        } catch CommandError.timedOut(let command, let timeout, _) {
            #expect(
                command == "/bin/sleep 1" && timeout == 0.1,
                "Command timeout errors should identify the command and effective deadline.")
            #expect(
                Date().timeIntervalSince(startedAt) < 2,
                "CommandRunner.run should terminate a timed-out command promptly.")
        }

        let directory = temporaryDirectory(named: "cwru-ovpn-command-timeout-descendant")
        let pidFile = directory.appendingPathComponent("descendant.pid")
        defer {
            if let value = try? String(contentsOf: pidFile, encoding: .utf8) {
                let pids = value.split(whereSeparator: { $0.isWhitespace }).compactMap { Int32($0) }
                for pid in pids {
                    _ = kill(pid, SIGKILL)
                }
                if let processGroupID = pids.first {
                    _ = kill(-processGroupID, SIGKILL)
                }
            }
            try? FileManager.default.removeItem(at: directory)
        }
        let descendantStartedAt = Date()
        let descendantScript =
            "trap '/bin/sleep 60 & echo $! >> \"$1\"; trap \"\" TERM; wait' TERM; "
            + "/bin/sleep 60 & echo $$ $! > \"$1\"; wait"
        do {
            _ = try CommandRunner().run(
                "/bin/sh",
                arguments: [
                    "-c",
                    descendantScript,
                    "sh",
                    pidFile.path,
                ],
                timeout: 0.1)
            try #require(
                Bool(false),
                "CommandRunner.run should time out a command whose descendant keeps its pipes open.")
        } catch CommandError.timedOut {
            #expect(
                Date().timeIntervalSince(descendantStartedAt) < 3,
                "A descendant that inherits stdout and stderr must not keep CommandRunner.run blocked after the direct child is reaped."
            )
            let processIDs = try String(contentsOf: pidFile, encoding: .utf8)
                .split(whereSeparator: { $0.isWhitespace })
                .compactMap { Int32($0) }
            try #require(
                processIDs.count >= 3,
                "The command timeout fixture did not record the process group and its TERM-handler descendant."
            )
            let processGroupID = processIDs[0]
            let descendantPIDs = Array(processIDs.dropFirst())
            let descendantDeadline = Date().addingTimeInterval(1)
            while Date() < descendantDeadline {
                let groupExists = kill(-processGroupID, 0) == 0 || errno == EPERM
                if descendantPIDs.allSatisfy({ !processExists($0) }), !groupExists {
                    break
                }
                usleep(10_000)
            }
            let groupExists = kill(-processGroupID, 0) == 0 || errno == EPERM
            #expect(
                descendantPIDs.allSatisfy { !processExists($0) },
                "CommandRunner.run should reap descendants created before and after TERM delivery.")
            #expect(
                !groupExists,
                "CommandRunner.run should leave no surviving member in a timed-out command's process group."
            )
        }
    }

    @Test
    func shellOutputIsBounded() throws {
        for script in ["exec /usr/bin/yes output", "exec /usr/bin/yes output >&2"] {
            let startedAt = ContinuousClock.now
            do {
                _ = try CommandRunner().run("/bin/sh", arguments: ["-c", script], allowNonZero: true, timeout: 10)
                Issue.record("A command that exceeds the output limit must fail.")
            } catch CommandError.outputLimitExceeded {
                #expect(startedAt.duration(to: .now) < .seconds(5))
            }
        }
    }

    @Test
    func privilegedChildProcessEnvironment() throws {
        let identity = ResolvedUserIdentity(
            username: "alice",
            userID: 501,
            groupID: 20,
            homeDirectory: URL(fileURLWithPath: "/Users/alice", isDirectory: true))
        let environment = ChildProcess.sanitizedPrivilegedEnvironment(
            sudoIdentity: identity)

        #expect(
            environment["PATH"] == "/usr/bin:/bin:/usr/sbin:/sbin",
            "Privileged child processes should use a deterministic PATH.")
        #expect(
            environment["SUDO_USER"] == "alice",
            "Privileged child processes should preserve the validated sudo username.")
        #expect(
            environment["SUDO_UID"] == "501",
            "Privileged child processes should preserve the validated sudo uid.")
        #expect(
            environment["SUDO_GID"] == "20",
            "Privileged child processes should preserve the validated sudo gid.")
        #expect(
            environment["HOME"] == "/var/empty",
            "Privileged child processes should keep user-state resolution pointed at the invoking user."
        )
        #expect(
            environment["DYLD_INSERT_LIBRARIES"] == nil,
            "Privileged child processes should not inherit dynamic loader injection variables.")
    }

    @Test
    func userInterfaceJoinsTheLoginSessionThroughLaunchd() {
        #expect(
            ChildProcess.userInterfaceArguments(userID: 501, executablePath: "/opt/cwru-ovpn", arguments: ["ui-agent"])
                == ["asuser", "501", "/opt/cwru-ovpn", "ui-agent"],
            "User-interface processes must adopt the user's login bootstrap instead of the controller's launchd job.")
    }

    @Test
    func launchdJobDefinition() throws {
        let data = try LaunchdJob.watchdog.definition(arguments: ["/opt/cwru-ovpn", "cleanup-watchdog"],
                                                       environment: ["SUDO_UID": "501"])
        let definition = try #require(try PropertyListSerialization.propertyList(from: data, format: nil) as? NSDictionary)
        #expect(definition == [
            "Label": "io.github.enterprise-j.cwru-ovpn.watchdog",
            "ProgramArguments": ["/opt/cwru-ovpn", "cleanup-watchdog"],
            "EnvironmentVariables": ["SUDO_UID": "501"],
            "ProcessType": "Interactive",
            "RunAtLoad": true,
        ] as NSDictionary)
    }

    @Test(arguments: [0, 5] as [Int32])
    func launchdJobSubmissionNeverLeavesItsDefinitionBehind(bootstrapStatus: Int32) throws {
        let directory = temporaryDirectory(named: "cwru-ovpn-launchd-submit")
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = StateDirectory(directory: directory.appendingPathComponent("state"))
        var bootstrapped: [String]?
        let runner = CommandRunner(handler: { invocation in
            #expect(invocation.launchPath == "/bin/launchctl" && invocation.arguments.prefix(2) == ["bootstrap", "system"])
            let data = try Data(contentsOf: URL(fileURLWithPath: invocation.arguments[2]))
            bootstrapped = (try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any])?["ProgramArguments"] as? [String]
            return CommandResult(exitCode: bootstrapStatus, stdout: "", stderr: "")
        })
        if bootstrapStatus == 0 {
            try LaunchdJob.controller.submit(arguments: ["/opt/cwru-ovpn", "controller"], environment: [:], in: store, runner: runner)
        } else {
            #expect(throws: CommandError.self) {
                try LaunchdJob.controller.submit(arguments: ["/opt/cwru-ovpn", "controller"], environment: [:], in: store, runner: runner)
            }
        }
        #expect(bootstrapped == ["/opt/cwru-ovpn", "controller"])
        #expect(!FileManager.default.fileExists(atPath: store.url.appendingPathComponent(LaunchdJob.controller.definitionFileName).path))
    }

    @Test
    func launchdJobRemovalWaitsUntilTheJobIsGone() throws {
        let target = "system/io.github.enterprise-j.cwru-ovpn.controller"
        var invocations: [[String]] = []
        func runner(lookups: [Int32], bootoutStatus: Int32 = 0) -> CommandRunner {
            var remaining = lookups
            return CommandRunner(handler: { invocation in
                invocations.append(invocation.arguments)
                let status = invocation.arguments.first == "print" ? (remaining.count > 1 ? remaining.removeFirst() : remaining[0]) : bootoutStatus
                return CommandResult(exitCode: status, stdout: "", stderr: "launchctl failed")
            })
        }

        #expect(try LaunchdJob.controller.remove(runner: runner(lookups: [0, 113])))
        #expect(invocations == [["print", target], ["bootout", target], ["print", target]])
        invocations = []
        #expect(try LaunchdJob.controller.remove(runner: runner(lookups: [0, 0, 0, 113])))
        #expect(invocations.count == 5, "A pending removal must be awaited before the label can be reused.")
        invocations = []
        #expect(try !LaunchdJob.controller.remove(runner: runner(lookups: [113])))
        #expect(invocations == [["print", target]])
        #expect(try LaunchdJob.controller.remove(runner: runner(lookups: [0, 113], bootoutStatus: 3)),
                "A job that exits between lookup and bootout is removed.")
        for (lookups, bootoutStatus) in [([Int32(1)], Int32(0)), ([0], 5)] {
            #expect(throws: CommandError.self) {
                try LaunchdJob.controller.remove(runner: runner(lookups: lookups, bootoutStatus: bootoutStatus))
            }
        }
    }

    @Test
    func launchChannelHandsOverTheHeldLifecycleLock() throws {
        let directory = temporaryDirectory(named: "cwru-ovpn-lock-handoff")
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = StateDirectory(directory: directory.appendingPathComponent("state"))
        let (launcher, controller) = try launchChannelPair()
        var adoptedLock: ControllerLock?
        do {
            let launcherLock = try ControllerLock(in: store)
            try launcher.send(descriptor: launcherLock.fileDescriptor)
            adoptedLock = try ControllerLock(adopting: try controller.receiveDescriptor(until: .now + .seconds(5)))
        }
        #expect(throws: ControllerLockError.self, "The adopted descriptor must keep the lock after the launcher closes its copy.") {
            _ = try ControllerLock(in: store)
        }
        adoptedLock = nil
        #expect(adoptedLock == nil)
        _ = try whenLockReleased { try ControllerLock(in: store) }
    }

    @Test
    func launchListenerAdmitsOnlyTheExpectedPeerProcess() throws {
        var template = Array("/private/tmp/cwru-ovpn.XXXXXX".utf8CString)
        let directory = try #require(template.withUnsafeMutableBufferPointer { mkdtemp($0.baseAddress) }.map { String(cString: $0) })
        defer { try? FileManager.default.removeItem(atPath: directory) }
        #expect(chown(directory, geteuid(), getegid()) == 0)
        let store = StateDirectory(directory: URL(fileURLWithPath: directory).appendingPathComponent("state"))
        let socketPath = LaunchChannel.socketPath(named: LaunchChannel.watchdogSocketName, in: store)
        func connectPeer() throws -> Process {
            let peer = Process()
            peer.executableURL = URL(fileURLWithPath: "/usr/bin/nc")
            peer.arguments = ["-U", socketPath]
            peer.standardInput = Pipe()
            peer.standardOutput = FileHandle.nullDevice
            try peer.run()
            return peer
        }
        for (expectedExecutablePath, admitted) in [("/usr/bin/nc", true), ("/bin/cat", false)] {
            let listener = try LaunchListener(socketName: LaunchChannel.watchdogSocketName, in: store)
            let peer = try connectPeer()
            defer {
                peer.terminate()
                peer.waitUntilExit()
            }
            if admitted {
                let channel = try listener.accept(until: .now + .seconds(5), expectedExecutablePath: expectedExecutablePath)
                #expect(try channel.peerProcessIdentifier == peer.processIdentifier)
                #expect(fcntl(channel.fileDescriptor, F_GETFD) & FD_CLOEXEC != 0)
            } else {
                #expect(throws: LaunchChannelError.unexpectedPeer) {
                    try listener.accept(until: .now + .seconds(5), expectedExecutablePath: expectedExecutablePath)
                }
            }
            #expect(!FileManager.default.fileExists(atPath: socketPath), "Accepting a peer must retire the socket path.")
        }
    }

    @Test
    func launchChannelFramesMessagesAndReportsClosure() throws {
        let (launcher, controller) = try launchChannelPair()
        let intent = try PrivilegedConnectIntent(configFileURL: nil, configuration: .defaults, verbosity: .debug, tunnelMode: .full,
                                                 homeProfileFile: URL(fileURLWithPath: CommandLine.arguments[0]))
        for message in [LaunchMessage.intent(intent), .ready, .authenticationPending, .connected, .failed("Profile missing."), .cancel] {
            try launcher.send(message)
            #expect(try controller.receive(until: .now + .seconds(5)) == message)
        }
        var oversized = UInt32(1 << 20).bigEndian
        try FileIO.writeAll(Data(bytes: &oversized, count: 4), to: launcher.fileDescriptor)
        #expect(throws: LaunchChannelError.self) { try controller.receive(until: .now + .seconds(5)) }
        let (writer, reader) = try launchChannelPair()
        try FileIO.writeAll(Data([0, 0, 0, 2]) + Data("{x".utf8), to: writer.fileDescriptor)
        #expect(throws: LaunchChannelError.self) { try reader.receive(until: .now + .seconds(5)) }
        var (closing, remaining): (LaunchChannel?, LaunchChannel) = try launchChannelPair()
        closing = nil
        #expect(closing == nil)
        #expect(try remaining.receive(until: .now + .seconds(5)) == nil)
    }

    @Test @MainActor
    func startupReporterDeliversOutcomesOnceAndHonoursCancellation() async throws {
        let (controllerEnd, launcherEnd) = try launchChannelPair()
        let reporter = StartupReporter(channel: controllerEnd)
        var cancelled = false
        reporter.onCancel { cancelled = true }
        try launcherEnd.send(.cancel)
        for _ in 0..<100 where !cancelled {
            try await Task.sleep(for: .milliseconds(10))
        }
        #expect(cancelled)
        #expect(reporter.report(.authenticationPending))
        #expect(reporter.report(.connected))
        #expect(!reporter.report(.failed("late")))
        #expect(try launcherEnd.receive(until: .now + .seconds(5)) == .authenticationPending)
        #expect(try launcherEnd.receive(until: .now + .seconds(5)) == .connected)
        #expect(throws: LaunchChannelError.self, "Nothing may follow the startup outcome.") {
            try launcherEnd.receive(until: .now + .milliseconds(200))
        }
    }

    @Test
    func processStartTimeMatching() throws {
        let expectedStartTime = ProcessStartTime(seconds: 123, microseconds: 456)
        let executablePath = "/opt/tools/bin/cwru-ovpn"

        #expect(
            processIdentityAssessment(
                processExists: false,
                actualExecutablePath: executablePath,
                expectedExecutablePath: executablePath,
                actualStartTime: expectedStartTime,
                expectedStartTime: expectedStartTime) == .notRunning,
            "Missing processes should remain distinguishable from unreadable process identities.")

        let inaccessiblePath = processIdentityAssessment(
            processExists: true,
            actualExecutablePath: nil,
            expectedExecutablePath: executablePath,
            actualStartTime: nil,
            expectedStartTime: expectedStartTime)
        #expect(
            inaccessiblePath == .unavailable && inaccessiblePath.permitsReadOnlyStatus,
            "Read-only status should keep a live privileged process active when its identity is inaccessible."
        )

        let inaccessibleStartTime = processIdentityAssessment(
            processExists: true,
            actualExecutablePath: executablePath,
            expectedExecutablePath: executablePath,
            actualStartTime: nil,
            expectedStartTime: expectedStartTime)
        #expect(
            inaccessibleStartTime == .unavailable && inaccessibleStartTime.permitsReadOnlyStatus,
            "Read-only status should treat an unreadable start time as inconclusive.")

        #expect(
            processIdentityAssessment(
                processExists: true,
                actualExecutablePath: "/opt/tools/bin/other",
                expectedExecutablePath: executablePath,
                actualStartTime: expectedStartTime,
                expectedStartTime: expectedStartTime) == .mismatched,
            "Executable mismatches should still detect PID reuse.")

        #expect(
            processIdentityAssessment(
                processExists: true,
                actualExecutablePath: executablePath,
                expectedExecutablePath: executablePath,
                actualStartTime: ProcessStartTime(seconds: 123, microseconds: 789),
                expectedStartTime: expectedStartTime) == .mismatched,
            "Start-time mismatches should still detect PID reuse.")

        #expect(
            processIdentityAssessment(
                processExists: true,
                actualExecutablePath: executablePath,
                expectedExecutablePath: executablePath,
                actualStartTime: expectedStartTime,
                expectedStartTime: expectedStartTime) == .matched,
            "Matching process identities should remain verified.")

        let strictCases: [(ProcessIdentityAssessment, Bool, Bool, Bool)] = [
            (.notRunning, false, false, true),
            (.matched, true, true, false),
            (.mismatched, false, false, true),
            (.unavailable, false, true, false),
        ]
        for (assessment, isVerifiedMatch, permitsReadOnlyStatus, indicatesStaleOwner) in strictCases
        {
            #expect(
                assessment.isVerifiedMatch == isVerifiedMatch,
                "Only a verified identity match should pass strict process validation.")
            #expect(
                assessment.permitsReadOnlyStatus == permitsReadOnlyStatus,
                "Read-only status should accept only matched or inaccessible live process identities."
            )
            #expect(
                assessment.indicatesStaleOwner == indicatesStaleOwner,
                "Stale route cleanup should mutate only for a missing process or a verified identity mismatch."
            )
        }

        let exitedProcess = Process()
        exitedProcess.executableURL = URL(fileURLWithPath: "/usr/bin/true")
        try exitedProcess.run()
        let exitedPID = Int32(exitedProcess.processIdentifier)
        exitedProcess.waitUntilExit()
        #expect(
            !processExists(exitedPID),
            "The reaped process fixture should no longer exist.")
        #expect(
            processIdentityAssessment(
                exitedPID,
                expectedExecutablePath: "/usr/bin/true",
                expectedStartTime: ProcessStartTime(seconds: 1, microseconds: 0)) == .notRunning,
            "A reaped process should not be classified as an inaccessible live process.")
    }

    @Test
    func existingSessionIdentityDecisions() throws {
        let dispositionCases: [(ProcessIdentityAssessment, SessionControl.ExistingSessionDisposition)] = [
            (.matched, .live),
            (.unavailable, .refuse),
            (.mismatched, .stale),
            (.notRunning, .stale),
        ]
        for (assessment, expectedDisposition) in dispositionCases {
            #expect(
                SessionControl.existingSessionDisposition(identityAssessment: assessment) == expectedDisposition,
                "Existing-session handling should refuse inaccessible identities and only recover verified stale state."
            )
        }

        #expect(
            SessionControl.processIdentityRefusalMessage(
                pid: 4321,
                assessment: .unavailable,
                operation: "disconnect")
                == "Refusing to disconnect PID 4321 because its process identity is unavailable to the current user. Retry the command with sudo.",
            "Unavailable process identities should produce actionable privilege guidance.")
        #expect(
            SessionControl.processIdentityRefusalMessage(
                pid: 4321,
                assessment: .mismatched,
                operation: "reconnect to")
                == "Refusing to reconnect to PID 4321 because it does not match the expected cwru-ovpn controller identity.",
            "Mismatched process identities should report the actual validation failure.")
        #expect(
            SessionControl.processIdentityRefusalMessage(
                pid: 4321,
                assessment: .matched,
                operation: "disconnect") == nil,
            "Matched process identities should not produce refusal messages.")
        #expect(
            SessionControl.processIdentityRefusalMessage(
                pid: 4321,
                assessment: .notRunning,
                operation: "disconnect") == nil,
            "Absent processes should not be mislabeled as identity validation failures.")
    }
}
