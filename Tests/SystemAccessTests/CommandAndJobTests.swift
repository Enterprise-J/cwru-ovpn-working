import Darwin
import Foundation
import Model
import Synchronization
@testable import SystemAccess
import TestSupport
import Testing

extension ProcessTests {
    struct CommandAndJobTests {
        private let runner = CommandRunner()

        private func run(_ path: String, _ arguments: [String]) throws -> CommandResult {
            try runner.run(path, arguments, until: .now + .seconds(5))
        }

        @Test func toolEnvironment() throws {
            let output = try run("/usr/bin/env", []).stdout
            #expect(Set(output.split(separator: "\n")) == ["PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C", "LC_ALL=C"])
            #expect(try run("/bin/pwd", []).stdout == "/\n")
            #expect(try run("/bin/cat", []).stdout.isEmpty)
            #expect(throws: SystemFailure(ENOENT)) { try run("/cwru-test-missing-tool", []) }
        }

        @Test func toolOutput() throws {
            let result = try run("/bin/sh", ["-c", #"printf '\357\273\277X'"#])
            #expect(result.stdout.utf8.elementsEqual([0xEF, 0xBB, 0xBF, 0x58]))
            for script in ["head -c 1048577 /dev/zero", "printf '\\377'"] {
                do {
                    _ = try run("/bin/sh", ["-c", script])
                    Issue.record("Invalid output succeeded")
                } catch { #expect(Message(error).text == "/bin/sh wrote output that could not be read.") }
            }
            #expect(try run("/bin/sh", ["-c", "head -c 2097152 /dev/zero >&2"]).termination == .exited(0))
            do {
                _ = try run("/bin/sh", ["-c", "echo marker; echo marker >&2; exit 3"])
                Issue.record("Nonzero exit succeeded")
            } catch { #expect(Message(error).text == "/bin/sh exited with status 3.") }
            do {
                _ = try runner.run("/bin/sh", ["-c", "kill -TERM $$"], allowNonZero: true, until: .now + .seconds(4))
                Issue.record("Signal termination succeeded")
            } catch { #expect(Message(error).text == "/bin/sh ended on signal \(SIGTERM).") }
        }

        @Test func blockingTimer() throws {
            try wait(until: .now)
            let instant = ContinuousClock.now + .milliseconds(200)
            try wait(until: instant)
            #expect(ContinuousClock.now >= instant)
        }

        @Test func deadlineKillsGroupAndReaps() throws {
            for stays in [false, true] {
                try Fixtures.withRoot { root, account in
                    let pids = root.home(of: account).appending(path: "children")
                    let onTerm = stays ? ":" : "exit 0"
                    let script = #"trap 'echo TERM >> "$1"; \#(onTerm)' TERM; (trap '' TERM; exec /bin/sleep 30) >/dev/null & echo $$ $! > "$1"; wait; wait"#
                    let deadline = ContinuousClock.now + .seconds(1)
                    let result = Result { try runner.run("/bin/sh", ["-c", script, "test", pids.path(percentEncoded: false)], until: deadline) }
                    let returned = ContinuousClock.now
                    guard case .failure(let error) = result else {
                        Issue.record("Deadline expired without failing the run")
                        return
                    }
                    #expect(Message(error).text == "/bin/sh did not finish in time.")
                    #expect(returned >= (stays ? deadline + .seconds(2) : deadline))
                    let received = try String(contentsOf: pids, encoding: .utf8).split(whereSeparator: \.isWhitespace)
                    #expect(received.last == "TERM")
                    let ids = received.prefix(2).compactMap { pid_t($0) }
                    try #require(ids.count == 2)
                    var status: Int32 = 0
                    #expect(waitpid(ids[0], &status, WNOHANG) == -1 && errno == ECHILD)
                    let queue = try FileIO.checked(kqueue())
                    defer { close(queue) }
                    var watch = kevent64_s()
                    watch.ident = UInt64(ids[1])
                    watch.filter = Int16(EVFILT_PROC)
                    watch.flags = UInt16(EV_ADD)
                    watch.fflags = UInt32(NOTE_EXIT)
                    if kevent64(queue, &watch, 1, nil, 0, 0, nil) == -1 {
                        #expect(errno == ESRCH)
                    } else {
                        var event = kevent64_s()
                        var wait = timespec(tv_sec: 10, tv_nsec: 0)
                        #expect(kevent64(queue, nil, 0, &event, 1, 0, &wait) == 1)
                    }
                }
            }
        }

        @Test func submitUsesDeadlineAndRemovesPlist() throws {
            try Fixtures.withRoot { root, owner in
                let lock = try LifecycleLock(in: root)
                let calls = Mutex([String]())
                for (job, label) in [(LaunchdJob.controller, "io.github.enterprise-j.cwru-ovpn.controller"),
                                     (.watchdog, "io.github.enterprise-j.cwru-ovpn.watchdog")] {
                    let arguments = [root.executable.path(percentEncoded: false), job.rawValue] + (job == .watchdog ? ["--session", UUID().uuidString] : [])
                    let deadline = ContinuousClock.now + .seconds(5)
                    let file = root.stateDirectory.appending(path: "\(job.rawValue).plist")
                    let expectedPath = directoryPath(root.home(of: owner)) + (job == .controller ? "/state/controller.plist" : "/state/watchdog.plist")
                    let fake = CommandRunner { path, args, nonzero, end in
                        try #require(args.count == 3)
                        #expect(path == "/bin/launchctl" && args.prefix(2) == ["bootstrap", "system"] && !nonzero && end == deadline)
                        #expect(args[2].utf8.elementsEqual(expectedPath.utf8))
                        calls.withLock { $0.append(label) }
                        let data = try Data(contentsOf: file)
                        let plist = try #require(PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any])
                        #expect(Set(plist.keys) == ["Label", "ProgramArguments", "EnvironmentVariables", "ProcessType", "RunAtLoad"])
                        #expect(plist["Label"] as? String == label && plist["ProgramArguments"] as? [String] == arguments)
                        #expect(plist["RunAtLoad"] as? Bool == true && plist["ProcessType"] as? String == "Interactive")
                        #expect(plist["EnvironmentVariables"] as? [String: String] == [
                            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C", "LC_ALL": "C", "HOME": "/var/empty", "USER": "root", "LOGNAME": "root"
                        ])
                        if job == .watchdog { throw SystemFailure(EIO) }
                        return CommandResult(termination: .exited(0), stdout: "")
                    }
                    let launcher = SystemJobLauncher(root: root, runner: fake)
                    if job == .watchdog {
                        #expect(throws: SystemFailure(EIO)) { try launcher.submit(job, arguments: arguments, holding: lock, until: deadline) }
                    } else { try launcher.submit(job, arguments: arguments, holding: lock, until: deadline) }
                    #expect(try Fixtures.entryIsAbsent(at: directoryPath(file)))
                }
                #expect(calls.withLock { $0 } == ["io.github.enterprise-j.cwru-ovpn.controller", "io.github.enterprise-j.cwru-ovpn.watchdog"])
            }
        }

        @Test func removalUsesLookupStatus() throws {
            try Fixtures.withRoot { root, _ in
                let lock = try LifecycleLock(in: root)
                for statuses: [Int32] in [[0, 113, 1], [113, 113], [0], []] {
                    let controller = "system/io.github.enterprise-j.cwru-ovpn.controller"
                    let watchdog = "system/io.github.enterprise-j.cwru-ovpn.watchdog"
                    var expected = [["bootout", controller], ["print", controller]]
                    if statuses.count == 3 { expected.append(["print", controller]) }
                    if statuses.count >= 2 { expected += [["bootout", watchdog], ["print", watchdog]] }
                    let calls = Mutex([[String]]())
                    let replies = Mutex(statuses)
                    let deadline = ContinuousClock.now + (statuses == [0] ? .milliseconds(20) : .seconds(2))
                    let fake = CommandRunner { path, args, nonzero, end in
                        #expect(path == "/bin/launchctl" && end == deadline && nonzero)
                        calls.withLock { $0.append(args) }
                        if args.first == "bootout" { return CommandResult(termination: .exited(37), stdout: "") }
                        let status = try replies.withLock { values in
                            guard !values.isEmpty else { throw SystemFailure(EIO) }
                            return values.removeFirst()
                        }
                        return CommandResult(termination: .exited(status), stdout: status == 0 ? "missing" : "loaded")
                    }
                    let jobs = SystemJobLauncher(root: root, runner: fake)
                    if statuses.isEmpty {
                        #expect(throws: SystemFailure(EIO)) { try jobs.removeAll(holding: lock, until: deadline) }
                    } else if statuses == [0] {
                        do {
                            try jobs.removeAll(holding: lock, until: deadline)
                            Issue.record("Loaded job succeeded at the deadline")
                        } catch { #expect(Message(error).text == "The job is still loaded.") }
                    } else { try jobs.removeAll(holding: lock, until: deadline) }
                    #expect(calls.withLock { $0 } == expected)
                }
            }
        }
    }
}

extension ProcessTests.CommandAndJobTests {
    @Test func guiJobTransaction() throws {
        try Fixtures.withRoot { root, _ in
            let lock = try LifecycleLock(in: root), uid: uid_t = 501
            let label = "io.github.enterprise-j.cwru-ovpn.interface", domain = "gui/501"
            let file = root.stateDirectory.appending(path: "interface.plist", directoryHint: .notDirectory)
            let args = ["/fixture/SessionHarness", "ui", "--session", UUID().uuidString]
            for mode in ["success", "bootstrap error", "loaded"] {
                try root.withStateDirectory(create: true) { directory in
                    try AnchoredFileIO.writeOwnedRegularFileAtomically(Data("stale".utf8), in: directory, name: "interface.plist", owner: root.systemOwner)
                }
                let calls = Mutex([[String]]())
                let deadline = ContinuousClock.now + (mode == "loaded" ? .milliseconds(20) : .seconds(5))
                let launcher = SystemJobLauncher(root: root, runner: CommandRunner { path, argv, allowNonzero, end in
                    #expect(path == "/bin/launchctl" && end == deadline)
                    let index = calls.withLock { $0.append(argv); return $0.count }
                    if argv.first == "bootstrap" {
                        #expect(!allowNonzero)
                        let plist = try #require(PropertyListSerialization.propertyList(from: Data(contentsOf: file), format: nil) as? [String: Any])
                        #expect(Set(plist.keys) == ["Label", "ProgramArguments", "EnvironmentVariables", "RunAtLoad", "ProcessType"])
                        #expect(plist["Label"] as? String == label && plist["ProgramArguments"] as? [String] == args)
                        #expect(plist["EnvironmentVariables"] as? [String: String] == ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C", "LC_ALL": "C"])
                        #expect(plist["RunAtLoad"] as? Bool == true && plist["ProcessType"] as? String == "Interactive")
                        if mode == "bootstrap error" { throw SystemFailure(EIO) }
                    } else { #expect(allowNonzero) }
                    return CommandResult(termination: .exited(index == 3 ? 113 : 0), stdout: "")
                })
                #expect(throws: SystemFailure(EPERM)) { try launcher.submitInterface(for: 0, arguments: args, holding: lock, until: deadline) }
                if mode == "success" { try launcher.submitInterface(for: uid, arguments: args, holding: lock, until: deadline) }
                else { #expect(throws: (any Error).self) { try launcher.submitInterface(for: uid, arguments: args, holding: lock, until: deadline) } }
                var expected = [["bootout", domain + "/" + label], ["print", domain + "/" + label]]
                if mode != "loaded" {
                    expected += [["print", domain + "/" + label], ["bootstrap", domain, file.path(percentEncoded: false)]]
                }
                #expect(try Fixtures.entryIsAbsent(at: file.path(percentEncoded: false)))
                #expect(calls.withLock { $0 } == expected)
            }
        }
    }
}
