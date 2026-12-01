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

        @Test func deadlineKillsGroupAndReaps() throws {
            try Fixtures.withRoot { root, account in
                let pids = root.home(of: account).appending(path: "children")
                let deadline = ContinuousClock.now + .milliseconds(350)
                let script = "trap '' TERM; /bin/sleep 30 & echo $$ $! > \"$1\"; wait"
                do {
                    _ = try runner.run("/bin/sh", ["-c", script, "test", pids.path], until: deadline)
                    Issue.record("Deadline expired without failing the run")
                } catch { #expect(Message(error).text == "/bin/sh did not finish in time.") }
                #expect(ContinuousClock.now >= deadline && ContinuousClock.now < deadline + .seconds(3))
                let ids = try String(contentsOf: pids, encoding: .utf8).split(whereSeparator: \.isWhitespace).compactMap { pid_t($0) }
                try #require(ids.count == 2)
                var status: Int32 = 0
                #expect(waitpid(ids[0], &status, WNOHANG) == -1 && errno == ECHILD)
                var mib = [CTL_KERN, KERN_PROC, KERN_PROC_PID, ids[1]]
                var info = kinfo_proc(), size = MemoryLayout<kinfo_proc>.size
                try FileIO.checked(sysctl(&mib, 4, &info, &size, nil, 0))
                #expect(size == 0 || info.kp_proc.p_stat == SZOMB)
            }
        }

        @Test func submitUsesDeadlineAndRemovesPlist() throws {
            try Fixtures.withRoot { root, _ in
                let lock = try LifecycleLock(in: root)
                for job in LaunchdJob.allCases {
                    let arguments = [root.executable.path, job.rawValue] + (job == .watchdog ? ["--session", UUID().uuidString] : [])
                    let deadline = ContinuousClock.now + .seconds(5)
                    let file = root.stateDirectory.appending(path: "\(job.rawValue).plist")
                    let fake = CommandRunner { path, args, nonzero, end in
                        #expect(path == "/bin/launchctl" && args == ["bootstrap", "system", file.path] && !nonzero && end == deadline)
                        let data = try Data(contentsOf: file)
                        let plist = try #require(PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any])
                        #expect(Set(plist.keys) == ["Label", "ProgramArguments", "EnvironmentVariables", "ProcessType", "RunAtLoad"])
                        #expect(plist["Label"] as? String == job.label && plist["ProgramArguments"] as? [String] == arguments)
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
                    #expect(!FileManager.default.fileExists(atPath: file.path))
                }
            }
        }

        @Test func removalUsesLookupStatus() throws {
            try Fixtures.withRoot { root, _ in
                let lock = try LifecycleLock(in: root)
                for statuses: [Int32] in [[0, 113, 1], [113, 113], [0], []] {
                    let replies = Mutex(statuses)
                    let deadline = ContinuousClock.now + (statuses == [0] ? .milliseconds(20) : .seconds(2))
                    let fake = CommandRunner { path, args, nonzero, end in
                        #expect(path == "/bin/launchctl" && end == deadline && nonzero)
                        if args.first == "bootout" { return CommandResult(termination: .exited(37), stdout: "") }
                        #expect(args.first == "print")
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
                        #expect(throws: AccessFailure.self) { try jobs.removeAll(holding: lock, until: deadline) }
                    } else { try jobs.removeAll(holding: lock, until: deadline) }
                    #expect(replies.withLock { $0.isEmpty })
                }
            }
        }
    }
}
