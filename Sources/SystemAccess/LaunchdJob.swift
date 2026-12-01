import Foundation
import Model

package enum LaunchdJob: String, Sendable, CaseIterable {
    case controller, watchdog
    package var label: String { "\(AppIdentity.bundleIdentifier).\(rawValue)" }

    func definition(arguments: [String]) throws -> Data {
        var environment = CommandRunner.environment
        environment["HOME"] = "/var/empty"
        environment["USER"] = "root"
        environment["LOGNAME"] = "root"
        let plist: [String: Any] = ["Label": label, "ProgramArguments": arguments, "EnvironmentVariables": environment,
                                    "ProcessType": "Interactive", "RunAtLoad": true]
        return try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
    }
}

package protocol JobLaunching: Sendable {
    func submit(_ job: LaunchdJob, arguments: [String], holding lock: LifecycleLock, until deadline: ContinuousClock.Instant) throws
    func removeAll(holding lock: LifecycleLock, until deadline: ContinuousClock.Instant) throws
}

package struct SystemJobLauncher: JobLaunching {
    private let root: StateRoot, runner: CommandRunner
    package init(root: StateRoot, runner: CommandRunner) {
        self.root = root
        self.runner = runner
    }

    package func submit(_ job: LaunchdJob, arguments: [String], holding lock: LifecycleLock, until deadline: ContinuousClock.Instant) throws {
        guard lock.root == root else { throw SystemFailure(EPERM) }
        let name = "\(job.rawValue).plist"
        try root.withStateDirectory(create: true) { directory in
            try FileIO.withCleanup {
                try AnchoredFileIO.writeOwnedRegularFileAtomically(job.definition(arguments: arguments), in: directory,
                                                                  name: name, owner: root.systemOwner)
                try runner.run("/bin/launchctl", ["bootstrap", "system", root.stateDirectory.appending(path: name, directoryHint: .notDirectory).path],
                               until: deadline)
            } cleanup: {
                try AnchoredFileIO.removeFileIfPresent(in: directory, name: name)
            }
        }
    }

    package func removeAll(holding lock: LifecycleLock, until deadline: ContinuousClock.Instant) throws {
        guard lock.root == root else { throw SystemFailure(EPERM) }
        for job in LaunchdJob.allCases {
            let target = "system/\(job.label)"
            let path = "/bin/launchctl"
            do { try runner.run(path, ["bootout", target], allowNonZero: true, until: deadline) }
            catch is ToolSignal where ContinuousClock.now < deadline { }
            lookupLoop: while true {
                let lookup = try runner.run(path, ["print", target], allowNonZero: true, until: deadline)
                switch lookup.termination {
                case .signalled(let signal): throw ToolSignal(path: path, signal: signal)
                case .exited(0):
                    let wake = min(ContinuousClock.now + .milliseconds(100), deadline)
                    let queue = try FileIO.checked(kqueue())
                    defer { close(queue) }
                    _ = try nextEvent(in: queue, until: wake)
                    guard ContinuousClock.now < deadline else { throw AccessFailure("The job is still loaded.") }
                case .exited: break lookupLoop
                }
            }
        }
    }
}
