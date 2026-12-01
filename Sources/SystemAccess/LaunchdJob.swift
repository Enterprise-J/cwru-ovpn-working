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
            try AnchoredFileIO.writeOwnedRegularFileAtomically(job.definition(arguments: arguments), in: directory,
                                                              name: name, owner: root.systemOwner)
            let result = Result {
                try runner.run("/bin/launchctl", ["bootstrap", "system", root.stateDirectory.appending(path: name, directoryHint: .notDirectory).path],
                               until: deadline)
            }
            try AnchoredFileIO.removeFileIfPresent(in: directory, name: name)
            _ = try result.get()
        }
    }

    package func removeAll(holding lock: LifecycleLock, until deadline: ContinuousClock.Instant) throws {
        guard lock.root == root else { throw SystemFailure(EPERM) }
        for job in LaunchdJob.allCases {
            let target = "system/\(job.label)"
            try runner.run("/bin/launchctl", ["bootout", target], allowNonZero: true, until: deadline)
            while true {
                let lookup = try runner.run("/bin/launchctl", ["print", target], allowNonZero: true, until: deadline)
                guard lookup.termination == .exited(0) else { break }
                let remaining = ContinuousClock.now.duration(to: deadline)
                if remaining > .zero {
                    let delay = min(Duration.milliseconds(100), remaining).components
                    var tick = timespec(tv_sec: Int(delay.seconds), tv_nsec: Int(delay.attoseconds / 1_000_000_000))
                    var rest = timespec()
                    while nanosleep(&tick, &rest) == -1 {
                        guard errno == EINTR else { throw SystemFailure() }
                        tick = rest
                    }
                }
                guard ContinuousClock.now < deadline else { throw AccessFailure("The job is still loaded.") }
            }
        }
    }
}
