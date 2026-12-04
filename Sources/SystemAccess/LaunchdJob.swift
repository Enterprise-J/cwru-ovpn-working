import Foundation
import Model

package enum LaunchdJob: String, Sendable, CaseIterable {
    case controller, watchdog
    package var label: String { "\(AppIdentity.bundleIdentifier).\(rawValue)" }
    package static let interfaceLabel = "\(AppIdentity.bundleIdentifier).interface"
    package static let interfaceFileName = "interface.plist"
}

package protocol JobLaunching: Sendable {
    func submit(_ job: LaunchdJob, arguments: [String], holding lock: LifecycleLock, until deadline: ContinuousClock.Instant) throws
    func submitInterface(for uid: uid_t, arguments: [String], holding lock: LifecycleLock, until deadline: ContinuousClock.Instant) throws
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
        var environment = CommandRunner.environment
        environment["HOME"] = "/var/empty"
        environment["USER"] = "root"
        environment["LOGNAME"] = "root"
        try bootstrap(job.label, name: "\(job.rawValue).plist", arguments: arguments, environment: environment, domain: "system", until: deadline)
    }

    package func submitInterface(for uid: uid_t, arguments: [String], holding lock: LifecycleLock, until deadline: ContinuousClock.Instant) throws {
        guard lock.root == root, uid != 0 else { throw SystemFailure(EPERM) }
        let domain = "gui/\(uid)"
        try bootstrap(LaunchdJob.interfaceLabel, name: LaunchdJob.interfaceFileName, arguments: arguments,
                      environment: CommandRunner.environment, domain: domain, until: deadline, replacing: true)
    }

    private func bootstrap(_ label: String, name: String, arguments: [String], environment: [String: String],
                           domain: String, until deadline: ContinuousClock.Instant, replacing: Bool = false) throws {
        let plist: [String: Any] = ["Label": label, "ProgramArguments": arguments, "EnvironmentVariables": environment,
                                    "ProcessType": "Interactive", "RunAtLoad": true]
        let data = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        try root.withStateDirectory(create: true) { directory in
            try FileIO.withCleanup {
                if replacing { try remove("\(domain)/\(label)", until: deadline) }
                try AnchoredFileIO.writeOwnedRegularFileAtomically(data, in: directory, name: name, owner: root.systemOwner)
                let url = root.stateDirectory.appending(path: name, directoryHint: .notDirectory)
                try runner.run("/bin/launchctl", ["bootstrap", domain, url.path(percentEncoded: false)], until: deadline)
            } cleanup: {
                try AnchoredFileIO.removeFileIfPresent(in: directory, name: name)
            }
        }
    }

    package func removeAll(holding lock: LifecycleLock, until deadline: ContinuousClock.Instant) throws {
        guard lock.root == root else { throw SystemFailure(EPERM) }
        for job in LaunchdJob.allCases { try remove("system/\(job.label)", until: deadline) }
    }

    func remove(_ target: String, until deadline: ContinuousClock.Instant) throws {
        let path = "/bin/launchctl"
        do { try runner.run(path, ["bootout", target], allowNonZero: true, until: deadline) }
        catch is ToolSignal where ContinuousClock.now < deadline {}
        while true {
            let lookup = try runner.run(path, ["print", target], allowNonZero: true, until: deadline)
            switch lookup.termination {
            case .signalled(let signal): throw ToolSignal(path: path, signal: signal)
            case .exited(0):
                try wait(until: min(ContinuousClock.now + .milliseconds(100), deadline))
                guard ContinuousClock.now < deadline else { throw AccessFailure("The job is still loaded.") }
            case .exited: return
            }
        }
    }
}
