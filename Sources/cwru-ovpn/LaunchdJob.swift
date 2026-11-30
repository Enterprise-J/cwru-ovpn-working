import Darwin
import Foundation

struct LaunchdJob {
    static let controller = LaunchdJob(name: "controller")
    static let watchdog = LaunchdJob(name: "watchdog")
    static let launchctlPath = "/bin/launchctl"

    private static let serviceNotFoundStatus: Int32 = 113
    private static let removalTimeout: Duration = .seconds(10)

    let name: String

    var label: String {
        "\(AppIdentity.bundleIdentifier).\(name)"
    }

    var definitionFileName: String {
        "\(name).plist"
    }

    private var serviceTarget: String {
        "system/\(label)"
    }

    func submit(arguments: [String],
                environment: [String: String],
                in store: StateDirectory = StateDirectory(),
                runner: CommandRunner = CommandRunner()) throws {
        let definition = try definition(arguments: arguments, environment: environment)
        try store.withAnchor { directoryFD, userID, groupID in
            try AnchoredFileIO.writeOwnedRegularFileAtomically(definition,
                                                               in: directoryFD,
                                                               name: definitionFileName,
                                                               userID: userID,
                                                               groupID: groupID)
        }
        let bootstrapped = Result {
            try runner.run(Self.launchctlPath, arguments: ["bootstrap", "system", store.url.appendingPathComponent(definitionFileName).path])
        }
        try store.withAnchor { directoryFD, _, _ in
            _ = try AnchoredFileIO.removeFileIfPresent(in: directoryFD, name: definitionFileName)
        }
        _ = try bootstrapped.get()
    }

    @discardableResult
    func remove(runner: CommandRunner = CommandRunner()) throws -> Bool {
        let deadline = ContinuousClock.now + Self.removalTimeout
        func remaining() -> TimeInterval {
            let components = ContinuousClock.now.duration(to: deadline).components
            return max(0, Double(components.seconds) + Double(components.attoseconds) / 1e18)
        }
        guard try isLoaded(runner: runner, timeout: remaining()) else {
            return false
        }
        let bootout = try runner.run(Self.launchctlPath, arguments: ["bootout", serviceTarget], allowNonZero: true, timeout: remaining())
        while try isLoaded(runner: runner, timeout: remaining()) {
            guard [.exited(0), .exited(EINPROGRESS)].contains(bootout.termination) else {
                throw CommandError.commandFailed("\(Self.launchctlPath) bootout \(serviceTarget)", bootout.termination, bootout.stderr)
            }
            guard remaining() > 0 else {
                throw CommandError.timedOut("\(Self.launchctlPath) bootout \(serviceTarget)",
                                            Double(Self.removalTimeout.components.seconds), "The job is still loaded.")
            }
            Thread.sleep(forTimeInterval: min(0.1, remaining()))
        }
        return true
    }

    private func isLoaded(runner: CommandRunner, timeout: TimeInterval) throws -> Bool {
        let lookup = try runner.run(Self.launchctlPath, arguments: ["print", serviceTarget], allowNonZero: true, timeout: timeout)
        switch lookup.termination {
        case .exited(0):
            return true
        case .exited(Self.serviceNotFoundStatus):
            return false
        default:
            throw CommandError.commandFailed("\(Self.launchctlPath) print \(serviceTarget)", lookup.termination, lookup.stderr)
        }
    }

    func definition(arguments: [String], environment: [String: String]) throws -> Data {
        let definition: [String: Any] = [
            "Label": label,
            "ProgramArguments": arguments,
            "EnvironmentVariables": environment,
            "ProcessType": "Interactive",
            "RunAtLoad": true,
        ]
        return try PropertyListSerialization.data(fromPropertyList: definition, format: .xml, options: 0)
    }
}
