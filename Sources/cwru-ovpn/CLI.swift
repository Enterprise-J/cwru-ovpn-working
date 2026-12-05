import Foundation
import Model
import SystemAccess

enum Command: Equatable {
    case help, version, controller, status, doctor
    case connect(config: String?, mode: AppTunnelMode?, verbosity: AppVerbosity, foreground: Bool)
    case disconnect(force: Bool), logs(tail: Int), setup(profile: String?), uninstall(purge: Bool)
    case ui(UUID), watchdog(UUID), verifyBundle(String)

    var privilegedName: StaticString? {
        switch self {
        case .connect: "connect"
        case .disconnect: "disconnect"
        case .setup: "setup"
        case .uninstall: "uninstall"
        case .controller: "controller"
        case .watchdog: "watchdog"
        default: nil
        }
    }
}

struct CLIError: MessageError {
    let message: Message
    init(_ message: Message) { self.message = message }
}

enum CLI {
    static func parse(_ arguments: [String]) throws -> Command {
        var words = arguments[...]
        let command = words.popFirst() ?? "help"
        let unexpected = CLIError("Unexpected argument.")
        var seen = [String: StaticString]()
        func option(_ name: StaticString) throws {
            guard seen.updateValue(name, forKey: name.description) == nil else { throw CLIError("\(name) was given more than once.") }
        }
        func value(_ name: StaticString) throws -> String {
            guard let word = words.popFirst(), !word.utf8.starts(with: "--".utf8) else { throw CLIError("Missing value for \(name).") }
            return word
        }
        func take(_ name: StaticString) throws -> Bool {
            guard let word = words.popFirst() else { return false }
            guard word == name.description else { throw unexpected }
            try option(name)
            return true
        }
        func session() throws -> UUID {
            guard try take("--session") else { throw CLIError("Missing value for --session.") }
            guard let id = UUID(uuidString: try value("--session")) else { throw CLIError("Invalid session ID.") }
            return id
        }
        let result: Command
        switch command {
        case "-h", "--help", "help": result = .help
        case "--version", "version": result = .version
        case "status": result = .status
        case "doctor": result = .doctor
        case "controller": result = .controller
        case "ui": result = .ui(try session())
        case "watchdog": result = .watchdog(try session())
        case "verify-bundle": result = .verifyBundle(try value("verify-bundle"))
        case "connect":
            var config: String?, mode: AppTunnelMode?, verbosity = AppVerbosity.daily, foreground = false
            while let flag = words.popFirst() {
                switch flag {
                case "--mode":
                    try option("--mode")
                    guard let parsed = AppTunnelMode(rawValue: try value("--mode")) else { throw CLIError("Invalid tunnel mode. Use split or full.") }
                    mode = parsed
                case "--config":
                    try option("--config")
                    config = try value("--config")
                case "--foreground":
                    try option("--foreground")
                    foreground = true
                case "--verbosity":
                    try option("--verbosity")
                    guard let parsed = AppVerbosity(rawValue: try value("--verbosity")) else { throw CLIError("Invalid verbosity. Use silent, daily, or debug.") }
                    verbosity = parsed
                default: throw unexpected
                }
            }
            guard foreground || verbosity != .debug else { throw CLIError("--verbosity debug requires --foreground.") }
            result = .connect(config: config, mode: mode, verbosity: verbosity, foreground: foreground)
        case "setup": result = .setup(profile: try take("--profile") ? value("--profile") : nil)
        case "disconnect": result = .disconnect(force: try take("--force"))
        case "uninstall": result = .uninstall(purge: try take("--purge"))
        case "logs":
            if try take("--tail") {
                guard let n = Int(try value("--tail")), n > 0 else { throw CLIError("Invalid tail count. Use a positive integer.") }
                result = .logs(tail: n)
            } else { result = .logs(tail: 40) }
        default: throw unexpected
        }
        if let extra = words.first {
            if let name = seen[extra] { throw CLIError("\(name) was given more than once.") }
            throw unexpected
        }
        return result
    }

    static let help: [Message] = [
        "Usage: cwru-ovpn COMMAND [OPTIONS]", "",
        "connect, disconnect, setup and uninstall run with sudo.", "",
        "Commands:",
        "  connect [OPTIONS]       Connect to the VPN.",
        "    --mode MODE           Use full or split tunnel mode.",
        "    --config PATH         Use the JSON configuration at PATH.",
        "    --verbosity LEVEL     Set output to silent, daily (default), or debug. Debug requires --foreground.",
        "    --foreground          Run the VPN session in the foreground.",
        "  disconnect [--force]    Disconnect the active VPN session. During stale-session",
        "                          cleanup, --force can renew DHCP.",
        "                          With an unreadable recovery record, --force removes managed resolver files and IPv6 blocks.",
        "  status                  Show current tunnel, route, and DNS status.",
        "  logs [--tail COUNT]     Show the last COUNT log lines, defaulting to 40.",
        "  doctor                  Inspect the installation, routes, and DNS.",
        "  setup [--profile PATH]  Install cwru-ovpn or approve an autologin .ovpn",
        "                          profile at PATH.",
        "  uninstall [--purge]     Remove the installed app and shell shortcuts. Pass",
        "                          --purge to also remove ~/.cwru-ovpn.",
        "  version                 Print the program version.",
        "  help                    Show this help message.", "",
        "Shortcuts:",
        "  ovpn, ovpnfull, ovpnsplit   Connect using default, full, or split mode.",
        "  ovpnstatus                  Show current VPN connection status.",
        "  ovpnd                       Disconnect the active VPN session."
    ]
}

extension CLI {
    static func configuration(path: String?, for owner: Account, in root: StateRoot) throws -> (url: URL?, value: AppConfig) {
        let installed = root.userState(of: owner).appending(path: StateRoot.configName, directoryHint: .notDirectory)
        let url = path.map { URL(filePath: Invoker.expand($0, home: root.home(of: owner)), directoryHint: .notDirectory) } ?? installed
        func readConfig(_ read: () throws -> Data) throws -> Data {
            do { return try read() }
            catch let error as SystemFailure where error.code == EFBIG { throw AppConfig.fileTooLarge }
        }
        let data: Data
        do {
            if url.path(percentEncoded: false).utf8.elementsEqual(installed.path(percentEncoded: false).utf8) {
                data = try root.withUserState(of: owner, create: false) { directory in
                    try readConfig {
                        try SecureFile.readRegularFile(in: directory, name: StateRoot.configName, owner: FileOwner(uid: owner.uid, gid: owner.gid),
                                                       mode: 0o600, maximumBytes: AppConfig.maximumFileBytes)
                    }
                }
            } else {
                data = try readConfig { try SecureFile.readRegularFile(at: url, maximumBytes: AppConfig.maximumFileBytes) }
            }
        } catch let error as SystemFailure where error.code == ENOENT && path == nil { return (nil, .defaults) }
        return (url, try AppConfig(data: data))
    }
}
