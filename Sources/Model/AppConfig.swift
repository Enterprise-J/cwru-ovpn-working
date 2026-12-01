import Foundation

package enum AppTunnelMode: String, Codable, CaseIterable, Sendable {
    case split, full
    package var displayName: Message { self == .split ? "Split Tunnel" : "Full Tunnel" }
    package var modeDescription: Message { self == .split ? "split-tunnel" : "full-tunnel" }
    package var opposite: Self { self == .full ? .split : .full }
}

package enum ConsoleMessageLevel: Sendable { case info, debug, error }

package enum AppVerbosity: String, Codable, Sendable {
    case silent, daily, debug
    package func includes(_ level: ConsoleMessageLevel) -> Bool {
        level == .error || self == .debug || (self == .daily && level == .info)
    }
}

package enum WebAuthSessionMode: String, Codable, Sendable {
    case ephemeral = "system", shared = "systemShared"
}

private enum ConfigError: MessageError {
    case tooLarge, tooManyServers(Int), invalidServer(Int)

    var message: Message {
        switch self {
        case .tooLarge: "Configuration exceeds 64 KiB."
        case .tooManyServers(let count): "dnsBootstrapServers contains \(count) entries. The maximum is \(AppConfig.maximumBootstrapServers)."
        case .invalidServer(let position): "dnsBootstrapServers entry \(position) is not an IP address."
        }
    }
}

private struct ConfigurationFileError: MessageError {
    let message: Message
}

package struct AppConfig: Codable, Equatable, Sendable {
    package static let maximumFileBytes = 64 * 1024
    package static let maximumBootstrapServers = 16
    package static let initialFileContents = Data("""
    {
      "dnsBootstrapServers": [
        "1.1.1.1",
        "8.8.8.8"
      ]
    }

    """.utf8)
    package static let defaults = AppConfig(tunnelMode: .split, preventSleep: true,
                                            webAuthSessionMode: .shared, dnsBootstrapServers: [])
    package let tunnelMode: AppTunnelMode, preventSleep: Bool
    package let webAuthSessionMode: WebAuthSessionMode, dnsBootstrapServers: [String]

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case tunnelMode, preventSleep, dnsBootstrapServers, webAuthSessionMode = "webAuthSession"
    }
}

extension AppConfig {
    package init(data: Data) throws {
        do {
            guard data.count <= Self.maximumFileBytes else { throw ConfigError.tooLarge }
            self = try StrictJSON.decode(Self.self, from: data)
        } catch {
            throw ConfigurationFileError(message: "Invalid configuration: \(Message(error))")
        }
    }

    package init(from decoder: any Decoder) throws {
        let keys = try strictContainer(decoder, keyedBy: CodingKeys.self)
        tunnelMode = try keys.decodeIfPresent(AppTunnelMode.self, forKey: .tunnelMode) ?? Self.defaults.tunnelMode
        preventSleep = try keys.decodeIfPresent(Bool.self, forKey: .preventSleep) ?? Self.defaults.preventSleep
        webAuthSessionMode = try keys.decodeIfPresent(WebAuthSessionMode.self, forKey: .webAuthSessionMode) ?? Self.defaults.webAuthSessionMode
        let servers = try keys.decodeIfPresent([String].self, forKey: .dnsBootstrapServers) ?? []
        let trimmed = servers.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
        dnsBootstrapServers = trimmed.uniqued()
        guard dnsBootstrapServers.count <= Self.maximumBootstrapServers else {
            throw ConfigError.tooManyServers(dnsBootstrapServers.count)
        }
        for (index, address) in trimmed.enumerated() where !NetworkValidation.isValidIPAddress(address) {
            throw ConfigError.invalidServer(index + 1)
        }
    }
}
