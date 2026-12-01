import Foundation

package enum AppTunnelMode: String, Codable, CaseIterable, Sendable {
    case split, full
    package var displayName: String { self == .split ? "Split Tunnel" : "Full Tunnel" }
    package var modeDescription: String { "\(rawValue)-tunnel" }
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

private struct ConfigError: LocalizedError {
    let reason: String
    var errorDescription: String? { "Invalid configuration: \(reason)" }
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
    package static let defaults = AppConfig(tunnelMode: .split, preventSleep: true, privacyMode: true,
                                            webAuthSessionMode: .shared, dnsBootstrapServers: [])
    package let tunnelMode: AppTunnelMode, preventSleep: Bool, privacyMode: Bool
    package let webAuthSessionMode: WebAuthSessionMode, dnsBootstrapServers: [String]

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case tunnelMode, preventSleep, privacyMode, dnsBootstrapServers, webAuthSessionMode = "webAuthSession"
    }
}

extension AppConfig {
    package init(data: Data) throws {
        guard data.count <= Self.maximumFileBytes else { throw ConfigError(reason: "Configuration exceeds 64 KiB.") }
        self = try StrictJSON.decode(Self.self, from: data)
    }

    package init(from decoder: any Decoder) throws {
        let keys = try strictContainer(decoder, keyedBy: CodingKeys.self, context: "config")
        tunnelMode = try keys.decodeIfPresent(AppTunnelMode.self, forKey: .tunnelMode) ?? Self.defaults.tunnelMode
        preventSleep = try keys.decodeIfPresent(Bool.self, forKey: .preventSleep) ?? Self.defaults.preventSleep
        privacyMode = try keys.decodeIfPresent(Bool.self, forKey: .privacyMode) ?? Self.defaults.privacyMode
        webAuthSessionMode = try keys.decodeIfPresent(WebAuthSessionMode.self, forKey: .webAuthSessionMode) ?? Self.defaults.webAuthSessionMode
        let servers = try keys.decodeIfPresent([String].self, forKey: .dnsBootstrapServers) ?? []
        dnsBootstrapServers = servers.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.uniqued()
        guard dnsBootstrapServers.count <= Self.maximumBootstrapServers else {
            throw ConfigError(reason: "dnsBootstrapServers contains \(dnsBootstrapServers.count) entries. The maximum is \(Self.maximumBootstrapServers).")
        }
        for address in dnsBootstrapServers where !NetworkValidation.isValidIPAddress(address) {
            throw ConfigError(reason: "Invalid dnsBootstrapServer '\(address)'. Expected an IP address.")
        }
    }
}
