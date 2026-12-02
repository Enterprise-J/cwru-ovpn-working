import Foundation

package struct ConnectIntent: Codable, Equatable, Sendable {
    package let owner: uid_t, profilePath: String, configFilePath: String?, configuration: AppConfig, verbosity: AppVerbosity, tunnelMode: AppTunnelMode
    package init(owner: uid_t, profilePath: String, configFilePath: String?, configuration: AppConfig, verbosity: AppVerbosity, tunnelMode: AppTunnelMode) {
        self.owner = owner
        self.profilePath = profilePath
        self.configFilePath = configFilePath
        self.configuration = configuration
        self.verbosity = verbosity
        self.tunnelMode = tunnelMode
    }
}

package enum StartupOutcome: Codable, Equatable, Sendable { case connected, cancelled, stopped, failed(Message) }
package enum LaunchRequest: Codable, Sendable { case handoff(ConnectIntent), cancel }
package enum LaunchReply: Codable, Equatable, Sendable { case adopted, authenticationPending, outcome(StartupOutcome) }
package enum ControlRequest: Codable, Sendable { case stop, connect(mode: AppTunnelMode, configPath: String?), watchdogHello(session: UUID) }
package enum ControlReply: Codable, Equatable, Sendable {
    case stopping, stopped(recovery: Message?)
    case alreadyConnected(AppTunnelMode), alreadyConnecting(AppTunnelMode), queuedUntilConnected(AppTunnelMode)
    case pendingCancelled(current: AppTunnelMode, connected: Bool), configMismatch
    case applied(AppTunnelMode), deferred(Message), rolledBack(Message), superseded, failed(Message), armed, retired
}
package enum UIUpdate: Codable, Equatable, Sendable {
    case status(StatusView), authenticate(url: URL, ephemeral: Bool, generation: UInt64), closeAuthentication, alert(Alert), terminal(Alert?)
}
package enum UIAction: Codable, Equatable, Sendable {
    case disconnect, selectMode(AppTunnelMode), retrySignIn, signInCancelled(generation: UInt64), signInFailed(generation: UInt64)
}

package enum SignInURLError: MessageError {
    case invalidRequest
    package var message: Message { "The VPN server sent an invalid WebAuth request." }
}

package enum SignInURL {
    package static func parse(info: String) -> Result<URL, SignInURLError>? {
        let marker = "WEB_AUTH:".utf8
        guard info.utf8.starts(with: marker) else { return nil }
        let payload = info.utf8.dropFirst(marker.count)
        guard let colon = payload.firstIndex(of: 0x3A),
              let url = URL(string: String(decoding: payload[payload.index(after: colon)...], as: UTF8.self)),
              let accepted = validated(url) else { return .failure(.invalidRequest) }
        return .success(accepted)
    }

    package static func validated(_ url: URL) -> URL? {
        let host = "cwru.openvpn.com", prefix = "https://"
        let text = url.absoluteString
        guard url.scheme == "https", url.host(percentEncoded: true) == host, text.hasPrefix(prefix) else { return nil }
        let authority = text.dropFirst(prefix.count).prefix { !"/?#".contains($0) }
        return authority == host || authority == "\(host):443" ? url.absoluteURL : nil
    }

    package static func presentation(_ url: URL) -> URL {
        var parts = URLComponents(url: url, resolvingAgainstBaseURL: false)!
        var items = (parts.percentEncodedQueryItems ?? []).filter { $0.name.removingPercentEncoding != "embedded" }
        items.append(URLQueryItem(name: "embedded", value: "true"))
        parts.percentEncodedQueryItems = items
        return parts.url!
    }
}
