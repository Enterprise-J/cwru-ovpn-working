import Foundation
import Model

func admittedHost(_ host: String) -> String? {
    if NetworkValidation.isValidIPAddress(host) { return host }
    let domain = NetworkValidation.normalizedDomain(host)
    return NetworkValidation.isValidDomainName(domain) ? domain : nil
}

package struct PreparedProfile: Sendable, Equatable {
    package let connectContent: String, firstRemoteHost: String?
}

package enum OpenVPNProfile {
    enum Option {
        case directive([String]), block(String), connection(String), metadata(String)
    }
    private static let directives: Set<String> = [
        "auth", "auth-nocache", "auth-retry", "auth-token", "auth-token-user",
        "cipher", "client", "connect-retry", "connect-retry-max", "connect-timeout", "data-ciphers", "data-ciphers-fallback",
        "explicit-exit-notify", "float", "fragment", "hand-window", "inactive", "key-direction", "keepalive",
        "link-mtu", "mssfix", "mute", "mute-replay-warnings", "ncp-ciphers", "nobind", "persist-key", "persist-remote-ip",
        "persist-tun", "ping", "ping-exit", "ping-restart", "pull", "proto", "proto-force", "push-peer-info", "rcvbuf",
        "remote-cert-eku", "remote-cert-ku", "remote-cert-tls", "remote-random", "remote-random-hostname",
        "reneg-sec", "replay-window", "resolv-retry", "server-poll-timeout", "sndbuf", "socket-flags", "static-challenge",
        "tls-cipher", "tls-ciphersuites", "tls-client", "tls-version-max", "tls-version-min", "topology", "tran-window",
        "tun-mtu", "tun-mtu-extra", "verify-hash", "verify-x509-name", "verb"
    ]
    private static let blocks: Set<String> = ["ca", "cert", "extra-certs", "key", "pkcs12", "tls-auth", "tls-crypt", "tls-crypt-v2"]
    private static let environment: Set<String> = ["CLIENT_CERT", "IV_GUI_VER", "USERNAME", "UV_ASCLI_VER",
                                                   "UV_ID", "UV_NAME", "UV_PLAT", "UV_PLAT_REL"]
    private static let metadata: Set<String> = [
        "AUTOLOGIN", "CLI_PREF_ALLOW_WEB_IMPORT", "CLI_PREF_BASIC_CLIENT", "CLI_PREF_ENABLE_CONNECT", "CLI_PREF_ENABLE_XD_PROXY",
        "FRIENDLY_NAME", "HOST_LIST", "IS_OPENVPN_WEB_CA", "NO_WEB", "ORGANIZATION", "PROFILE", "USERNAME", "WEB_CA_BUNDLE", "WSHOST"
    ]
    private static let filters = """
    pull-filter ignore "route ''"
    pull-filter ignore "route-ipv6 ''"
    pull-filter ignore redirect-gateway
    pull-filter ignore redirect-private
    pull-filter ignore block-ipv4
    pull-filter ignore block-ipv6

    """

    package static func prepare(_ data: Data) throws -> PreparedProfile {
        guard data.count <= 262_144 else { throw TunnelFailure("The profile could not be parsed.") }
        guard !data.contains(0) else { throw TunnelFailure("OpenVPN 3 could not parse the profile: the profile contains a NUL byte.") }
        guard let content = String(validating: data, as: UTF8.self) else {
            throw TunnelFailure("OpenVPN 3 could not parse the profile: the profile is not UTF-8 text.")
        }
        let remote = try decide(enumerate(content))
        let filtered = filters + content
        try checkEligibility(filtered)
        return PreparedProfile(connectContent: filtered, firstRemoteHost: remote)
    }

    private static func enumerate(_ content: String) throws -> [(Option, Bool)] {
        var result: [(Option, Bool)] = []
        for option in try options(content, connection: false) {
            if case .connection(let body) = option {
                for nested in try options(body, connection: true) { result.append((nested, true)) }
            } else {
                result.append((option, false))
            }
        }
        return result
    }

    private static func decide(_ entries: [(Option, Bool)]) throws -> String? {
        var directRemote: String?, blockRemote: String?
        let unsupported = TunnelFailure("OpenVPN profile directive is not supported by cwru-ovpn.")
        for (option, connection) in entries {
            switch option {
            case .connection: throw unsupported
            case .metadata(let key):
                guard metadata.contains(key) else { throw unsupported }
            case .block(let name):
                guard blocks.contains(name) else { throw unsupported }
            case .directive(let arguments):
                var args = arguments[...]
                if !connection && args.count >= 3 && args.starts(with: ["setenv", "opt"]) { args = args.dropFirst(2) }
                let name = args.first!
                let values = args.dropFirst()
                switch name {
                case "setenv":
                    guard let key = values.first, environment.contains(key) else { throw refused("setenv") }
                case "dev", "dev-type":
                    guard values.elementsEqual(["tun"]) else { throw refused(name == "dev" ? "dev" : "dev-type") }
                case "allow-compression":
                    guard values.elementsEqual(["no"]) else { throw refused("allow-compression") }
                case "auth-user-pass":
                    guard values.isEmpty else { throw refused("auth-user-pass") }
                case "remote":
                    guard let host = values.first, let admitted = admittedHost(host) else { throw refused("remote") }
                    if connection {
                        if blockRemote == nil { blockRemote = admitted }
                    } else if directRemote == nil { directRemote = admitted }
                default:
                    guard directives.contains(name) else { throw unsupported }
                }
            }
        }
        return directRemote ?? blockRemote
    }

    private static func refused(_ name: StaticString) -> TunnelFailure {
        TunnelFailure("OpenVPN profile directive '\(name)' is not supported by cwru-ovpn.")
    }
}
