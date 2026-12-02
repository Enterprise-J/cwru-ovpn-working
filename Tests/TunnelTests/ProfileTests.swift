import Darwin
import Foundation
import Model
import Testing
import TestSupport
import Tunnel

struct ProfileTests {
    private func prepare(_ profile: String) throws -> PreparedProfile { try OpenVPNProfile.prepare(Data(profile.utf8)) }

    private func replacingBlock(_ name: String, with replacement: String?) -> String {
        let profile = Fixtures.profile
        let lo = profile.range(of: "<\(name)>")!.lowerBound
        let hi = profile.range(of: "</\(name)>")!.upperBound
        return profile.replacingCharacters(in: lo..<hi, with: replacement.map { "<\(name)>\n\($0)\n</\(name)>" } ?? "")
    }

    private func failure(_ data: Data) -> Message? {
        do { _ = try OpenVPNProfile.prepare(data); return nil }
        catch { return Message(error) }
    }

    @Test func prepareOnce() throws {
        let remote = "remote 192.0.2.1 1194 udp"
        let nested = Fixtures.profile.replacingOccurrences(of: remote, with: "<connection>\n\(remote)\n</connection>")
        let result = try prepare(nested)
        #expect(result.firstRemoteHost == "192.0.2.1")
        let expected = ["pull-filter ignore \"route ''\"", "pull-filter ignore \"route-ipv6 ''\"",
                        "pull-filter ignore redirect-gateway", "pull-filter ignore redirect-private",
                        "pull-filter ignore block-ipv4", "pull-filter ignore block-ipv6", nested].joined(separator: "\n")
        #expect(result.connectContent == expected)
        let direct = nested + "\nremote 192.0.2.2 443 tcp\nsetenv USERNAME fixture\nsetenv opt tls-version-min 1.2\n# OVPN_ACCESS_SERVER_USERNAME=fixture"
        #expect(try prepare(direct).firstRemoteHost == "192.0.2.2")
    }

    @Test func forbiddenOptions() {
        let forbidden = [
            "up script", "down script", "script-security 2", "plugin p", "log p", "log-append p", "status p",
            "tls-export-cert p", "tls-verify p", "writepid p", "ca p", "cert p", "key p", "auth-user-pass p",
            "http-proxy host 80", "http-proxy-option CUSTOM-HEADER X v", "http-proxy-user-pass p", "dev-node p",
            "management 127.0.0.1 1", "route 10.0.0.0", "route-ipv6 ::/0", "redirect-gateway", "redirect-private",
            "block-ipv4", "block-ipv6", "replay-persist p", "pull-filter ignore dns", "ignore-unknown-option up",
            "connection", "Remote host", "--remote host", "\"up\" p", "setenv", "setenv opt", "setenv opt up p",
            "setenv opt plugin p", "setenv opt script-security 2", "--setenv opt --down p", "setenv opt setenv opt client",
            "setenv DYLD_INSERT_LIBRARIES p", "dev tap", "dev-type tap", "allow-compression yes", "allow-compression no extra",
            "<connection>\nup script\n</connection>", "<connection>\nsetenv opt route 10.0.0.0\n</connection>",
            "<connection>\n<up>\np\n</up>\n</connection>", "<up>\np\n</up>", "<CA>\np\n</CA>", "# OVPN_ACCESS_SERVER_bad=v",
            "# OVPN_ACCESS_SERVER_route_START\n# p\n# OVPN_ACCESS_SERVER_route_STOP", "<ca>\n# OVPN_ACCESS_SERVER_route=v\n</ca>",
            "<connection>remote host</connection>", "< ca >\nroute 0.0.0.0\n</ca>", "<ca >\nroute 0.0.0.0\n</ca>",
            "<ca>x\nscript-security 2\n</ca>", "\u{a0}# comment", "\u{feff}client", "\u{feff}up p", "UP p", "\tup p",
            "--down p", "setenv opt http-proxy host 80", "unknown-fixture-marker v"
        ]
        for option in forbidden {
            let error = failure(Data((Fixtures.profile + "\r\n" + option).utf8))
            #expect(error != nil, "\(option)")
            #expect(error?.text.contains("fixture-marker") == false)
        }
    }

    @Test func inputBytes() {
        let valid = Data(Fixtures.profile.utf8)
        #expect(failure(valid + [0]) != nil)
        #expect(failure(valid + [0xff]) != nil)
        let padding = String(repeating: "\n# padded", count: 34_000)
        let oversized = Data((Fixtures.profile + padding).utf8.prefix(263 * 1024))
        #expect(oversized.count == 263 * 1024)
        #expect(failure(oversized) == "The profile could not be parsed.")
    }

    @Test func eligibility() {
        let cases: [(String, Message)] = [
            (Fixtures.profile + "\nauth-user-pass", "Only autologin certificate profiles are supported."),
            (replacingBlock("key", with: nil), "Profiles that use an external certificate key are not supported."),
            (replacingBlock("key", with: Self.encryptedKey), "Profiles with a password-protected private key are not supported."),
            (replacingBlock("ca", with: "invalid-test-ca"), "The certificate, key or CA of the profile is not valid."),
            (replacingBlock("key", with: Self.unrelatedKey), "The certificate, key or CA of the profile is not valid.")
        ]
        for (profile, expected) in cases { #expect(failure(Data(profile.utf8)) == expected) }
    }

    @Test func opensslConfiguration() async throws {
        await #expect(processExitsWith: .success) {
            try Fixtures.withRoot { root, _ in
                let file = root.stateDirectory.deletingLastPathComponent().appending(path: "invalid.cnf")
                try Data("invalid configuration without an equals sign\n".utf8).write(to: file)
                guard setenv("OPENSSL_CONF", file.path, 1) == 0 else { exit(1) }
                _ = try OpenVPNProfile.prepare(Data(Fixtures.profile.utf8))
            }
        }
    }

    private static let encryptedKey = """
    -----BEGIN ENCRYPTED PRIVATE KEY-----
    MIH0MF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBA/8rtHFnieNaINqvFY
    PXjZAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQHpQYXJROKbM00Y6D
    Vr3uJgSBkPUP7UzLbuXrA04OLiP+b2RpDshFY7SCreuy2+6uTlMnb4vn40KcBVM4
    BU9uK1wZ/XjsrJ1dhrxG850EChok6PPpdE2hsq8X6D2YDIXk2yCNb1Nk5ITN4XJI
    lTNXMxdjYBaeCEmKIL4PCmZptR7/+XTjNuoU/vPQ+v6t1jg62V/oIvBuyqDs3bxi
    UG8pUb2z7A==
    -----END ENCRYPTED PRIVATE KEY-----
    """

    private static let unrelatedKey = """
    -----BEGIN EC PRIVATE KEY-----
    MHcCAQEEII3aMQiGroxk1vZ2r1zy2rtObk9MQwN67CVij54nlr3loAoGCCqGSM49
    AwEHoUQDQgAE0qmWt113p/ts5X5KCO+Mtt/kJSs9CfuJGly/M4ncangQHmxw8uSK
    kbsrR28nLXHQZcC7/fKSupBR6fd3ij5tWg==
    -----END EC PRIVATE KEY-----
    """
}
