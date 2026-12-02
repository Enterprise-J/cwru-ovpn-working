import COpenVPNBridge
import Darwin
import MachO
import Foundation
import Model
import Testing
import TestSupport
import Tunnel

struct CoreTest: TestTrait, TestScoping {
    func provideScope(for test: Test, testCase: Test.Case?, performing function: @Sendable () async throws -> Void) async throws {
        try await CoreScope.shared.run(function)
    }
}

enum ChildCheck {
    private static func arguments(test: String, bundle: String) -> [String] {
        ["--test-bundle-path", bundle, "--filter", test, bundle, "--testing-library", "swift-testing"]
    }

    static func selected(test: String, modes: [String]) -> (mode: String, bundle: String)? {
        let args = ProcessInfo.processInfo.arguments
        guard args.count > 2, args[0].hasSuffix("/swiftpm-testing-helper"),
              args.dropFirst().elementsEqual(arguments(test: test, bundle: args[2])),
              let mode = ProcessInfo.processInfo.environment["CWRU_S5_CHILD"], modes.contains(mode) else { return nil }
        return (mode, args[2])
    }

    static func completed(_ name: String) throws {
        try FileHandle.standardOutput.write(contentsOf: Data(("completed " + name + "\n").utf8))
    }

    static func run(_ name: String, test: String, configuration: Data? = nil) throws {
        let args = ProcessInfo.processInfo.arguments
        let bundleFlag = try #require(args.firstIndex(of: "--test-bundle-path"))
        let bundle = args[bundleFlag + 1]
        let child = Process()
        child.executableURL = URL(filePath: args[0], directoryHint: .notDirectory)
        child.arguments = arguments(test: test, bundle: bundle)
        var environment = ProcessInfo.processInfo.environment
        environment["CWRU_S5_CHILD"] = name
        let runtimes = (0..<_dyld_image_count()).compactMap { _dyld_get_image_name($0).map(String.init(cString:)) }.filter { image in
            ["asan", "tsan", "ubsan"].contains { sanitizer in image.hasSuffix("/libclang_rt." + sanitizer + "_osx_dynamic.dylib") }
        }
        if !runtimes.isEmpty {
            let inherited = (environment["DYLD_INSERT_LIBRARIES"] ?? "").split(separator: ":").map(String.init)
            environment["DYLD_INSERT_LIBRARIES"] = (runtimes + inherited.filter { !runtimes.contains($0) }).joined(separator: ":")
        }
        if let configuration {
            environment["OPENSSL_CONF"] = "/dev/fd/0"
            let input = Pipe()
            try input.fileHandleForWriting.write(contentsOf: configuration)
            try input.fileHandleForWriting.close()
            child.standardInput = input.fileHandleForReading
        }
        child.environment = environment
        let output = Pipe()
        child.standardOutput = output
        try child.run()
        let bytes = try output.fileHandleForReading.readToEnd() ?? Data()
        child.waitUntilExit()
        #expect(child.terminationReason == .exit && child.terminationStatus == 0)
        let proof = "completed " + name
        try #require(String(decoding: bytes, as: UTF8.self).split(separator: "\n").contains(Substring(proof)))
        print(proof)
    }
}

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

    @Test(CoreTest()) func prepareOnce() throws {
        let remote = "remote 192.0.2.1 1194 udp"
        let nested = Fixtures.profile.replacingOccurrences(of: remote, with: "<connection>\n\(remote)\n</connection>")
        let folded = Fixtures.profile.replacingOccurrences(of: "192.0.2.1", with: "VPN.CASE.EDU.")
        let named = try prepare(folded)
        #expect(named.firstRemoteHost == "vpn.case.edu" && named.connectContent.utf8.suffix(folded.utf8.count).elementsEqual(folded.utf8))
        for host in ["vpn..example", "-vpn.example", "vpn-.example", ":::"] {
            let invalid = remote.replacingOccurrences(of: "192.0.2.1", with: host)
            for text in [Fixtures.profile.replacingOccurrences(of: remote, with: invalid), Fixtures.profile + "\n" + invalid,
                         Fixtures.profile + "\n<connection>\n" + invalid + "\n</connection>"] {
                #expect(failure(Data(text.utf8)) == "OpenVPN profile directive 'remote' is not supported by cwru-ovpn.")
            }
        }
        let result = try prepare(nested)
        #expect(result.firstRemoteHost == "192.0.2.1")
        let expected = ["pull-filter ignore \"route ''\"", "pull-filter ignore \"route-ipv6 ''\"",
                        "pull-filter ignore redirect-gateway", "pull-filter ignore redirect-private",
                        "pull-filter ignore block-ipv4", "pull-filter ignore block-ipv6", nested].joined(separator: "\n")
        #expect(result.connectContent == expected)
        let direct = nested + "\nremote 192.0.2.2 443 tcp\nsetenv USERNAME fixture\nsetenv opt tls-version-min 1.2\n# OVPN_ACCESS_SERVER_USERNAME=fixture"
        #expect(try prepare(direct).firstRemoteHost == "192.0.2.2")
    }

    @Test(CoreTest()) func forbiddenOptions() {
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
        let malformed = "<connection>\n<connection>\nremote host\n</connection>\n</connection>"
        for option in forbidden + [malformed] {
            let error = failure(Data((Fixtures.profile + "\r\n" + option).utf8))
            let expected: Message
            switch option {
            case "setenv", "setenv opt", "setenv opt setenv opt client", "setenv DYLD_INSERT_LIBRARIES p",
                 "<connection>\nsetenv opt route 10.0.0.0\n</connection>":
                expected = "OpenVPN profile directive 'setenv' is not supported by cwru-ovpn."
            case "dev tap": expected = "OpenVPN profile directive 'dev' is not supported by cwru-ovpn."
            case "dev-type tap": expected = "OpenVPN profile directive 'dev-type' is not supported by cwru-ovpn."
            case "allow-compression yes", "allow-compression no extra":
                expected = "OpenVPN profile directive 'allow-compression' is not supported by cwru-ovpn."
            case "auth-user-pass p": expected = "OpenVPN profile directive 'auth-user-pass' is not supported by cwru-ovpn."
            default:
                expected = option == malformed ? "The profile could not be parsed." : "OpenVPN profile directive is not supported by cwru-ovpn."
            }
            #expect(error == expected, "\(option)")
            #expect(error?.text.contains("fixture-marker") == false)
        }
    }

    @Test(CoreTest()) func inputBytes() {
        let valid = Data(Fixtures.profile.utf8)
        let nul: Message = "OpenVPN 3 could not parse the profile: the profile contains a NUL byte."
        #expect(failure(valid + [0]) == nul)
        #expect(failure(valid + [0xff]) == "OpenVPN 3 could not parse the profile: the profile is not UTF-8 text.")
        func padded(_ length: Int) -> Data {
            let comment = "\n#" + String(repeating: "p", count: 126)
            return valid + String(repeating: comment, count: length / 128 + 1).utf8.prefix(length - valid.count)
        }
        #expect(failure(padded(262_144)) == "The profile could not be parsed.")
        #expect(failure(padded(262_145)) == "The profile could not be parsed.")
        let exact = padded(262_143) + [0]
        #expect(failure(exact) == nul)
        #expect(failure(exact + [10]) == "The profile could not be parsed.")
        for length in [260_730, 260_731] {
            let bytes = padded(length)
            #expect(cwru_profile_eligible(String(decoding: bytes, as: UTF8.self)) == CWRU_PROFILE_ELIGIBLE)
            #expect(failure(bytes) == (length == 260_730 ? nil : "The profile could not be parsed."))
        }
        let padding = String(repeating: "\n# padded", count: 34_000)
        let oversized = Data((Fixtures.profile + padding).utf8.prefix(263 * 1024))
        #expect(oversized.count == 263 * 1024)
        #expect(failure(oversized) == "The profile could not be parsed.")
    }

    @Test(CoreTest()) func enumerationPrecedesDecision() {
        let remote = "remote vpn..example 1194 udp", unknown = "unknown-fixture-marker v"
        func block(_ text: String) -> String { "<connection>\n" + text + "\n</connection>" }
        let bad = block("remote 192.0.2.9 1194 udp\n<ca>")
        let inner = "<connection>\nremote 192.0.2.9 1194 udp"
        let nested = [block(inner + "\n</connection>"), block(inner), block(block("")), "<connection>\n<connection>"]
        let cases = [[bad], [remote, bad], [bad, remote], [unknown, bad], [bad, unknown],
                     [block(remote), bad], [bad, block(remote)], [remote, "<connection>"]]
        for lines in cases + nested.flatMap({ [[$0], [remote, $0], [$0, remote]] }) {
            let text = ([Fixtures.profile] + lines).joined(separator: "\n")
            #expect(failure(Data(text.utf8)) == "The profile could not be parsed.", "\(lines)")
        }
        #expect(failure(Data((Fixtures.profile + "\nauth-user-pass\n" + remote).utf8)) ==
                "OpenVPN profile directive 'remote' is not supported by cwru-ovpn.")
    }

    @Test(CoreTest()) func eligibility() {
        let cases: [(String, Message)] = [
            (Fixtures.profile + "\nauth-user-pass", "OpenVPN 3 could not parse the profile: Only autologin certificate profiles are supported."),
            (replacingBlock("key", with: nil), "OpenVPN 3 could not parse the profile: Profiles that use an external certificate key are not supported."),
            (replacingBlock("key", with: Self.encryptedKey), "OpenVPN 3 could not parse the profile: Profiles with a password-protected private key are not supported."),
            (replacingBlock("ca", with: "invalid-test-ca"), "The certificate, key or CA of the profile is not valid."),
            (replacingBlock("key", with: Self.unrelatedKey), "The certificate, key or CA of the profile is not valid.")
        ]
        for (profile, expected) in cases { #expect(failure(Data(profile.utf8)) == expected) }
    }

    @Test(CoreTest()) func opensslConfiguration() throws {
        let configuration = Data("invalid configuration without an equals sign\n".utf8)
        let test = "ProfileTests/opensslConfiguration", modes = ["explicit", "eligibility", "create"]
        guard let (mode, path) = ChildCheck.selected(test: test, modes: modes) else {
            for name in modes {
                try ChildCheck.run(name, test: test, configuration: configuration)
            }
            return
        }
        let bundle = try #require(dlopen(path, RTLD_NOLOAD | RTLD_LAZY))
        defer { dlclose(bundle) }
        let symbol = try #require(dlsym(bundle, "OPENSSL_init_ssl"))
        let initialize = unsafeBitCast(symbol, to: (@convention(c) (UInt64, OpaquePointer?) -> Int32).self)
        if mode == "explicit" { try #require(initialize(0x40, nil) == 1) }
        if mode == "create" {
            let created = cwru_tunnel_create({ _, _ in }, nil)
            let handle = try #require(created)
            cwru_tunnel_destroy(handle)
        } else {
            _ = try prepare(Fixtures.profile)
        }
        try #require(initialize(0x40, nil) == 1)
        let remaining = try FileHandle.standardInput.readToEnd() ?? Data()
        #expect(configuration.count - remaining.count == (mode == "explicit" ? 45 : 0))
        try ChildCheck.completed(mode)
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
