import Foundation
import Model
import Testing

struct ConfigAndMessagesTests {
    @Test func configuration() throws {
        let nulls = #"{"tunnelMode":null,"privacyMode":null,"preventSleep":null,"webAuthSession":null,"dnsBootstrapServers":null}"#
        for json in ["{}", nulls] {
            let config = try AppConfig(data: Data(json.utf8))
            #expect(config.tunnelMode == .split && config.preventSleep && config.privacyMode)
            #expect(config.webAuthSessionMode == .shared && config.dnsBootstrapServers.isEmpty)
        }
        #expect(AppIdentity.reportedClientVersion == "cwru-ovpn 2.0.0")
        let json = #"{"tunnelMode":"full","privacyMode":false,"preventSleep":false,"webAuthSession":"system","dnsBootstrapServers":[" ::1 ","1.2.3.4","::1"]}"#
        let config = try AppConfig(data: Data(json.utf8))
        #expect(config.tunnelMode == .full && !config.privacyMode && !config.preventSleep)
        #expect(config.webAuthSessionMode == .ephemeral)
        #expect(config.dnsBootstrapServers == ["::1", "1.2.3.4"])
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        #expect(try Data(contentsOf: root.appendingPathComponent("examples/cwru-ovpn.config.example.json")) == AppConfig.initialFileContents)
        #expect(try AppConfig(data: AppConfig.initialFileContents).dnsBootstrapServers == ["1.1.1.1", "8.8.8.8"])
        #expect(try AppConfig(data: Data(("{}" + String(repeating: " ", count: 65_534)).utf8)) == .defaults)
        #expect(throws: (any Error).self) { try AppConfig(data: Data(repeating: 32, count: 65_535) + Data("{}".utf8)) }
    }

    @Test func jsonTextEncodings() throws {
        let text = #"{"preventSleep":false} "#
        for encoding in [String.Encoding.utf8, .utf16, .utf32, .utf16BigEndian, .utf16LittleEndian, .utf32BigEndian, .utf32LittleEndian] {
            let bytes = try #require(text.data(using: encoding))
            #expect(try !AppConfig(data: bytes).preventSleep)
            if encoding != .utf8 {
                #expect(throws: (any Error).self) { try AppConfig(data: bytes.dropLast()) }
            }
        }
    }

    @Test func malformedJSON() {
        for text in ["{ \0}", "}", "\"unterminated", "\"trailing\\", "\"orphan\":1"] {
            reject(AppConfig.self, text)
        }
    }

    @Test func refusedConfiguration() throws {
        let duplicate = #"{"preventSleep":false,"preventSleep":true}"#
        for encoding in [String.Encoding.utf16, .utf16LittleEndian, .utf32BigEndian] {
            let bytes = try #require(duplicate.data(using: encoding))
            #expect(throws: (any Error).self) { try AppConfig(data: bytes) }
        }
        let scoped = try StrictJSON.encode(["dnsBootstrapServers": ["fe80::1%en0"]])
        #expect(try AppConfig(data: scoped).dnsBootstrapServers == ["fe80::1%en0"])
        for malformed in ["::1%en0\ntext", "::1%", "::1%\u{301}bad"] {
            let input = try StrictJSON.encode(["dnsBootstrapServers": [malformed]])
            #expect(throws: (any Error).self) { try AppConfig(data: input) }
        }
        let distinct = (1...16).map { "192.0.2.\($0)" }
        for addresses in [distinct, distinct + [" 192.0.2.1 "]] {
            let bytes = try StrictJSON.encode(["dnsBootstrapServers": addresses])
            #expect(try AppConfig(data: bytes).dnsBootstrapServers == distinct)
        }
        let overflow = try StrictJSON.encode(["dnsBootstrapServers": distinct + ["192.0.2.17"]])
        #expect(throws: (any Error).self) { try AppConfig(data: overflow) }
        let inner = try #require(duplicate.data(using: .utf16LittleEndian))
        let outer = try #require(String(decoding: inner, as: UTF8.self).data(using: .utf16))
        #expect(throws: (any Error).self) { try AppConfig(data: outer) }
        for json in [#"{"dnsBootstrapServers":["example.edu"]}"#, #"{"extra":null}"#, #"{"privacyMode":0}"#,
                     #"{"tunnelMode":"other"}"#, #"{"privacyMode":true,"priv\u0061cyMode":false}"#] {
            #expect(throws: (any Error).self) { try AppConfig(data: Data(json.utf8)) }
        }
    }

    private func decodedFrame<T: Codable>(_ value: T) throws -> T {
        let bytes = try StrictJSON.encode(value)
        let decoded = try StrictJSON.decode(T.self, from: bytes)
        #expect(try StrictJSON.encode(decoded) == bytes)
        return decoded
    }

    private func roundTrip<T: Codable & Equatable>(_ cases: [T]) throws {
        for value in cases { #expect(try decodedFrame(value) == value) }
    }

    @Test func frames() throws {
        let intent = ConnectIntent(owner: 501, profilePath: "/profile", configFilePath: nil, configuration: .defaults, verbosity: .daily, tunnelMode: .split)
        for request in [LaunchRequest.handoff(intent), .cancel] {
            switch (request, try decodedFrame(request)) {
            case let (.handoff(expected), .handoff(actual)): #expect(actual == expected)
            case (.cancel, .cancel): break
            default: Issue.record("Launch request changed case")
            }
        }
        try roundTrip([LaunchReply.adopted, .authenticationPending, .outcome(.connected), .outcome(.failed("detail")),
                       .outcome(.stopped), .outcome(.cancelled)])
        for request in [ControlRequest.watchdogHello(session: UUID()), .connect(mode: .split, configPath: nil),
                        .connect(mode: .full, configPath: "/config"), .stop] {
            switch (request, try decodedFrame(request)) {
            case let (.watchdogHello(expected), .watchdogHello(actual)): #expect(actual == expected)
            case let (.connect(mode, path), .connect(decodedMode, decodedPath)): #expect(mode == decodedMode && path == decodedPath)
            case (.stop, .stop): break
            default: Issue.record("Control request changed case")
            }
        }
        try roundTrip([ControlReply.stopping, .stopped(recovery: nil), .stopped(recovery: "reason"), .alreadyConnected(.full),
                       .alreadyConnecting(.split), .queuedUntilConnected(.full), .pendingCancelled(current: .split, connected: false),
                       .configMismatch, .applied(.full), .deferred("wait"), .rolledBack("detail"), .superseded, .failed("detail"), .armed, .retired])
        let view = StatusView(phase: .connected, mode: .split, pendingMode: .full, detail: nil, transportHealth: .networkSettling,
                              connectedAt: Date(timeIntervalSince1970: 300), gatewayHost: "gateway", canRetrySignIn: false)
        let alert = Alert(style: .critical, message: "detail")
        let url = try #require(URL(string: "https://cwru.openvpn.com/"))
        try roundTrip([UIUpdate.status(view), .authenticate(url: url, ephemeral: false, generation: 1), .closeAuthentication,
                       .alert(alert), .terminal(nil), .terminal(alert)])
        try roundTrip([UIAction.disconnect, .selectMode(.split), .retrySignIn, .signInCancelled(generation: 2), .signInFailed(generation: 3, reason: "reason")])
        #expect(try StrictJSON.decode(ControlReply.self, from: Data(#"{"stopped":{"recovery":null}}"#.utf8)) == .stopped(recovery: nil))
    }

    private func reject<T: Decodable>(_ type: T.Type, _ json: String) {
        #expect(throws: (any Error).self) { try StrictJSON.decode(type, from: Data(json.utf8)) }
    }

    @Test func unknownFrameMembers() {
        reject(ControlRequest.self, #"{"unknown":{}}"#)
        reject(ControlRequest.self, #"{"stop":{},"other":{}}"#)
        reject(ControlRequest.self, #"{"stop":{"extra":true}}"#)
        reject(LaunchRequest.self, #"{"cancel":{},"handoff":{"_0":{"owner":1,"profilePath":"p","configuration":{},"verbosity":"daily","tunnelMode":"full"}}}"#)
        reject(LaunchReply.self, #"{"outcome":{"_0":{"connected":{"extra":1}}}}"#)
        reject(ControlReply.self, #"{"applied":{"_0":"full","extra":null}}"#)
        reject(UIAction.self, #"{"signInFailed":{"generation":1,"reason":"r","more":1}}"#)
        reject(UIUpdate.self, #"{"terminal":{"_0":{"style":"warning","message":"text","extra":false}}}"#)
        reject(LaunchRequest.self, #"{"handoff":{"_0":{"owner":1,"profilePath":"p","configuration":{"x":1},"verbosity":"daily","tunnelMode":"full"}}}"#)
    }

    @Test func nestedStrictDecoding() throws {
        struct Envelope: Decodable {
            enum CodingKeys: String, CodingKey, CaseIterable { case alert }
            let alert: Alert
            init(from decoder: any Decoder) throws {
                let keys = try strictContainer(decoder, keyedBy: CodingKeys.self, context: "envelope")
                alert = try keys.decode(Alert.self, forKey: .alert)
            }
        }
        let extra = #"{"style":"warning","message":"m","other":0}"#
        reject(Alert?.self, extra)
        reject([Alert?].self, "[\(extra)]")
        reject(Envelope.self, "{\"alert\":\(extra)}")
        let valid = Data(#"[null,{"style":"warning","message":"m"}]"#.utf8)
        #expect(try StrictJSON.decode([Alert?].self, from: valid) == [nil, Alert(style: .warning, message: "m")])
    }

    @Test func signInAddress() throws {
        for authority in ["someone@cwru.openvpn.com", "cwru.openvpn.com:443@evil.example", "cwru.openvpn.com.evil.test", "%63wru.openvpn.com", "cwru.openvpn.com:8443",
                          "cwru.openvpn.com:0443", "cwru.openvpn.com:", "cwru.openvpn.com."] {
            let url = try #require(URL(string: "https://\(authority)/"))
            #expect(SignInURL.validated(url) == nil)
        }
        #expect(SignInURL.validated(try #require(URL(string: "HTTPS://cwru.openvpn.com/"))) == nil)
        let base = try #require(URL(string: "https://cwru.openvpn.com/"))
        #expect(SignInURL.validated(base) == base)
        let relative = try #require(URL(string: "login", relativeTo: base))
        let resolved = try #require(SignInURL.validated(relative))
        #expect(SignInURL.presentation(resolved).absoluteString == "https://cwru.openvpn.com/login?embedded=true")
        #expect(SignInURL.parse(info: "unrelated") == nil)
        #expect(throws: SignInURLError.self) { try SignInURL.parse(info: "WEB_AUTH:broken")?.get() }
        let info = "WEB_AUTH::https://cwru.openvpn.com:443/login?x=a%2fb%26c&embedded=false&%65mbedded=x#fragment"
        let request = try #require(SignInURL.parse(info: info))
        let valid = try request.get()
        #expect(SignInURL.presentation(valid).absoluteString == "https://cwru.openvpn.com:443/login?x=a%2fb%26c&embedded=true#fragment")
    }
}

extension ConfigAndMessagesTests {
    @Test func pushedDNS() throws {
        func server(_ priority: Int, _ addresses: [String], _ ports: [UInt16], domains: [String] = [],
                    security: String = "No", transport: String = "Plain", sni: String = "") -> TunnelDNS.Server {
            .init(priority: priority, addresses: addresses, ports: ports, domains: domains, security: security, transport: transport, sni: sni)
        }
        let dns = TunnelDNS(servers: [server(5, ["::1", "192.0.2.1"], [0, 53]), server(1, ["192.0.2.1"], [53])], searchDomains: ["example.edu"])
        try dns.validateForSystemDNS()
        try TunnelDNS(servers: [server(1, ["fe80::1%en0", "fe80::1%15"], [53, 0])], searchDomains: []).validateForSystemDNS()
        #expect(dns.addresses == ["192.0.2.1", "::1"])
        let address = ["192.0.2.1"]
        for invalid in [server(1, [], []), server(1, address, []), server(1, address, [853]), server(1, ["invalid"], [0]),
                        server(1, ["::1%\u{301}bad"], [53]), server(1, address, [53], domains: ["example.edu"]), server(1, address, [53], security: "Yes"),
                        server(1, address, [53], transport: "TLS"), server(1, address, [53], sni: "example.edu")] {
            #expect(throws: (any Error).self) { try TunnelDNS(servers: [invalid], searchDomains: []).validateForSystemDNS() }
        }
        #expect(throws: (any Error).self) { try TunnelDNS(servers: [], searchDomains: ["../etc"]).validateForSystemDNS() }
    }

    @Test func healthProjection() throws {
        let inputs = HealthInputs(tunnelName: "utun3", tunnelIndex: 11, vpnIPv4: "198.51.100.2", vpnIPv6: nil,
                                  physicalInterface: "en0", physicalGateway: "192.0.2.1", physicalServiceID: "wifi",
                                  baselineServers: [], baselineSearchDomains: [], baselineDefaultSearchDomains: [],
                                  pushedServers: [], pushedSearchDomains: [], fullServers: [], transportAddresses: ["203.0.113.10"])
        let projection = StatusProjection(session: UUID(), controller: ProcessStamp(pid: 10, startSeconds: 42, startMicroseconds: 200),
                                          phase: .connected, mode: .full, detail: "Authorization: Basic abc\nNetwork ready.", health: inputs)
        #expect(projection.detail == "Authorization: [redacted] Network ready.")
        #expect(try StrictJSON.decode(StatusProjection.self, from: StrictJSON.encode(projection)) == projection)
    }

    @Test func decodedProjectionBoundaries() throws {
        let full = String(repeating: "é", count: 512)
        let session = "00000000-0000-0000-0000-000000000000"
        let json = #"{"session":"\#(session)","phase":"connected","connectedAt":1e30,"detail":"\#(full)","pendingDetail":"password=sample","recoveryMessage":"Bearer sample"}"#
        let projection = try StrictJSON.decode(StatusProjection.self, from: Data(json.utf8))
        #expect(projection.detail == full && projection.pendingDetail == "password=sample" && projection.recoveryMessage == "Bearer sample")
        let date = try #require(projection.connectedAt)
        #expect(SessionPresentation.countdown(phase: .connected, connectedAt: date, now: Date(timeIntervalSince1970: 0)) == nil)
        for (field, value) in [("detail", full + "a"), ("recoveryMessage", "one\ntwo"), ("pendingDetail", "\u{1b}[0m")] {
            let data = try StrictJSON.encode(["session": session, "phase": "connected", field: value])
            #expect(throws: DecodingError.self) { try StrictJSON.decode(StatusProjection.self, from: data) }
        }
    }
}
