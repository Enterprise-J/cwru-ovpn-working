import Foundation
import Model
import Testing

struct ConfigAndMessagesTests {
    @Test func configuration() throws {
        let nulls = #"{"tunnelMode":null,"preventSleep":null,"webAuthSession":null,"dnsBootstrapServers":null}"#
        for json in ["{}", nulls] {
            let config = try AppConfig(data: Data(json.utf8))
            #expect(config.tunnelMode == .split && config.preventSleep)
            #expect(config.webAuthSessionMode == .shared && config.dnsBootstrapServers.isEmpty)
        }
        let fifthKey = #"{"tunnelMode":"full","preventSleep":false,"webAuthSession":"system","dnsBootstrapServers":[],"unexpected":true}"#
        reject(AppConfig.self, fifthKey)
        expectConfigurationFault(Data(fifthKey.utf8), "The JSON text has a key or a case that is not supported.")
        #expect(AppIdentity.reportedClientVersion == "cwru-ovpn 2.0.0")
        let json = #"{"tunnelMode":"full","preventSleep":false,"webAuthSession":"system","dnsBootstrapServers":[" ::1 ","1.2.3.4","::1"]}"#
        let config = try AppConfig(data: Data(json.utf8))
        #expect(config.tunnelMode == .full && !config.preventSleep)
        #expect(config.webAuthSessionMode == .ephemeral)
        #expect(config.dnsBootstrapServers == ["::1", "1.2.3.4"])
        let root = URL(filePath: #filePath, directoryHint: .notDirectory).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        #expect(try Data(contentsOf: root.appending(path: "examples/cwru-ovpn.config.example.json", directoryHint: .notDirectory)) == AppConfig.initialFileContents)
        #expect(try AppConfig(data: AppConfig.initialFileContents).dnsBootstrapServers == ["1.1.1.1", "8.8.8.8"])
        #expect(try AppConfig(data: Data(("{}" + String(repeating: " ", count: 65_534)).utf8)) == .defaults)
        expectConfigurationFault(Data(repeating: 32, count: 65_535) + Data("{}".utf8), "Configuration exceeds 64 KiB.")
    }

    private func expectConfigurationFault(_ input: Data, _ text: String) {
        if let error = #expect(throws: (any Error).self, performing: { try AppConfig(data: input) }) {
            #expect(Message(error).text == "Invalid configuration: " + text)
        }
    }

    @Test func malformedJSON() throws {
        reject(AppConfig.self, "{ \0}", .encoding)
        for text in ["}", "\"unterminated", "\"trailing\\", "\"orphan\":1"] {
            reject(AppConfig.self, text, .invalid)
        }
        let comma = #"{"preventSleep":false,}"#
        reject(AppConfig.self, comma, .invalid)
        expectConfigurationFault(Data(comma.utf8), "The JSON text is malformed, or a value in it is missing or not valid.")
        reject(ControlRequest.self, "{\"stop\":{}, \t\r\n}", .invalid)
        reject(AppConfig.self, #"{"dnsBootstrapServers":["::1",]}"#, .invalid)
        reject([[Int]].self, "[[1, \n]]", .invalid)
        #expect(try StrictJSON.decode([String].self, from: Data(#"[",]",",}"]"#.utf8)) == [",]", ",}"])
    }

    @Test func refusedConfiguration() throws {
        let text = #"{"preventSleep":false}"#
        #expect(try AppConfig(data: Data(text.utf8)).preventSleep == false)
        let encodings: [(String.Encoding, [UInt8])] = [
            (.utf16BigEndian, [0xfe, 0xff]), (.utf16LittleEndian, [0xff, 0xfe]),
            (.utf32BigEndian, [0, 0, 0xfe, 0xff]), (.utf32LittleEndian, [0xff, 0xfe, 0, 0])
        ]
        for (encoding, mark) in encodings {
            let bytes = try #require(text.data(using: encoding))
            for input in [bytes, Data(mark) + bytes] {
                #expect(throws: JSONFault.encoding) { try StrictJSON.decode(AppConfig.self, from: input) }
                expectConfigurationFault(input, "The text is not UTF-8 JSON.")
            }
        }
        let duplicate = #"{"preventSleep":true,"preventSleep":false}"#
        for text in [duplicate, #"{"preventSleep":true,"prevent\u0053leep":false}"#] {
            reject(AppConfig.self, text, .duplicateKey)
        }
        expectConfigurationFault(Data(duplicate.utf8), "A key appears twice in one JSON object.")
        reject(AppConfig.self, #"{"preventSleep":0}"#, .invalid)
        reject(AppConfig.self, #"{"tunnelMode":"other"}"#, .invalid)
        let scoped = try StrictJSON.encode(["dnsBootstrapServers": ["fe80::1%en0"]])
        #expect(try AppConfig(data: scoped).dnsBootstrapServers == ["fe80::1%en0"])
        for malformed in ["::1%en0\ntext", "::1%", "::1%\u{301}bad"] {
            let input = try StrictJSON.encode(["dnsBootstrapServers": [malformed]])
            expectConfigurationFault(input, "dnsBootstrapServers entry 1 is not an IP address.")
        }
        let distinct = (1...16).map { "192.0.2.\($0)" }
        for addresses in [distinct, distinct + [" 192.0.2.1 "]] {
            let bytes = try StrictJSON.encode(["dnsBootstrapServers": addresses])
            #expect(try AppConfig(data: bytes).dnsBootstrapServers == distinct)
        }
        let overflow = try StrictJSON.encode(["dnsBootstrapServers": distinct + ["192.0.2.17"]])
        let countFault = "dnsBootstrapServers contains 17 entries. The maximum is 16."
        expectConfigurationFault(overflow, countFault)
        if let error = #expect(throws: (any Error).self, performing: { try StrictJSON.decode(AppConfig.self, from: overflow) }) {
            #expect(Message(error).text == countFault)
        }
        let invalid = try StrictJSON.encode(["dnsBootstrapServers": ["::1", " ::1 ", "example.edu"]])
        let entryFault = "dnsBootstrapServers entry 3 is not an IP address."
        expectConfigurationFault(invalid, entryFault)
        if let error = #expect(throws: (any Error).self, performing: { try StrictJSON.decode(AppConfig.self, from: invalid) }) {
            #expect(Message(error).text == entryFault)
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
        let token = UUID()
        for request in [LaunchRequest.handoff(intent, token: token), .cancel] {
            switch (request, try decodedFrame(request)) {
            case let (.handoff(expected, issued), .handoff(actual, received)): #expect(actual == expected && received == issued)
            case (.cancel, .cancel): break
            default: Issue.record("Launch request changed case")
            }
        }
        try roundTrip([LaunchReply.adopted(token: token), .authenticationPending, .outcome(.connected), .outcome(.failed("detail")),
                       .outcome(.stopped), .outcome(.cancelled)])
        let body = try StrictJSON.encode(intent)
        let missing = Data(#"{"handoff":{"_0":"#.utf8) + body + Data("}}".utf8)
        #expect(throws: JSONFault.self) { try StrictJSON.decode(LaunchRequest.self, from: missing) }
        #expect(throws: JSONFault.self) { try StrictJSON.decode(LaunchReply.self, from: Data(#"{"adopted":{}}"#.utf8)) }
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
        let view = StatusView(phase: .connected, mode: .split, pendingMode: .full, transportHealth: .networkSettling,
                              connectedAt: Date(timeIntervalSince1970: 300), gatewayHost: "gateway", canRetrySignIn: false)
        let alert = Alert(style: .critical, message: "detail")
        let url = try #require(URL(string: "https://cwru.openvpn.com/"))
        try roundTrip([UIUpdate.status(view), .authenticate(url: url, ephemeral: false, generation: 1), .closeAuthentication,
                       .alert(alert), .terminal(nil), .terminal(alert)])
        try roundTrip([UIRequest.hello(session: UUID()), .action(.disconnect)])
        try roundTrip([UIAction.disconnect, .selectMode(.split), .retrySignIn, .signInCancelled(generation: 2), .signInFailed(generation: 3)])
        #expect(try StrictJSON.decode(ControlReply.self, from: Data(#"{"stopped":{"recovery":null}}"#.utf8)) == .stopped(recovery: nil))
    }

    private func reject<T: Decodable>(_ type: T.Type, _ json: String, _ fault: JSONFault = .unsupportedKey) {
        #expect(throws: fault) { try StrictJSON.decode(type, from: Data(json.utf8)) }
    }

    @Test func unknownFrameMembers() throws {
        reject(ControlRequest.self, #"{"unknown":{}}"#)
        reject(ControlRequest.self, #"{"stop":{},"other":{}}"#)
        reject(ControlRequest.self, #"{"stop":{"extra":true}}"#)
        let token = UUID()
        let handoff = #""handoff":{"_0":{"owner":1,"profilePath":"p","configuration":{},"verbosity":"daily","tunnelMode":"full"},"token":"\#(token.uuidString)"}"#
        guard case .cancel = try StrictJSON.decode(LaunchRequest.self, from: Data(#"{"cancel":{}}"#.utf8)),
              case .handoff(_, token) = try StrictJSON.decode(LaunchRequest.self, from: Data(("{"+handoff+"}").utf8)) else {
            Issue.record("Invalid single-case handoff fixture"); return
        }
        reject(LaunchRequest.self, #"{"cancel":{},\#(handoff)}"#, .invalid)
        reject(LaunchReply.self, #"{"outcome":{"_0":{"connected":{"extra":1}}}}"#)
        reject(ControlReply.self, #"{"applied":{"_0":"full","extra":null}}"#)
        reject(UIRequest.self, #"{"unknown":{}}"#)
        reject(UIAction.self, #"{"signInFailed":{"generation":1,"reason":"r"}}"#)
        reject(UIUpdate.self, #"{"terminal":{"_0":{"style":"warning","message":"text","extra":false}}}"#)
        reject(LaunchRequest.self, #"{"handoff":{"_0":{"owner":1,"profilePath":"p","configuration":{"x":1},"verbosity":"daily","tunnelMode":"full"}}}"#)
    }

    @Test func nestedStrictDecoding() throws {
        struct Envelope: Decodable {
            enum CodingKeys: String, CodingKey, CaseIterable { case alert }
            let alert: Alert
            init(from decoder: any Decoder) throws {
                let keys = try strictContainer(decoder, keyedBy: CodingKeys.self)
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
        let markedOptions = "WEB_AUTH:\u{0301}x\u{0D4E}:https://cwru.openvpn.com/login"
        #expect(try SignInURL.parse(info: markedOptions)?.get().absoluteString == "https://cwru.openvpn.com/login")
        let info = "WEB_AUTH::https://cwru.openvpn.com:443/login?x=a%2fb%26c&embedded=false&%65mbedded=x#fragment"
        let request = try #require(SignInURL.parse(info: info))
        let valid = try request.get()
        #expect(SignInURL.presentation(valid).absoluteString == "https://cwru.openvpn.com:443/login?x=a%2fb%26c&embedded=true#fragment")
    }

    @Test func signInClassification() throws {
        let address = "https://cwru.openvpn.com/login"
        let url = try #require(URL(string: address))
        for text in ["OPEN_URL:" + address, "OPEN_URL:", "OPEN_URL:\u{0301}", "OPEN_URL:WEB_AUTH::" + address] {
            #expect(SignInURL.parse(info: text) == .failure(.unsupportedURLMethod))
        }
        for text in ["CR_TEXT:R,E:Enter the code", "CR_TEXT:", "CR_TEXT:\u{0301}", "CR_TEXT:WEB_AUTH::" + address] {
            #expect(SignInURL.parse(info: text) == .failure(.unsupportedPrompt))
        }
        for text in ["", "OPEN_URL", "CR_TEXT", " OPEN_URL:x", "open_url:x", "xCR_TEXT:y", "\u{0D4E}OPEN_URL:x"] {
            #expect(SignInURL.parse(info: text) == nil)
        }
        for text in ["WEB_AUTH:OPEN_URL:" + address, "WEB_AUTH:CR_TEXT:" + address] {
            #expect(SignInURL.parse(info: text) == .success(url))
        }
        #expect(SignInURLError.invalidRequest.message == "The VPN server sent an invalid WebAuth request.")
        #expect(SignInURLError.unsupportedURLMethod.message == "The VPN server requested an unsupported URL authentication method.")
        #expect(SignInURLError.unsupportedPrompt.message == "The VPN server requested an unsupported interactive prompt.")
    }

    @Test func appControlSignInClassification() throws {
        let address = "https://cwru.openvpn.com/login"
        let url = try #require(URL(string: address))
        #expect(SignInURL.parse(appControl: "p:WEB_AUTH::" + address) == .success(url))
        for text in ["p:OPEN_URL:x", "p\u{0D4E}:OPEN_URL:x"] {
            #expect(SignInURL.parse(appControl: text) == .failure(.unsupportedURLMethod))
        }
        for text in ["p:CR_TEXT:x", ":CR_TEXT:"] {
            #expect(SignInURL.parse(appControl: text) == .failure(.unsupportedPrompt))
        }
        for text in ["p:WEB_AUTH:broken", "p:WEB_AUTH::https://evil.example/"] {
            #expect(SignInURL.parse(appControl: text) == .failure(.invalidRequest))
        }
        for text in ["", "OPEN_URL", "p:", "OPEN_URL:x", "WEB_AUTH::" + address, "p: OPEN_URL:x", "internal:supported_protocols:OPEN_URL:x"] {
            #expect(SignInURL.parse(appControl: text) == nil)
        }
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
                                          phase: .connected, mode: .full, detail: "Network ready.", health: inputs)
        #expect(try StrictJSON.decode(StatusProjection.self, from: StrictJSON.encode(projection)) == projection)
    }

    @Test func decodedProjectionBoundaries() throws {
        let full = String(repeating: "é", count: 512)
        let session = "00000000-0000-0000-0000-000000000000"
        let json = #"{"session":"\#(session)","phase":"connected","connectedAt":1e30,"detail":"\#(full)","pendingDetail":"Switch pending.","recoveryMessage":"Restore DNS."}"#
        let projection = try StrictJSON.decode(StatusProjection.self, from: Data(json.utf8))
        #expect(projection.detail?.text == full && projection.pendingDetail == "Switch pending." && projection.recoveryMessage == "Restore DNS.")
        let date = try #require(projection.connectedAt)
        #expect(SessionPresentation.countdown(phase: .connected, connectedAt: date, now: Date(timeIntervalSince1970: 0)) == nil)
        reject(StatusProjection.self, #"{"session":"\#(session)","phase":"connected","extra":0}"#)
        for (field, value) in [("detail", full + "a"), ("recoveryMessage", "one\ntwo"), ("pendingDetail", "\u{1b}[0m")] {
            let data = try StrictJSON.encode(["session": session, "phase": "connected", field: value])
            #expect(throws: JSONFault.invalid) { try StrictJSON.decode(StatusProjection.self, from: data) }
        }
    }
}
