import Foundation
import Model
import Testing

struct ConfigAndMessagesTests {
    @Test func configuration() throws {
        #expect(try AppConfig(data: Data("{}".utf8)) == .defaults)
        let nulls = #"{"tunnelMode":null,"privacyMode":null,"preventSleep":null,"webAuthSession":null,"dnsBootstrapServers":null}"#
        #expect(try AppConfig(data: Data(nulls.utf8)) == .defaults)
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

    @Test func refusedConfiguration() throws {
        let duplicate = #"{"preventSleep":false,"preventSleep":true}"#
        for encoding in [String.Encoding.utf16, .utf16LittleEndian, .utf32BigEndian] {
            let bytes = try #require(duplicate.data(using: encoding))
            #expect(throws: (any Error).self) { try AppConfig(data: bytes) }
            let valid = try #require(#"{"preventSleep":false}"#.data(using: encoding))
            #expect(try !AppConfig(data: valid).preventSleep)
        }
        let scoped = try StrictJSON.encode(["dnsBootstrapServers": ["fe80::1%en0"]])
        #expect(try AppConfig(data: scoped).dnsBootstrapServers == ["fe80::1%en0"])
        for malformed in ["::1%en0\ntext", "::1%"] {
            let input = try StrictJSON.encode(["dnsBootstrapServers": [malformed]])
            #expect(throws: (any Error).self) { try AppConfig(data: input) }
        }
        let servers = try StrictJSON.encode(["dnsBootstrapServers": Array(repeating: "1.1.1.1", count: 17)])
        #expect(throws: (any Error).self) { try AppConfig(data: servers) }
        for json in [#"{"dnsBootstrapServers":["example.edu"]}"#, #"{"extra":null}"#, #"{"privacyMode":0}"#,
                     #"{"tunnelMode":"other"}"#, #"{"privacyMode":true,"priv\u0061cyMode":false}"#] {
            #expect(throws: (any Error).self) { try AppConfig(data: Data(json.utf8)) }
        }
    }

    private func roundTrip<T: Codable>(_ cases: [T]) throws {
        for value in cases {
            let bytes = try StrictJSON.encode(value)
            #expect(try StrictJSON.encode(StrictJSON.decode(T.self, from: bytes)) == bytes)
        }
    }

    @Test func frames() throws {
        let intent = ConnectIntent(owner: 501, profilePath: "/profile", configFilePath: nil, configuration: .defaults, verbosity: .daily, tunnelMode: .split)
        try roundTrip([LaunchRequest.handoff(intent), .cancel])
        try roundTrip([LaunchReply.adopted, .authenticationPending, .outcome(.connected), .outcome(.failed("detail")),
                       .outcome(.stopped), .outcome(.cancelled)])
        try roundTrip([ControlRequest.watchdogHello(session: UUID()), .connect(mode: .split, configPath: nil), .stop])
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
        reject(LaunchRequest.self, #"{"cancel":{},"handoff":{}}"#)
        reject(LaunchReply.self, #"{"outcome":{"_0":{"connected":{"extra":1}}}}"#)
        reject(ControlReply.self, #"{"applied":{"_0":"full","extra":null}}"#)
        reject(UIAction.self, #"{"signInFailed":{"generation":1,"reason":"r","more":1}}"#)
        reject(UIUpdate.self, #"{"terminal":{"_0":{"style":"warning","message":"text","extra":false}}}"#)
        reject(LaunchRequest.self, #"{"handoff":{"_0":{"owner":1,"profilePath":"p","configuration":{"x":1},"verbosity":"daily","tunnelMode":"full"}}}"#)
    }

    @Test func signInAddress() throws {
        for authority in ["someone@cwru.openvpn.com", "cwru.openvpn.com.evil.test", "%63wru.openvpn.com", "cwru.openvpn.com:8443",
                          "cwru.openvpn.com:0443", "cwru.openvpn.com:", "cwru.openvpn.com."] {
            let url = try #require(URL(string: "https://\(authority)/"))
            #expect(SignInURL.validated(url) == nil)
        }
        #expect(SignInURL.validated(try #require(URL(string: "HTTPS://cwru.openvpn.com/"))) == nil)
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
        #expect(dns.addresses == ["192.0.2.1", "::1"])
        let address = ["192.0.2.1"]
        for invalid in [server(1, [], []), server(1, address, []), server(1, address, [853]), server(1, ["invalid"], [0]),
                        server(1, address, [53], domains: ["example.edu"]), server(1, address, [53], security: "Yes"),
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
                                          phase: .connected, mode: .full, health: inputs)
        #expect(try StrictJSON.decode(StatusProjection.self, from: StrictJSON.encode(projection)) == projection)
    }
}
