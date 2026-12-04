import Foundation
import Model
import Testing

@discardableResult
private func roundTripped(_ message: Message) throws -> Message {
    let decoded = try StrictJSON.decode(Message.self, from: StrictJSON.encode(message))
    #expect(decoded == message)
    return decoded
}

struct MessageAndPresentationTests {
    @Test func wordsWithControls() throws {
        let cases: [(Message, Message, StaticString)] = [
            ("Ready\nmore", "Ready\nmore\(1)", "Ready\nmore"),
            ("Ready\tmore", "Ready\tmore\(1)", "Ready\tmore"),
            ("Ready\u{1b}more", "Ready\u{1b}more\(1)", "Ready\u{1b}more")
        ]
        for (literal, segment, word) in cases {
            #expect(try roundTripped(literal) == "Ready")
            #expect(try roundTripped(segment) == "Ready")
            #expect(try roundTripped("\(word)") == "Ready")
        }
    }

    @Test func typedFields() throws {
        let literal = try roundTripped("Ready")
        let word: StaticString = "since"
        let id = UUID()
        let date = Date(timeIntervalSince1970: 0)
        let line: Message = "\(literal) \(word) \(date) / \(Int.min) / \(UInt64.max) / \(id)"
        #expect(try roundTripped(line).text == "Ready since 1970-01-01T00:00:00Z / \(Int.min) / \(UInt64.max) / \(id.uuidString)")
        for seconds in [-1e30, 1e30] {
            try roundTripped("\(Date(timeIntervalSince1970: seconds))")
        }
    }

    @Test func labelledFields() throws {
        let letters = String(repeating: "A", count: 32)
        let label = String(repeating: "a", count: 63)
        let host = [label, label, label, String(repeating: "a", count: 61)].joined(separator: ".")
        let fields: [([String], String, [String], (String) -> Message)] = [
            (["192.0.2.1", "::1", "192.0.2.0/24", "2001:db8::/32"], "fe80::1%" + letters, [" "], { "\(address: $0)" }),
            (["vpn.example.edu", "192.0.2.1", "2001:db8::1"], host, [" "], { "\(host: $0)" }),
            (["en0"], letters, [" "], { "\(interface: $0)" }),
            (["/Users/test/VPN Profiles", "/path "], String(repeating: "A", count: 1024), [], { "\(path: $0)" }),
            (["AUTH_FAILED_2"], letters, [" ", "a"], { "\(event: $0)" })
        ]
        for (examples, limit, otherSuffixes, field) in fields {
            for value in examples + [limit] { #expect(try roundTripped(field(value)).text == value) }
            let suffixed = (["\u{1b}", "\n"] + otherSuffixes).map { examples[0] + $0 }
            for value in suffixed + ["", limit + "A"] { #expect(try roundTripped(field(value)) == "?") }
        }
    }

    @Test func errorNumbers() async throws {
        #expect(try roundTripped("\(errno: EACCES)") == "Permission denied")
        #expect(try roundTripped("\(errno: 22004)") == "Unknown error: 22004")
        try await withThrowingDiscardingTaskGroup { group in
            for task in 0..<16 {
                group.addTask {
                    for offset in 0..<250 {
                        let number = Int32(30_000 + task * 250 + offset)
                        let message = try roundTripped("\(errno: number)")
                        #expect(message.text == "Unknown error: \(number)")
                    }
                }
            }
        }
    }

    @Test func byteBoundAndCoding() throws {
        let prefix = String(repeating: "a", count: 1021)
        let cut: Message = "\(path: prefix)🦊x"
        #expect(try roundTripped(cut).text == prefix)
        let exact = String(prefix.dropLast()) + "🦊"
        let fits: Message = "\(path: exact)x"
        #expect(try roundTripped(fits).text == exact)
        let bytes = try StrictJSON.encode(exact)
        let decoded = try StrictJSON.decode(Message.self, from: bytes)
        #expect(try StrictJSON.encode(decoded) == bytes)
        for invalid in [exact + "a", "control\u{85}"] {
            let input = try StrictJSON.encode(invalid)
            #expect(throws: JSONFault.invalid) { try StrictJSON.decode(Message.self, from: input) }
        }
    }

    @Test func errorMessages() throws {
        #expect(try roundTripped(Message(SignInURLError.invalidRequest)) == "The VPN server sent an invalid WebAuth request.")
        let info = [NSLocalizedDescriptionKey: "markerword"]
        let posix = NSError(domain: NSPOSIXErrorDomain, code: Int(EACCES), userInfo: info)
        #expect(try roundTripped(Message(posix)) == "Permission denied")
        struct ForeignError: LocalizedError, CustomNSError {
            var errorCode: Int { -57 }
            var errorDescription: String? {
                Issue.record("Read the foreign error description")
                return "markerword"
            }
            var errorUserInfo: [String: Any] {
                Issue.record("Read the foreign error user info")
                return [NSLocalizedDescriptionKey: "markerword"]
            }
        }
        #expect(try roundTripped(Message(ForeignError())) == "System error -57.")
    }

    @Test func titlesAndCountdown() throws {
        let phases: [(SessionPhase, Message)] = [(.connecting, "Connecting"), (.authPending, "Sign-In Required"), (.connected, "Connected"),
                                                (.disconnecting, "Disconnecting"), (.recoveryRequired, "Recovery Needed")]
        for (phase, title) in phases { #expect(try roundTripped(SessionPresentation.statusTitle(for: phase, health: nil)) == title) }
        let health: [(TransportHealth, Message)] = [(.reconnecting, "Reconnecting"), (.networkSettling, "Waiting for Network"),
                                                  (.hostPathDegraded, "Degraded"), (.stabilizing, "Stabilizing")]
        for (value, title) in health { #expect(try roundTripped(SessionPresentation.statusTitle(for: .connected, health: value)) == title) }
        #expect(try roundTripped(SessionPresentation.statusTitle(for: .connected, health: nil, liveness: .unknown)) == "Connected (identity unavailable)")
        #expect(try roundTripped(SessionPresentation.statusTitle(for: .connected, health: .reconnecting, liveness: .dead)) == "Recovery Needed")
        let start = Date(timeIntervalSince1970: 0)
        for (age, text) in [(0.0, "11h59m left"), (42_720, "7m left"), (43_081, "<1m left"), (43_140, "limit reached")] {
            let countdown = try #require(SessionPresentation.countdown(phase: .connected, connectedAt: start, now: start.addingTimeInterval(age)))
            #expect(try roundTripped(countdown).text == "Estimated session: " + text)
        }
        #expect(SessionPresentation.countdown(phase: .connecting, connectedAt: start, now: start) == nil)
    }

    @Test func recoveryText() throws {
        #expect(try roundTripped(SessionPresentation.recoveryMessage("Failed.")) == #"Failed. Run ovpnd to retry restoring routes and DNS, or sudo "$CWRU_OVPN_BIN" disconnect --force to also renew DHCP."#)
        #expect(try roundTripped(SessionPresentation.recoveryMessage("Failed.", executable: "/vpn\ncmd")) == #"Failed. Run ovpnd to retry restoring routes and DNS, or sudo "?" disconnect --force to also renew DHCP."#)
    }

    @Test func menu() throws {
        let now = Date(timeIntervalSince1970: 0)
        let invalidHost = StatusView(phase: .connected, mode: .full, pendingMode: nil, transportHealth: nil,
                                     connectedAt: nil, gatewayHost: "vpn\u{1b}[0m", canRetrySignIn: false)
        let gateway = try #require(SessionPresentation.menu(for: invalidHost, now: now).gateway)
        #expect(try roundTripped(gateway) == "Gateway: ?")
        let rows: [(SessionPhase, AppTunnelMode, AppTunnelMode?, Message?, AppTunnelMode?)] = [
            (.connecting, .split, nil, "Switch to Full Tunnel", .full),
            (.connecting, .split, .full, "Cancel Switch to Full Tunnel", .split),
            (.connecting, .full, nil, "Switch to Split Tunnel", .split),
            (.connecting, .full, .split, "Cancel Switch to Split Tunnel", .full),
            (.authPending, .split, nil, "Switch to Full Tunnel", .full),
            (.authPending, .split, .full, "Cancel Switch to Full Tunnel", .split),
            (.authPending, .full, nil, "Switch to Split Tunnel", .split),
            (.authPending, .full, .split, "Cancel Switch to Split Tunnel", .full),
            (.connected, .split, nil, "Switch to Full Tunnel", .full),
            (.connected, .split, .full, "Cancel Switch to Full Tunnel", .split),
            (.connected, .full, nil, "Switch to Split Tunnel", .split),
            (.connected, .full, .split, "Cancel Switch to Split Tunnel", .full),
            (.disconnecting, .split, nil, nil, nil),
            (.disconnecting, .split, .full, nil, nil),
            (.disconnecting, .full, nil, nil, nil),
            (.disconnecting, .full, .split, nil, nil),
            (.recoveryRequired, .split, nil, nil, nil),
            (.recoveryRequired, .split, .full, nil, nil),
            (.recoveryRequired, .full, nil, nil, nil),
            (.recoveryRequired, .full, .split, nil, nil),
        ]
        for (phase, mode, pending, title, selection) in rows {
            let status = StatusView(phase: phase, mode: mode, pendingMode: pending, transportHealth: nil,
                                    connectedAt: now, gatewayHost: "gateway", canRetrySignIn: phase == .authPending)
            let menu = SessionPresentation.menu(for: status, now: now)
            for case let message? in [menu.status, menu.mode, menu.gateway, menu.estimatedSession,
                                      menu.switchTitle, menu.disconnectTitle, menu.symbolName, menu.toolTip] {
                try roundTripped(message)
            }
            #expect(menu.switchTitle == title)
            #expect(menu.selectableMode == selection)
            #expect(menu.canRetrySignIn == (phase == .authPending))
            switch phase {
            case .connected:
                #expect(menu.mode == (mode == .split ? "Mode: Split Tunnel" : "Mode: Full Tunnel"))
                #expect(menu.disconnectTitle == "Disconnect")
                #expect(menu.symbolName == (mode == .split ? "circle.lefthalf.filled" : "circle.fill"))
                #expect(menu.toolTip == "CWRU OpenVPN: Connected - Gateway: gateway - Estimated session: 11h59m left")
            case .authPending, .connecting:
                #expect(menu.toolTip == (phase == .authPending ? "CWRU OpenVPN: Sign-In Required" : "CWRU OpenVPN: Connecting"))
                #expect(menu.symbolName == "circle" && menu.mode == nil && menu.disconnectTitle == "Cancel")
            case .disconnecting, .recoveryRequired:
                #expect(menu.toolTip == (phase == .disconnecting ? "CWRU OpenVPN: Disconnecting" : "CWRU OpenVPN: Recovery Needed"))
                #expect(menu.symbolName == "circle" && menu.mode == nil && menu.disconnectTitle == nil)
            }
        }
    }
}
