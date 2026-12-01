import Foundation
import Model
import Testing

struct MessageAndPresentationTests {
    @Test func typedFields() {
        let literal: Message = "Ready"
        let word: StaticString = "since"
        let id = UUID()
        let date = Date(timeIntervalSince1970: 0)
        let line: Message = "\(literal) \(word) \(date, format: .iso8601) / \(-42) / \(id)"
        #expect(line.text == "Ready since 1970-01-01T00:00:00Z / -42 / \(id.uuidString)")
    }

    @Test func labelledFields() {
        let fields: [([String], (String) -> Message)] = [
            (["192.0.2.1", "::1", "192.0.2.0/24", "2001:db8::/32"], { "\(address: $0)" }),
            (["vpn.example.edu", "192.0.2.1", "2001:db8::1"], { "\(host: $0)" }),
            (["en0"], { "\(interface: $0)" }),
            (["AUTH_FAILED_2"], { "\(event: $0)" })
        ]
        let invalid = ["name\u{1b}[0m", "name\nnext", "", String(repeating: "A", count: 2000)]
        for (accepted, field) in fields {
            for value in accepted { #expect(field(value).text == value) }
            for value in invalid + ["two words"] { #expect(field(value) == "?") }
        }
        let path = "/Users/test/VPN Profiles"
        let accepted: Message = "\(path: path)"
        #expect(accepted.text == path)
        for value in invalid {
            let message: Message = "\(path: value)"
            #expect(message == "?")
        }
        let badEvent: Message = "\(event: "auth_failed")"
        #expect(badEvent == "?")
        let systemText: Message = "\(errno: EACCES)"
        #expect(systemText.text == String(cString: strerror(EACCES)))
    }

    @Test func byteBoundAndCoding() throws {
        let prefix = String(repeating: "a", count: 1021)
        let cut: Message = "\(path: prefix)🦊x"
        #expect(cut.text == prefix)
        let exact = String(prefix.dropLast()) + "🦊"
        let fits: Message = "\(path: exact)x"
        #expect(fits.text == exact)
        let bytes = try StrictJSON.encode(exact)
        let decoded = try StrictJSON.decode(Message.self, from: bytes)
        #expect(try StrictJSON.encode(decoded) == bytes)
        for invalid in [exact + "a", "control\u{85}"] {
            let input = try StrictJSON.encode(invalid)
            #expect(throws: JSONFault.invalid) { try StrictJSON.decode(Message.self, from: input) }
        }
    }

    @Test func errorMessages() {
        #expect(Message(SignInURLError.invalidRequest) == "The VPN server sent an invalid WebAuth request.")
        let info = [NSLocalizedDescriptionKey: "markerword"]
        let posix = NSError(domain: NSPOSIXErrorDomain, code: Int(EACCES), userInfo: info)
        #expect(Message(posix).text == String(cString: strerror(EACCES)))
        let foreign = NSError(domain: "test", code: -57, userInfo: info)
        #expect(Message(foreign) == "System error -57.")
    }

    @Test func titlesAndCountdown() {
        let phases: [(SessionPhase, Message)] = [(.connecting, "Connecting"), (.authPending, "Sign-In Required"), (.connected, "Connected"),
                                                (.disconnecting, "Disconnecting"), (.recoveryRequired, "Recovery Needed")]
        for (phase, title) in phases { #expect(SessionPresentation.statusTitle(for: phase, health: nil) == title) }
        let health: [(TransportHealth, Message)] = [(.reconnecting, "Reconnecting"), (.networkSettling, "Waiting for Network"),
                                                  (.hostPathDegraded, "Degraded"), (.stabilizing, "Stabilizing")]
        for (value, title) in health { #expect(SessionPresentation.statusTitle(for: .connected, health: value) == title) }
        #expect(SessionPresentation.statusTitle(for: .connected, health: nil, liveness: .unknown) == "Connected (identity unavailable)")
        #expect(SessionPresentation.statusTitle(for: .connected, health: .reconnecting, liveness: .dead) == "Recovery Needed")
        let start = Date(timeIntervalSince1970: 0)
        for (age, text) in [(0.0, "11h59m left"), (42_720, "7m left"), (43_081, "<1m left"), (43_140, "limit reached")] {
            #expect(SessionPresentation.countdown(phase: .connected, connectedAt: start, now: start.addingTimeInterval(age))?.text == "Estimated session: " + text)
        }
        #expect(SessionPresentation.countdown(phase: .connecting, connectedAt: start, now: start) == nil)
    }

    @Test func recoveryText() {
        #expect(SessionPresentation.recoveryMessage("Failed.") == #"Failed. Run ovpnd to retry restoring routes and DNS, or sudo "$CWRU_OVPN_BIN" disconnect --force to also renew DHCP."#)
        #expect(SessionPresentation.recoveryMessage("Failed.", executable: "/vpn\ncmd") == #"Failed. Run ovpnd to retry restoring routes and DNS, or sudo "?" disconnect --force to also renew DHCP."#)
    }

    @Test func menu() {
        let now = Date(timeIntervalSince1970: 0)
        let invalidHost = StatusView(phase: .connected, mode: .full, pendingMode: nil, detail: nil, transportHealth: nil,
                                     connectedAt: nil, gatewayHost: "vpn\u{1b}[0m", canRetrySignIn: false)
        #expect(SessionPresentation.menu(for: invalidHost, now: now).gateway == "Gateway: ?")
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
            let status = StatusView(phase: phase, mode: mode, pendingMode: pending, detail: "detail", transportHealth: nil,
                                    connectedAt: now, gatewayHost: "gateway", canRetrySignIn: phase == .authPending)
            let menu = SessionPresentation.menu(for: status, now: now)
            #expect(menu.switchTitle == title)
            #expect(menu.selectableMode == selection)
            #expect(menu.canRetrySignIn == (phase == .authPending))
            switch phase {
            case .connected:
                #expect(menu.mode == (mode == .split ? "Mode: Split Tunnel" : "Mode: Full Tunnel"))
                #expect(menu.disconnectTitle == "Disconnect")
                #expect(menu.symbolName == (mode == .split ? "circle.lefthalf.filled" : "circle.fill"))
                #expect(menu.toolTip == "CWRU OpenVPN: Connected - detail - Gateway: gateway - Estimated session: 11h59m left")
            case .authPending, .connecting:
                #expect(menu.symbolName == "circle" && menu.mode == nil && menu.disconnectTitle == "Cancel")
            case .disconnecting, .recoveryRequired:
                #expect(menu.symbolName == "circle" && menu.mode == nil && menu.disconnectTitle == nil)
            }
        }
    }
}
