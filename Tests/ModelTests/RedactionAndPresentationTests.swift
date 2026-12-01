import Foundation
import Model
import Testing

struct RedactionAndPresentationTests {
    @Test func redaction() {
        let examples = [
            ("private:\n-----BEGIN RSA PRIVATE KEY-----\nkey data", "private:\n[redacted]"),
            ("-----BEGIN PRIVATE KEY-----key-----END PRIVATE KEY----- next", "[redacted] next"),
            ("Session token: abc\nnext", "Session token: [redacted]\nnext"),
            ("core CRV1:value", "core CRV1:[redacted]"),
            ("WEB_AUTH:secret\nOPEN_URL:x\nCR_TEXT:y", "WEB_AUTH:[redacted]\nOPEN_URL:[redacted]\nCR_TEXT:[redacted]"),
            ("  Authorization: Basic abc\nmsg Set-Cookie: abc", "  Authorization: [redacted]\nmsg Set-Cookie: [redacted]"),
            ("[auth-token] secret Bearer abc", "[auth-token] [redacted] Bearer [redacted]"),
            (#"{"password":"ab\"cd","other":"ok"}"#, #"{"password":[redacted],"other":"ok"}"#),
            ("otp='ab\\'cd' refresh_token=x", "otp=[redacted] refresh_token=[redacted]"),
            ("Open sc://user:pass@host:42/path?session=abc#xyz now", "Open sc://[redacted]@host:42/path?[redacted]#[redacted] now"),
            ("https://host/path#token?query", "https://host/path#[redacted]"),
            ("https://host/a'b?state=x", "https://host/a'b?[redacted]"),
            ("sc://u'ser:pw@host/", "sc://[redacted]@host/"),
            ("see 'https://host/p?x=1' now", "see 'https://host/p?[redacted]' now"),
            ("'https://host/p?x=1',next", "'https://host/p?[redacted]"),
            ("https://host/p?\u{301}x=1", "https://host/p?[redacted]"),
            ("1.https://host/p?x  invalid_scheme://host/?x", "1.https://host/p?[redacted]  invalid_scheme://host/?x"),
            ("pass\u{1b}[31mword=a\u{1b}[0m\u{7}\r\nplain\ttext\u{9b}", "password=[redacted]\nplain\ttext"),
            ("The session is still connecting.", "The session is still connecting.")
        ]
        for (input, expected) in examples { #expect(Redaction.redact(input) == expected) }
    }

    @Test func controlsAtSensitiveBoundaries() {
        func check(_ input: String, _ expected: String) {
            #expect(Redaction.redact(input) == expected)
            #expect(Redaction.detail(input) == expected)
            #expect(Redaction.alertText(input) == expected)
        }
        let fields = [
            ("200", "Author", "ization: Basic a", "bc", "Authorization: [redacted]"),
            ("200", "Bea", "rer sam", "ple", "Bearer [redacted]"),
            ("ERR", "pass", "word=a", "bc", "password=[redacted]"),
            ("200", "htt", "ps://user:sam", "ple@host/?sample", "https://[redacted]@host/?[redacted]")
        ]
        for (prefix, first, middle, end, expected) in fields {
            for separator in ["\r", "\u{1b}[0m"] {
                check(prefix + separator + first + middle + end, prefix + expected)
            }
            for sequence in ["\u{9b}31m", "\u{1b}[3\r1m"] {
                check(first + sequence + middle + end, expected)
            }
            check(prefix + "\u{1b}[0m" + first + "\u{1b}[1m" + middle + end, prefix + expected)
            check(first + middle + "\u{1b}[0m" + end, expected)
        }
        check("otp=123456\u{1b}[0mpassword=\"hunter2\"", "otp=[redacted]")
        check("password=\"ab\\\u{7}\"hunter2\"\"", "password=[redacted]\"")
        check("Bearer tok1\rpassword=\"line1\nhunter2\"", "Bearer [redacted]")
        let uri = "https://example.com/?x=1\u{1b}[0m"
        check(uri + "Authorization: Basic abc", "https://example.com/?[redacted] [redacted]")
        check(uri + "-----BEGIN PRIVATE KEY-----\nkey data\n-----END PRIVATE KEY-----", "https://example.com/?[redacted]")
        for quote in ["\"", "'"] {
            check("password=" + quote + "ab\\\ncd" + quote + " next", "password=[redacted] next")
            check("password=" + quote + "ab\\", "password=[redacted]")
        }
        let sixteen = String(repeating: "a\u{7}", count: 16)
        check(sixteen, String(repeating: "a", count: 16))
        check(sixteen + "a\u{7}", String(repeating: "a", count: 16) + "[redacted]")
        #expect(Redaction.alertText("Authorization\n: Basic sample") == "Authorization: [redacted]")
        #expect(Redaction.alertText("Cookie\u{a0}: sample") == "Cookie: [redacted]")
    }

    @Test func storedAndDisplayedDetails() {
        let prefix = String(repeating: "a", count: 1_021)
        #expect(Redaction.detail(prefix + "🦊") == prefix)
        #expect(Redaction.detail(String(prefix.dropLast()) + "🦊x") == String(prefix.dropLast()) + "🦊")
        #expect(Redaction.detail("hello\n\tworld") == "hello  world")
        #expect(Redaction.alertText("hello\tworld\u{2028}password=a") == "hello world password=[redacted]")
        let projection = StatusProjection(session: UUID(), phase: .recoveryRequired, recoveryMessage: "secret=key")
        #expect(projection.recoveryMessage == "secret=[redacted]")
        #expect(SessionPresentation.recoveryMessage("Failed.") == #"Failed. Run ovpnd to retry restoring routes and DNS, or sudo "$CWRU_OVPN_BIN" disconnect --force to also renew DHCP."#)
    }

    @Test func titlesAndCountdown() {
        let phases: [(SessionPhase, String)] = [(.connecting, "Connecting"), (.authPending, "Sign-In Required"), (.connected, "Connected"),
                                                (.disconnecting, "Disconnecting"), (.recoveryRequired, "Recovery Needed")]
        for (phase, title) in phases { #expect(SessionPresentation.statusTitle(for: phase, health: nil) == title) }
        let health: [(TransportHealth, String)] = [(.reconnecting, "Reconnecting"), (.networkSettling, "Waiting for Network"),
                                                  (.hostPathDegraded, "Degraded"), (.stabilizing, "Stabilizing")]
        for (value, title) in health { #expect(SessionPresentation.statusTitle(for: .connected, health: value) == title) }
        #expect(SessionPresentation.statusTitle(for: .connected, health: nil, liveness: .unknown) == "Connected (identity unavailable)")
        #expect(SessionPresentation.statusTitle(for: .connected, health: .reconnecting, liveness: .dead) == "Recovery Needed")
        let start = Date(timeIntervalSince1970: 0)
        for (age, text) in [(0.0, "11h59m left"), (42_720, "7m left"), (43_081, "<1m left"), (43_140, "limit reached")] {
            #expect(SessionPresentation.countdown(phase: .connected, connectedAt: start, now: start.addingTimeInterval(age)) == "Estimated session: " + text)
        }
        #expect(SessionPresentation.countdown(phase: .connecting, connectedAt: start, now: start) == nil)
    }

    @Test func menu() {
        let now = Date(timeIntervalSince1970: 0)
        let rows: [(SessionPhase, AppTunnelMode, AppTunnelMode?, String?, AppTunnelMode?)] = [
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
