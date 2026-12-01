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
            ("pass\u{1b}[31mword=a\u{1b}[0m\u{7}\r\nplain\ttext\u{9b}", "password=[redacted]\nplain\ttext"),
            ("The session is still connecting.", "The session is still connecting.")
        ]
        for (input, expected) in examples { #expect(Redaction.redact(input) == expected) }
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
        for mode in AppTunnelMode.allCases {
            for requested in [nil, mode.opposite, mode] {
                let status = StatusView(phase: .connected, mode: mode, pendingMode: requested, detail: "detail", transportHealth: nil,
                                        connectedAt: now, gatewayHost: "gateway", canRetrySignIn: false)
                let menu = SessionPresentation.menu(for: status, now: now)
                #expect(menu.switchTitle == (requested.map { "Cancel Switch to \($0.displayName)" } ?? "Switch to \(mode.opposite.displayName)"))
                #expect(menu.selectableMode == (requested ?? mode).opposite)
                #expect(menu.mode == "Mode: " + mode.displayName)
                #expect(menu.disconnectTitle == "Disconnect")
                #expect(menu.symbolName == (mode == .split ? "circle.lefthalf.filled" : "circle.fill"))
                #expect(menu.toolTip == "CWRU OpenVPN: Connected - detail - Gateway: gateway - Estimated session: 11h59m left")
            }
        }
        for phase in [SessionPhase.connecting, .authPending, .disconnecting, .recoveryRequired] {
            let status = StatusView(phase: phase, mode: .split, pendingMode: nil, detail: nil, transportHealth: nil,
                                    connectedAt: nil, gatewayHost: nil, canRetrySignIn: phase == .authPending)
            let menu = SessionPresentation.menu(for: status, now: now)
            #expect(menu.symbolName == "circle" && menu.mode == nil)
            #expect(menu.canRetrySignIn == (phase == .authPending))
            #expect(menu.disconnectTitle == ([.connecting, .authPending].contains(phase) ? "Cancel" : nil))
        }
    }
}
