import Foundation

package enum SessionPresentation {
    package static let estimatedSessionCountdownInterval: TimeInterval = 43_140

    package static func statusTitle(for phase: SessionPhase, health: TransportHealth?, liveness: DisplayLiveness = .alive) -> Message {
        if liveness == .dead { return "Recovery Needed" }
        let title: Message = switch phase {
        case .authPending: "Sign-In Required"
        case .connecting: "Connecting"
        case .connected: transportStatusTitle(health) ?? "Connected"
        case .disconnecting: "Disconnecting"
        case .recoveryRequired: "Recovery Needed"
        }
        return liveness == .unknown ? "\(title) (identity unavailable)" : title
    }

    private static func transportStatusTitle(_ health: TransportHealth?) -> Message? {
        switch health {
        case .reconnecting: "Reconnecting"
        case .hostPathDegraded: "Degraded"
        case .networkSettling: "Waiting for Network"
        case .stabilizing: "Stabilizing"
        case nil: nil
        }
    }

    package static func recoveryMessage(_ failure: Message, executable: String = "$CWRU_OVPN_BIN") -> Message {
        "\(failure) Run ovpnd to retry restoring routes and DNS, or sudo \"\(path: executable)\" disconnect --force to also renew DHCP."
    }

    package static func queuedUntilConnectedDetail(for mode: AppTunnelMode) -> Message {
        "The VPN will switch to \(mode.modeDescription) mode once it connects."
    }

    package static func countdown(phase: SessionPhase, connectedAt: Date?, now: Date) -> Message? {
        guard phase == .connected, let connectedAt else { return nil }
        let seconds = estimatedSessionCountdownInterval - now.timeIntervalSince(connectedAt)
        guard seconds > 0 else { return "Estimated session: limit reached" }
        guard let wholeSeconds = Int(exactly: seconds.rounded(.up)) else { return nil }
        let minutes = wholeSeconds / 60
        let remaining: Message = minutes == 0 ? "<1m" : (minutes < 60 ? "\(minutes)m" : "\(minutes / 60)h\(minutes % 60)m")
        return "Estimated session: \(remaining) left"
    }

    package struct Menu {
        package let status: Message, mode: Message?, detail: Message?, gateway: Message?, estimatedSession: Message?
        package let switchTitle: Message?, selectableMode: AppTunnelMode?, canRetrySignIn: Bool, disconnectTitle: Message?
        package let symbolName: Message, toolTip: Message
    }

    package static func menu(for view: StatusView, now: Date) -> Menu {
        let title = statusTitle(for: view.phase, health: view.transportHealth)
        let connected = view.phase == .connected
        let actionable = connected || view.phase == .connecting || view.phase == .authPending
        let gateway: Message? = connected ? view.gatewayHost.map { "Gateway: \(host: $0)" } : nil
        let estimated = countdown(phase: view.phase, connectedAt: view.connectedAt, now: now)
        let selection = view.pendingMode == nil ? view.mode.opposite : view.mode
        let switchTitle: Message = view.pendingMode.map { "Cancel Switch to \($0.displayName)" } ?? "Switch to \(selection.displayName)"
        let symbol: Message = connected && view.transportHealth == nil ? (view.mode == .full ? "circle.fill" : "circle.lefthalf.filled") : "circle"
        var tip = Message.Interpolation(literalCapacity: 0, interpolationCount: 5)
        tip.appendInterpolation(AppIdentity.bundleName)
        tip.appendLiteral(": ")
        tip.appendInterpolation(title)
        for case let part? in [view.detail, gateway, estimated] where !part.text.isEmpty {
            tip.appendLiteral(" - ")
            tip.appendInterpolation(part)
        }
        return Menu(status: "Status: \(title)", mode: connected ? "Mode: \(view.mode.displayName)" : nil,
                    detail: view.detail, gateway: gateway, estimatedSession: estimated, switchTitle: actionable ? switchTitle : nil,
                    selectableMode: actionable ? selection : nil, canRetrySignIn: view.canRetrySignIn,
                    disconnectTitle: actionable ? (connected ? "Disconnect" : "Cancel") : nil, symbolName: symbol, toolTip: Message(stringInterpolation: tip))
    }
}
