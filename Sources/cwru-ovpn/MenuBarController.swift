import AppKit
import Foundation

struct MenuBarSnapshot: Equatable, Codable {
    let phase: SessionState.Phase
    let canRetrySignIn: Bool
    let tunnelMode: AppTunnelMode
    let requestedTunnelMode: AppTunnelMode?
    let transportDegraded: Bool
    let statusText: String
    let gatewayText: String
    let estimatedSessionText: String
    let detail: String?
}

@MainActor
final class MenuBarController: NSObject {
    private let statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    private let menu = NSMenu()
    private let statusRow = NSMenuItem()
    private let modeRow = NSMenuItem()
    private let detailRow = NSMenuItem()
    private let gatewayRow = NSMenuItem()
    private let estimatedSessionRow = NSMenuItem()
    private let actionSeparator = NSMenuItem.separator()
    private let selectModeItem = NSMenuItem()
    private let retrySignInItem = NSMenuItem(title: "Retry Sign-In", action: nil, keyEquivalent: "")
    private let disconnectItem = NSMenuItem()
    private var selectableMode = AppTunnelMode.full

    var onSelectMode: ((AppTunnelMode) -> Void)?
    var onRetrySignIn: (() -> Void)?
    var onDisconnect: (() -> Void)?

    override init() {
        super.init()
        selectModeItem.target = self
        selectModeItem.action = #selector(handleSelectMode)
        retrySignInItem.target = self
        retrySignInItem.action = #selector(handleRetrySignIn)
        disconnectItem.target = self
        disconnectItem.action = #selector(handleDisconnect)
        for item in [modeRow, detailRow, gatewayRow, estimatedSessionRow, actionSeparator,
                     selectModeItem, retrySignInItem, disconnectItem] {
            item.isHidden = true
        }
        for item in [NSMenuItem(title: AppIdentity.displayName, action: nil, keyEquivalent: ""), .separator(),
                     statusRow, modeRow, detailRow, gatewayRow, estimatedSessionRow, actionSeparator,
                     selectModeItem, retrySignInItem, disconnectItem] {
            menu.addItem(item)
        }
        statusItem.menu = menu
        show(SessionPresentation.statusIndicator(for: .connecting, tunnelMode: .split), statusText: "Connecting", details: [])
    }

    func update(with snapshot: MenuBarSnapshot) {
        let connected = snapshot.phase == .connected
        let actionable = connected || snapshot.phase == .connecting || snapshot.phase == .authPending
        modeRow.title = "Mode: \(snapshot.tunnelMode.displayName)"
        modeRow.isHidden = !connected
        detailRow.title = snapshot.detail ?? ""
        detailRow.isHidden = snapshot.detail == nil
        gatewayRow.title = snapshot.gatewayText
        gatewayRow.isHidden = !connected || snapshot.gatewayText.isEmpty
        estimatedSessionRow.title = snapshot.estimatedSessionText
        estimatedSessionRow.isHidden = !connected || snapshot.estimatedSessionText.isEmpty

        selectableMode = snapshot.requestedTunnelMode == nil ? snapshot.tunnelMode.opposite : snapshot.tunnelMode
        selectModeItem.title = snapshot.requestedTunnelMode.map { "Cancel Switch to \($0.displayName)" }
            ?? "Switch to \(selectableMode.displayName)"
        selectModeItem.isHidden = !actionable
        retrySignInItem.isHidden = !snapshot.canRetrySignIn
        disconnectItem.title = connected ? "Disconnect" : "Cancel"
        disconnectItem.isHidden = !actionable
        actionSeparator.isHidden = !actionable

        let indicator = SessionPresentation.statusIndicator(for: snapshot.transportDegraded ? .connecting : snapshot.phase,
                                                            tunnelMode: snapshot.tunnelMode)
        show(indicator, statusText: snapshot.statusText,
             details: [snapshot.detail ?? "", snapshot.gatewayText, snapshot.estimatedSessionText].filter { !$0.isEmpty })
    }

    private func show(_ indicator: SessionPresentation.StatusIndicator, statusText: String, details: [String]) {
        statusRow.title = SessionPresentation.statusLine(title: statusText)
        guard let button = statusItem.button else { return }
        guard let image = NSImage(systemSymbolName: indicator.symbolName, accessibilityDescription: AppIdentity.bundleName) else {
            preconditionFailure("Required status bar symbol \(indicator.symbolName) is unavailable.")
        }
        image.isTemplate = true
        button.image = image
        button.imagePosition = .imageOnly
        button.toolTip = (["\(AppIdentity.bundleName): \(statusText)"] + details).joined(separator: " - ")
    }

    @objc
    private func handleSelectMode() {
        onSelectMode?(selectableMode)
    }

    @objc
    private func handleRetrySignIn() {
        onRetrySignIn?()
    }

    @objc
    private func handleDisconnect() {
        onDisconnect?()
    }
}
