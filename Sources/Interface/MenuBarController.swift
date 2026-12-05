import AppKit
import Model

@MainActor final class MenuBarController: NSObject, InterfaceMenu {
    private let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    private let send: (UIAction) -> Void
    private final class ActionItem: NSMenuItem {
        var request: UIAction?
    }
    private var view: StatusView
    private var timer: Timer?

    init(view: StatusView, send: @escaping InterfaceConnection.ActionSink) {
        self.view = view
        self.send = send
        super.init()
        refresh()
    }

    func update(_ view: StatusView) {
        self.view = view
        refresh()
    }

    private func refresh() {
        timer?.invalidate()
        timer = nil
        if view.phase == .connected, view.connectedAt != nil {
            let timer = Timer(timeInterval: 60, repeats: true) { [weak self] _ in
                MainActor.assumeIsolated { self?.render() }
            }
            RunLoop.main.add(timer, forMode: .common)
            self.timer = timer
        }
        render()
    }

    isolated deinit {
        timer?.invalidate()
        NSStatusBar.system.removeStatusItem(item)
    }

    static func rows(_ model: SessionPresentation.Menu) -> [(Message?, UIAction?)] {
        var rows: [(Message?, UIAction?)] = [(AppIdentity.displayName, nil), (nil, nil), (model.status, nil)]
        for case let title? in [model.mode, model.gateway, model.estimatedSession] { rows.append((title, nil)) }
        if let title = model.switchTitle, let mode = model.selectableMode {
            rows.append((nil, nil))
            rows.append((title, .selectMode(mode)))
        }
        if model.canRetrySignIn { rows.append(("Retry Sign-In", .retrySignIn)) }
        if let title = model.disconnectTitle { rows.append((title, .disconnect)) }
        return rows
    }

    private func render() {
        let model = SessionPresentation.menu(for: view, now: .now)
        let menu = NSMenu()
        for (title, action) in Self.rows(model) {
            if let title {
                let row = ActionItem(title: title.text, action: action == nil ? nil : #selector(performAction(_:)), keyEquivalent: "")
                row.request = action
                row.target = self
                menu.addItem(row)
            } else { menu.addItem(.separator()) }
        }
        item.menu = menu
        let title: Message = "\(AppIdentity.bundleName)"
        let image = NSImage(systemSymbolName: model.symbolName.text, accessibilityDescription: title.text)
        image?.isTemplate = true
        item.button?.image = image
        item.button?.imagePosition = .imageOnly
        item.button?.toolTip = model.toolTip.text
    }

    @objc private func performAction(_ item: ActionItem) { if let action = item.request { send(action) } }
}
