import AppKit
import Model

@MainActor enum AlertPresenter {
    static func show(_ value: Alert) {
        let alert = NSAlert()
        let title: Message = "\(AppIdentity.bundleName)"
        alert.messageText = title.text
        alert.informativeText = value.message.text
        alert.alertStyle = switch value.style {
        case .critical: .critical
        case .warning: .warning
        case .informational: .informational
        }
        NSApplication.shared.activate()
        alert.runModal()
    }
}
