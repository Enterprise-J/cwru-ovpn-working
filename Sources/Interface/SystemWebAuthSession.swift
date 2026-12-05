import AppKit
import AuthenticationServices
import Model

@MainActor final class SystemWebAuthSession: NSObject, ASWebAuthenticationPresentationContextProviding {
    private let window = NSWindow(contentRect: NSRect(x: -10000, y: -10000, width: 1, height: 1),
                                  styleMask: .borderless, backing: .buffered, defer: false)
    private var session: ASWebAuthenticationSession?

    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor { window }

    static func open(_ url: URL, ephemeral: Bool, generation: UInt64, send: @escaping @MainActor (UIAction) -> Void) -> SystemWebAuthSession? {
        let presentation = SystemWebAuthSession()
        return presentation.start(url, ephemeral: ephemeral, generation: generation, send: send) ? presentation : nil
    }

    private func start(_ url: URL, ephemeral: Bool, generation: UInt64, send: @escaping @MainActor (UIAction) -> Void) -> Bool {
        let session = ASWebAuthenticationSession(url: url, callback: .customScheme(AppIdentity.callbackScheme)) { @Sendable [weak self] _, error in
            let action: UIAction? = error.map { error in
                (error as? ASWebAuthenticationSessionError)?.code == .canceledLogin
                    ? .signInCancelled(generation: generation) : .signInFailed(generation: generation)
            }
            Task { @MainActor in
                guard let self, self.session != nil else { return }
                self.session = nil
                self.window.close()
                if let action { send(action) }
            }
        }
        self.session = session
        session.presentationContextProvider = self
        session.prefersEphemeralWebBrowserSession = ephemeral
        window.isReleasedWhenClosed = false
        window.isOpaque = false
        window.backgroundColor = .clear
        window.alphaValue = 0
        window.ignoresMouseEvents = true
        window.collectionBehavior = [.transient, .ignoresCycle, .moveToActiveSpace]
        window.orderFront(nil)
        if !session.start() {
            self.session = nil
            window.close()
            send(.signInFailed(generation: generation))
            return false
        }
        return true
    }

    func close() {
        session?.cancel()
        session = nil
        window.close()
    }
}
