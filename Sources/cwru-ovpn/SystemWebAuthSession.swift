import AppKit
import AuthenticationServices
import Foundation

private func makeSystemWebAuthSession(url: URL,
                                        prefersEphemeralSession: Bool,
                                        relay: SystemWebAuthCompletionRelay,
                                        provider: ASWebAuthenticationPresentationContextProviding) -> ASWebAuthenticationSession {
    let callback = ASWebAuthenticationSession.Callback.customScheme("cwru-ovpn")
    let session = ASWebAuthenticationSession(url: url, callback: callback) { _, error in
        relay.finish(error: error)
    }
    session.prefersEphemeralWebBrowserSession = prefersEphemeralSession
    session.presentationContextProvider = provider
    return session
}

private final class SystemWebAuthCompletionRelay: @unchecked Sendable {
    weak var owner: SystemWebAuthSession?

    func finish(error: Error?) {
        Task { @MainActor [self] in
            owner?.handleCompletion(error: error)
        }
    }
}

@MainActor
final class SystemWebAuthSession: NSObject {
    private let url: URL
    private let prefersEphemeralSession: Bool
    private let completionRelay = SystemWebAuthCompletionRelay()
    private var session: ASWebAuthenticationSession?
    private var anchorWindow: NSWindow?

    var onUserCancelled: (() -> Void)?
    var onFailure: ((Error) -> Void)?

    init(url: URL, prefersEphemeralSession: Bool) {
        self.url = url
        self.prefersEphemeralSession = prefersEphemeralSession
        super.init()
    }

    func start() -> Bool {
        completionRelay.owner = self
        let session = makeSystemWebAuthSession(url: url, prefersEphemeralSession: prefersEphemeralSession,
                                               relay: completionRelay, provider: self)
        self.session = session
        let window = NSWindow(contentRect: NSRect(x: -10_000, y: -10_000, width: 1, height: 1),
                              styleMask: [.borderless], backing: .buffered, defer: false)
        window.isOpaque = false
        window.backgroundColor = .clear
        window.alphaValue = 0
        window.ignoresMouseEvents = true
        window.collectionBehavior = [.transient, .ignoresCycle, .moveToActiveSpace]
        window.isReleasedWhenClosed = false
        window.orderFront(nil)
        anchorWindow = window
        guard session.start() else {
            release()
            return false
        }
        return true
    }

    func close() {
        session?.cancel()
        release()
    }

    fileprivate func handleCompletion(error: Error?) {
        release()
        if let authError = error as? ASWebAuthenticationSessionError, authError.code == .canceledLogin {
            onUserCancelled?()
        } else if let error {
            onFailure?(error)
        }
    }

    private func release() {
        completionRelay.owner = nil
        session = nil
        anchorWindow?.close()
        anchorWindow = nil
    }
}

extension SystemWebAuthSession: ASWebAuthenticationPresentationContextProviding {
    func presentationAnchor(for _: ASWebAuthenticationSession) -> ASPresentationAnchor {
        anchorWindow ?? ASPresentationAnchor()
    }
}
