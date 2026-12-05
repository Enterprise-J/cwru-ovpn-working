import AppKit
import Model
import SystemAccess

@MainActor package enum InterfaceAgent {
    struct IdentityError: MessageError {
        let message: Message = "The VPN user interface requires a logged-in macOS user."
    }

    static func checkIdentity(user: uid_t, effectiveUser: uid_t, group: gid_t, effectiveGroup: gid_t) throws {
        guard user != 0, group != 0, user == effectiveUser, group == effectiveGroup else { throw IdentityError() }
    }

    static func connect(session: UUID, in root: StateRoot) throws -> MessageChannel<UIUpdate, UIRequest> {
        let channel = try MessageChannel<UIUpdate, UIRequest>(owning: LocalSocket.connectInterface(in: root),
                                                            maximumFrameBytes: 16384, queue: .main)
        channel.send(.hello(session: session))
        return channel
    }

    package static func run(session: UUID) throws -> Never {
        try checkIdentity(user: getuid(), effectiveUser: geteuid(), group: getgid(), effectiveGroup: getegid())
        let channel = try connect(session: session, in: .system)
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        let helper = InterfaceConnection(open: SystemWebAuthSession.open) { channel.send(.action($0)) }
        helper.showMenu()
        channel.activate { frame in
            MainActor.assumeIsolated {
                if let fd = frame.descriptor {
                    close(fd)
                    channel.close()
                } else { helper.receive(frame.message) }
            }
        } onClose: {
            MainActor.assumeIsolated { if !helper.terminal { exit(0) } }
        }
        app.run()
        exit(0)
    }
}

@MainActor final class InterfaceConnection {
    typealias Open = (URL, Bool, UInt64, @escaping @MainActor (UIAction) -> Void) -> SystemWebAuthSession?
    private let open: Open
    private let send: @MainActor (UIAction) -> Void
    private var menu: MenuBarController?, authentication: SystemWebAuthSession?
    private(set) var terminal = false

    init(open: @escaping Open, send: @escaping @MainActor (UIAction) -> Void) {
        self.open = open
        self.send = send
    }

    func showMenu() { menu = MenuBarController(send: send) }

    func receive(_ frame: UIUpdate) {
        guard !terminal else { return }
        switch frame {
        case .status(let view): menu?.update(view)
        case .closeAuthentication: closeAuthentication()
        case .authenticate(let url, let ephemeral, let generation):
            closeAuthentication()
            guard let url = SignInURL.validated(url) else {
                send(.signInFailed(generation: generation))
                return
            }
            authentication = open(url, ephemeral, generation, send)
        case .alert(let alert): AlertPresenter.show(alert)
        case .terminal(let alert):
            terminal = true
            closeAuthentication()
            menu = nil
            if let alert { AlertPresenter.show(alert) }
            exit(0)
        }
    }

    private func closeAuthentication() {
        authentication?.close()
        authentication = nil
    }
}
