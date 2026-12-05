import AppKit
import Model
import SystemAccess

@MainActor package enum InterfaceAgent {
    struct IdentityError: MessageError {
        let message: Message = "The VPN user interface requires a logged-in macOS user."
    }

    typealias Channel = MessageChannel<UIUpdate, UIRequest>

    static func start(user: uid_t, effectiveUser: uid_t, group: gid_t, effectiveGroup: gid_t,
                      connect: () throws -> Channel, startApplication: (Channel) -> Void) throws {
        guard user != 0, group != 0, user == effectiveUser, group == effectiveGroup else { throw IdentityError() }
        startApplication(try connect())
    }

    static func connect(session: UUID, in root: StateRoot) throws -> Channel {
        let channel = try MessageChannel<UIUpdate, UIRequest>(owning: LocalSocket.connectInterface(in: root),
                                                            maximumFrameBytes: 16384, queue: .main)
        channel.send(.hello(session: session))
        return channel
    }

    package static func run(session: UUID) throws -> Never {
        try start(user: getuid(), effectiveUser: geteuid(), group: getgid(), effectiveGroup: getegid(),
                  connect: { try connect(session: session, in: .system) }, startApplication: runApplication)
        exit(0)
    }

    private static func runApplication(_ channel: Channel) {
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        let helper = InterfaceConnection(makeMenu: MenuBarController.init, open: { url, ephemeral, generation, send in
            SystemWebAuthSession.open(url, ephemeral: ephemeral, generation: generation, send: send)?.close
        }, schedule: { block in
            RunLoop.main.perform(inModes: [.default]) { MainActor.assumeIsolated { block() } }
        }, modal: AlertPresenter.show, exit: { exit(0) }, send: { channel.send(.action($0)) })
        helper.activate(on: channel)
        app.run()
    }
}

@MainActor protocol InterfaceMenu: AnyObject {
    func update(_ view: StatusView)
}

@MainActor final class InterfaceConnection {
    typealias ActionSink = @MainActor (UIAction) -> Void
    typealias MenuMaker = (StatusView, @escaping ActionSink) -> any InterfaceMenu
    typealias Open = (URL, Bool, UInt64, @escaping ActionSink) -> (@MainActor () -> Void)?
    typealias Scheduler = (@escaping @MainActor @Sendable () -> Void) -> Void
    private let makeMenu: MenuMaker, open: Open, schedule: Scheduler, modal: (Alert) -> Void
    private let exit: () -> Void, send: ActionSink
    private var menu: (any InterfaceMenu)?, closeSignIn: (@MainActor () -> Void)?
    private var ended = false, openAlerts = 0

    init(makeMenu: @escaping MenuMaker, open: @escaping Open, schedule: @escaping Scheduler,
         modal: @escaping (Alert) -> Void, exit: @escaping () -> Void, send: @escaping ActionSink) {
        self.makeMenu = makeMenu
        self.open = open
        self.schedule = schedule
        self.modal = modal
        self.exit = exit
        self.send = send
    }

    func activate(on channel: InterfaceAgent.Channel) {
        channel.activate { frame in
            MainActor.assumeIsolated {
                if let fd = frame.descriptor {
                    close(fd)
                    channel.close()
                } else { self.receive(frame.message) }
            }
        } onClose: {
            MainActor.assumeIsolated { self.end() }
        }
    }

    func receive(_ frame: UIUpdate) {
        guard !ended else { return }
        switch frame {
        case .status(let view):
            if let menu { menu.update(view) } else { menu = makeMenu(view, send) }
        case .closeAuthentication: closeAuthentication()
        case .authenticate(let url, let ephemeral, let generation):
            closeAuthentication()
            guard let url = SignInURL.validated(url) else {
                send(.signInFailed(generation: generation))
                return
            }
            closeSignIn = open(url, ephemeral, generation, send)
        case .alert(let alert): present(alert)
        case .terminal(let alert): end(alert)
        }
    }

    private func end(_ final: Alert? = nil) {
        guard !ended else { return }
        ended = true
        closeAuthentication()
        menu = nil
        if let final { present(final) }
        exitIfFinished()
    }

    private func present(_ alert: Alert) {
        openAlerts += 1
        schedule { [self] in
            modal(alert)
            openAlerts -= 1
            exitIfFinished()
        }
    }

    private func exitIfFinished() {
        if ended && openAlerts == 0 { exit() }
    }

    private func closeAuthentication() {
        closeSignIn?()
        closeSignIn = nil
    }
}
