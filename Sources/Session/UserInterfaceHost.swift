import Darwin
import Dispatch
import Foundation
import Model
import SystemAccess

@MainActor package final class UserInterfaceHost: UserInterfaceHosting {
    private struct Identity {
        let owner: Account, session: UUID, lock: LifecycleLock
    }
    private enum Phase { case idle, starting, connected, lost, failed, replacing, finished }
    private typealias Channel = MessageChannel<UIRequest, UIUpdate>
    private let root: StateRoot, jobs: any JobLaunching, clock: any SessionClock, executable: String
    private var identity: Identity?, phase = Phase.idle, listener: SocketListener?, channel: Channel?
    private var bound: Task<Void, Never>?, startDeadline: ContinuousClock.Instant?
    private let submission = DispatchGroup()
    private var deliver: (@MainActor (SessionEvent) -> Void)?, completion: (@MainActor () -> Void)?
    private var finalAlert: Alert?

    package init(root: StateRoot, jobs: any JobLaunching, clock: any SessionClock, executable: String) {
        self.root = root
        self.jobs = jobs
        self.clock = clock
        self.executable = executable
    }

    package func start(for owner: Account, session: UUID, holding lock: LifecycleLock, deliver: @escaping @MainActor (SessionEvent) -> Void) {
        self.deliver = deliver
        identity = Identity(owner: owner, session: session, lock: lock)
        phase = .starting
        begin()
    }

    private func begin() {
        let identity = identity!
        let deadline = clock.now + .seconds(10)
        startDeadline = deadline
        guard identity.owner.uid != 0 else {
            failed("The VPN user interface requires a logged-in macOS user.")
            return
        }
        do {
            let fd = try LocalSocket.listenForInterface(of: identity.owner, in: root, holding: identity.lock)
            listener = SocketListener(fd) { [weak self] fd in self?.accept(fd) }
            listener?.pause()
        } catch { failed(Self.failure(error)); return }

        bound = deadlineTask(clock: clock, until: deadline) { [weak self] in self?.timedOut() }
        submission.enter()
        DispatchQueue.global(qos: .userInitiated).async { [self, jobs, executable, submission] in
            let result = Result {
                try jobs.submitInterface(for: identity.owner.uid, arguments: [executable, "ui", "--session", identity.session.uuidString],
                                         holding: identity.lock, until: deadline)
            }
            DispatchQueue.main.async { [self] in
                defer { submission.leave() }
                guard phase == .starting || phase == .replacing else { return }
                guard clock.now < deadline else { timedOut(); return }
                switch result {
                case .success: listener?.resume()
                case .failure(let error): failed(Self.failure(error))
                }
            }
        }
    }

    private static func failure(_ error: any Error) -> Message {
        "The VPN menu and sign-in process could not start: \(Message(error)) It needs the desktop login session of the user who runs the command."
    }

    private func timedOut() {
        if phase == .starting || phase == .replacing { failed("The VPN menu and sign-in process did not connect in time.") }
    }

    private func accept(_ fd: Int32) {
        do {
            guard let candidate = try LocalSocket.acceptInterface(fd, of: identity!.owner) else { return }
            guard let peer = try? Channel(owning: candidate, maximumFrameBytes: 16 * 1024, queue: .main) else { return }
            listener?.pause()
            channel = peer
            peer.activate { [weak self, weak peer] frame in
                MainActor.assumeIsolated {
                    if let right = frame.descriptor { Darwin.close(right); peer?.close(); return }
                    guard let self, let peer, self.channel === peer else { return }
                    switch (self.phase, frame.message) {
                    case (.finished, .action): break
                    case (.connected, .action(let action)): self.deliver?(.interface(action))
                    case (.starting, .hello(let session)), (.replacing, .hello(let session)):
                        if session == self.identity?.session { self.accepted() } else { peer.close() }
                    default: peer.close()
                    }
                }
            } onClose: { [weak self, weak peer] in
                MainActor.assumeIsolated {
                    guard let self, let peer, self.channel === peer else { return }
                    self.channel = nil
                    switch self.phase {
                    case .starting, .replacing: self.listener?.resume()
                    case .connected: self.phase = .lost; self.deliver?(.interfaceLost)
                    default: break
                    }
                }
            }
        } catch { failed(Self.failure(error)) }
    }

    private func stopListening() throws {
        bound?.cancel()
        bound = nil
        startDeadline = nil
        if listener != nil {
            listener = nil
            try LocalSocket.unlinkInterface(in: root)
        }
    }

    private func accepted() {
        if let startDeadline, clock.now >= startDeadline { timedOut(); return }
        do { try stopListening() } catch { failed(Self.failure(error)); return }
        if phase == .replacing { terminal(finalAlert, until: .now + .seconds(2)) }
        else { phase = .connected; deliver?(.interfaceReady(nil)) }
    }

    private func failed(_ reason: Message) {
        var message = reason
        do { try stopListening() } catch { message = "\(reason) \(Message(error))" }
        channel?.close()
        channel = nil
        if phase == .replacing { complete() }
        else { phase = .failed; deliver?(.interfaceReady(message)) }
    }

    package func send(_ update: UIUpdate) {
        guard phase == .connected else { return }
        if case .status = update { channel?.send(update, replaceable: true) }
        else { channel?.send(update) }
    }

    private func terminal(_ alert: Alert?, until deadline: ContinuousClock.Instant) {
        phase = .finished
        channel!.send(.terminal(alert))
        channel!.finish(until: deadline) { [self] in MainActor.assumeIsolated { complete() } }
    }

    private func complete() {
        phase = .finished
        channel = nil
        if let completion {
            self.completion = nil
            submission.notify(queue: .main) { MainActor.assumeIsolated { completion() } }
        }
    }

    package func finish(_ alert: Alert?, until deadline: ContinuousClock.Instant, completion: @escaping @MainActor () -> Void) {
        deliver = nil
        self.completion = completion
        switch phase {
        case .connected: terminal(alert, until: deadline)
        case .lost where alert != nil:
            phase = .replacing
            finalAlert = alert
            begin()
        default:
            channel?.close()
            channel = nil
            do { try stopListening() } catch {
                let log = EventLog(owner: identity!.owner, root: root), message = Message(error)
                SessionOutput.queue.async(group: submission) { log.append(.note(message, phase: nil)) }
            }
            complete()
        }
    }

    package static func presentOnce(_ alert: Alert, for owner: Account, session: UUID, holding lock: LifecycleLock,
                                    root: StateRoot, jobs: any JobLaunching, clock: any SessionClock, executable: String) async {
        let host = UserInterfaceHost(root: root, jobs: jobs, clock: clock, executable: executable)
        await withCheckedContinuation { done in
            host.identity = Identity(owner: owner, session: session, lock: lock)
            host.phase = .replacing
            host.finalAlert = alert
            host.completion = { done.resume() }
            host.begin()
        }
        withExtendedLifetime(host) {}
    }
}
