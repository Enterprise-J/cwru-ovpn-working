import Darwin
import Dispatch
import Foundation
import Model
import SystemAccess

@MainActor final class SocketListener {
    private let source: DispatchSourceRead
    private var paused = false

    init(_ descriptor: Int32, ready: @escaping @MainActor (Int32) -> Void) {
        source = DispatchSource.makeReadSource(fileDescriptor: descriptor, queue: .main)
        source.setEventHandler { MainActor.assumeIsolated { ready(descriptor) } }
        source.setCancelHandler { Darwin.close(descriptor) }
        source.activate()
    }

    func pause() { source.suspend(); paused = true }
    func resume() { source.resume(); paused = false }
    isolated deinit {
        if paused { source.resume() }
        source.cancel()
    }
}

@MainActor package final class ControlServer {
    private typealias Channel = MessageChannel<ControlRequest, ControlReply>
    private enum Role { case idle, cli, watchdog, retired }
    private struct Client {
        let channel: Channel
        var role = Role.idle
    }
    private let session: UUID, executable: String, root: StateRoot
    private let deliver: @MainActor (SessionEvent) -> Void
    private var listener: SocketListener?, clients: [ClientID: Client] = [:], next: UInt64 = 0
    private var watchdog: ClientID?
    private let flushing = DispatchGroup()

    package init(root: StateRoot, lock: LifecycleLock, session: UUID, executable: String,
                 deliver: @escaping @MainActor (SessionEvent) -> Void) throws {
        self.root = root
        self.session = session
        self.executable = executable
        self.deliver = deliver
        let fd = try LocalSocket.listen(name: StateRoot.controlSocketName, in: root, holding: lock)
        listener = SocketListener(fd) { [weak self] in self?.accept($0) }
    }

    private func accept(_ listener: Int32) {
        do {
            guard let fd = try LocalSocket.accept(listener, in: root) else { return }
            guard clients.count < 64 else { Darwin.close(fd); return }
            let channel = try Channel(owning: fd, maximumFrameBytes: 4096, queue: .main)
            next += 1
            let id = ClientID(raw: next)
            clients[id] = Client(channel: channel)
            channel.activate { [weak self] frame in
                MainActor.assumeIsolated { self?.frame(frame, from: id) }
            } onClose: { [weak self] in MainActor.assumeIsolated { self?.closed(id) } }
        } catch {
            return
        }
    }

    private func frame(_ frame: Channel.Frame, from id: ClientID) {
        if let right = frame.descriptor { Darwin.close(right); clients[id]?.channel.close(); return }
        guard let client = clients[id] else { return }
        guard client.role == .idle else { client.channel.close(); return }
        if case let .watchdogHello(uuid) = frame.message {
            guard watchdog == nil, uuid == session,
                  let path = try? client.channel.peer().executablePath, path.utf8.elementsEqual(executable.utf8) else {
                client.channel.close()
                return
            }
            clients[id]?.role = .watchdog
            watchdog = id
            client.channel.send(.armed)
            deliver(.watchdogArmed)
        } else { clients[id]?.role = .cli; deliver(.control(id, frame.message)) }
    }

    private func closed(_ id: ClientID) {
        guard let client = clients.removeValue(forKey: id) else { return }
        if client.role == .watchdog { deliver(.watchdogLost) }
        else if client.role == .cli { deliver(.controlGone(id)) }
    }

    package func reply(_ reply: ControlReply, to client: ClientID, close: Bool) {
        guard let channel = clients[client]?.channel else { return }
        channel.send(reply)
        if case .stopped = reply { return }
        if close { flush(channel, until: .now + .seconds(2)) }
    }

    private func flush(_ channel: Channel, until deadline: ContinuousClock.Instant) {
        flushing.enter()
        channel.finish(until: deadline) { [flushing] in flushing.leave() }
    }

    package func retireWatchdog() {
        guard let id = watchdog, let channel = clients[id]?.channel else { return }
        clients[id]?.role = .retired
        channel.send(.retired)
        flush(channel, until: .now + .seconds(2))
    }

    package func finish(until deadline: ContinuousClock.Instant, completion: @escaping @MainActor () -> Void) {
        listener = nil
        for client in clients.values { flush(client.channel, until: deadline) }
        flushing.notify(queue: .main) { MainActor.assumeIsolated { completion() } }
    }
}
