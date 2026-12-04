import Darwin
import Foundation
import Model
import Networking
import SystemAccess

@MainActor package enum Watchdog {
    package static func run(session: UUID, root: StateRoot, system: any SystemNetwork, jobs: any JobLaunching,
                            policy: CampusNetworkPolicy, clock: any SessionClock, executable: String) async -> Int32 {
        if await retired(session, root: root, clock: clock) { return 0 }
        signal(SIGTERM, SIG_IGN)
        do {
            while try current(session, in: root) {
                let lock: LifecycleLock
                do { lock = try LifecycleLock(in: root) }
                catch LifecycleLockError.busy {
                    try await clock.sleep(until: clock.now + .seconds(1))
                    continue
                }
                guard try current(session, in: root) else { return 0 }
                switch await Recovery.run(holding: lock, renewDHCP: false, in: root, system: system, policy: policy, clock: clock) {
                case .recoveryRequired(let uid, let detail):
                    let account = try Invoker.account(uid: uid)
                    let message = SessionPresentation.recoveryMessage(detail, executable: root.executable.path(percentEncoded: false))
                    await UserInterfaceHost.presentOnce(Alert(style: .critical, message: message), for: account, session: session,
                                                        holding: lock, root: root, jobs: jobs, clock: clock, executable: executable)
                    return 1
                case .unreadable: return 1
                case .restored, .nothing: return 0
                }
            }
            return 0
        } catch { return 1 }
    }

    private static func current(_ session: UUID, in root: StateRoot) throws -> Bool {
        switch JournalStore.read(in: root) {
        case .absent: return false
        case .loaded(let journal, _): return journal.session == session
        case .unreadable(let detail): throw LaunchFailure(detail)
        }
    }

    private static func retired(_ session: UUID, root: StateRoot, clock: any SessionClock) async -> Bool {
        let deadline = clock.now + .seconds(10)
        do {
            let fd = try LocalSocket.connect(name: StateRoot.controlSocketName, in: root)
            let channel = try Launcher.Client(owning: fd, maximumFrameBytes: 4096, queue: .main)
            defer { channel.close() }
            let timer = deadlineTask(clock: clock, until: deadline) { channel.close() }
            defer { timer.cancel() }
            channel.send(.watchdogHello(session: session))
            var iterator = channel.frames().makeAsyncIterator()
            guard let first = await iterator.next() else { return false }
            if let right = first.descriptor { Darwin.close(right); return false }
            guard clock.now < deadline, first.message == .armed else { return false }
            timer.cancel()
            guard let frame = await iterator.next() else { return false }
            if let right = frame.descriptor { Darwin.close(right); return false }
            return frame.message == .retired
        } catch { return false }
    }
}

