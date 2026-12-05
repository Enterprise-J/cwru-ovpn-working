import Foundation
import Model
import Networking
import Session
import SystemAccess
import Tunnel

package struct ScriptedSignals: SignalObserving {
    @MainActor package final class Observation {
        package let numbers: [Int32]
        private var start: (@MainActor () -> Void)?
        private let send: @MainActor (Int32) -> Void

        fileprivate init(_ numbers: [Int32], _ ready: @escaping @MainActor () -> Void, _ deliver: @escaping @MainActor (Int32) -> Void) {
            self.numbers = numbers
            start = ready
            send = deliver
        }

        package func ready() {
            let callback = start!
            start = nil
            callback()
        }

        package func deliver(_ number: Int32) {
            precondition(start == nil && numbers.contains(number))
            send(number)
        }
    }

    private let record: @MainActor @Sendable (Observation) -> Void
    package init(_ record: @escaping @MainActor @Sendable (Observation) -> Void) { self.record = record }

    @MainActor package func observe(_ signals: [Int32], ready: @escaping @MainActor () -> Void,
                                    deliver: @escaping @MainActor (Int32) -> Void) -> AnyObject {
        let observation = Observation(signals, ready, deliver)
        record(observation)
        return observation
    }
}

package struct ScriptedNetwork: NetworkControlling {
    private let onOpen: @Sendable (UUID, uid_t, AppTunnelMode) async throws -> PhysicalNetwork
    private let stream: @Sendable () async -> AsyncStream<NetworkChange>
    private let install: @Sendable ([String]) async throws -> Void
    private let protect: @Sendable (String) async -> TransportProtection
    private let apply: @Sendable (AppTunnelMode, TunnelSnapshot, Bool) async -> EnforceResult
    private let withdraw: @Sendable () async -> Message?
    private let onRestore: @Sendable (Bool) async -> Message?
    private let onRetire: @Sendable (Bool) async throws -> Void
    private let onProbe: @Sendable (TunnelSnapshot) async -> String?

    package init(open: @escaping @Sendable (UUID, uid_t, AppTunnelMode) async throws -> PhysicalNetwork,
                 changes: @escaping @Sendable () async -> AsyncStream<NetworkChange>, install: @escaping @Sendable ([String]) async throws -> Void,
                 protect: @escaping @Sendable (String) async -> TransportProtection,
                 apply: @escaping @Sendable (AppTunnelMode, TunnelSnapshot, Bool) async -> EnforceResult,
                 withdraw: @escaping @Sendable () async -> Message?, restore: @escaping @Sendable (Bool) async -> Message?,
                 retire: @escaping @Sendable (Bool) async throws -> Void, probe: @escaping @Sendable (TunnelSnapshot) async -> String?) {
        onOpen = open
        stream = changes
        self.install = install
        self.protect = protect
        self.apply = apply
        self.withdraw = withdraw
        onRestore = restore
        onRetire = retire
        onProbe = probe
    }

    package static var suspended: Self {
        @Sendable func wait() async {
            let (events, producer) = AsyncStream<Void>.makeStream()
            defer { withExtendedLifetime(producer) {} }
            var iterator = events.makeAsyncIterator()
            _ = await iterator.next()
        }
        @Sendable func cancelled<T>() async throws -> T {
            await wait()
            throw CancellationError()
        }
        return Self(open: { _, _, _ in try await cancelled() },
                    changes: { await wait(); return AsyncStream { $0.finish() } },
                    install: { _ in try await cancelled() }, protect: { _ in await wait(); return .cancelled },
                    apply: { _, _, _ in await wait(); return .cancelled }, withdraw: { await wait(); return nil },
                    restore: { _ in await wait(); return nil }, retire: { _ in try await cancelled() },
                    probe: { _ in await wait(); return nil })
    }

    package func open(session: UUID, owner: uid_t, mode: AppTunnelMode) async throws -> PhysicalNetwork { try await onOpen(session, owner, mode) }
    package func changes() async -> AsyncStream<NetworkChange> { await stream() }
    package func installBootstrapResolvers(_ servers: [String]) async throws { try await install(servers) }
    package func protectTransport(_ address: String) async -> TransportProtection { await protect(address) }
    package func enforce(_ mode: AppTunnelMode, tunnel: TunnelSnapshot, signInPending: Bool) async -> EnforceResult {
        await apply(mode, tunnel, signInPending)
    }
    package func withdrawDNS() async -> Message? { await withdraw() }
    package func restore(renewDHCP: Bool) async -> Message? { await onRestore(renewDHCP) }
    package func retire(keepingEmptyJournal: Bool) async throws { try await onRetire(keepingEmptyJournal) }
    package func probe(_ tunnel: TunnelSnapshot) async -> String? { await onProbe(tunnel) }
}

package struct ScriptedTunnel: TunnelControlling {
    package enum Call: Sendable, Equatable {
        case setInterface(UInt32), resolve(UInt64, UInt64, Bool), reconnect(UInt64, Int32), stop(UInt64)
    }
    private let onStart: @Sendable (UInt64, String, String?) throws -> Void
    private let perform: @Sendable (Call) -> Void
    package init(start: @escaping @Sendable (UInt64, String, String?) throws -> Void, perform: @escaping @Sendable (Call) -> Void) {
        onStart = start
        self.perform = perform
    }
    package func setPhysicalInterface(index: UInt32) { perform(.setInterface(index)) }
    package func start(instance: UInt64, profile: String, serverOverride: String?) throws { try onStart(instance, profile, serverOverride) }
    package func resolveEndpoint(instance: UInt64, request: UInt64, allowed: Bool) { perform(.resolve(instance, request, allowed)) }
    package func reconnect(instance: UInt64, afterSeconds: Int32) { perform(.reconnect(instance, afterSeconds)) }
    package func stop(instance: UInt64) { perform(.stop(instance)) }
}

@MainActor package struct ScriptedInterface: UserInterfaceHosting {
    private let onStart: (Account, UUID, LifecycleLock, @escaping @MainActor (SessionEvent) -> Void) -> Void
    private let onSend: (UIUpdate) -> Void
    private let onFinish: (Alert?, ContinuousClock.Instant, @escaping @MainActor () -> Void) -> Void
    package init(start: @escaping (Account, UUID, LifecycleLock, @escaping @MainActor (SessionEvent) -> Void) -> Void,
                 send: @escaping (UIUpdate) -> Void,
                 finish: @escaping (Alert?, ContinuousClock.Instant, @escaping @MainActor () -> Void) -> Void) {
        onStart = start
        onSend = send
        onFinish = finish
    }
    package func start(for owner: Account, session: UUID, holding lock: LifecycleLock, deliver: @escaping @MainActor (SessionEvent) -> Void) {
        onStart(owner, session, lock, deliver)
    }
    package func send(_ update: UIUpdate) { onSend(update) }
    package func finish(_ alert: Alert?, until deadline: ContinuousClock.Instant, completion: @escaping @MainActor () -> Void) {
        onFinish(alert, deadline, completion)
    }
}

package struct ScriptedJobs: JobLaunching {
    package enum Call: Sendable { case submit(LaunchdJob, [String]), submitInterface(uid_t, [String]), removeAll }
    private let perform: @Sendable (Call, LifecycleLock, ContinuousClock.Instant) throws -> Void
    package init(_ perform: @escaping @Sendable (Call, LifecycleLock, ContinuousClock.Instant) throws -> Void) { self.perform = perform }
    package func submit(_ job: LaunchdJob, arguments: [String], holding lock: LifecycleLock, until deadline: ContinuousClock.Instant) throws {
        try perform(.submit(job, arguments), lock, deadline)
    }
    package func submitInterface(for uid: uid_t, arguments: [String], holding lock: LifecycleLock, until deadline: ContinuousClock.Instant) throws {
        try perform(.submitInterface(uid, arguments), lock, deadline)
    }
    package func removeAll(holding lock: LifecycleLock, until deadline: ContinuousClock.Instant) throws {
        try perform(.removeAll, lock, deadline)
    }
}
