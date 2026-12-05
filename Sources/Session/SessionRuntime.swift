import Darwin
import Dispatch
import Foundation
import Installation
import Model
import Networking
import SystemAccess
import Tunnel

package struct SessionDependencies: Sendable {
    package let root: StateRoot, clock: any SessionClock, signals: any SignalObserving, network: any NetworkControlling
    package let makeTunnel: @Sendable (Bool, @escaping @MainActor @Sendable (UInt64, TunnelEvent) -> Void) -> any TunnelControlling
    package let interface: any UserInterfaceHosting, jobs: any JobLaunching, executable: String

    package init(root: StateRoot, clock: any SessionClock, signals: any SignalObserving, network: any NetworkControlling,
                 makeTunnel: @escaping @Sendable (Bool, @escaping @MainActor @Sendable (UInt64, TunnelEvent) -> Void) -> any TunnelControlling,
                 interface: any UserInterfaceHosting, jobs: any JobLaunching, executable: String) {
        self.root = root
        self.clock = clock
        self.signals = signals
        self.network = network
        self.makeTunnel = makeTunnel
        self.interface = interface
        self.jobs = jobs
        self.executable = executable
    }
}

package protocol SignalObserving: Sendable {
    @MainActor func observe(_ signals: [Int32], ready: @escaping @MainActor () -> Void,
                            deliver: @escaping @MainActor (Int32) -> Void) -> AnyObject
}

package struct SystemSignals: SignalObserving {
    package init() {}

    @MainActor package func observe(_ signals: [Int32], ready: @escaping @MainActor () -> Void,
                                    deliver: @escaping @MainActor (Int32) -> Void) -> AnyObject {
        Observation(signals, ready: ready, deliver: deliver)
    }

    @MainActor private final class Observation {
        private var sources: [DispatchSourceSignal] = []
        private var saved: [(Int32, sigaction)] = []

        init(_ numbers: [Int32], ready: @escaping @MainActor () -> Void, deliver: @escaping @MainActor (Int32) -> Void) {
            let registered = DispatchGroup()
            for number in numbers {
                let source = DispatchSource.makeSignalSource(signal: number, queue: .main)
                registered.enter()
                source.setRegistrationHandler { registered.leave() }
                source.setEventHandler { [weak self] in
                    MainActor.assumeIsolated {
                        if let self, !self.saved.isEmpty { deliver(number) }
                    }
                }
                sources.append(source)
                source.activate()
            }
            registered.notify(queue: .main) { [self] in
                var ignore = sigaction()
                ignore.__sigaction_u.__sa_handler = SIG_IGN
                for number in numbers {
                    var previous = sigaction()
                    let result = sigaction(number, &ignore, &previous)
                    precondition(result == 0)
                    saved.append((number, previous))
                }
                ready()
            }
        }

        isolated deinit {
            for source in sources { source.cancel() }
            for (number, var previous) in saved {
                let result = sigaction(number, &previous, nil)
                precondition(result == 0)
            }
        }
    }
}

@MainActor private final class ForegroundConsole {
    private struct Writer {
        let descriptor: Int32, queue: DispatchQueue
        let slots = DispatchSemaphore(value: 64)

        func write(_ line: Data, group: DispatchGroup) {
            guard slots.wait(timeout: .now()) == .success else { return }
            queue.async(group: group) { [slots, descriptor] in
                slots.signal()
                try? FileIO.writeAll(line, to: descriptor)
            }
        }
    }

    private let output = Writer(descriptor: STDOUT_FILENO, queue: DispatchQueue(label: "cwru-ovpn.stdout"))
    private let error = Writer(descriptor: STDERR_FILENO, queue: DispatchQueue(label: "cwru-ovpn.stderr"))
    private let writes = DispatchGroup()
    private var finished = false

    func write(_ message: Message, level: ConsoleMessageLevel) {
        guard !finished else { return }
        (level == .error ? error : output).write(Data((message.text + "\n").utf8), group: writes)
    }

    func finish(until deadline: ContinuousClock.Instant, completion: @escaping @MainActor () -> Void) {
        finished = true
        let (events, end) = AsyncStream<Void>.makeStream()
        writes.notify(queue: .main) { end.finish() }
        Task {
            let timer = Task { try await ContinuousClock().sleep(until: deadline); end.finish() }
            for await _ in events {}
            timer.cancel()
            completion()
        }
    }
}

final class SessionOutput: Sendable {
    static let queue = DispatchQueue(label: "cwru-ovpn.output")
    let log: EventLog
    private let owner: Account, root: StateRoot
    init(owner: Account, root: StateRoot) {
        self.owner = owner
        self.root = root
        log = EventLog(owner: owner, root: root)
    }
    func publish(_ projection: StatusProjection?) {
        Self.queue.async { [self] in
            if let projection {
                do { try StatusStore.write(projection, for: owner, in: root) }
                catch { log.append(.note(Message(error), phase: projection.phase)) }
            } else { StatusStore.remove(for: owner, in: root) }
        }
    }
    func append(_ entry: LogEntry) { Self.queue.async { [log] in log.append(entry) } }
}

@MainActor package final class SessionRuntime {
    private let console: ForegroundConsole?
    private let dependencies: SessionDependencies, owner: Account, lock: LifecycleLock
    private let output: SessionOutput, finishing = DispatchGroup()
    private let launch: MessageChannel<LaunchRequest, LaunchReply>?
    private var machine: SessionMachine, control: ControlServer?, signals: AnyObject?
    private var assertion: SleepAssertion?, timers: [TimerID: Task<Void, Never>] = [:], networkTask: Task<Void, Never>?
    private lazy var tunnel = dependencies.makeTunnel(machine.foreground && machine.intent.verbosity == .debug) { [self] instance, event in
        receive(.tunnel(instance: instance, event))
    }

    package init(intent: ConnectIntent, owner: Account, lock: LifecycleLock, launch: MessageChannel<LaunchRequest, LaunchReply>?,
                 foreground: Bool, dependencies: SessionDependencies) throws {
        console = foreground ? ForegroundConsole() : nil
        self.dependencies = dependencies
        self.owner = owner
        self.lock = lock
        self.launch = launch
        output = SessionOutput(owner: owner, root: dependencies.root)
        machine = try SessionMachine(session: UUID(), intent: intent, foreground: foreground, stamp: Invoker.currentStamp(),
                                     startedAt: dependencies.clock.wallNow, installedExecutable: dependencies.root.executable.path(percentEncoded: false))
    }

    package func start() {
        signals = dependencies.signals.observe([SIGINT, SIGTERM, SIGHUP], ready: { [self] in startSession() }) { [self] number in
            if machine.foreground || number != SIGHUP { receive(.signal(number)) }
        }
    }

    private func startSession() {
        _ = tunnel
        launch?.activate { [self] frame in
            MainActor.assumeIsolated {
                if case .cancel = frame.message { receive(.launcherCancel) }
                else { launch?.close() }
            }
        } onClose: { [self] in MainActor.assumeIsolated { receive(.launcherGone) } }
        for command in machine.takeCommands() { executeCommand(command) }
        if machine.foreground && machine.intent.verbosity == .debug {
            let file = dependencies.root.userState(of: owner).appending(path: StateRoot.eventLogName, directoryHint: .notDirectory)
            emit(.debug, "Event log: \(path: file.path(percentEncoded: false))")
        }
    }

    package func receive(_ event: SessionEvent) {
        for command in machine.handle(event, at: dependencies.clock.now, wallNow: dependencies.clock.wallNow) { executeCommand(command) }
    }

    nonisolated private func post(_ event: SessionEvent) { DispatchQueue.main.async { self.receive(event) } }

    @discardableResult private func effect(_ body: @escaping @Sendable () async -> SessionEvent) -> Task<Void, Never> {
        Task.detached { [self] in post(await body()) }
    }

    private func prepare() {
        let network = dependencies.network, root = dependencies.root, session = machine.session, intent = machine.intent
        Task.detached { [self, owner] in
            do {
                let profile = try OpenVPNProfile.prepare(ProfileApproval.approvedProfile(for: owner, in: root))
                let physical = try await network.open(session: session, owner: owner.uid, mode: intent.tunnelMode)
                try SystemEvents.observePower(queue: DispatchQueue(label: "cwru-ovpn.power")) { [self] in post(.power($0)) }
                DispatchQueue.main.async { [self] in
                    do {
                        control = try ControlServer(root: root, lock: lock, session: session, executable: dependencies.executable) { [self] in receive($0) }
                        receive(.prepared(Preparation(profile: profile, physical: physical)))
                    } catch { receive(.preparationFailed(Message(error))) }
                }
                for await change in await network.changes() { await receive(.networkChanged(change)) }
            } catch { post(.preparationFailed(Message(error))) }
        }
    }

    private func executeCommand(_ command: SessionCommand) {
        let deps = dependencies, network = deps.network, clock = deps.clock
        let bootstrap = machine.intent.configuration.dnsBootstrapServers
        switch command {
        case .prepare: prepare()
        case .startWatchdog:
            let deadline = clock.now + .seconds(30), session = machine.session
            finishing.enter()
            DispatchQueue.global().async { [self, lock, finishing] in
                defer { finishing.leave() }
                do { try deps.jobs.submit(.watchdog, arguments: [deps.executable, "watchdog", "--session", session.uuidString], holding: lock, until: deadline) }
                catch { post(.watchdogLost) }
            }
        case .startInterface:
            deps.interface.start(for: owner, session: machine.session, holding: lock) { [self] in post($0) }
        case .retireWatchdog: control?.retireWatchdog()
        case .ui(let update): deps.interface.send(update)
        case .finishInterface(let alert):
            finishing.enter()
            deps.interface.finish(alert, until: .now + .seconds(2)) { [finishing] in finishing.leave() }
        case .launch(let reply): launch?.send(reply)
        case .control(let id, let reply, let close): control?.reply(reply, to: id, close: close)
        case .publish(let projection): output.publish(projection)
        case .log(let entry): output.append(entry)
        case .emit(let level, let message): emit(level, message)
        case .sleepAssertion(let prevent):
            do { assertion = try prevent ? SleepAssertion(reason: "CWRU OpenVPN") : nil }
            catch { output.append(.note(Message(error), phase: nil)) }
        case .setTransportInterface(let index): tunnel.setPhysicalInterface(index: index)
        case .startTunnel(let instance, let address):
            do { try tunnel.start(instance: instance, profile: machine.preparation!.profile.connectContent, serverOverride: address) }
            catch { post(.tunnelStartFailed(instance: instance, Message(error))) }
        case .reconnectTunnel(let instance): tunnel.reconnect(instance: instance, afterSeconds: 0)
        case .stopTunnel(let instance): tunnel.stop(instance: instance)
        case .resolveEndpoint(let instance, let request, let allowed): tunnel.resolveEndpoint(instance: instance, request: request, allowed: allowed)
        case .protectTransport(let request, let address):
            networkTask = effect { .transportProtected(request: request, await network.protectTransport(address)) }
        case .enforce(let transaction, let mode, let snapshot, let pending):
            networkTask = effect { .enforced(transaction: transaction, await network.enforce(mode, tunnel: snapshot, signInPending: pending)) }
        case .installBootstrap(let generation):
            networkTask = effect {
                do { try await network.installBootstrapResolvers(bootstrap); return .bootstrapInstalled(generation: generation, error: nil) }
                catch { return .bootstrapInstalled(generation: generation, error: Message(error)) }
            }
        case .cancelNetwork: networkTask?.cancel()
        case .checkSignInDNS(let generation, let host):
            effect { .signInDNSChecked(generation: generation, sinkholed: Self.sinkholed(host, dualStack: true)) }
        case .resolveGateway(let attempt, let host, let check):
            effect {
                let sinkhole = check && Self.sinkholed(host, dualStack: false)
                var result: String?
                if !check || sinkhole {
                    for server in bootstrap {
                        result = HostResolver.bootstrap(host: host, server: server, timeoutSeconds: 1).first {
                            !HostResolver.isUnusable($0)
                        }
                        if result != nil { break }
                    }
                }
                return .gatewayResolved(attempt: attempt, sinkholed: sinkhole, address: result)
            }
        case .probe(let generation, let snapshot): effect { .probed(generation: generation, reachableHost: await network.probe(snapshot)) }
        case .withdrawDNS: effect { .dnsWithdrawn(await network.withdrawDNS()) }
        case .restore: effect { .restored(await network.restore(renewDHCP: false)) }
        case .retire(let keep):
            SessionOutput.queue.async { [self] in
                Task.detached { [self] in
                    do { try await network.retire(keepingEmptyJournal: keep); post(.retired(nil)) }
                    catch { post(.retired(Message(error))) }
                }
            }
        case .arm(let id, let token, let deadline):
            timers[id]?.cancel()
            timers[id] = Task.detached { [self] in
                do { try await clock.sleep(until: deadline); post(.timer(id, token: token)) } catch {}
            }
        case .cancel(let id): timers.removeValue(forKey: id)?.cancel()
        case .exit(let status):
            let deadline = ContinuousClock.now + .seconds(2)
            if let console {
                finishing.enter()
                console.finish(until: deadline) { [finishing] in finishing.leave() }
            }
            if let launch {
                finishing.enter()
                launch.finish(until: deadline) { [finishing] in finishing.leave() }
            }
            finishing.notify(queue: SessionOutput.queue) { @Sendable [log = output.log, lock, control] in
                let leave: @Sendable () -> Void = {
                    withExtendedLifetime(lock) {
                        fflush(nil)
                        _exit(status)
                    }
                }
                if let control {
                    do { try LocalSocket.unlink(name: StateRoot.controlSocketName, in: deps.root) }
                    catch { log.append(.note(Message(error), phase: nil)) }
                    DispatchQueue.main.async {
                        control.finish(until: .now + .seconds(2), completion: leave)
                    }
                } else { leave() }
            }
        }
    }

    private func emit(_ level: ConsoleMessageLevel, _ message: Message) {
        if machine.intent.verbosity.includes(level) { console?.write(message, level: level) }
    }

    private nonisolated static func sinkholed(_ host: String, dualStack: Bool) -> Bool {
        guard let answers = HostResolver.system(host: host, dualStack: dualStack, timeoutSeconds: 1) else { return false }
        return !answers.isEmpty && answers.allSatisfy(HostResolver.isUnusable)
    }
}
