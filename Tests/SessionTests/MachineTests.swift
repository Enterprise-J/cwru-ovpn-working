import Foundation
import Model
import Networking
@testable import Session
import SystemAccess
import TestSupport
import Testing
@testable import Tunnel

struct MachineRun {
    static let physical = PhysicalNetwork(gateway: "192.0.2.1", interface: "en0", index: 4)
    static let health = HealthInputs(tunnelName: "utun3", tunnelIndex: 9, vpnIPv4: "129.22.1.9", vpnIPv6: nil,
                                    physicalInterface: "en0", physicalGateway: "192.0.2.1", physicalServiceID: "wifi",
                                    baselineServers: [], baselineSearchDomains: [], baselineDefaultSearchDomains: [],
                                    pushedServers: [], pushedSearchDomains: [], fullServers: [], transportAddresses: [])
    let clock = ManualClock()
    let preparation: Preparation
    var machine: SessionMachine
    var now: ContinuousClock.Instant, wall: Date
    var output: [SessionCommand]

    init(mode: AppTunnelMode = .split, config: AppConfig = .defaults, host: String = "vpn.case.edu", foreground: Bool = false) {
        now = clock.now
        wall = clock.wallNow
        let intent = ConnectIntent(owner: 501, profilePath: "/profile", configFilePath: "/café", configuration: config,
                                   verbosity: .daily, tunnelMode: mode)
        machine = SessionMachine(session: UUID(), intent: intent, foreground: foreground,
                                 stamp: ProcessStamp(pid: 123, startSeconds: 1, startMicroseconds: 2), startedAt: wall)
        preparation = Preparation(profile: PreparedProfile(connectContent: "", firstRemoteHost: host), physical: Self.physical)
        output = machine.takeCommands()
    }

    @discardableResult mutating func send(_ event: SessionEvent) -> [SessionCommand] {
        output = machine.handle(event, at: now, wallNow: wall)
        return output
    }

    mutating func elapse(_ seconds: Int) {
        clock.advance(by: .seconds(seconds))
        now = clock.now
        wall = clock.wallNow
    }

    @discardableResult mutating func tunnel(_ event: TunnelEvent) -> [SessionCommand] { send(.tunnel(instance: machine.instance, event)) }

    mutating func start() {
        send(.prepared(preparation))
        send(.watchdogArmed)
        send(.interfaceReady(nil))
    }

    @discardableResult mutating func enforce(_ result: EnforceResult) -> [SessionCommand] {
        send(.enforced(transaction: machine.transaction, result))
    }

    mutating func connect() {
        start()
        tunnel(.connected(Fixtures.tunnel))
        enforce(.ok(Self.health))
    }

    @discardableResult mutating func request(_ mode: AppTunnelMode, _ id: UInt64) -> [SessionCommand] {
        send(.control(ClientID(raw: id), .connect(mode: mode, configPath: nil)))
    }

    @discardableResult mutating func fire(_ timer: TimerID) throws -> [SessionCommand] {
        let token = try #require(machine.timers[timer])
        return send(.timer(timer, token: token))
    }

    mutating func retireWorker() {
        send(.dnsWithdrawn(nil))
        tunnel(.stopped)
        send(.restored(nil))
        send(.retired(nil))
    }

    mutating func auth(_ info: String = "") {
        tunnel(.state(.authPending, name: "AUTH_PENDING", info: info, isError: false, isFatal: false))
    }
}

struct MachineTests {
    @Test func startupAndFinish() throws {
        var run = MachineRun()
        #expect(run.output == [.prepare, .publish(run.machine.lastProjection), .emit(.info, "Starting VPN in split-tunnel mode.")])
        #expect(run.send(.prepared(run.preparation)) == [.startWatchdog, .startInterface])
        #expect(run.send(.interfaceReady(nil)).isEmpty)
        run.send(.watchdogArmed)
        #expect(run.output.starts(with: [.setTransportInterface(4), .log(.sessionStart(profilePath: "/profile")),
                                        .startTunnel(instance: 1, serverOverride: nil)]))
        run.tunnel(.connected(Fixtures.tunnel))
        let a = ClientID(raw: 1), b = ClientID(raw: 2)
        run.send(.control(a, .stop))
        #expect(run.output.contains(.cancelNetwork))
        #expect(run.send(.control(b, .stop)) == [.control(b, .stopping, close: false)])
        #expect(run.enforce(.ok(MachineRun.health)) == [.withdrawDNS])
        run.send(.dnsWithdrawn("withdrawal failed"))
        #expect(run.output.contains(.stopTunnel(instance: 1)))
        run.tunnel(.stopped)
        #expect(run.output.suffix(1) == [.restore])
        #expect(run.send(.restored(nil)) == [.publish(nil), .retire(keepEmpty: false)])
        #expect(run.send(.retired(nil)) == [.control(a, .stopped(recovery: nil), close: true),
                                           .control(b, .stopped(recovery: nil), close: true), .launch(.outcome(.stopped)),
                                           .finishInterface(nil), .retireWatchdog, .exit(0)])
    }

    @Test func preparationAndCleanupFailures() {
        for armed in [false, true] {
            var run = MachineRun()
            run.send(.prepared(run.preparation))
            if armed { run.send(.watchdogArmed) }
            run.send(.interfaceReady("helper failed"))
            #expect(run.output.last == (armed ? .restore : .retire(keepEmpty: false)))
            if armed { run.send(.restored(nil)) }
            #expect(run.send(.retired(nil)).contains(.launch(.outcome(.failed("helper failed")))))
        }
        for recover in [false, true] {
            var run = MachineRun()
            run.connect()
            run.send(.power(.didWake))
            run.send(.dnsWithdrawn(nil))
            run.tunnel(.stopped)
            run.send(.restored(recover ? "restore failed" : nil))
            if !recover { run.send(.retired("retire failed")) }
            #expect(run.output.last == .exit(1))
            #expect(run.output.contains { if case .finishInterface(let alert?) = $0 { return alert.message.text.contains("disconnect --force") }; return false })
            if recover { #expect(run.output.contains { if case .publish(let p?) = $0 { return p.phase == .recoveryRequired }; return false }) }
        }
        var run = MachineRun()
        run.send(.preparationFailed("bad profile"))
        #expect(run.output.last == .retire(keepEmpty: false))
    }

    @Test func newerConfigurationAndCancellation() {
        var run = MachineRun()
        run.start()
        run.tunnel(.connected(Fixtures.tunnel))
        let newer = TunnelSnapshot(name: "utun5", index: 11, vpnIPv4: nil, vpnIPv6: nil, serverHost: "vpn.case.edu",
                                   serverIP: "192.0.2.8", dns: Fixtures.tunnel.dns)
        #expect(run.tunnel(.connected(newer)) == [.cancelNetwork])
        #expect(run.enforce(.cancelled) == [.enforce(transaction: 2, .split, newer, signInPending: false)])
        run.send(.launcherCancel)
        run.enforce(.ok(MachineRun.health))
        run.retireWorker()
        #expect(run.output.contains(.launch(.outcome(.cancelled))))
        #expect(run.output.last == .exit(1))
    }

    @Test func startupEnforcement() throws {
        for result in [EnforceResult.settling("settling"), .failed("failure"), .tunnelMissing] {
            var run = MachineRun()
            run.start()
            run.tunnel(.connected(Fixtures.tunnel))
            run.enforce(result)
            #expect(run.machine.stop?.failure?.text.hasPrefix("Could not complete the split-tunnel configuration:") == true)
        }
        var run = MachineRun()
        run.connect()
        let projection = try #require(run.machine.lastProjection)
        let view = try #require(run.machine.lastView)
        #expect(run.output.starts(with: [.publish(projection), .launch(.outcome(.connected)), .ui(.status(view)), .sleepAssertion(true)]))
        #expect(run.output.last == .emit(.info, "Connected."))
        #expect(run.send(.launcherCancel).isEmpty)
        #expect(run.send(.launcherGone).isEmpty)
    }

    @Test func overrunAndHandoff() throws {
        var run = MachineRun()
        run.connect()
        for n in 0..<5 {
            if n > 0 { run.elapse(5) }
            run.tunnel(.localTransportFailure)
        }
        run.send(.dnsWithdrawn(nil))
        try run.fire(.workerStop)
        #expect(run.machine.workerLive && run.machine.workerOverrun)
        #expect(run.output.last == .restore)
        run.send(.restored(nil))
        #expect(run.send(.retired(nil)).last == .exit(1))
        #expect(run.machine.instance == 1)
    }

    @Test func floodAndWaiterLifetime() {
        var run = MachineRun()
        run.start()
        for id in 1...10_000 {
            let mode: AppTunnelMode = id.isMultiple(of: 2) ? .split : .full
            run.request(mode, UInt64(id))
            #expect(run.machine.pending?.waiters.isEmpty != false)
        }
        run.tunnel(.connected(Fixtures.tunnel))
        run.enforce(.ok(MachineRun.health))
        run.request(.full, 0)
        for id in 1...10_000 {
            run.request(.full, UInt64(id))
            run.send(.controlGone(ClientID(raw: UInt64(id))))
        }
        #expect(run.machine.applying?.waiters == [ClientID(raw: 0)])
        #expect(run.enforce(.ok(MachineRun.health)).contains(.control(ClientID(raw: 0), .applied(.full), close: true)))
    }
}

private struct Permutations {
    enum Effect: Hashable {
        case prepare, watchdog, interface, gateway(UInt64), dns(UInt64), install(UInt64), enforcement(UInt64)
        case protection(UInt64), probe(UInt64), withdraw, restore, retire
        var mutatesNetwork: Bool {
            switch self {
            case .install, .enforcement, .protection, .withdraw, .restore: true
            default: false
            }
        }
    }

    struct Violation: Error, CustomStringConvertible {
        let description: String
        init(_ description: String) { self.description = description }
    }

    var run = MachineRun()
    var outstanding = Set<Effect>()
    var timers: [TimerID: (token: UInt64, deadline: ContinuousClock.Instant)] = [:]
    var tearingDown = false
    var armed = false, worker: UInt64?, lastInstance: UInt64 = 0, stopped = false, connected = false
    var outcome = false, finished = false, cancelled = false
    var staleTimers: [TimerID: UInt64] = [:]
    var endpoint: UInt64?, nextRequest: UInt64 = 1, nextClient: UInt64 = 1
    var mode = AppTunnelMode.split

    init() throws {
        try observe(run.output, allowedRequest: nil)
    }

    mutating func observe(_ commands: [SessionCommand], allowedRequest: UInt64?) throws {
        var bound = false
        for command in commands {
            let effect: Effect
            switch command {
            case .prepare: effect = .prepare
            case .startWatchdog: effect = .watchdog
            case .startInterface: effect = .interface
            case .resolveGateway(let id, _, _): effect = .gateway(id)
            case .checkSignInDNS(let id, _): effect = .dns(id)
            case .installBootstrap(let id): effect = .install(id)
            case .enforce(let id, _, _, _): effect = .enforcement(id)
            case .protectTransport(let id, _):
                guard id == endpoint else { throw Violation("Protected a different endpoint") }
                effect = .protection(id)
            case .withdrawDNS: effect = .withdraw
            case .restore: effect = .restore
            case .retire: effect = .retire
            case .probe(let id, _): effect = .probe(id)
            case .startTunnel(let id, _):
                guard worker == nil else { throw Violation("Started a second worker") }
                lastInstance = id
                worker = id
                continue
            case .stopTunnel(let id):
                guard worker == id else { throw Violation("Stopped the wrong worker") }
                endpoint = nil
                continue
            case .resolveEndpoint(let id, let request, let allow):
                guard id == lastInstance && request == endpoint else { throw Violation("Duplicate or unrequested endpoint answer") }
                if allow && (!bound || stopped || request != allowedRequest || worker != id) {
                    throw Violation("Allowed an endpoint without its current ready result and bind")
                }
                endpoint = nil
                continue
            case .setTransportInterface: bound = true; continue
            case .arm(let id, let token, let deadline):
                if let previous = timers[id] { staleTimers[id] = previous.token }
                timers[id] = (token, deadline)
                continue
            case .cancel(let id):
                staleTimers[id] = timers.removeValue(forKey: id)?.token
                continue
            case .cancelNetwork: cancelled = true; continue
            case .launch(.outcome(let value)):
                guard !outcome, !stopped || value != .connected else { throw Violation("Invalid startup outcome") }
                outcome = true
                continue
            case .publish(let projection):
                tearingDown = projection == nil || projection?.phase == .disconnecting || projection?.phase == .recoveryRequired
                connected = projection?.phase == .connected
                if let published = projection?.mode { mode = published }
                continue
            case .exit:
                guard endpoint == nil else { throw Violation("Exited with an unanswered endpoint") }
                finished = true
                continue
            default: continue
            }
            if effect.mutatesNetwork && (!armed || outstanding.contains(where: \.mutatesNetwork)) {
                throw Violation("Network command before arming or before completion: \(effect)")
            }
            outstanding.insert(effect)
        }
        if let endpoint, !outstanding.contains(where: \.mutatesNetwork) && worker != nil {
            throw Violation("Endpoint \(endpoint) stranded without work")
        }
    }

    mutating func step(_ event: SessionEvent) throws {
        var completed: Effect?, ready: UInt64?
        switch event {
        case .prepared: completed = .prepare
        case .preparationFailed: completed = .prepare; stopped = true
        case .watchdogArmed: completed = .watchdog; armed = true
        case .interfaceReady(let error): completed = .interface; if error != nil { stopped = true }
        case .watchdogLost: completed = .watchdog; stopped = true
        case .interfaceLost, .signal, .interface(.disconnect): stopped = true
        case .control(_, .stop): stopped = true; nextClient += 1
        case .control: nextClient += 1
        case .power(.didWake) where connected: stopped = true
        case .launcherCancel where !outcome: stopped = true
        case .tunnel(_, .endpoint(let request, _)): endpoint = request; nextRequest += 1
        case .tunnel(_, .stopped): worker = nil; if !tearingDown { stopped = true }
        case .tunnel(_, .state(_, _, _, _, true)): stopped = true
        case .gatewayResolved(let id, _, _): completed = .gateway(id)
        case .signInDNSChecked(let id, _): completed = .dns(id)
        case .bootstrapInstalled(let id, _): completed = .install(id)
        case .probed(let id, _): completed = .probe(id)
        case .enforced(let id, _): completed = .enforcement(id)
        case .transportProtected(let id, let result):
            completed = .protection(id)
            if case .ready = result { ready = id }
        case .dnsWithdrawn: completed = .withdraw
        case .restored: completed = .restore
        case .retired: completed = .retire
        case .timer(let id, _):
            if let due = timers.removeValue(forKey: id) {
                staleTimers[id] = due.token
                if due.deadline > run.now { run.now = due.deadline }
            }
        default: break
        }
        if let completed {
            outstanding.remove(completed)
            if completed.mutatesNetwork { cancelled = false }
        }
        let commands = run.send(event)
        if commands.contains(where: { command in
            if case .log(.note(let reason, _)) = command { return reason.text.hasPrefix("Stopping VPN: ") }
            return false
        }) { stopped = true }
        try observe(commands, allowedRequest: ready)
    }

    func possible() -> [SessionEvent] {
        let id = ClientID(raw: nextClient)
        var events: [SessionEvent] = [.control(id, .stop), .control(id, .connect(mode: mode.opposite, configPath: nil)), .launcherCancel,
                                      .signal(15), .interface(.disconnect), .interface(.selectMode(mode.opposite)), .watchdogLost,
                                      .interfaceLost, .power(.didWake)]
        if let worker {
            events += [.tunnel(instance: worker, .stopped), .tunnel(instance: worker, .connected(Fixtures.tunnel)),
                       .tunnel(instance: worker, .state(.other, name: "FATAL", info: "", isError: true, isFatal: true))]
            if endpoint == nil { events.append(.tunnel(instance: worker, .endpoint(request: nextRequest, address: "192.0.2.2"))) }
        }
        for effect in outstanding {
            switch effect {
            case .prepare: events += [.prepared(run.preparation), .preparationFailed("prepare failed")]
            case .watchdog: events.append(.watchdogArmed)
            case .interface: events += [.interfaceReady(nil), .interfaceReady("interface failed")]
            case .gateway(let id): events += [.gatewayResolved(attempt: id, sinkholed: true, address: "192.0.2.4"),
                                               .gatewayResolved(attempt: id, sinkholed: false, address: nil)]
            case .dns(let id): events += [false, true].map { .signInDNSChecked(generation: id, sinkholed: $0) }
            case .install(let id): events += [nil, Message("install failed")].map { .bootstrapInstalled(generation: id, error: $0) }
            case .enforcement(let id):
                let results: [EnforceResult] = [.ok(MachineRun.health), .migrated(MachineRun.health, physicalIndex: 5, transportAffecting: true),
                                                .settling("settling"), .tunnelMissing, .failed("apply failed")]
                events += (results + (cancelled ? [.cancelled] : [])).map { .enforced(transaction: id, $0) }
            case .protection(let id):
                let results: [TransportProtection] = [.ready(MachineRun.physical, transportAddresses: ["192.0.2.2"], migrated: false),
                                                       .ready(MachineRun.physical, transportAddresses: ["192.0.2.2"], migrated: true), .refused("refused")]
                events += (results + (cancelled ? [.cancelled] : [])).map { .transportProtected(request: id, $0) }
            case .probe(let id): events += [nil, "192.0.2.1"].map { .probed(generation: id, reachableHost: $0) }
            case .withdraw: events += [.dnsWithdrawn(nil), .dnsWithdrawn("withdraw failed")]
            case .restore: events += [.restored(nil), .restored("restore failed")]
            case .retire: events += [.retired(nil), .retired("retire failed")]
            }
        }
        events += timers.map { .timer($0.key, token: $0.value.token) }
        return events
    }

    func search(_ depth: Int) throws {
        guard !finished else { return }
        if lastInstance > 1 {
            var copy = run
            for input in [TunnelEvent.stopped, .connected(Fixtures.tunnel), .endpoint(request: nextRequest, address: "192.0.2.2")] {
                let commands = copy.send(.tunnel(instance: lastInstance - 1, input))
                guard commands.count == 1, case .log = commands[0] else { throw Violation("Acted on stale worker") }
            }
        }
        for (id, stale) in staleTimers {
            var copy = run
            guard copy.send(.timer(id, token: stale)).isEmpty else { throw Violation("Acted on stale timer") }
        }
        guard depth > 0 else { return }
        for event in possible() {
            var branch = self
            do {
                try branch.step(event)
                try branch.search(depth - 1)
            } catch { throw Violation("\(event) → \(error)") }
        }
    }
}

extension MachineTests {
    @Test func permutationDriver() throws {
        var seed = try Permutations()
        var seeds = [seed]
        try seed.step(.prepared(seed.run.preparation))
        try seed.step(.watchdogArmed)
        seeds.append(seed)
        try seed.step(.interfaceReady(nil))
        seeds.append(seed)
        var auth = seed
        try auth.step(.tunnel(instance: 1, .state(.authPending, name: "AUTH_PENDING", info: "", isError: false, isFatal: false)))
        seeds.append(auth)
        try seed.step(.tunnel(instance: 1, .connected(Fixtures.tunnel)))
        seeds.append(seed)
        try seed.step(.enforced(transaction: 1, .ok(MachineRun.health)))
        seeds.append(seed)
        var audit = seed
        try audit.step(.networkChanged(.configuration))
        #expect(audit.outstanding.contains(.enforcement(2)))
        seeds.append(audit)
        var switching = seed
        try switching.step(.control(ClientID(raw: 99), .connect(mode: .full, configPath: nil)))
        #expect(switching.run.machine.work == .enforce(.applying))
        seeds.append(switching)
        try switching.step(.enforced(transaction: 2, .failed("switch failed")))
        #expect(switching.run.machine.work == .enforce(.rollback))
        seeds.append(switching)
        var protecting = seed
        try protecting.step(.tunnel(instance: 1, .endpoint(request: 1, address: "192.0.2.2")))
        #expect(protecting.outstanding.contains(.protection(1)))
        seeds.append(protecting)
        for restart in [false, true] {
            var teardown = seed
            if restart {
                for n in 0..<5 {
                    if n > 0 { teardown.run.elapse(5) }
                    try teardown.step(.tunnel(instance: 1, .localTransportFailure))
                }
            } else { try teardown.step(.control(ClientID(raw: 77), .stop)) }
            #expect(teardown.run.machine.restart == (restart ? .managed : nil) && teardown.outstanding.contains(.withdraw))
            seeds.append(teardown)
            try teardown.step(.dnsWithdrawn(nil))
            #expect(teardown.timers[.workerStop] != nil)
            seeds.append(teardown)
            try teardown.step(.tunnel(instance: 1, .stopped))
            #expect(teardown.outstanding.contains(.restore))
            seeds.append(teardown)
            try teardown.step(.restored(nil))
            #expect(teardown.outstanding.contains(.retire))
            seeds.append(teardown)
        }
        for seed in seeds { try seed.search(3) }
    }
}


extension MachineTests {
    @Test func fatalEventsAndDetachedAlerts() {
        let cases: [(TunnelEvent, Message?)] = [
            (.state(.authFailed, name: "AUTH_FAILED", info: "never copy this", isError: true, isFatal: true),
             "VPN disconnected because authentication failed. Reconnect to sign in again."),
            (.state(.sessionExpired, name: "SESSION_EXPIRED", info: "never copy this", isError: true, isFatal: true),
             "VPN disconnected because the server-side session expired. Reconnect to sign in again."),
            (.state(.other, name: "CORE_EXIT", info: "never copy this", isError: true, isFatal: true),
             "VPN disconnected because the OpenVPN worker stopped unexpectedly. Reconnect to try again."),
            (.state(.other, name: "CORE_STATUS", info: "never copy this", isError: true, isFatal: true),
             "VPN disconnected after fatal OpenVPN event CORE_STATUS."),
            (.state(.disconnected, name: "DISCONNECTED", info: "", isError: false, isFatal: false), nil),
            (.rejected("Invalid tunnel snapshot."), "Invalid tunnel snapshot.")
        ]
        for (event, message) in cases {
            for foreground in [true, false] {
                var run = MachineRun(foreground: foreground)
                run.connect()
                run.tunnel(event)
                if case .state(_, let name, _, let isError, let fatal) = event {
                    #expect(run.output.contains(.log(.event(name: name, isError: isError, isFatal: fatal, phase: .connected))))
                }
                if let message { #expect(run.output.contains(.emit(.error, message)) == foreground) }
                run.retireWorker()
                let alert = foreground ? nil : message.map { Alert(style: .critical, message: $0) }
                #expect(run.output.contains(.finishInterface(alert)) && run.output.last == .exit(message == nil ? 0 : 1))
            }
        }
    }

    @Test func stopBetweenRestartAndRetirement() {
        var run = MachineRun()
        run.start()
        run.auth()
        run.tunnel(.info("WEB_AUTH::https://cwru.openvpn.com/"))
        run.send(.interface(.retrySignIn))
        run.send(.dnsWithdrawn(nil))
        run.tunnel(.stopped)
        run.send(.restored(nil))
        #expect(run.output == [.retire(keepEmpty: true)])
        run.send(.interface(.disconnect))
        #expect(run.send(.retired(nil)) == [.publish(nil), .retire(keepEmpty: false)])
        #expect(run.send(.retired(nil)) == [.launch(.outcome(.stopped)), .finishInterface(nil), .retireWatchdog, .exit(0)])
    }

    @Test func countdownAndWake() throws {
        var run = MachineRun()
        run.start()
        run.send(.power(.didWake))
        #expect(run.machine.stop == nil)
        run.tunnel(.connected(Fixtures.tunnel))
        run.enforce(.ok(MachineRun.health))
        let token = try #require(run.machine.timers[.countdown])
        #expect(run.output.contains(.arm(.countdown, token: token, run.now + .seconds(43_140))))
        run.elapse(43_140)
        try run.fire(.countdown)
        #expect(run.output == [.ui(.alert(Alert(style: .informational, message: "The estimated session time has elapsed. The server may end the connection soon.")))])
        run.send(.power(.willSleep))
        run.send(.power(.didWake))
        run.retireWorker()
        #expect(run.output.contains(.finishInterface(Alert(style: .critical, message: "VPN disconnected because your Mac slept. Reconnect when you are back online."))))
    }
}
