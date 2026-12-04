import Foundation
import Model
import Networking
@testable import Session
import TestSupport
import Testing
@testable import Tunnel

struct MachineRun {
    static let physical = PhysicalNetwork(gateway: "192.0.2.1", interface: "en0", index: 4)
    static let migratedPhysical = PhysicalNetwork(gateway: "192.0.2.6", interface: "en1", index: 8)
    static let health = inputs(for: Fixtures.tunnel)
    static func inputs(for tunnel: TunnelSnapshot) -> HealthInputs {
        HealthInputs(tunnelName: tunnel.name, tunnelIndex: tunnel.index, vpnIPv4: tunnel.vpnIPv4, vpnIPv6: tunnel.vpnIPv6,
                     physicalInterface: "en0", physicalGateway: "192.0.2.1", physicalServiceID: "wifi",
                     baselineServers: [], baselineSearchDomains: [], baselineDefaultSearchDomains: [],
                     pushedServers: [], pushedSearchDomains: [], fullServers: [], transportAddresses: [])
    }
    static let stamp = ProcessStamp(pid: 123, startSeconds: 1, startMicroseconds: 2)
    static let installedExecutable = "/opt/cwru ovpn/cwru-ovpn"
    static let reconnecting = TunnelEvent.state(.reconnecting, name: "RECONNECTING", info: "", isError: false, isFatal: false)
    static let authPending = TunnelEvent.state(.authPending, name: "AUTH_PENDING", info: "", isError: false, isFatal: false)
    static let assignIP = TunnelEvent.state(.assignIP, name: "ASSIGN_IP", info: "", isError: false, isFatal: false)
    static let newer = TunnelSnapshot(name: "utun5", index: 11, vpnIPv4: nil, vpnIPv6: nil,
                                              serverHost: "new.case.edu", serverIP: "192.0.2.8", dns: Fixtures.tunnel.dns)
    static let sameHostReplacement = TunnelSnapshot(name: "utun5", index: 11, vpnIPv4: nil, vpnIPv6: nil,
                                                     serverHost: Fixtures.tunnel.serverHost, serverIP: "192.0.2.8", dns: Fixtures.tunnel.dns)
    static let retiredHealth: HealthInputs = {
        var stale = MachineRun.health
        stale.transportAddresses = ["192.0.2.77"]
        return stale
    }()
    static var obsoleteResults: [EnforceResult] {
        [.ok(retiredHealth), .migrated(retiredHealth, physicalIndex: 8, transportAffecting: false), .settling("settling"),
                .tunnelMissing, .failed("obsolete failure"), .cancelled]
    }

    let session = UUID()
    let preparation: Preparation
    var machine: SessionMachine
    var now: ContinuousClock.Instant, wall: Date
    var output: [SessionCommand]
    enum Issuance: Hashable {
        case prepare, watchdog, interface, worker, workerStop, enforcement, probe, gateway, signIn, dnsCheck, bootstrap, protection
        case withdrawal, restore, retirement, timer(TimerID)
    }
    private(set) var issued: [Issuance: UInt64] = [:]
    private var lastIssuedReconnect: ContinuousClock.Instant?

    init(mode: AppTunnelMode = .split, config: AppConfig = .defaults, host: String = "vpn.case.edu", foreground: Bool = false) {
        let clock = ManualClock()
        now = clock.now
        wall = clock.wallNow
        let intent = ConnectIntent(owner: 501, profilePath: "/profile", configFilePath: "/café", configuration: config,
                                   verbosity: .daily, tunnelMode: mode)
        machine = SessionMachine(session: session, intent: intent, foreground: foreground,
                                 stamp: Self.stamp, startedAt: wall, installedExecutable: Self.installedExecutable)
        preparation = Preparation(profile: PreparedProfile(connectContent: "", firstRemoteHost: host), physical: Self.physical)
        output = machine.takeCommands()
        let initial = StatusProjection(session: session, controller: Self.stamp, phase: .connecting, mode: mode,
                                       startedAt: wall, configFilePath: intent.configFilePath, profilePath: intent.profilePath)
        #expect(output == [.prepare, .publish(initial), .emit(.info, "Starting VPN in \(mode.modeDescription) mode.")])
        capture(output)
    }

    private mutating func capture(_ commands: [SessionCommand]) {
        for command in commands {
            switch command {
            case .prepare: issued[.prepare] = 0
            case .startWatchdog: issued[.watchdog] = 0
            case .startInterface: issued[.interface] = 0
            case .startTunnel(let id, _): issued[.worker] = id
            case .stopTunnel(let id): issued[.workerStop] = id
            case .enforce(let id, _, _, _):
                #expect(issued[.enforcement] == nil)
                issued[.enforcement] = id
            case .reconnectTunnel: lastIssuedReconnect = now
            case .probe(let generation, _): issued[.probe] = generation
            case .resolveGateway(let attempt, _, _): issued[.gateway] = attempt
            case .checkSignInDNS(let generation, _):
                issued[.signIn] = generation
                issued[.dnsCheck] = generation
            case .ui(.closeAuthentication): issued[.signIn] = nil
            case .ui(.authenticate(_, _, let generation)): issued[.signIn] = generation
            case .installBootstrap(let generation): issued[.bootstrap] = generation
            case .protectTransport(let request, _): issued[.protection] = request
            case .withdrawDNS: issued[.withdrawal] = 0
            case .restore: issued[.restore] = 0
            case .retire: issued[.retirement] = 0
            case .arm(let timer, let token, _): issued[.timer(timer)] = token
            case .cancel(let timer): issued[.timer(timer)] = nil
            default: break
            }
        }
    }

    @discardableResult mutating func deliver(_ event: SessionEvent) -> [SessionCommand] {
        output = machine.handle(event, at: now, wallNow: wall)
        return output
    }

    @discardableResult mutating func send(_ event: SessionEvent) -> [SessionCommand] {
        let completion: (Issuance, UInt64)?
        switch event {
        case .prepared, .preparationFailed: completion = (.prepare, 0)
        case .watchdogArmed: completion = (.watchdog, 0)
        case .interfaceReady: completion = (.interface, 0)
        case .enforced(let id, _): completion = (.enforcement, id)
        case .probed(let generation, _): completion = (.probe, generation)
        case .gatewayResolved(let attempt, _, _): completion = (.gateway, attempt)
        case .signInDNSChecked(let generation, _): completion = (.dnsCheck, generation)
        case .bootstrapInstalled(let generation, _): completion = (.bootstrap, generation)
        case .transportProtected(let request, _): completion = (.protection, request)
        case .dnsWithdrawn: completion = (.withdrawal, 0)
        case .restored: completion = (.restore, 0)
        case .retired: completion = (.retirement, 0)
        case .timer(let timer, let token): completion = (.timer(timer), token)
        case .interface(.signInFailed(let generation)), .interface(.signInCancelled(let generation)): completion = (.signIn, generation)
        case .tunnel(let id, .stopped) where machine.phase == .tearingDown(.stoppingWorker):
            completion = (.workerStop, id)
        case .tunnel(let id, _), .tunnelStartFailed(let id, _):
            guard id == issued[.worker] else { Issue.record("No matching worker start for \(event)"); return [] }
            completion = nil
        default: completion = nil
        }
        if let (kind, id) = completion {
            guard issued[kind] == id else { Issue.record("No matching command for \(event)"); return [] }
            issued[kind] = nil
        }
        let batch = deliver(event)
        capture(batch)
        return batch
    }

    mutating func elapse(_ seconds: Int) {
        now += .seconds(seconds)
        wall = wall.addingTimeInterval(Double(seconds))
    }

    @discardableResult mutating func tunnel(_ event: TunnelEvent) -> [SessionCommand] {
        guard let worker = issued[.worker] else { Issue.record("Tunnel event before worker start"); return [] }
        return send(.tunnel(instance: worker, event))
    }

    mutating func start() throws {
        let intent = machine.intent, mode = intent.tunnelMode
        try #require(send(.prepared(preparation)) == [.startWatchdog, .startInterface])
        try #require(send(.watchdogArmed).isEmpty && machine.armed && machine.phase == .preparing)
        let due = now + .seconds(60), retry = now + .seconds(3)
        let ready = send(.interfaceReady(nil))
        var expected: [SessionCommand] = [.setTransportInterface(preparation.physical.index), .log(.sessionStart(profilePath: intent.profilePath))]
        let bootstrap = !intent.configuration.dnsBootstrapServers.isEmpty
        if bootstrap, let host = preparation.profile.firstRemoteHost, !NetworkValidation.isValidIPAddress(host) {
            expected.append(.resolveGateway(attempt: 1, host: host, checkSinkhole: true))
        } else {
            expected.append(.startTunnel(instance: 1, serverOverride: nil))
            let connecting = try #require(issued[.timer(.connecting)])
            expected.append(.arm(.connecting, token: connecting, due))
            if bootstrap {
                let token = try #require(issued[.timer(.bootstrapRetry)])
                expected.append(.arm(.bootstrapRetry, token: token, retry))
            }
        }
        expected.append(.ui(.status(StatusView(phase: .connecting, mode: mode, pendingMode: nil, transportHealth: nil,
                                               connectedAt: nil, gatewayHost: nil, canRetrySignIn: false))))
        try #require(ready == expected && machine.interfaceReady && machine.phase == .connecting(.handshake))
    }

    @discardableResult mutating func enforce(_ result: EnforceResult) -> [SessionCommand] {
        guard let id = issued[.enforcement] else { Issue.record("Enforcement result without an issued transaction"); return [] }
        return send(.enforced(transaction: id, result))
    }

    func issuedEnforcement(for mode: AppTunnelMode, on snapshot: TunnelSnapshot) throws -> UInt64 {
        let commands = output.filter { if case .enforce = $0 { return true }; return false }
        try #require(commands.count == 1)
        let id: UInt64? = if case .enforce(let id, mode, snapshot, false) = commands[0] { id } else { nil }
        return try #require(id)
    }

    @discardableResult mutating func drain(_ result: EnforceResult) -> [SessionCommand] {
        guard machine.work == .retiredEnforcement else { Issue.record("Drain without a retired enforcement"); return [] }
        let prior = machine.health, published = machine.lastProjection?.health
        enforce(result)
        #expect(machine.health == prior && machine.lastProjection?.health == published)
        return output
    }

    @discardableResult mutating func connect() throws -> Date {
        let intent = machine.intent, mode = intent.tunnelMode, started = machine.startedAt
        try start()
        try #require(issued[.worker] == 1)
        let snapshot = Fixtures.tunnel
        let configuring = StatusProjection(session: session, controller: Self.stamp, phase: .connecting, mode: mode,
                                           startedAt: started, gatewayHost: snapshot.serverHost, configFilePath: intent.configFilePath, profilePath: intent.profilePath)
        let configuringView = StatusView(phase: .connecting, mode: mode, pendingMode: nil, transportHealth: nil,
                                         connectedAt: nil, gatewayHost: snapshot.serverHost, canRetrySignIn: false)
        var expectedNative: [SessionCommand] = [.cancel(.connecting)]
        if issued[.timer(.bootstrapRetry)] != nil { expectedNative.append(.cancel(.bootstrapRetry)) }
        let native = tunnel(.connected(snapshot))
        let id = try issuedEnforcement(for: mode, on: snapshot)
        expectedNative += [.publish(configuring), .ui(.status(configuringView)), .enforce(transaction: id, mode, snapshot, signInPending: false)]
        try #require(native == expectedNative)
        try #require(machine.phase == .connecting(.configuring) && machine.work == .enforce(.configuration))
        elapse(7)
        let connectedAt = wall
        let connected = StatusProjection(session: session, controller: Self.stamp, phase: .connected, mode: mode,
                                         startedAt: started, connectedAt: wall, gatewayHost: snapshot.serverHost,
                                         configFilePath: intent.configFilePath, profilePath: intent.profilePath, health: Self.health)
        let view = StatusView(phase: .connected, mode: mode, pendingMode: nil, transportHealth: nil,
                              connectedAt: wall, gatewayHost: snapshot.serverHost, canRetrySignIn: false)
        let auditDue = now + .seconds(60), countdownDue = now + .seconds(43_140)
        let committed = send(.enforced(transaction: id, .ok(Self.health)))
        let audit = try #require(issued[.timer(.audit)]), countdown = try #require(issued[.timer(.countdown)])
        var expectedCommit: [SessionCommand] = [.publish(connected), .launch(.outcome(.connected)), .ui(.status(view)),
                                                 .sleepAssertion(intent.configuration.preventSleep), .arm(.audit, token: audit, auditDue),
                                                 .arm(.countdown, token: countdown, countdownDue)]
        if mode == .split {
            let probe = try #require(issued[.probe])
            expectedCommit.append(.probe(generation: probe, snapshot))
        }
        expectedCommit.append(.emit(.info, "Connected."))
        try #require(committed == expectedCommit)
        try #require(machine.phase == .connected && machine.tunnel == snapshot && machine.health == Self.health && machine.work == nil)
        return connectedAt
    }

    static func isNetworkCommand(_ command: SessionCommand) -> Bool {
        switch command {
        case .enforce, .cancelNetwork, .installBootstrap, .protectTransport, .resolveEndpoint, .withdrawDNS, .restore, .retire,
             .resolveGateway, .checkSignInDNS, .probe, .setTransportInterface, .startTunnel, .stopTunnel, .reconnectTunnel: true
        default: false
        }
    }

    var networkCommands: [SessionCommand] { output.filter(Self.isNetworkCommand) }

    @discardableResult mutating func request(_ mode: AppTunnelMode, _ id: UInt64) -> [SessionCommand] {
        send(.control(ClientID(raw: id), .connect(mode: mode, configPath: nil)))
    }

    @discardableResult mutating func fire(_ timer: TimerID) throws -> [SessionCommand] {
        let token = try #require(issued[.timer(timer)])
        return send(.timer(timer, token: token))
    }

    @discardableResult mutating func stopWorkerAfterWithdrawal(_ worker: UInt64) throws -> [SessionCommand] {
        let deadline = now + .seconds(5)
        let commands = send(.dnsWithdrawn(nil))
        let token = try #require(commands.compactMap { command -> UInt64? in
            guard case .arm(.workerStop, let token, _) = command else { return nil }
            return token
        }.first)
        try #require(commands == [.stopTunnel(instance: worker), .arm(.workerStop, token: token, deadline)])
        try #require(machine.timers[.workerStop] == token)
        return commands
    }

    @discardableResult mutating func retireWorker(keepingEmpty: Bool, beforeEach: (inout MachineRun) -> Void = { _ in },
                                                   afterEach: (MachineRun) throws -> Void = { _ in }) throws -> [SessionCommand] {
        let worker = try #require(issued[.worker])
        beforeEach(&self)
        try stopWorkerAfterWithdrawal(worker)
        try afterEach(self)
        beforeEach(&self)
        try #require(send(.tunnel(instance: worker, .stopped)) == [.cancel(.workerStop), .restore])
        try afterEach(self)
        let retirement: [SessionCommand] = keepingEmpty ? [.retire(keepEmpty: true)] : [.publish(nil), .retire(keepEmpty: false)]
        beforeEach(&self)
        try #require(send(.restored(nil)) == retirement)
        try afterEach(self)
        beforeEach(&self)
        if keepingEmpty {
            let kind = try #require(machine.restart)
            let address: String? = if case .bootstrap(let host) = kind { host } else { machine.serverOverride }
            let due = now + .seconds(60), retry = now + .seconds(3)
            let needsRetry: Bool = if case .bootstrap = kind { false } else { !machine.intent.configuration.dnsBootstrapServers.isEmpty }
            let pending = machine.pending?.target
            let projection = StatusProjection(session: session, controller: Self.stamp, phase: .connecting, mode: machine.mode,
                                              pendingMode: pending, pendingDetail: pending.map { SessionPresentation.queuedUntilConnectedDetail(for: $0) },
                                              transportHealth: machine.transportHealth, startedAt: machine.startedAt, connectedAt: machine.connectedAt,
                                              configFilePath: machine.intent.configFilePath, profilePath: machine.intent.profilePath)
            let view = StatusView(phase: .connecting, mode: machine.mode, pendingMode: pending, transportHealth: machine.transportHealth,
                                  connectedAt: machine.connectedAt, gatewayHost: nil, canRetrySignIn: false)
            let resumed = send(.retired(nil))
            let token = try #require(issued[.timer(.connecting)])
            var expected: [SessionCommand] = [.startTunnel(instance: worker + 1, serverOverride: address), .arm(.connecting, token: token, due)]
            if needsRetry {
                let token = try #require(issued[.timer(.bootstrapRetry)])
                expected.append(.arm(.bootstrapRetry, token: token, retry))
            }
            expected += [.publish(projection), .ui(.status(view))]
            try #require(resumed == expected && machine.phase == .connecting(.handshake) && machine.workerLive && machine.restart == nil)
        } else {
            let failure = machine.stop?.failure
            var expected = machine.stopWaiters.map { SessionCommand.control($0, .stopped(recovery: nil), close: true) }
            if machine.startupOutcome == nil {
                let outcome: StartupOutcome = machine.stop?.origin == .launcherCancel ? .cancelled : failure.map(StartupOutcome.failed) ?? .stopped
                expected.append(.launch(.outcome(outcome)))
            }
            expected += [.finishInterface(machine.pendingAlert), .retireWatchdog, .exit(failure == nil && !machine.workerOverrun ? 0 : 1)]
            try #require(send(.retired(nil)) == expected && machine.phase == .finished)
        }
        try afterEach(self)
        return output
    }

    enum FailureWindowEnd { case restart, exhausted, asleep }

    @discardableResult mutating func localFailure(_ count: Int, degradesAt: Int = 2, entersAt: Int = 5, ending: FailureWindowEnd = .restart) throws -> [SessionCommand] {
        let worker = try #require(issued[.worker])
        let entry = count == entersAt && ending != .asleep
        let exhausted = entry && ending == .exhausted
        let original = issued[.timer(.outage)], stable = issued[.timer(.stable)]
        let due = now + .seconds(600)
        let reconnect = count >= degradesAt && !entry && (lastIssuedReconnect.map { now - $0 >= .seconds(10) } ?? true)
        let drain: [SessionCommand] = switch machine.work {
        case .enforce, .endpoint, .bootstrap: [.cancelNetwork]
        case .retiredEnforcement: []
        case nil: [.withdrawDNS]
        default: []
        }
        let batch = send(.tunnel(instance: worker, .localTransportFailure))
        if count < degradesAt {
            try #require(batch.isEmpty && machine.localFailures?.count == count && machine.phase == .connected)
            return batch
        }
        var expected: [SessionCommand] = []
        if exhausted {
            if original != nil { expected.append(.cancel(.outage)) }
        } else if original == nil {
            let token = try #require(issued[.timer(.outage)])
            expected.append(.arm(.outage, token: token, due))
        }
        if stable != nil { expected.append(.cancel(.stable)) }
        if reconnect { expected.append(.reconnectTunnel(instance: worker)) }
        if entry { expected += drain }
        let effects = batch.filter {
            switch $0 {
            case .arm(.outage, _, _), .cancel(.outage), .arm(.stable, _, _), .cancel(.stable): true
            default: Self.isNetworkCommand($0)
            }
        }
        try #require(effects == expected)
        if entry {
            try #require(machine.phase == .tearingDown(.withdrawingDNS))
            if exhausted { try #require(machine.stop?.origin == .failure(event: "RECONNECT_EXHAUSTED") && machine.restart == nil) }
            else { try #require(machine.restart == .managed && machine.localFailures == nil) }
        } else {
            try #require(machine.phase == .connected && machine.localFailures?.count == count && machine.transportHealth == .reconnecting)
            try #require(!batch.contains { if case .control = $0 { return true }; return false })
        }
        return batch
    }

    mutating func managedRestart(ending: FailureWindowEnd = .restart) throws {
        for count in 1...5 {
            if count > 1 { elapse(5) }
            try localFailure(count, ending: ending)
        }
    }

    mutating func auth(_ info: String = "", seconds: Int = 300) throws {
        let phase = machine.phase, displayed = machine.displayedPhase
        let previous = issued[.timer(.signIn)], connecting = issued[.timer(.connecting)] != nil
        let report = !machine.authReported && machine.startupOutcome == nil
        let deadline = now + .seconds(seconds)
        let batch = tunnel(.state(.authPending, name: "AUTH_PENDING", info: info, isError: false, isFatal: false))
        let token = try #require(issued[.timer(.signIn)])
        var expected: [SessionCommand] = [.log(.event(name: "AUTH_PENDING", isError: false, isFatal: false, phase: displayed))]
        if connecting { expected.append(.cancel(.connecting)) }
        if previous == nil { expected.append(.arm(.signIn, token: token, deadline)) }
        if report { expected.append(.launch(.authenticationPending)) }
        let effects = batch.filter {
            switch $0 { case .log(.event), .cancel(.connecting), .arm(.signIn, _, _), .cancel(.signIn), .launch: true; default: false }
        }
        try #require(effects == expected && (previous == nil || previous == token))
        try #require(machine.phase == (phase == .connected ? .connected : .connecting(.authPending)) && machine.timers[.signIn] == token)
    }
}

struct MachineTests {
    @Test func startupAndFinish() {
        var run = MachineRun()
        #expect(run.send(.prepared(run.preparation)) == [.startWatchdog, .startInterface])
        let view = StatusView(phase: .connecting, mode: .split, pendingMode: nil, transportHealth: nil,
                              connectedAt: nil, gatewayHost: nil, canRetrySignIn: false)
        #expect(run.send(.interfaceReady(nil)) == [.ui(.status(view))])
        run.send(.watchdogArmed)
        #expect(run.output.starts(with: [.setTransportInterface(4), .log(.sessionStart(profilePath: "/profile")),
                                        .startTunnel(instance: 1, serverOverride: nil)]))
        run.tunnel(.connected(Fixtures.tunnel))
        let a = ClientID(raw: 1), b = ClientID(raw: 2)
        run.send(.control(a, .stop))
        #expect(run.output.contains(.cancelNetwork))
        #expect(run.send(.control(b, .stop)) == [.control(b, .stopping, close: false)])
        #expect(run.drain(.ok(MachineRun.retiredHealth)) == [.withdrawDNS])
        run.send(.dnsWithdrawn("withdrawal failed"))
        #expect(run.output.contains(.stopTunnel(instance: 1)))
        run.tunnel(.stopped)
        #expect(run.output.suffix(1) == [.restore])
        #expect(run.send(.restored(nil)) == [.publish(nil), .retire(keepEmpty: false)])
        #expect(run.send(.retired(nil)) == [.control(a, .stopped(recovery: nil), close: true),
                                           .control(b, .stopped(recovery: nil), close: true), .launch(.outcome(.stopped)),
                                           .finishInterface(nil), .retireWatchdog, .exit(0)])
    }

    @Test func preparationAndCleanupFailures() throws {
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
            try run.connect()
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

    @Test func newerConfigurationAndCancellation() throws {
        var run = MachineRun()
        try run.start()
        run.tunnel(.connected(Fixtures.tunnel))
        let newer = MachineRun.sameHostReplacement
        #expect(run.tunnel(.connected(newer)) == [.cancelNetwork])
        #expect(run.drain(.cancelled) == [.enforce(transaction: 2, .split, newer, signInPending: false)])
        run.send(.launcherCancel)
        run.drain(.ok(MachineRun.retiredHealth))
        try run.retireWorker(keepingEmpty: false)
        #expect(run.output.contains(.launch(.outcome(.cancelled))))
        #expect(run.output.last == .exit(1))
    }

    @Test func startupEnforcement() throws {
        for result in [EnforceResult.settling("settling"), .failed("failure"), .tunnelMissing] {
            var run = MachineRun()
            try run.start()
            run.tunnel(.connected(Fixtures.tunnel))
            run.enforce(result)
            #expect(run.machine.stop?.failure?.text.hasPrefix("Could not complete the split-tunnel configuration:") == true)
        }
        var run = MachineRun()
        let started = run.wall
        try run.start()
        run.tunnel(.connected(Fixtures.tunnel))
        run.elapse(7)
        run.enforce(.ok(MachineRun.health))
        let projection = StatusProjection(session: run.session, controller: MachineRun.stamp, phase: .connected, mode: .split,
                                          startedAt: started, connectedAt: run.wall, gatewayHost: Fixtures.tunnel.serverHost,
                                          configFilePath: "/café", profilePath: "/profile", health: MachineRun.health)
        let view = StatusView(phase: .connected, mode: .split, pendingMode: nil, transportHealth: nil,
                              connectedAt: run.wall, gatewayHost: Fixtures.tunnel.serverHost, canRetrySignIn: false)
        #expect(run.output.starts(with: [.publish(projection), .launch(.outcome(.connected)), .ui(.status(view)), .sleepAssertion(true)]))
        #expect(run.output.last == .emit(.info, "Connected."))
        #expect(run.send(.launcherCancel).isEmpty)
        #expect(run.send(.launcherGone).isEmpty)
    }

    @Test func overrunAndHandoff() throws {
        var run = MachineRun()
        try run.connect()
        try run.managedRestart()
        run.send(.dnsWithdrawn(nil))
        let stopToken = try #require(run.issued[.timer(.workerStop)])
        #expect(run.output.contains(.arm(.workerStop, token: stopToken, run.now + .seconds(5))))
        try run.fire(.workerStop)
        #expect(run.machine.workerLive && run.machine.workerOverrun)
        #expect(run.output.last == .restore)
        try #require(run.send(.restored(nil)) == [.publish(nil), .retire(keepEmpty: false)])
        #expect(run.send(.retired(nil)).last == .exit(1))
        #expect(run.machine.instance == 1)
    }

    @Test func floodAndWaiterLifetime() throws {
        var run = MachineRun()
        try run.start()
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
        case prepare, watchdog, interface, start(UInt64), enforcement(UInt64)
        case protection(UInt64), probe(UInt64), withdraw, restore, retire(keepEmpty: Bool)
        var isTransaction: Bool {
            switch self {
            case .enforcement, .protection, .withdraw, .restore, .retire: true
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
    var projection: StatusProjection?, view: StatusView?
    var publicationEnded = false
    var tearingDown = false
    var armed = false, worker: UInt64?, lastInstance: UInt64 = 0, stopped = false, connected = false
    var outcome = false, finished = false, cancelled = false
    var staleTimers: [TimerID: UInt64] = [:]
    var endpoint: UInt64?, nextRequest: UInt64 = 1, nextClient: UInt64 = 1
    var currentSnapshot: TunnelSnapshot?
    var staleEnforcements = Set<UInt64>()
    var restart: RestartKind?
    var highestEnforcement: UInt64 = 0
    var network: Effect? { outstanding.first(where: \.isTransaction) }

    init() throws {
        try observe(run.output, expectedAnswer: nil, readyIndex: nil)
    }

    mutating func observe(_ commands: [SessionCommand], expectedAnswer: SessionCommand?, readyIndex: UInt32?) throws {
        var unanswered = expectedAnswer
        var bound: UInt32?
        for command in commands {
            let effect: Effect
            switch command {
            case .prepare: effect = .prepare
            case .startWatchdog: effect = .watchdog
            case .startInterface: effect = .interface
            case .installBootstrap: throw Violation("Unexpected bootstrap mutation in a seed without bootstrap servers")
            case .enforce(let id, _, let snapshot, _):
                guard !tearingDown, !stopped, snapshot == currentSnapshot, !staleEnforcements.contains(id) else {
                    throw Violation("Enforced outside a live session with a current snapshot")
                }
                highestEnforcement = max(highestEnforcement, id)
                effect = .enforcement(id)
            case .protectTransport(let id, _):
                guard id == endpoint else { throw Violation("Protected a different endpoint") }
                effect = .protection(id)
            case .withdrawDNS: effect = .withdraw
            case .restore: effect = .restore
            case .retire(let keepEmpty):
                guard keepEmpty == (restart != nil) else { throw Violation("Wrong retirement disposition") }
                effect = .retire(keepEmpty: keepEmpty)
            case .probe(let id, _): effect = .probe(id)
            case .startTunnel(let id, _):
                guard worker == nil && !stopped else { throw Violation("Started a second worker or started after stop") }
                lastInstance = id
                worker = id
                effect = .start(id)
            case .stopTunnel(let id):
                guard worker == id else { throw Violation("Stopped the wrong worker") }
                guard endpoint == nil, unanswered == nil else { throw Violation("Stopped the worker before answering its endpoint") }
                continue
            case .resolveEndpoint(_, _, let allow):
                guard command == unanswered else { throw Violation("Unexpected endpoint answer") }
                if allow && bound != readyIndex { throw Violation("Allowed an endpoint without its matching bind") }
                unanswered = nil
                continue
            case .setTransportInterface(let index): bound = index; continue
            case .arm(let id, let token, let deadline):
                if let previous = timers[id] { staleTimers[id] = previous.token }
                timers[id] = (token, deadline)
                continue
            case .cancel(let id):
                staleTimers[id] = timers.removeValue(forKey: id)?.token
                continue
            case .cancelNetwork:
                cancelled = true
                continue
            case .launch(.outcome(let value)):
                guard !outcome, !stopped || value != .connected else { throw Violation("Invalid startup outcome") }
                outcome = true
                continue
            case .ui(.status(let next)):
                guard view != next else { throw Violation("Repeated helper status") }
                view = next
                continue
            case .publish(let projection):
                guard !publicationEnded, self.projection != projection else { throw Violation("Repeated or post-terminal projection") }
                self.projection = projection
                publicationEnded = projection == nil || projection?.phase == .recoveryRequired
                continue
            case .exit:
                guard endpoint == nil, unanswered == nil else { throw Violation("Exited with an unanswered endpoint") }
                finished = true
                continue
            default: continue
            }
            if effect.isTransaction {
                guard network == nil else { throw Violation("Overlapping transactions: \(effect)") }
                if !armed, effect != .retire(keepEmpty: false) { throw Violation("Network command before arming: \(effect)") }
            }
            outstanding.insert(effect)
        }
        guard unanswered == nil else { throw Violation("Missing endpoint answer") }
        if let endpoint, !outstanding.contains(where: \.isTransaction) && worker != nil {
            throw Violation("Endpoint \(endpoint) stranded without work")
        }
    }

    private func requiresStop(_ event: SessionEvent) -> Bool {
        switch event {
        case .preparationFailed, .interfaceReady(.some), .watchdogLost, .interfaceLost, .signal, .interface(.disconnect), .control(_, .stop): true
        case .launcherCancel: !outcome
        case .power(.didWake): connected
        case .tunnel(let id, .stopped): worker == id && !tearingDown
        case .tunnel(let id, .state(_, _, _, _, true)), .tunnelStartFailed(let id, _): worker == id
        case .timer(let id, let token):
            timers[id]?.token == token && (id == .connecting || id == .signIn || id == .outage || (id == .workerStop && restart != nil))
        case .enforced(let id, let result):
            if staleEnforcements.contains(id) { false }
            else {
                switch result {
                case .ok, .migrated: false
                case .settling: !connected || run.machine.work == .enforce(.rollback)
                case .cancelled, .failed, .tunnelMissing:
                    !connected || run.machine.work == .enforce(.audit) || run.machine.work == .enforce(.rollback)
                }
            }
        default: false
        }
    }

    mutating func step(_ event: SessionEvent, beginsRestart: Bool = false) throws {
        let prior = run.machine
        let mandatoryStop = requiresStop(event)
        let entering = !tearingDown && (mandatoryStop || beginsRestart)
        let priorInstance = lastInstance, priorEndpoint = endpoint
        let nextInstance = priorInstance + 1
        var retiresSnapshot = false, replacement: TunnelSnapshot?
        var resumes = false, stale = false, commits = false
        var completed: Effect?, readyIndex: UInt32?, arrivingEndpoint: UInt64?
        var fired: TimerID?
        switch event {
        case .tunnel(let id, let input):
            completed = .start(id)
            if worker == id, case .endpoint(let request, _) = input { arrivingEndpoint = request }
            if worker == id && !tearingDown {
                switch input {
                case .connected(let snapshot):
                    replacement = snapshot
                    retiresSnapshot = true
                case .state(let state, _, _, _, false) where currentSnapshot != nil:
                    retiresSnapshot = state == .assignIP || (!connected && (state == .reconnecting || state == .authPending))
                default: break
                }
            }
        case .tunnelStartFailed(let id, _): completed = .start(id)
        case .prepared, .preparationFailed: completed = .prepare
        case .watchdogArmed: completed = .watchdog
        case .watchdogLost: completed = outstanding.contains(.watchdog) ? .watchdog : nil
        case .interfaceReady: completed = .interface
        case .probed(let id, _): completed = .probe(id)
        case .enforced(let id, let result):
            completed = .enforcement(id)
            stale = staleEnforcements.contains(id)
            switch result {
            case .ok, .migrated: commits = !stale && !tearingDown && !connected
            default: break
            }
        case .transportProtected(let id, let result):
            completed = .protection(id)
            if case .ready(let physical, _, _) = result { readyIndex = physical.index }
        case .dnsWithdrawn: completed = .withdraw
        case .restored: completed = .restore
        case .retired(let error):
            completed = network
            resumes = restart != nil && error == nil
        case .timer(let id, let token) where token == timers[id]?.token: fired = id
        default: break
        }
        let transaction = network
        let remainingWork = transaction == completed ? nil : transaction
        let cancellations: Int
        switch remainingWork {
        case .enforcement(let id) where entering || retiresSnapshot: cancellations = staleEnforcements.contains(id) ? 0 : 1
        case .protection where entering && !cancelled: cancellations = 1
        default: cancellations = 0
        }
        let expectLaunch = commits && !outcome
        let inTeardown = entering || tearingDown
        let expectedAnswer: SessionCommand?
        if case .protection(let request) = completed, transaction == completed {
            expectedAnswer = .resolveEndpoint(instance: priorInstance, request: request, allowed: !inTeardown && readyIndex != nil)
        } else if inTeardown, let request = arrivingEndpoint ?? (remainingWork == nil ? priorEndpoint : nil) {
            expectedAnswer = .resolveEndpoint(instance: priorInstance, request: request, allowed: false)
        } else {
            expectedAnswer = nil
        }
        var expectedDrain: [SessionCommand]?
        if stale && tearingDown {
            expectedDrain = expectedAnswer.map { [$0, .withdrawDNS] } ?? [.withdrawDNS]
        }

        if let completed {
            if case .start(let id) = completed {
                guard worker == id else { throw Violation("Completion without the issued worker") }
            } else if !outstanding.contains(completed) { throw Violation("Completion without its issued command: \(event)") }
            outstanding.remove(completed)
            if completed.isTransaction { cancelled = false }
            if case .enforcement(let id) = completed { staleEnforcements.remove(id) }
        }
        if let fired {
            let due = timers.removeValue(forKey: fired)!
            staleTimers[fired] = due.token
            if due.deadline > run.now { run.now = due.deadline }
        }
        switch event {
        case .watchdogArmed: armed = true
        case .control: nextClient += 1
        case .tunnel(let id, .stopped) where worker == id: worker = nil
        case .tunnelStartFailed: worker = nil
        default: break
        }
        if let arrivingEndpoint {
            nextRequest += 1
            if !inTeardown { endpoint = arrivingEndpoint }
        }
        if case .resolveEndpoint(_, let request, _) = expectedAnswer, request == priorEndpoint { endpoint = nil }
        if retiresSnapshot { currentSnapshot = replacement }
        if case .enforcement(let id) = remainingWork, entering || retiresSnapshot { staleEnforcements.insert(id) }
        if commits { connected = true }
        if beginsRestart { restart = .managed }
        if mandatoryStop { stopped = true; restart = nil }
        if entering { tearingDown = true; connected = false }
        if resumes { restart = nil; tearingDown = false; currentSnapshot = nil }
        let needsConfiguration = !tearingDown && !connected && currentSnapshot != nil && endpoint == nil
        let commands = run.deliver(event)
        guard commands.filter({ $0 == .cancelNetwork }).count == cancellations else { throw Violation("Wrong retirement cancellation count") }
        if entering {
            let frames = commands.filter { if case .publish(let p?) = $0 { return p.phase == .disconnecting }; return false }
            guard frames.count == 1, cancellations == 0 || commands.last == .cancelNetwork else { throw Violation("Missing or misordered teardown entry") }
        }
        if case .enforcement = remainingWork, tearingDown || retiresSnapshot {
            let after = run.machine
            guard after.mode == prior.mode && after.health == prior.health else { throw Violation("Retirement changed mode or health") }
            if !tearingDown {
                guard after.applying?.target == prior.applying?.target, after.applying?.waiters == prior.applying?.waiters,
                      after.applying?.menuStarted == prior.applying?.menuStarted, after.applying?.deferral == prior.applying?.deferral,
                      after.rollback == prior.rollback, after.pending?.target == prior.pending?.target, after.pending?.waiters == prior.pending?.waiters
                else { throw Violation("Snapshot retirement changed the slot or pending waiters") }
            }
        }
        if case .enforced(_, let result) = event {
            try checkResult(result, stale: stale, before: prior, expectLaunch: expectLaunch, expectedDrain: expectedDrain, commands: commands)
        }
        if resumes {
            let starts = commands.filter { if case .startTunnel = $0 { return true }; return false }
            guard starts == [.startTunnel(instance: nextInstance, serverOverride: nil)] else { throw Violation("Missing new worker on restart") }
        }
        try observe(commands, expectedAnswer: expectedAnswer, readyIndex: readyIndex)
        if let fired { try checkTimer(fired, commands: commands) }
        let machine = run.machine
        guard (machine.stop != nil) == stopped, machine.restart == restart, machine.tunnel == currentSnapshot else {
            throw Violation("Stop, restart or snapshot differs from the delivered events")
        }
        if !connected {
            guard machine.applying == nil, machine.rollback == nil, machine.pending?.waiters.isEmpty != false else {
                throw Violation("Held a switch, rollback error or mode waiter outside a connected session")
            }
        }
        if case .restored(let failure?) = event {
            guard projection == StatusProjection(session: run.session, phase: .recoveryRequired, recoveryMessage: failure) else {
                throw Violation("Missing recovery projection")
            }
        }
        if finished { return }
        if tearingDown {
            guard projection == nil || projection?.phase == .disconnecting || projection?.phase == .recoveryRequired,
                  network != nil || outstanding.contains(.prepare) || timers[.workerStop] != nil else { throw Violation("No teardown status or progress") }
        } else if connected {
            guard projection?.phase == .connected else { throw Violation("Missing connected status") }
        } else {
            guard projection?.phase == .connecting || projection?.phase == .authPending else { throw Violation("Missing startup status") }
        }
        if needsConfiguration {
            guard case .enforcement = network else { throw Violation("No configuration outstanding") }
        }
        if outstanding.contains(.retire(keepEmpty: false)) {
            guard projection == nil else { throw Violation("Terminal projection still present") }
        } else if projection != machine.projection { throw Violation("Wrong last published projection") }
        guard view == (machine.interfaceReady ? machine.view : nil) else { throw Violation("Wrong last helper view") }
    }

    private func checkResult(_ result: EnforceResult, stale: Bool, before: SessionMachine, expectLaunch: Bool,
                             expectedDrain: [SessionCommand]?, commands: [SessionCommand]) throws {
        let machine = run.machine
        if stale {
            guard machine.mode == before.mode, machine.health == before.health, machine.lastProjection?.health == projection?.health else {
                throw Violation("Retired enforcement changed mode or health")
            }
            if let expectedDrain {
                guard commands == expectedDrain else { throw Violation("Wrong retired teardown completion batch") }
                return
            }
            if commands.contains(where: {
                switch $0 { case .control(_, .applied, _), .control(_, .rolledBack, _), .control(_, .failed, _): true; default: false }
            }) { throw Violation("Retired enforcement answered a waiter") }
        } else {
            let expectedHealth: HealthInputs? = switch result {
            case .ok(let h), .migrated(let h, _, _): h
            default: before.health
            }
            guard machine.health == expectedHealth else { throw Violation("Current enforcement recorded wrong health") }
        }
        let launches = commands.filter { $0 == .launch(.outcome(.connected)) }
        guard launches.count == (expectLaunch ? 1 : 0) else { throw Violation("Wrong connected launch outcome") }
        let transport = commands.filter { switch $0 { case .setTransportInterface, .reconnectTunnel: true; default: false } }
        if case .migrated(_, let index, let affects) = result {
            let bind = SessionCommand.setTransportInterface(index)
            guard commands.first == bind, transport == [bind] ||
                    (affects && transport == [bind, .reconnectTunnel(instance: lastInstance)] && commands.starts(with: transport)) else {
                throw Violation("Wrong migration commands")
            }
        } else if !transport.isEmpty { throw Violation("Transport command without a migration") }
    }

    private func checkTimer(_ id: TimerID, commands: [SessionCommand]) throws {
        let machine = run.machine
        let acted: Bool
        switch id {
        case .connecting, .signIn, .outage: return
        case .workerStop: acted = machine.workerOverrun && commands.contains(.restore)
        case .stable: acted = machine.transportHealth == nil && machine.timers[.outage] == nil
        case .audit:
            acted = machine.auditDue || commands.contains { if case .enforce = $0 { return machine.work == .enforce(.audit) }; return false }
        case .probeRetry: acted = commands.contains { if case .probe = $0 { return true }; return false }
        case .countdown:
            let alert = commands.contains { if case .ui(.alert) = $0 { return true }; return false }
            acted = alert && machine.countdownShown
        case .bootstrapRetry: throw Violation("Unexpected bootstrap timer without bootstrap servers")
        }
        if !acted { throw Violation("Current timer did not perform its transition: \(id)") }
    }

    func possible() -> [SessionEvent] {
        let mode = projection?.mode ?? .split
        let id = ClientID(raw: nextClient)
        var events: [SessionEvent] = [.control(id, .stop), .control(id, .connect(mode: mode.opposite, configPath: nil)), .launcherCancel,
                                      .signal(15), .interface(.disconnect), .interface(.selectMode(mode.opposite)), .watchdogLost,
                                      .interfaceLost, .power(.didWake)]
        if let worker {
            let snapshot = tearingDown && currentSnapshot == Fixtures.tunnel ? MachineRun.sameHostReplacement : Fixtures.tunnel
            events += [.tunnel(instance: worker, MachineRun.assignIP), .tunnel(instance: worker, MachineRun.authPending),
                       .tunnel(instance: worker, MachineRun.reconnecting), .tunnel(instance: worker, .stopped), .tunnel(instance: worker, .connected(snapshot)),
                       .tunnel(instance: worker, .state(.other, name: "FATAL", info: "", isError: true, isFatal: true))]
            if endpoint == nil { events.append(.tunnel(instance: worker, .endpoint(request: nextRequest, address: "192.0.2.2"))) }
        }
        for effect in outstanding {
            switch effect {
            case .prepare: events += [.prepared(run.preparation), .preparationFailed("prepare failed")]
            case .watchdog: events.append(.watchdogArmed)
            case .interface: events += [.interfaceReady(nil), .interfaceReady("interface failed")]
            case .start(let id): events.append(.tunnelStartFailed(instance: id, "The OpenVPN client could not start."))
            case .enforcement(let id):
                let health = freshHealth()
                let results: [EnforceResult] = [.ok(health), .migrated(health, physicalIndex: 5, transportAffecting: true),
                                                .settling("settling"), .tunnelMissing, .failed("apply failed")]
                events += (results + (cancelled ? [.cancelled] : [])).map { .enforced(transaction: id, $0) }
            case .protection(let id):
                let results: [TransportProtection] = [.ready(MachineRun.physical, transportAddresses: ["192.0.2.2"], migrated: false),
                                                       .ready(MachineRun.migratedPhysical, transportAddresses: ["192.0.2.2"], migrated: true), .refused("refused")]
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

    mutating func managedRestart() throws {
        for n in 0..<5 {
            if n > 0 { run.elapse(5) }
            try step(.tunnel(instance: 1, .localTransportFailure), beginsRestart: n == 4)
            if n < 4 {
                try #require(run.machine.phase == .connected && run.machine.localFailures?.count == n + 1)
            } else { try #require(restart == .managed && tearingDown) }
        }
    }

    private func freshHealth() -> HealthInputs {
        var health = run.machine.health ?? MachineRun.health
        var suffix = 1
        while health.transportAddresses.contains("192.0.2.\(suffix)") { suffix += 1 }
        health.transportAddresses.append("192.0.2.\(suffix)")
        return health
    }

    func search(_ depth: Int) throws {
        guard !finished else { return }
        var invalid = run
        let id = outstanding.contains(.enforcement(highestEnforcement)) ? highestEnforcement + 1 : highestEnforcement
        guard invalid.deliver(.enforced(transaction: id, .ok(freshHealth()))).isEmpty, invalid.machine.health == run.machine.health else {
            throw Violation("Acted on an enforcement that was not outstanding")
        }
        if lastInstance > 1 {
            var copy = run
            for input in [TunnelEvent.stopped, .connected(Fixtures.tunnel), .endpoint(request: nextRequest, address: "192.0.2.2")] {
                let commands = copy.deliver(.tunnel(instance: lastInstance - 1, input))
                guard commands.count == 1, case .log = commands[0] else { throw Violation("Acted on stale worker") }
            }
        }
        for (id, stale) in staleTimers {
            var copy = self
            guard copy.run.deliver(.timer(id, token: stale)).isEmpty else { throw Violation("Acted on stale timer") }
            if let current = timers[id] {
                guard copy.run.machine.timers[id] == current.token else { throw Violation("Stale token disarmed its replacement") }
                let event = SessionEvent.timer(id, token: current.token)
                var direct = self
                try direct.step(event)
                try copy.step(event)
                guard copy.run.output == direct.run.output, copy.run.machine.timers[id] != current.token,
                      copy.run.machine.auditDue == direct.run.machine.auditDue, copy.run.machine.work == direct.run.machine.work,
                      copy.run.machine.workerOverrun == direct.run.machine.workerOverrun else {
                    throw Violation("Stale token disturbed its replacement")
                }
            }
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
        try auth.step(.tunnel(instance: 1, MachineRun.authPending))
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
        try switching.managedRestart()
        #expect(switching.run.machine.restart == .managed && switching.staleEnforcements.contains(3) && switching.outstanding.contains(.enforcement(3)))
        seeds.append(switching)
        var protecting = seed
        try protecting.step(.tunnel(instance: 1, .endpoint(request: 1, address: "192.0.2.2")))
        #expect(protecting.outstanding.contains(.protection(1)))
        seeds.append(protecting)
        for restart in [false, true] {
            var teardown = seed
            if restart { try teardown.managedRestart() }
            else { try teardown.step(.control(ClientID(raw: 77), .stop)) }
            #expect(teardown.run.machine.restart == (restart ? .managed : nil) && teardown.outstanding.contains(.withdraw))
            seeds.append(teardown)
            try teardown.step(.dnsWithdrawn(nil))
            #expect(teardown.timers[.workerStop] != nil)
            seeds.append(teardown)
            try teardown.step(.tunnel(instance: 1, .stopped))
            #expect(teardown.outstanding.contains(.restore))
            seeds.append(teardown)
            try teardown.step(.restored(nil))
            #expect(teardown.outstanding.contains(.retire(keepEmpty: restart)))
            seeds.append(teardown)
        }
        for seed in seeds { try seed.search(3) }
    }
}


extension MachineTests {
    @Test func fatalEventsAndDetachedAlerts() throws {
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
                try run.connect()
                run.tunnel(event)
                if case .state(_, let name, _, let isError, let fatal) = event {
                    #expect(run.output.contains(.log(.event(name: name, isError: isError, isFatal: fatal, phase: .connected))))
                }
                if let message { #expect(run.output.contains(.emit(.error, message)) == foreground) }
                try run.retireWorker(keepingEmpty: false)
                let alert = foreground ? nil : message.map { Alert(style: .critical, message: $0) }
                #expect(run.output.contains(.finishInterface(alert)) && run.output.last == .exit(message == nil ? 0 : 1))
            }
        }
    }

    @Test func stopBetweenRestartAndRetirement() throws {
        var run = MachineRun()
        try run.start()
        try run.auth()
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
        try run.start()
        run.send(.power(.didWake))
        #expect(run.machine.stop == nil)
        run.tunnel(.connected(Fixtures.tunnel))
        run.enforce(.ok(MachineRun.health))
        let token = try #require(run.issued[.timer(.countdown)])
        #expect(run.output.contains(.arm(.countdown, token: token, run.now + .seconds(43_140))))
        run.elapse(43_140)
        try run.fire(.countdown)
        #expect(run.output == [.ui(.alert(Alert(style: .informational, message: "The estimated session time has elapsed. The server may end the connection soon.")))])
        run.send(.power(.willSleep))
        run.send(.power(.didWake))
        try run.retireWorker(keepingEmpty: false)
        #expect(run.output.contains(.finishInterface(Alert(style: .critical, message: "VPN disconnected because your Mac slept. Reconnect when you are back online."))))
    }
}

extension MachineTests {
    @Test func startupInvalidation() throws {
        var configuring = MachineRun()
        try configuring.start()
        let original = try #require(configuring.issued[.timer(.connecting)])
        configuring.tunnel(.connected(Fixtures.tunnel))
        let origin = configuring.now, wall = configuring.wall
        for invalidation in [MachineRun.reconnecting, MachineRun.assignIP] {
            var run = configuring
            run.elapse(8)
            #expect(run.now == origin + .seconds(8) && run.wall == wall.addingTimeInterval(8))
            run.tunnel(invalidation)
            let replacement = try #require(run.issued[.timer(.connecting)])
            #expect(run.output.filter { $0 == .cancelNetwork }.count == 1 && run.output.contains(.arm(.connecting, token: replacement, origin + .seconds(68))))
            #expect(run.output.contains { if case .publish(let p?) = $0 { return p.phase == .connecting && p.gatewayHost == nil }; return false })
            #expect(run.machine.phase == .connecting(.handshake))
            if invalidation == MachineRun.assignIP {
                #expect(run.output.contains(.ui(.closeAuthentication)) && run.output.contains(.emit(.info, "Sign-in complete. Finalizing connection.")))
                var twice = run
                twice.tunnel(invalidation)
                #expect(!twice.output.contains { switch $0 { case .arm, .cancelNetwork: true; default: false } })
                var fatal = run
                fatal.tunnel(.state(.other, name: "TUN_SETUP_FAILED", info: "", isError: true, isFatal: true))
                #expect(fatal.machine.stop?.origin == .failure(event: "TUN_SETUP_FAILED") && fatal.drain(.cancelled) == [.withdrawDNS])
                var early = run
                early.tunnel(.connected(MachineRun.newer))
                #expect(!early.output.contains { switch $0 { case .enforce, .cancelNetwork: true; default: false } })
                #expect(early.drain(.ok(MachineRun.retiredHealth)) == [.enforce(transaction: 2, .split, MachineRun.newer, signInPending: false)])
            }
            for result in MachineRun.obsoleteResults {
                var branch = run
                branch.drain(result)
                let expected: [SessionCommand] = if case .migrated = result { [.setTransportInterface(8)] } else { [] }
                #expect(branch.output == expected && branch.machine.stop == nil && branch.machine.health == nil)
                #expect(branch.machine.timers[.stable] == nil && branch.machine.timers[.outage] == nil)
                branch.tunnel(.connected(MachineRun.newer))
                #expect(branch.output.last == .enforce(transaction: 2, .split, MachineRun.newer, signInPending: false))
                let fresh = MachineRun.inputs(for: MachineRun.newer)
                branch.enforce(.ok(fresh))
                #expect(branch.output.contains { if case .publish(let p?) = $0 { return p.health == fresh && p.gatewayHost == MachineRun.newer.serverHost && p.phase == .connected }; return false })
                #expect(branch.output.contains(.launch(.outcome(.connected))) && branch.machine.transportHealth == nil)
            }
            #expect(run.deliver(.timer(.connecting, token: original)).isEmpty)
            run.send(.timer(.connecting, token: replacement))
            let timeout: Message = "The VPN did not finish connecting in time. On public Wi-Fi, finish any captive-portal sign-in and wait for the network to stabilize, then try again."
            #expect(run.machine.stop?.failure == timeout)
            run.drain(.cancelled)
            try run.retireWorker(keepingEmpty: false)
            #expect(run.output.contains(.launch(.outcome(.failed(timeout)))))
        }
        #expect(configuring.now == origin && configuring.wall == wall)
    }

    @Test func obsoleteSnapshotResults() throws {
        for audit in [false, true] {
            for result in MachineRun.obsoleteResults {
                var run = MachineRun()
                if audit {
                    try run.connect()
                    run.send(.networkChanged(.configuration))
                } else { try run.start(); run.tunnel(.connected(Fixtures.tunnel)) }
                let nextID = try #require(run.issued[.enforcement]) + 1
                run.tunnel(.connected(MachineRun.newer))
                #expect(run.output.filter { $0 == .cancelNetwork }.count == 1)
                run.tunnel(.connected(MachineRun.newer))
                #expect(!run.output.contains(.cancelNetwork))
                run.drain(result)
                #expect(run.output.last == .enforce(transaction: nextID, .split, MachineRun.newer, signInPending: false))
                #expect(run.machine.stop == nil && run.machine.transportHealth == nil)
                if case .migrated = result {
                    #expect(run.output.filter { $0 == .setTransportInterface(8) }.count == 1)
                    let fresh = MachineRun.inputs(for: MachineRun.newer)
                    run.enforce(.ok(fresh))
                    #expect(run.machine.lastProjection?.health == fresh && run.machine.lastProjection?.gatewayHost == MachineRun.newer.serverHost)
                    #expect(!run.output.contains(.setTransportInterface(8)) && run.machine.phase == .connected)
                } else {
                    run.enforce(.failed("current failure"))
                    #expect(run.machine.stop != nil && run.output.contains(.withdrawDNS))
                }
            }
        }
        for invalidate in [false, true] {
            for result in [EnforceResult.ok(MachineRun.retiredHealth), .cancelled] {
                var run = MachineRun()
                try run.start()
                run.tunnel(.connected(Fixtures.tunnel))
                if invalidate { run.tunnel(MachineRun.reconnecting) }
                run.tunnel(.connected(Fixtures.tunnel))
                #expect(run.drain(result) == [.enforce(transaction: 2, .split, Fixtures.tunnel, signInPending: false)])
                #expect(run.machine.startupOutcome == nil)
            }
        }
    }

    @Test func obsoleteMigrationThrottle() throws {
        var run = MachineRun()
        try run.connect()
        run.send(.networkChanged(.configuration))
        for delay in [0, 9, 1] {
            run.elapse(delay)
            run.tunnel(.connected(MachineRun.newer))
            run.drain(.migrated(MachineRun.retiredHealth, physicalIndex: 8, transportAffecting: true))
            #expect(run.output.contains(.setTransportInterface(8)))
            #expect(run.output.contains(.reconnectTunnel(instance: 1)) == (delay != 9))
        }
    }

    @Test func startupEvidenceAndAuthenticationDisplay() throws {
        var run = MachineRun()
        try run.start()
        try run.auth()
        let first = try #require(run.issued[.timer(.signIn)])
        run.tunnel(.info("WEB_AUTH::https://cwru.openvpn.com/"))
        run.tunnel(.connected(Fixtures.tunnel))
        let close = try #require(run.output.firstIndex(of: .ui(.closeAuthentication)))
        let published = try #require(run.output.firstIndex { if case .publish(let p?) = $0 { return p.phase == .connecting && p.gatewayHost == Fixtures.tunnel.serverHost }; return false })
        let shown = try #require(run.output.firstIndex { if case .ui(.status(let v)) = $0 { return v.phase == .connecting && !v.canRetrySignIn }; return false })
        let enforcement = try #require(run.output.firstIndex(of: .enforce(transaction: 1, .split, Fixtures.tunnel, signInPending: false)))
        #expect(run.output.contains(.cancel(.signIn)) && run.machine.timers[.signIn] == nil)
        #expect(close < published && published < shown && shown < enforcement)
        #expect(run.send(.interface(.retrySignIn)).isEmpty)

        run.elapse(3)
        try run.auth("timeout 60", seconds: 60)
        let second = try #require(run.issued[.timer(.signIn)])
        #expect(second != first && run.output.contains(.arm(.signIn, token: second, run.now + .seconds(60))))
        #expect(run.output.filter { $0 == .cancelNetwork }.count == 1 && run.machine.phase == .connecting(.authPending) && run.machine.timers[.connecting] == nil)
        #expect(run.drain(.ok(MachineRun.retiredHealth)).isEmpty && run.machine.startupOutcome == nil)
        #expect(run.deliver(.timer(.signIn, token: first)).isEmpty && run.machine.timers[.signIn] == second)
        run.elapse(60)
        run.send(.timer(.signIn, token: second))
        #expect(run.machine.stop?.origin == .failure(event: "AUTH_TIMEOUT"))
        #expect(run.machine.stop?.failure == "The sign-in request expired before the VPN connection completed. Reconnect to start a new request.")

        var endpoint = MachineRun()
        try endpoint.start()
        endpoint.tunnel(.endpoint(request: 7, address: "192.0.2.2"))
        endpoint.tunnel(.connected(Fixtures.tunnel))
        #expect(!endpoint.tunnel(MachineRun.reconnecting).contains(.cancelNetwork))
        endpoint.send(.transportProtected(request: 7, .ready(MachineRun.physical, transportAddresses: [], migrated: false)))
        #expect(endpoint.output.contains(.resolveEndpoint(instance: 1, request: 7, allowed: true)))
        #expect(endpoint.machine.work == nil && !endpoint.output.contains { if case .enforce = $0 { return true }; return false })
    }

    @Test func retiredConfigurationAfterAuthenticationDemand() throws {
        var run = MachineRun()
        try run.start()
        run.tunnel(.connected(Fixtures.tunnel))
        try run.auth("timeout 60", seconds: 60)
        let token = try #require(run.issued[.timer(.signIn)])
        #expect(run.output.filter { $0 == .cancelNetwork }.count == 1 && run.output.contains(.arm(.signIn, token: token, run.now + .seconds(60))))
        #expect(run.machine.phase == .connecting(.authPending) && run.machine.tunnel == nil && run.machine.timers[.connecting] == nil)
        for result in MachineRun.obsoleteResults {
            var branch = run
            let drained: [SessionCommand] = if case .migrated = result { [.setTransportInterface(8)] } else { [] }
            #expect(branch.drain(result) == drained && branch.machine.stop == nil && branch.machine.startupOutcome == nil && branch.machine.health == nil)
            #expect(branch.machine.phase == .connecting(.authPending) && branch.machine.timers[.signIn] == token && branch.machine.timers[.connecting] == nil)
            branch.tunnel(.connected(MachineRun.newer))
            #expect(branch.output.contains(.cancel(.signIn)) && branch.output.contains(.enforce(transaction: 2, .split, MachineRun.newer, signInPending: false)))
            let fresh = MachineRun.inputs(for: MachineRun.newer)
            #expect(branch.enforce(.ok(fresh)).contains(.launch(.outcome(.connected))) && branch.machine.health == fresh)
        }
        run.drain(.failed("x"))
        run.send(.timer(.signIn, token: token))
        #expect(run.machine.stop?.failure == "The sign-in request expired before the VPN connection completed. Reconnect to start a new request.")
    }

    private func recoveryTimers(in commands: [SessionCommand]) -> [SessionCommand] {
        commands.filter {
            switch $0 {
            case .arm(.outage, _, _), .arm(.stable, _, _), .cancel(.outage), .cancel(.stable): true
            default: false
            }
        }
    }

    private func recoveryArm(_ timer: TimerID, until deadline: ContinuousClock.Instant, in run: MachineRun) throws -> UInt64 {
        let changes = recoveryTimers(in: run.output)
        try #require(changes.count == 1)
        let issued: UInt64? = if case .arm(timer, let token, deadline) = changes[0] { token } else { nil }
        let token = try #require(issued)
        try #require(run.machine.timers[timer] == token)
        return token
    }

    @Test func nativeEvidenceEndsRecovery() throws {
        for restart in [false, true] {
            var run = MachineRun()
            let started = run.wall, session = run.session
            let connectedAt = try run.connect()
            func projection(_ transport: TransportHealth?, _ health: HealthInputs) -> StatusProjection {
                StatusProjection(session: session, controller: MachineRun.stamp, phase: .connected, mode: .split,
                                 transportHealth: transport, startedAt: started, connectedAt: connectedAt, gatewayHost: Fixtures.tunnel.serverHost,
                                 configFilePath: "/café", profilePath: "/profile", health: health)
            }
            func view(_ transport: TransportHealth?) -> StatusView {
                StatusView(phase: .connected, mode: .split, pendingMode: nil, transportHealth: transport, connectedAt: connectedAt,
                           gatewayHost: Fixtures.tunnel.serverHost, canRetrySignIn: false)
            }
            func displays(_ batch: [SessionCommand]) -> [SessionCommand] {
                batch.filter { switch $0 { case .publish, .ui(.status): true; default: false } }
            }
            var health = MachineRun.health
            if !restart { health.transportAddresses = ["192.0.2.23"] }
            try #require(run.machine.phase == .connected && run.machine.transportHealth == nil)
            if restart {
                try run.localFailure(1)
                run.elapse(5)
            }
            let degradedAt = run.now, outageDeadline = degradedAt + .seconds(600)
            if restart { try run.localFailure(2) } else { run.tunnel(MachineRun.reconnecting) }
            let outage = try recoveryArm(.outage, until: outageDeadline, in: run)
            try #require(run.machine.degradedSince == degradedAt && run.machine.transportHealth == .reconnecting)

            func preserveOutage(_ state: MachineRun) throws {
                try #require(recoveryTimers(in: state.output).isEmpty)
                try #require(state.machine.timers[.outage] == outage && state.machine.degradedSince == degradedAt)
                try #require(state.machine.timers[.stable] == nil)
            }

            let snapshot = Fixtures.tunnel
            if restart {
                for failure in 3...5 {
                    run.elapse(5)
                    try run.localFailure(failure)
                    try preserveOutage(run)
                    if failure < 5 { try #require(run.machine.localFailures?.count == failure) }
                }
                try #require(run.machine.restart == .managed && run.output.last == .withdrawDNS)
                try run.retireWorker(keepingEmpty: true, afterEach: preserveOutage)
                let starts = run.output.filter { if case .startTunnel = $0 { return true }; return false }
                try #require(starts == [.startTunnel(instance: 2, serverOverride: nil)])
                run.send(.tunnel(instance: 2, .connected(snapshot)))
                try preserveOutage(run)
                let obsolete = try run.issuedEnforcement(for: .split, on: snapshot)
                run.send(.tunnel(instance: 2, MachineRun.reconnecting))
                try preserveOutage(run)
                try #require(run.networkCommands == [.cancelNetwork] && run.machine.work == .retiredEnforcement && run.machine.tunnel == nil)
                let drained = run.send(.enforced(transaction: obsolete, .ok(MachineRun.retiredHealth)))
                try #require(drained.isEmpty && run.machine.work == nil && run.machine.health == nil && run.machine.lastProjection?.health == nil)
            } else {
                let audit = try run.issuedEnforcement(for: .split, on: snapshot)
                try #require(run.networkCommands == [.enforce(transaction: audit, .split, snapshot, signInPending: false)] && run.machine.work == .enforce(.audit))
                let audited = run.send(.enforced(transaction: audit, .ok(health)))
                try #require(displays(audited) == [.publish(projection(.reconnecting, health))])
                try #require(run.machine.work == nil && run.machine.health == health && run.machine.transportHealth == .reconnecting)
            }
            try preserveOutage(run)
            try #require(run.machine.transportHealth == .reconnecting)

            let nativeTime = run.now
            let stableDeadline: ContinuousClock.Instant
            let worker: UInt64 = restart ? 2 : 1
            run.send(.tunnel(instance: worker, .connected(snapshot)))
            if restart {
                try preserveOutage(run)
                let configuration = try run.issuedEnforcement(for: .split, on: snapshot)
                run.elapse(7)
                stableDeadline = run.now + .seconds(60)
                run.send(.enforced(transaction: configuration, .ok(health)))
            } else {
                stableDeadline = nativeTime + .seconds(60)
                _ = try run.issuedEnforcement(for: .split, on: snapshot)
            }
            let stable = try recoveryArm(.stable, until: stableDeadline, in: run)
            try #require(displays(run.output) == [.publish(projection(.stabilizing, health)), .ui(.status(view(.stabilizing)))])
            try #require(run.machine.phase == .connected && run.machine.transportHealth == .stabilizing)
            try #require(run.machine.timers[.outage] == outage && run.machine.degradedSince == degradedAt)
            run.elapse(30)
            let repeated = run.send(.tunnel(instance: worker, .connected(snapshot)))
            try #require(recoveryTimers(in: repeated).isEmpty)
            try #require(run.machine.timers[.stable] == stable && run.machine.timers[.outage] == outage && run.machine.degradedSince == degradedAt)
            try #require(displays(repeated).isEmpty && run.machine.transportHealth == .stabilizing)
            try #require(run.machine.lastProjection == projection(.stabilizing, health) && run.machine.lastView == view(.stabilizing))
            if restart {
                let id = try run.issuedEnforcement(for: .split, on: snapshot)
                try #require(run.networkCommands == [.enforce(transaction: id, .split, snapshot, signInPending: false)] && run.machine.work == .enforce(.audit))
            } else {
                try #require(run.networkCommands == [.cancelNetwork] && run.machine.work == .retiredEnforcement)
            }
            run.elapse(30)
            try #require(run.now == stableDeadline)
            let expiry = run.send(.timer(.stable, token: stable))
            #expect(recoveryTimers(in: expiry) == [.cancel(.outage)])
            #expect(displays(expiry) == [.publish(projection(nil, health)), .ui(.status(view(nil)))])
            #expect(run.machine.transportHealth == nil && run.machine.degradedSince == nil && run.machine.timers[.outage] == nil && run.machine.timers[.stable] == nil)
        }
    }

    @Test func failedStarts() throws {
        let message: Message = "The OpenVPN client could not start."
        var initial = MachineRun()
        try initial.start()
        #expect(initial.deliver(.tunnelStartFailed(instance: 9, message)).isEmpty)
        var stopped = initial
        stopped.tunnel(.stopped)
        #expect(stopped.send(.tunnelStartFailed(instance: 1, message)).isEmpty)
        for stopFirst in [false, true] {
            var run = initial
            if stopFirst { run.send(.signal(15)) }
            run.send(.tunnelStartFailed(instance: 1, message))
            #expect(run.machine.stop?.origin == (stopFirst ? .signal(15) : .failure(event: "CORE_START_FAILED")))
            #expect(run.machine.stop?.failure == (stopFirst ? nil : message))
            #expect(run.send(.dnsWithdrawn(nil)) == [.restore])
            run.send(.restored(nil))
            #expect(run.send(.retired(nil)) == [.launch(.outcome(stopFirst ? .stopped : .failed(message))), .finishInterface(nil),
                                               .retireWatchdog, .exit(stopFirst ? 0 : 1)])
        }
        initial.send(.signal(15))
        initial.send(.dnsWithdrawn(nil))
        let token = try #require(initial.issued[.timer(.workerStop)])
        #expect(initial.send(.tunnelStartFailed(instance: 1, message)) == [.cancel(.workerStop), .restore])
        #expect(initial.deliver(.timer(.workerStop, token: token)).isEmpty && !initial.machine.workerOverrun)
        var restart = MachineRun()
        try restart.connect()
        try restart.managedRestart()
        try restart.retireWorker(keepingEmpty: true)
        restart.send(.tunnelStartFailed(instance: 2, message))
        #expect(!restart.output.contains { if case .startTunnel = $0 { return true }; return false })
        #expect(restart.send(.dnsWithdrawn(nil)) == [.restore])
        #expect(restart.send(.restored(nil)) == [.publish(nil), .retire(keepEmpty: false)])
        #expect(restart.send(.retired(nil)) == [.finishInterface(Alert(style: .critical, message: message)), .retireWatchdog, .exit(1)])
    }

    @Test func firstFailureAndRecoveryAlert() throws {
        for restoreFailed in [false, true] {
            var run = MachineRun()
            try run.start()
            run.tunnel(.info("OPEN_URL:x"))
            let id = ClientID(raw: 1)
            run.send(.control(id, .stop))
            run.send(.dnsWithdrawn(nil))
            run.tunnel(.stopped)
            run.send(.restored(restoreFailed ? "restore failed" : nil))
            if !restoreFailed { run.send(.retired("retire failed")) }
            let recovery: Message = restoreFailed ? "restore failed" : "Could not retire the session record: retire failed"
            let alert = SessionPresentation.recoveryMessage(recovery, executable: MachineRun.installedExecutable)
            #expect(alert.text.contains("sudo \"/opt/cwru ovpn/cwru-ovpn\" disconnect --force") && !alert.text.contains("/Library/"))
            #expect(run.output.filter { if case .launch(.outcome) = $0 { return true }; return false }.count == 1)
            #expect(run.output.suffix(5) == [.control(id, .stopped(recovery: recovery), close: true),
                                           .launch(.outcome(.failed(SignInURLError.unsupportedURLMethod.message))),
                                           .finishInterface(Alert(style: .critical, message: alert)), .retireWatchdog, .exit(1)])
        }
    }

    @Test func countdownDuringSleepAndStopBeforePrepared() throws {
        var run = MachineRun()
        try run.connect()
        run.send(.power(.willSleep))
        run.elapse(43_140)
        #expect(try run.fire(.countdown).isEmpty && !run.machine.countdownShown)
        run.send(.power(.didWake))
        try run.retireWorker(keepingEmpty: false)
        #expect(run.output.contains(.finishInterface(Alert(style: .critical, message: "VPN disconnected because your Mac slept. Reconnect when you are back online."))))
        var preparing = MachineRun()
        preparing.send(.signal(15))
        #expect(preparing.send(.prepared(preparing.preparation)) == [.publish(nil), .retire(keepEmpty: false)])
    }
}

extension MachineTests {
    @Test func configurationResultBeforeRebuild() throws {
        var run = MachineRun()
        try run.start()
        run.tunnel(.connected(Fixtures.tunnel))
        var missing = run
        missing.enforce(.tunnelMissing)
        #expect(missing.machine.stop?.origin == .failure(event: "CONFIGURATION_FAILED"))
        #expect(missing.tunnel(MachineRun.assignIP) == [.log(.event(name: "ASSIGN_IP", isError: false, isFatal: false, phase: .disconnecting))])
        #expect(missing.tunnel(.connected(MachineRun.newer)).isEmpty)

        run.enforce(.ok(MachineRun.health))
        var persisted = run
        persisted.tunnel(.connected(Fixtures.tunnel))
        #expect(persisted.output.contains(.enforce(transaction: 2, .split, Fixtures.tunnel, signInPending: false)))
        #expect(persisted.machine.transportHealth == nil && persisted.machine.timers[.stable] == nil)
        for auditing in [false, true] {
            var rebuild = run
            if auditing { rebuild.send(.networkChanged(.configuration)) }
            rebuild.tunnel(MachineRun.assignIP)
            #expect(rebuild.output.filter { $0 == .cancelNetwork }.count == (auditing ? 1 : 0))
            let outage = try #require(rebuild.issued[.timer(.outage)])
            #expect(rebuild.output.contains(.arm(.outage, token: outage, rebuild.now + .seconds(600))))
            #expect(!rebuild.output.contains(.ui(.closeAuthentication)) && !rebuild.machine.auditDue)
            #expect(rebuild.output.contains {
                if case .publish(let p?) = $0 { return p.gatewayHost == nil && p.transportHealth == .reconnecting && p.health == MachineRun.health }
                return false
            })
            let fresh = MachineRun.inputs(for: MachineRun.newer)
            for result in auditing ? MachineRun.obsoleteResults : [] {
                var drained = rebuild
                let expected: [SessionCommand] = if case .migrated = result { [.setTransportInterface(8)] } else { [] }
                #expect(drained.drain(result) == expected && drained.machine.stop == nil)
            }
            if auditing { rebuild.drain(.tunnelMissing) }
            var held = rebuild
            held.send(.networkChanged(.configuration))
            #expect(!held.output.contains { if case .enforce = $0 { return true }; return false })
            #expect(held.tunnel(MachineRun.assignIP) == [.log(.event(name: "ASSIGN_IP", isError: false, isFatal: false, phase: .connected))])
            var deferred = held
            let reason: Message = "The switch to full-tunnel mode is queued because the VPN connection is recovering. It will apply automatically."
            #expect(deferred.request(.full, 1).contains(.control(ClientID(raw: 1), .deferred(reason), close: true)))
            var expired = rebuild
            try expired.fire(.outage)
            #expect(expired.machine.stop?.origin == .failure(event: "TRANSPORT_OUTAGE"))
            rebuild.tunnel(.connected(MachineRun.newer))
            let stable = try #require(rebuild.issued[.timer(.stable)])
            #expect(rebuild.machine.transportHealth == .stabilizing && rebuild.output.contains(.arm(.stable, token: stable, rebuild.now + .seconds(60))))
            #expect(rebuild.output.contains(.enforce(transaction: auditing ? 3 : 2, .split, MachineRun.newer, signInPending: false)))
            rebuild.enforce(.ok(fresh))
            #expect(rebuild.output.contains { if case .publish(let p?) = $0 { return p.health == fresh }; return false })
        }
    }
}

extension MachineTests {
    @Test func teardownEntry() throws {
        func checkEntry(_ run: MachineRun, cancellations: Int) {
            let frames = run.output.filter { if case .publish = $0 { return true }; return false }
            #expect(frames.count == 1 && frames.contains { if case .publish(let p?) = $0 { return p.phase == .disconnecting }; return false })
            #expect(run.output.filter { $0 == .cancelNetwork }.count == cancellations)
            if cancellations == 1 {
                #expect(run.output.last == .cancelNetwork && !run.output.contains {
                    switch $0 { case .withdrawDNS, .restore, .resolveEndpoint: true; default: false }
                })
            }
        }

        let address = "192.0.2.9"
        let endpoint = TunnelEvent.endpoint(request: 3, address: address)
        let denied: [SessionCommand] = [.resolveEndpoint(instance: 1, request: 3, allowed: false), .withdrawDNS]
        var idle = MachineRun()
        try idle.connect()
        var audit = idle
        audit.send(.networkChanged(.configuration))
        #expect(audit.tunnel(endpoint).isEmpty)
        audit.send(.control(ClientID(raw: 1), .stop))
        checkEntry(audit, cancellations: 1)
        #expect(audit.drain(.tunnelMissing) == denied)

        for restart in [false, true] {
            var protecting = idle
            #expect(protecting.tunnel(endpoint) == [.protectTransport(request: 3, address: address)])
            if restart { try protecting.managedRestart() } else { protecting.send(.signal(15)) }
            checkEntry(protecting, cancellations: 1)
            if restart {
                protecting.send(.watchdogLost)
                #expect(!protecting.output.contains(.cancelNetwork) && !protecting.output.contains(.withdrawDNS))
            }
            let result: TransportProtection = restart ? .cancelled : .ready(MachineRun.physical, transportAddresses: [address], migrated: false)
            #expect(protecting.send(.transportProtected(request: 3, result)) == denied)
        }

        let config = try AppConfig(data: Data(#"{"dnsBootstrapServers":["1.1.1.1"]}"#.utf8))
        var install = MachineRun(config: config, host: "192.0.2.12")
        try install.start()
        try install.auth()
        install.tunnel(.info("WEB_AUTH::https://cwru.openvpn.com/login"))
        #expect(install.send(.signInDNSChecked(generation: 1, sinkholed: true)) == [.installBootstrap(generation: 1)])
        install.send(.signal(15))
        checkEntry(install, cancellations: 1)
        #expect(install.send(.bootstrapInstalled(generation: 1, error: nil)) == [.withdrawDNS])

        var retired = idle
        retired.send(.networkChanged(.configuration))
        retired.tunnel(MachineRun.assignIP)
        #expect(retired.output.filter { $0 == .cancelNetwork }.count == 1)
        retired.send(.signal(15))
        checkEntry(retired, cancellations: 0)
        #expect(!retired.output.contains(.withdrawDNS) && retired.drain(.tunnelMissing) == [.withdrawDNS])
        idle.send(.signal(15))
        checkEntry(idle, cancellations: 0)
        #expect(idle.output.last == .withdrawDNS)
    }

    @Test func retiredRollbackAfterWorkerExit() throws {
        var restart = MachineRun()
        try restart.connect()
        restart.request(.full, 1)
        restart.request(.split, 2)
        let issued = restart.enforce(.failed("original"))
        let rollback = try #require(issued.compactMap { command -> UInt64? in
            guard case .enforce(let id, .split, Fixtures.tunnel, false) = command else { return nil }
            return id
        }.first)
        try #require(rollback == 3)
        try restart.managedRestart()
        #expect(restart.tunnel(.stopped).isEmpty)
        let results: [EnforceResult] = [.ok(MachineRun.retiredHealth), .migrated(MachineRun.retiredHealth, physicalIndex: 8, transportAffecting: true),
                                        .settling("x"), .failed("x"), .tunnelMissing, .cancelled]
        for result in results {
            var run = restart
            #expect(run.send(.enforced(transaction: rollback, result)) == [.withdrawDNS])
            #expect(run.machine.restart == .managed && run.machine.stop == nil && run.machine.mode == .split)
            #expect(run.machine.health == MachineRun.health && run.machine.lastProjection?.health == MachineRun.health)
            try #require(run.send(.dnsWithdrawn(nil)) == [.restore])
            try #require(run.send(.restored(nil)) == [.retire(keepEmpty: true)])
            #expect(run.send(.retired(nil)).contains(.startTunnel(instance: 2, serverOverride: nil)))
        }
    }
}
