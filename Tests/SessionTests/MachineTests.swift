import Foundation
import Model
import Networking
@testable import Session
import TestSupport
import Testing
@testable import Tunnel

struct SessionTrace {
    static let physical = PhysicalNetwork(gateway: "192.0.2.1", interface: "en0", index: 4)
    static let migratedPhysical = PhysicalNetwork(gateway: "192.0.2.6", interface: "en1", index: 8)
    private static let seedHealth = inputs(for: Fixtures.tunnel)
    private static func inputs(for tunnel: TunnelSnapshot, service: String = "wifi") -> HealthInputs {
        HealthInputs(
            tunnelName: tunnel.name, tunnelIndex: tunnel.index, vpnIPv4: tunnel.vpnIPv4, vpnIPv6: tunnel.vpnIPv6,
            physicalInterface: "en0", physicalGateway: "192.0.2.1", physicalServiceID: service,
            baselineServers: [], baselineSearchDomains: [], baselineDefaultSearchDomains: [],
            pushedServers: [], pushedSearchDomains: [], fullServers: [], transportAddresses: [])
    }
    static let stamp = ProcessStamp(pid: 123, startSeconds: 1, startMicroseconds: 2)
    static let installedExecutable = "/opt/cwru ovpn/cwru-ovpn"
    static let reconnecting = TunnelEvent.state(.reconnecting, name: "RECONNECTING", info: "", isError: false, isFatal: false)
    static let authPending = TunnelEvent.state(.authPending, name: "AUTH_PENDING", info: "", isError: false, isFatal: false)
    static let assignIP = TunnelEvent.state(.assignIP, name: "ASSIGN_IP", info: "", isError: false, isFatal: false)
    static let newer = TunnelSnapshot(
        name: "utun5", index: 11, vpnIPv4: nil, vpnIPv6: nil,
        serverHost: "new.case.edu", serverIP: "192.0.2.8", dns: Fixtures.tunnel.dns)
    static let sameHostReplacement = TunnelSnapshot(
        name: "utun5", index: 11, vpnIPv4: nil, vpnIPv6: nil,
        serverHost: Fixtures.tunnel.serverHost, serverIP: "192.0.2.8", dns: Fixtures.tunnel.dns)
    typealias Instant = ContinuousClock.Instant
    struct Stop: Equatable {
        let origin: StopOrigin, failure: Message?
    }
    struct Request: Equatable {
        let target: AppTunnelMode
        var menuStarted = false, waiters: [ClientID] = [], deferral: Message?
    }
    struct Checked: Equatable {
        var phase = SessionMachine.Phase.preparing
        var mode: AppTunnelMode, instance: UInt64 = 0
        var restart: RestartKind?, stop: Stop?, pendingAlert: Alert?
        var tunnel: TunnelSnapshot?, health: HealthInputs?, detail: Message?, transportHealth: TransportHealth?
        var pending: Request?, applying: Request?, rollback: Message?, stopWaiters: [ClientID] = []
        var workerOverrun = false, auditDue = false, localFailures: Int?, budget: Int?
        var signInGeneration: UInt64 = 0, signInURL: URL?, presenting = false, retryUsed = false, handshakeObserved = false
        var bootstrapRetryUsed = false, serverOverride: String?, countdownShown = false
        var pendingMode: AppTunnelMode?, pendingDetail: Message?, canRetrySignIn = false
    }
    enum Input {
        case event(SessionEvent), stale(SessionEvent), timer(TimerID), staleTimer(TimerID)
    }
    enum Element {
        case command(SessionCommand), arm(TimerID, after: Int), armAt(TimerID, Instant)
        case enforce(SessionMachine.Enforcement, UInt64, AppTunnelMode, TunnelSnapshot, signInPending: Bool = false)
        case publication, status, mark((inout Checked) -> Void)
    }
    enum Transaction: Equatable {
        case enforcement(SessionMachine.Enforcement, UInt64), protection(UInt64), install(UInt64), withdraw, restore, retire(Bool)
    }
    private enum Effect: Hashable {
        case prepare, watchdog, interface, gateway(UInt64), dns(UInt64), probe(UInt64)
    }
    private struct Observation: Equatable {
        var state: Checked
        var timers: [TimerID: UInt64] = [:], work: SessionMachine.Work?, endpoint: UInt64?, live = false
        var armed = false, ready = false, asleep = false, outcome: StartupOutcome?, connectedAt: Date?
        var projection: StatusProjection?, view: StatusView?
    }
    let session = UUID(), preparation: Preparation
    private let started: Date
    private var machine: SessionMachine, output: [SessionCommand]
    private(set) var now: Instant, wall: Date
    private(set) var declared: Checked, deadlines: [TimerID: Instant] = [:]
    private(set) var transaction: Transaction?, cancelled = false, worker: UInt64?, endpoint: UInt64?
    private var tokens: [TimerID: UInt64] = [:], seen = Set<UInt64>()
    private var retired: [TimerID: (token: UInt64, deadline: Instant)] = [:]
    private var effects = Set<Effect>()
    private var armed = false, ready = false, asleep = false, outcome: StartupOutcome?, connectDate: Date?
    private var lastProjection: StatusProjection?, lastView: StatusView?, terminal = false

    static func health(for snapshot: TunnelSnapshot = Fixtures.tunnel) -> HealthInputs {
        inputs(for: snapshot, service: UUID().uuidString)
    }

    init(
        mode: AppTunnelMode = .split, config: AppConfig = .defaults, host: String = "vpn.case.edu", foreground: Bool = false,
        sourceLocation: SourceLocation = #_sourceLocation
    ) throws {
        let clock = ManualClock()
        now = clock.now
        wall = clock.wallNow
        started = wall
        declared = Checked(mode: mode)
        preparation = Preparation(profile: PreparedProfile(connectContent: "", firstRemoteHost: host), physical: Self.physical)
        let intent = ConnectIntent(
            owner: 501, profilePath: "/profile", configFilePath: "/café", configuration: config, verbosity: .daily, tunnelMode: mode)
        machine = SessionMachine(
            session: session, intent: intent, foreground: foreground, stamp: Self.stamp, startedAt: started,
            installedExecutable: Self.installedExecutable)
        output = machine.takeCommands()
        try checkedRow(
            nil, at: nil, [.command(.prepare), .publication, .command(.emit(.info, "Starting VPN in \(mode.modeDescription) mode."))],
            { _ in }, sourceLocation)
    }

    private mutating func deliver(_ event: SessionEvent) -> [SessionCommand] {
        output = machine.handle(event, at: now, wallNow: wall)
        return output
    }

    mutating func row(
        _ input: Input, at reading: Instant? = nil, _ batch: [Element],
        _ change: (inout Checked) -> Void = { _ in }, sourceLocation: SourceLocation = #_sourceLocation
    ) throws {
        try checkedRow(input, at: reading, batch, change, sourceLocation)
    }

    private mutating func checkedRow(
        _ input: Input?, at reading: Instant?, _ elements: [Element],
        _ change: (inout Checked) -> Void, _ location: SourceLocation
    ) throws {
        let before = declared
        var event: SessionEvent?, stale = false
        if let input {
            var next = reading ?? now + .milliseconds(1)
            switch input {
            case .timer(let id), .staleTimer(let id):
                let scheduled = if case .timer = input { deadlines[id] } else { retired[id]?.deadline }
                let deadline: Instant = try #require(scheduled, sourceLocation: location)
                if reading == nil { next = max(next, deadline) }
                try #require(next >= deadline, sourceLocation: location)
            default: break
            }
            try #require(next >= now + .milliseconds(1), sourceLocation: location)
            let elapsed = (next - now).components
            wall.addTimeInterval(Double(elapsed.seconds) + Double(elapsed.attoseconds) / 1e18)
            now = next

            switch input {
            case .timer(let id):
                let token = try #require(tokens[id], sourceLocation: location)
                event = .timer(id, token: token)
                retireTimer(id)
            case .staleTimer(let id):
                let token = try #require(retired[id]?.token, sourceLocation: location)
                event = .timer(id, token: token)
                stale = true
            case .event(let value):
                try admit(value, stale: false, location)
                event = value
            case .stale(let value):
                try admit(value, stale: true, location)
                stale = true
                event = value
            }
        }

        var stages: [(elements: [Element], state: Checked)] = []
        var stage = [Element]()
        for element in elements {
            if case .mark(let edit) = element {
                switch stage.last {
                case .publication, .status: break
                default: try #require(Bool(false), "A mark must follow a frame", sourceLocation: location)
                }
                edit(&declared)
                stages.append((stage, declared))
                stage = []
            } else {
                stage.append(element)
            }
        }
        change(&declared)
        stages.append((stage, declared))
        if stale { try #require(stages.allSatisfy { $0.state == before }, sourceLocation: location) }

        var expected = [SessionCommand](), arms: [Int: TimerID] = [:]
        let connects = elements.contains { if case .command(.launch(.outcome(.connected))) = $0 { true } else { false } }
        let date = connects ? wall : connectDate
        var priorPublication = lastProjection, priorStatus = lastView, ended = terminal
        for (number, stage) in stages.enumerated() {
            let state = stage.state
            let phase: SessionPhase =
                switch state.phase {
                case .preparing, .connecting(.handshake), .connecting(.configuring): .connecting
                case .connecting(.authPending): .authPending
                case .connected: .connected
                case .tearingDown, .finished: .disconnecting
                }
            let projection = StatusProjection(
                session: session, controller: Self.stamp, phase: phase, mode: state.mode, pendingMode: state.pendingMode,
                pendingDetail: state.pendingDetail, transportHealth: state.transportHealth, startedAt: started, connectedAt: date,
                gatewayHost: state.tunnel?.serverHost, configFilePath: "/café", profilePath: "/profile", detail: state.detail, health: state.health)
            let status = StatusView(
                phase: phase, mode: state.mode, pendingMode: state.pendingMode, transportHealth: state.transportHealth,
                connectedAt: date, gatewayHost: state.tunnel?.serverHost, canRetrySignIn: state.canRetrySignIn)
            let needsPublication = !ended && priorPublication != projection, needsStatus = ready && priorStatus != status
            var publications = 0, statuses = 0
            for element in stage.elements {
                switch element {
                case .publication:
                    try #require(!ended, sourceLocation: location)
                    publications += 1
                    expected.append(.publish(projection))
                    priorPublication = projection
                case .status:
                    statuses += 1
                    expected.append(.ui(.status(status)))
                    priorStatus = status
                case .enforce(_, let id, let mode, let snapshot, let signIn):
                    try #require(state.tunnel == snapshot, sourceLocation: location)
                    expected.append(.enforce(transaction: id, mode, snapshot, signInPending: signIn))
                case .arm(let id, let seconds):
                    arms[expected.count] = id
                    expected.append(.arm(id, token: 0, now + .seconds(seconds)))
                case .armAt(let id, let due):
                    arms[expected.count] = id
                    expected.append(.arm(id, token: 0, due))
                case .command(let command):
                    switch command {
                    case .enforce, .arm, .ui(.status): try #require(Bool(false), "Special element required", sourceLocation: location)
                    case .publish(let value):
                        try #require(!ended, sourceLocation: location)
                        if let value {
                            let failure = try #require(value.recoveryMessage, sourceLocation: location)
                            try #require(
                                value == StatusProjection(session: session, phase: .recoveryRequired, recoveryMessage: failure),
                                sourceLocation: location)
                        }
                        ended = true
                        priorPublication = value
                    default: break
                    }
                    expected.append(command)
                case .mark: preconditionFailure()
                }
            }
            try #require(publications == (needsPublication ? 1 : 0) && statuses == (needsStatus ? 1 : 0), sourceLocation: location)
            if number > 0 { try #require(publications + statuses > 0, sourceLocation: location) }
        }

        if let event { _ = deliver(event) }
        var bound = Set<UInt64>()
        for (index, id) in arms where output.indices.contains(index) {
            if case .arm(_, let token, _) = output[index], case .arm(_, _, let deadline) = expected[index] {
                try #require(!seen.contains(token) && bound.insert(token).inserted, sourceLocation: location)
                expected[index] = .arm(id, token: token, deadline)
            }
        }
        try #require(output == expected, sourceLocation: location)
        seen.formUnion(bound)
        var commandIndex = 0
        for element in elements {
            switch element {
            case .mark: continue
            case .enforce(let purpose, let id, _, _, _): try issue(.enforcement(purpose, id), location)
            case .arm, .armAt:
                if case .arm(let id, let token, let deadline) = expected[commandIndex] {
                    retireTimer(id)
                    tokens[id] = token
                    deadlines[id] = deadline
                }
            case .command(.cancel(let id)):
                try #require(tokens[id] != nil, sourceLocation: location)
                retireTimer(id)
            case .command(let command): try record(command, location)
            case .publication, .status: break
            }
            commandIndex += 1
        }
        lastProjection = priorPublication
        lastView = priorStatus
        terminal = ended
        let wanted = Observation(
            state: declared, timers: tokens, work: work, endpoint: endpoint, live: worker != nil,
            armed: armed, ready: ready, asleep: asleep, outcome: outcome, connectedAt: connectDate, projection: priorPublication, view: priorStatus)
        let observed = observation()
        try #require(observed == wanted, sourceLocation: location)
    }

    private mutating func retireTimer(_ id: TimerID) {
        if let deadline = deadlines.removeValue(forKey: id), let token = tokens.removeValue(forKey: id) {
            retired[id] = (token, deadline)
        }
    }

    private mutating func admit(_ event: SessionEvent, stale: Bool, _ location: SourceLocation) throws {
        var receipt: Effect?, network: Transaction?
        switch event {
        case .prepared, .preparationFailed: receipt = .prepare
        case .watchdogArmed:
            receipt = .watchdog
            if !stale { armed = true }
        case .interfaceReady(let error):
            receipt = .interface
            if !stale && error == nil { ready = true }
        case .gatewayResolved(let id, _, _): receipt = .gateway(id)
        case .signInDNSChecked(let id, _): receipt = .dns(id)
        case .probed(let id, _): receipt = .probe(id)
        case .tunnel(let id, let event):
            try #require((worker == id) != stale, sourceLocation: location)
            if case .endpoint(let request, _) = event, id == declared.instance {
                try #require(endpoint == nil, sourceLocation: location)
                endpoint = request
            }
            if !stale, case .stopped = event { worker = nil }
        case .tunnelStartFailed(let id, _):
            try #require((worker == id) != stale, sourceLocation: location)
            if !stale { worker = nil }
        case .enforced(let id, let result):
            switch result {
            case .ok(let h), .migrated(let h, _, _): try #require(h != declared.health, sourceLocation: location)
            default: break
            }
            let issued: Bool = if case .enforcement(_, id) = transaction { true } else { false }
            try #require(issued != stale, sourceLocation: location)
            if issued {
                transaction = nil
                cancelled = false
            }
        case .transportProtected(let id, _): network = .protection(id)
        case .bootstrapInstalled(let id, _): network = .install(id)
        case .dnsWithdrawn: network = .withdraw
        case .restored: network = .restore
        case .retired:
            let issued: Bool = if case .retire = transaction { true } else { false }
            try #require(issued != stale, sourceLocation: location)
            if issued {
                transaction = nil
                cancelled = false
            }
        case .power(let power): asleep = power == .willSleep
        case .timer: try #require(Bool(false), "Use a named timer row", sourceLocation: location)
        default: break
        }
        if let receipt { try #require((effects.remove(receipt) != nil) != stale, sourceLocation: location) }
        if let network {
            try #require((transaction == network) != stale, sourceLocation: location)
            if !stale {
                transaction = nil
                cancelled = false
            }
        }
    }

    private mutating func issue(_ next: Transaction, _ location: SourceLocation) throws {
        try #require(transaction == nil, sourceLocation: location)
        transaction = next
    }

    private mutating func record(_ command: SessionCommand, _ location: SourceLocation) throws {
        switch command {
        case .prepare: effects.insert(.prepare)
        case .startWatchdog: effects.insert(.watchdog)
        case .startInterface: effects.insert(.interface)
        case .resolveGateway(let id, _, _): effects.insert(.gateway(id))
        case .checkSignInDNS(let id, _): effects.insert(.dns(id))
        case .probe(let id, _): effects.insert(.probe(id))
        case .protectTransport(let id, _): try issue(.protection(id), location)
        case .installBootstrap(let id): try issue(.install(id), location)
        case .withdrawDNS: try issue(.withdraw, location)
        case .restore: try issue(.restore, location)
        case .retire(let keep): try issue(.retire(keep), location)
        case .cancelNetwork:
            switch transaction {
            case .enforcement, .protection, .install: try #require(!cancelled, sourceLocation: location)
            default: try #require(Bool(false), "Cancellation needs outstanding work", sourceLocation: location)
            }
            cancelled = true
        case .startTunnel(let id, _):
            try #require(worker == nil, sourceLocation: location)
            worker = id
        case .stopTunnel(let id): try #require(worker == id, sourceLocation: location)
        case .resolveEndpoint(let instance, let request, _):
            try #require(instance == declared.instance && endpoint == request, sourceLocation: location)
            endpoint = nil
        case .launch(.outcome(let value)):
            try #require(outcome == nil, sourceLocation: location)
            outcome = value
            if value == .connected { connectDate = wall }
        default: break
        }
    }
    private var work: SessionMachine.Work? {
        switch transaction {
        case .enforcement(let p, _): cancelled ? .retiredEnforcement : .enforce(p)
        case .protection(let id): .endpoint(id)
        case .install(let id): .bootstrap(id)
        case .withdraw: .withdraw
        case .restore: .restore
        case .retire(let keep): .retire(keepEmpty: keep)
        case nil: nil
        }
    }
    private func observation() -> Observation {
        func slot(_ request: SessionMachine.Request?) -> Request? {
            request.map { Request(target: $0.target, menuStarted: $0.menuStarted, waiters: $0.waiters, deferral: $0.deferral) }
        }
        let m = machine
        let state = Checked(
            phase: m.phase, mode: m.mode, instance: m.instance, restart: m.restart, stop: m.stop.map { Stop(origin: $0.origin, failure: $0.failure) },
            pendingAlert: m.pendingAlert, tunnel: m.tunnel, health: m.health, detail: m.detail, transportHealth: m.transportHealth,
            pending: slot(m.pending), applying: slot(m.applying), rollback: m.rollback, stopWaiters: m.stopWaiters, workerOverrun: m.workerOverrun,
            auditDue: m.auditDue, localFailures: m.localFailures?.count, budget: m.budget?.count, signInGeneration: m.signInGeneration,
            signInURL: m.signInURL, presenting: m.presenting, retryUsed: m.retryUsed, handshakeObserved: m.handshakeObserved,
            bootstrapRetryUsed: m.bootstrapRetryUsed, serverOverride: m.serverOverride, countdownShown: m.countdownShown,
            pendingMode: m.pendingMode, pendingDetail: m.pendingDetail, canRetrySignIn: m.canRetrySignIn)
        return Observation(
            state: state, timers: m.timers, work: m.work, endpoint: m.pendingEndpoint?.request, live: m.workerLive, armed: m.armed,
            ready: m.interfaceReady, asleep: m.asleep, outcome: m.startupOutcome, connectedAt: m.connectedAt, projection: m.lastProjection,
            view: m.lastView)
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

        var run: SessionTrace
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
            run = try SessionTrace()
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
                let snapshot = tearingDown && currentSnapshot == Fixtures.tunnel ? SessionTrace.sameHostReplacement : Fixtures.tunnel
                events += [.tunnel(instance: worker, SessionTrace.assignIP), .tunnel(instance: worker, SessionTrace.authPending),
                           .tunnel(instance: worker, SessionTrace.reconnecting), .tunnel(instance: worker, .stopped), .tunnel(instance: worker, .connected(snapshot)),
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
                    let results: [TransportProtection] = [.ready(SessionTrace.physical, transportAddresses: ["192.0.2.2"], migrated: false),
                                                           .ready(SessionTrace.migratedPhysical, transportAddresses: ["192.0.2.2"], migrated: true), .refused("refused")]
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
                if n > 0 { run.now += .seconds(5); run.wall.addTimeInterval(5) }
                try step(.tunnel(instance: 1, .localTransportFailure), beginsRestart: n == 4)
                if n < 4 {
                    try #require(run.machine.phase == .connected && run.machine.localFailures?.count == n + 1)
                } else { try #require(restart == .managed && tearingDown) }
            }
        }

        private func freshHealth() -> HealthInputs {
            var health = run.machine.health ?? SessionTrace.seedHealth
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
        static func exerciseSeeds() throws {
            var seed = try Permutations()
            var seeds = [seed]
            try seed.step(.prepared(seed.run.preparation))
            try seed.step(.watchdogArmed)
            seeds.append(seed)
            try seed.step(.interfaceReady(nil))
            seeds.append(seed)
            var auth = seed
            try auth.step(.tunnel(instance: 1, SessionTrace.authPending))
            seeds.append(auth)
            try seed.step(.tunnel(instance: 1, .connected(Fixtures.tunnel)))
            seeds.append(seed)
            try seed.step(.enforced(transaction: 1, .ok(SessionTrace.seedHealth)))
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

    static func permutations() throws { try Permutations.exerciseSeeds() }
}

extension SessionTrace.Input {
    static func native(_ instance: UInt64, _ event: TunnelEvent) -> Self { .event(.tunnel(instance: instance, event)) }
    static func result(_ id: UInt64, _ result: EnforceResult) -> Self { .event(.enforced(transaction: id, result)) }
    static func request(_ mode: AppTunnelMode, _ client: UInt64) -> Self {
        .event(.control(ClientID(raw: client), .connect(mode: mode, configPath: nil)))
    }
}

extension SessionTrace.Element {
    static func note(_ message: Message, _ phase: SessionPhase = .connected) -> Self { .command(.log(.note(message, phase: phase))) }
    static func reply(_ client: UInt64, _ value: ControlReply) -> Self { .command(.control(ClientID(raw: client), value, close: true)) }
    static func nativeLog(_ name: Message, _ phase: SessionPhase) -> Self {
        .command(.log(.event(name: name, isError: false, isFatal: false, phase: phase)))
    }
    static func warning(_ message: Message) -> Self { .command(.ui(.alert(Alert(style: .warning, message: message)))) }
}

extension SessionTrace {
    mutating func start(lookup: Bool = false, retry: Bool = false, interfaceFirst: Bool = false) throws {
        try row(.event(.prepared(preparation)), [.command(.startWatchdog), .command(.startInterface)])
        try row(interfaceFirst ? .event(.interfaceReady(nil)) : .event(.watchdogArmed), interfaceFirst ? [.status] : [])
        var commands: [Element] = [.command(.setTransportInterface(Self.physical.index)), .command(.log(.sessionStart(profilePath: "/profile")))]
        if lookup {
            commands.append(.command(.resolveGateway(attempt: 1, host: "vpn.case.edu", checkSinkhole: true)))
        } else {
            commands += [.command(.startTunnel(instance: 1, serverOverride: nil)), .arm(.connecting, after: 60)]
            if retry { commands.append(.arm(.bootstrapRetry, after: 3)) }
        }
        if !interfaceFirst { commands.append(.status) }
        try row(interfaceFirst ? .event(.watchdogArmed) : .event(.interfaceReady(nil)), commands) {
            $0.phase = .connecting(.handshake)
            $0.instance = 1
        }
    }

    mutating func configuring(
        _ snapshot: TunnelSnapshot = Fixtures.tunnel, id: UInt64 = 1, prefix: [Element] = [],
        frames: [Element] = [.publication, .status]
    ) throws {
        let mode = declared.mode
        var timers: [Element] = []
        for timer in [TimerID.connecting, .bootstrapRetry] where deadlines[timer] != nil { timers.append(.command(.cancel(timer))) }
        try row(.native(declared.instance, .connected(snapshot)), prefix + timers + frames + [.enforce(.configuration, id, mode, snapshot)]) {
            $0.phase = .connecting(.configuring)
            $0.tunnel = snapshot
            $0.presenting = false
            $0.signInURL = nil
            $0.canRetrySignIn = false
        }
    }

    mutating func commit(
        _ id: UInt64 = 1, snapshot: TunnelSnapshot = Fixtures.tunnel, at time: Instant? = nil,
        probe: UInt64 = 1, follow: [Element] = [], change: (inout Checked) -> Void = { _ in }
    ) throws {
        let h = Self.health(for: snapshot)
        var batch: [Element] = [
            .publication, .command(.launch(.outcome(.connected))), .status, .command(.sleepAssertion(true)),
            .arm(.audit, after: 60), .arm(.countdown, after: 43_140)
        ]
        if declared.mode == .split { batch.append(.command(.probe(generation: probe, snapshot))) }
        batch.append(.command(.emit(.info, "Connected.")))
        try row(.result(id, .ok(h)), at: time, batch + follow) {
            $0.phase = .connected
            $0.health = h
            $0.pendingDetail = nil
            change(&$0)
        }
    }

    mutating func connect() throws {
        try start()
        try configuring()
        try commit(at: now + .seconds(7))
    }

    mutating func auth(
        _ info: String = "", after seconds: Int = 300, from phase: SessionPhase = .connecting,
        prefix: [Element] = [], launch: Bool = true, frames: [Element] = [.publication, .status],
        change: (inout Checked) -> Void = { _ in }
    ) throws {
        var expected: [Element] = [.nativeLog("AUTH_PENDING", phase)] + prefix
        if deadlines[.connecting] != nil { expected.append(.command(.cancel(.connecting))) }
        if deadlines[.signIn] == nil { expected.append(.arm(.signIn, after: seconds)) }
        if launch { expected.append(.command(.launch(.authenticationPending))) }
        try row(.native(declared.instance, .state(.authPending, name: "AUTH_PENDING", info: info, isError: false, isFatal: false)), expected + frames)
        {
            if phase != .connected { $0.phase = .connecting(.authPending) }
            change(&$0)
        }
    }

    mutating func present(
        _ text: String = "https://cwru.openvpn.com/login", app: Bool = false, lookup: Bool = false,
        retry: Bool = false, frames: [Element] = []
    ) throws {
        let generation = declared.signInGeneration + 1
        let native: TunnelEvent = app ? .appControl("p:WEB_AUTH::" + text) : .info("WEB_AUTH::" + text)
        let url = URL(string: text)!
        let presentation = URL(string: text + (text.contains("?") ? "&" : "?") + "embedded=true")!
        var commands: [Element] = [.command(.ui(.closeAuthentication))]
        if lookup {
            commands.append(.command(.checkSignInDNS(generation: generation, host: "cwru.openvpn.com")))
        } else {
            commands += [
                .command(.ui(.authenticate(url: presentation, ephemeral: false, generation: generation))),
                .command(.emit(.info, "Opening sign-in window."))
            ]
        }
        try row(.native(declared.instance, native), commands + frames) {
            $0.signInGeneration = generation
            $0.signInURL = url
            $0.presenting = !lookup
            $0.canRetrySignIn = retry
        }
    }

    mutating func teardown(
        _ input: Input, stop: Stop? = nil, restart: RestartKind? = nil,
        at time: Instant? = nil, prefix: [Element] = [], reports: [Element], alert: Alert? = nil,
        frames: [Element] = [.publication, .status], step: SessionMachine.Step = .withdrawingDNS,
        drain: [Element]? = nil, pending: Request? = nil, sourceLocation: SourceLocation = #_sourceLocation, change: (inout Checked) -> Void = { _ in }
    ) throws {
        switch transaction {
        case .withdraw, .restore, .retire:
            try #require(Bool(false), "Cannot begin another teardown with cleanup outstanding", sourceLocation: sourceLocation)
        default: break
        }
        var commands = prefix + reports
        for timer in TimerID.allCases
        where timer != .workerStop && timer != .probeRetry && !(restart != nil && timer == .outage) && deadlines[timer] != nil {
            if case .timer(timer) = input { continue }
            commands.append(.command(.cancel(timer)))
        }
        if deadlines[.probeRetry] != nil { commands.append(.command(.cancel(.probeRetry))) }
        commands += [.command(.sleepAssertion(false)), .command(.ui(.closeAuthentication))] + frames
        if let drain {
            commands += drain
        } else {
            if transaction == nil { commands.append(.command(.withdrawDNS)) } else if !cancelled { commands.append(.command(.cancelNetwork)) }
        }
        try row(input, at: time, commands) {
            $0.phase = .tearingDown(step)
            $0.stop = stop
            $0.detail = stop?.failure
            $0.restart = restart
            $0.pendingAlert = alert
            $0.signInURL = nil
            $0.presenting = false
            $0.canRetrySignIn = false
            $0.auditDue = false
            $0.pending = pending
            $0.applying = nil
            $0.rollback = nil
            $0.pendingMode = pending?.target
            $0.pendingDetail = pending.map { SessionTrace.queuedDetail($0.target) }
            change(&$0)
        }
    }

    mutating func failure(
        _ input: Input, event: String, reason: Message, phase: SessionPhase, prefix: [Element] = [],
        alert: Bool = false, foreground: Bool = false, drain: [Element]? = nil
    ) throws {
        let reports: [Element] =
            [.note("Stopping VPN: \(event: event).", phase), .note(reason, phase)] + (foreground ? [.command(.emit(.error, reason))] : [])
        try teardown(
            input, stop: Stop(origin: .failure(event: event), failure: reason), prefix: prefix, reports: reports,
            alert: alert && !foreground ? Alert(style: .critical, message: reason) : nil, drain: drain)
    }

    mutating func signal(_ n: Int32 = 15, phase: SessionPhase = .connected, prefix: [Element] = [], replies: [Element] = []) throws {
        try teardown(
            .event(.signal(n)), stop: Stop(origin: .signal(n), failure: nil), prefix: prefix,
            reports: [.note("Stopping VPN: signal \(n).", phase)] + replies)
    }

    mutating func withdraw(error: Message? = nil) throws {
        let notes: [Element] = error.map { [.note("Could not withdraw VPN DNS: \($0)", .disconnecting)] } ?? []
        if let worker {
            try row(.event(.dnsWithdrawn(error)), notes + [.command(.stopTunnel(instance: worker)), .arm(.workerStop, after: 5)]) {
                $0.phase = .tearingDown(.stoppingWorker)
            }
        } else {
            try row(.event(.dnsWithdrawn(error)), notes + [.command(.restore)]) { $0.phase = .tearingDown(.restoring) }
        }
    }

    mutating func stopped() throws {
        try row(.native(declared.instance, .stopped), [.command(.cancel(.workerStop)), .command(.restore)]) { $0.phase = .tearingDown(.restoring) }
    }

    mutating func restored(keep: Bool) throws {
        let batch: [Element] = (keep ? [] : [.command(.publish(nil))]) + [.command(.retire(keepEmpty: keep))]
        try row(.event(.restored(nil)), batch) { $0.phase = .tearingDown(.retiring) }
    }

    mutating func finish(
        _ input: Input = .event(.retired(nil)), outcome: StartupOutcome? = nil, alert: Alert? = nil, exit: Int32,
        prefix: [Element] = []
    ) throws {
        var batch = prefix
        if let outcome { batch.append(.command(.launch(.outcome(outcome)))) }
        try row(input, batch + [.command(.finishInterface(alert)), .command(.retireWatchdog), .command(.exit(exit))]) {
            $0.phase = .finished
            $0.stopWaiters = []
        }
    }

    mutating func cleanup(outcome: StartupOutcome? = nil, alert: Alert? = nil, exit: Int32) throws {
        try withdraw()
        try stopped()
        try restored(keep: false)
        try finish(outcome: outcome, alert: alert, exit: exit)
    }

    mutating func resume(override: String? = nil, used: Bool = false, retry: Bool = false) throws {
        let next = declared.instance + 1
        let batch: [Element] = [.command(.startTunnel(instance: next, serverOverride: override)), .arm(.connecting, after: 60)]
        try row(.event(.retired(nil)), batch + (retry ? [.arm(.bootstrapRetry, after: 3)] : []) + [.publication, .status]) {
            $0.phase = .connecting(.handshake)
            $0.restart = nil
            $0.instance = next
            $0.bootstrapRetryUsed = used
            $0.serverOverride = override
            $0.handshakeObserved = false
            $0.health = nil
            $0.tunnel = nil
        }
    }

    mutating func handoff(override: String? = nil, used: Bool = false, retry: Bool = false) throws {
        try withdraw()
        try stopped()
        try restored(keep: true)
        try resume(override: override, used: used, retry: retry)
    }
}


func retiredResultCases() -> [EnforceResult] {
    [.ok(SessionTrace.health()), .migrated(SessionTrace.health(), physicalIndex: 8, transportAffecting: false),
     .settling("settling"), .tunnelMissing, .failed("obsolete failure"), .cancelled]
}

func migrationBinding(_ result: EnforceResult) -> [SessionTrace.Element] {
    if case .migrated(_, let index, _) = result { return [.command(.setTransportInterface(index))] }
    return []
}

struct MachineTests {
    @Test func permutationDriver() throws { try SessionTrace.permutations() }

    @Test func startupAndFinish() throws {
        var early = try SessionTrace()
        try early.row(.event(.prepared(early.preparation)), [.command(.startWatchdog), .command(.startInterface)])
        try early.teardown(
            .event(.signal(15)), stop: .init(origin: .signal(15), failure: nil),
            reports: [.note("Stopping VPN: signal 15.", .connecting)], frames: [.publication], step: .retiring,
            drain: [.command(.publish(nil)), .command(.retire(keepEmpty: false))])
        try early.finish(outcome: .stopped, exit: 0)
        var trace = try SessionTrace()
        try trace.start(interfaceFirst: true)
        try trace.configuring()
        let a = ClientID(raw: 1), b = ClientID(raw: 2)
        try trace.teardown(
            .event(.control(a, .stop)), stop: .init(origin: .user, failure: nil),
            reports: [.command(.control(a, .stopping, close: false)), .note("Stopping VPN: user request.", .connecting)]
        ) { $0.stopWaiters = [a] }
        try trace.row(.event(.control(b, .stop)), [.command(.control(b, .stopping, close: false))]) { $0.stopWaiters = [a, b] }
        try trace.row(.result(1, .ok(SessionTrace.health())), [.command(.withdrawDNS)])
        try trace.withdraw(error: "withdrawal failed")
        try trace.stopped()
        try trace.restored(keep: false)
        try trace.finish(outcome: .stopped, exit: 0, prefix: [.reply(1, .stopped(recovery: nil)), .reply(2, .stopped(recovery: nil))])
    }
}

extension SessionTrace {
    static let workerExit: Message = "VPN disconnected because the OpenVPN worker stopped unexpectedly. Reconnect to try again."
    static let missingTunnel: Message = "The VPN tunnel interface is no longer available. Disconnecting to restore normal network settings."
    static func queuedDetail(_ mode: AppTunnelMode) -> Message { "The VPN will switch to \(mode.modeDescription) mode once it connects." }
    static let timeout: Message =
        "The VPN did not finish connecting in time. On public Wi-Fi, finish any captive-portal sign-in and wait for the network to stabilize, then try again."
    static let expired: Message = "The sign-in request expired before the VPN connection completed. Reconnect to start a new request."
    static let wake: Message = "VPN disconnected because your Mac slept. Reconnect when you are back online."
    static let exhaustion: Message =
        "VPN recovery failed repeatedly. Automatic reconnect stopped to restore normal network settings. Reconnect when the network is stable."
    static let outage: Message =
        "VPN recovery did not complete within 10 minutes. Disconnecting to restore normal network settings. Reconnect when the network is stable."
    static let overrun: Message = "The previous OpenVPN worker did not stop, so the VPN could not reconnect."
    static let watchdog: Message = "The cleanup watchdog stopped unexpectedly. Disconnecting to restore normal network settings."
    static let deferred: Message = "The switch to full-tunnel mode is queued because the VPN connection is recovering. It will apply automatically."
    static let deferredNote: Message = "Deferred mode switch to full-tunnel because the VPN connection is recovering."


    mutating func audit(_ id: UInt64, snapshot: TunnelSnapshot = Fixtures.tunnel, mode: AppTunnelMode = .split, signIn: Bool = false) throws {
        let cancels: [Element] = deadlines[.audit] == nil ? [] : [.command(.cancel(.audit))]
        try row(.event(.networkChanged(.configuration)), cancels + [.enforce(.audit, id, mode, snapshot, signInPending: signIn)])
    }

    mutating func audited(
        _ id: UInt64, snapshot: TunnelSnapshot = Fixtures.tunnel, probe: UInt64? = nil, at time: Instant? = nil,
        prefix: [Element] = [], follow: [Element] = [], status: Bool = false, change: (inout Checked) -> Void = { _ in }
    ) throws {
        let h = Self.health(for: snapshot)
        let probes: [Element] = probe.map { [.command(.probe(generation: $0, snapshot))] } ?? []
        try row(.result(id, .ok(h)), at: time, prefix + [.arm(.audit, after: 60)] + probes + follow + [.publication] + (status ? [.status] : [])) {
            $0.health = h
            change(&$0)
        }
    }

    mutating func applying(_ target: AppTunnelMode = .full, id: UInt64 = 2, client: UInt64? = 1, snapshot: TunnelSnapshot = Fixtures.tunnel) throws {
        let input: Input = client.map { .request(target, $0) } ?? .event(.interface(.selectMode(target)))
        let req = Request(target: target, menuStarted: client == nil, waiters: client.map { [ClientID(raw: $0)] } ?? [])
        try row(input, [.enforce(.applying, id, target, snapshot), .publication, .status]) {
            $0.applying = req
            $0.pendingMode = target
        }
    }

    mutating func rollingBack(
        _ id: UInt64 = 2, reason: Message = "original", snapshot: TunnelSnapshot = Fixtures.tunnel,
        frames: [Element] = [.publication, .status]
    ) throws {
        try row(.result(id, .failed(reason)), [.note("Mode switch failed: \(reason)"), .enforce(.rollback, id + 1, declared.mode, snapshot)] + frames)
        {
            $0.rollback = reason
            $0.pendingMode = nil
        }
    }

    mutating func switchOK(
        _ id: UInt64, target: AppTunnelMode, snapshot: TunnelSnapshot = Fixtures.tunnel,
        replies: [Element], probe: UInt64? = nil, next: [Element] = [], change: (inout Checked) -> Void = { _ in }
    ) throws {
        let h = Self.health(for: snapshot)
        let probes: [Element] = probe.map { [.command(.probe(generation: $0, snapshot))] } ?? []
        try row(.result(id, .ok(h)), replies + [.note("Mode switched to \(target.modeDescription).")] + probes + next + [.publication, .status]) {
            $0.health = h
            $0.mode = target
            $0.detail = nil
            $0.applying = nil
            $0.pendingMode = nil
            $0.pendingDetail = nil
            change(&$0)
        }
    }

    mutating func rollbackOK(
        _ id: UInt64, reason: Message, snapshot: TunnelSnapshot = Fixtures.tunnel,
        reports: [Element], next: [Element] = [], frames: [Element] = [.publication], change: (inout Checked) -> Void = { _ in }
    ) throws {
        let h = Self.health(for: snapshot)
        try row(.result(id, .ok(h)), reports + next + frames) {
            $0.health = h
            $0.applying = nil
            $0.rollback = nil
            $0.detail = reason
            change(&$0)
        }
    }

    mutating func reconnect(_ id: UInt64? = 2, frames: [Element] = [.publication, .status]) throws {
        var expected: [Element] = [.nativeLog("RECONNECTING", .connected)]
        if deadlines[.outage] == nil { expected.append(.arm(.outage, after: 600)) }
        if deadlines[.stable] != nil { expected.append(.command(.cancel(.stable))) }
        if deadlines[.audit] != nil { expected.append(.command(.cancel(.audit))) }
        if let id { expected.append(.enforce(.audit, id, declared.mode, Fixtures.tunnel)) }
        try row(.native(declared.instance, Self.reconnecting), expected + frames) {
            $0.transportHealth = .reconnecting
            $0.auditDue = id == nil
        }
    }

    mutating func invalidate(_ event: TunnelEvent, at time: Instant? = nil, cancellation: Bool = true, extra: [Element] = []) throws {
        let assign = event == Self.assignIP
        let commands: [Element] =
            [.nativeLog(assign ? "ASSIGN_IP" : "RECONNECTING", .connecting)] + (cancellation ? [.command(.cancelNetwork)] : []) + [
                .arm(.connecting, after: 60)
            ]
        try row(.native(declared.instance, event), at: time, commands + extra + [.publication, .status]) {
            $0.phase = .connecting(.handshake)
            $0.tunnel = nil
            if assign {
                $0.handshakeObserved = true
                $0.presenting = false
                $0.signInURL = nil
            }
        }
    }

    mutating func stabilize(
        _ snapshot: TunnelSnapshot, id: UInt64, purpose: SessionMachine.Enforcement = .audit, target: AppTunnelMode = .split,
        prefix: [Element] = [], frames: [Element] = [.publication, .status], change: (inout Checked) -> Void = { _ in }
    ) throws {
        var batch = prefix + [.arm(.stable, after: 60)]
        if deadlines[.audit] != nil { batch.append(.command(.cancel(.audit))) }
        batch.append(.enforce(purpose, id, target, snapshot))
        try row(.native(declared.instance, .connected(snapshot)), batch + frames) {
            $0.tunnel = snapshot
            $0.transportHealth = .stabilizing
            $0.auditDue = purpose != .audit
            change(&$0)
        }
    }

    mutating func stable(next: [Element] = [], change: (inout Checked) -> Void = { _ in }) throws {
        try row(.timer(.stable), [.command(.cancel(.outage))] + next + [.publication, .status]) {
            $0.transportHealth = nil
            $0.budget = nil
            $0.localFailures = nil
            change(&$0)
        }
    }

    mutating func windowPrefix(at start: Instant? = nil, alreadyRecovering: Bool = false) throws {
        let worker = declared.instance
        try row(.native(worker, .localTransportFailure), at: start, []) { $0.localFailures = 1 }
        let origin = now
        var batch: [Element] = []
        if deadlines[.outage] == nil { batch.append(.arm(.outage, after: 600)) }
        if deadlines[.stable] != nil { batch.append(.command(.cancel(.stable))) }
        batch.append(.command(.reconnectTunnel(instance: worker)))
        try row(.native(worker, .localTransportFailure), at: origin + .seconds(5), batch + (alreadyRecovering ? [] : [.publication, .status])) {
            $0.localFailures = 2
            $0.transportHealth = .reconnecting
        }
        try row(.native(worker, .localTransportFailure), at: origin + .seconds(10), []) { $0.localFailures = 3 }
        try row(.native(worker, .localTransportFailure), at: origin + .seconds(15), [.command(.reconnectTunnel(instance: worker))]) {
            $0.localFailures = 4
        }
    }

    mutating func restartEntry(at time: Instant, count: Int = 1, reports: [Element] = [], pending: Request? = nil) throws {
        try teardown(
            .native(declared.instance, .localTransportFailure), restart: .managed, at: time,
            reports: reports, pending: pending
        ) {
            $0.localFailures = nil
            $0.budget = count
        }
    }

    mutating func managedRestart(count: Int = 1, alreadyRecovering: Bool = false, reports: [Element] = [], pending: Request? = nil) throws {
        try windowPrefix(alreadyRecovering: alreadyRecovering)
        try restartEntry(at: now + .seconds(5), count: count, reports: reports, pending: pending)
    }

    mutating func recommit(
        _ id: UInt64, snapshot: TunnelSnapshot, countdown: Instant, probe: UInt64, at time: Instant? = nil,
        next: [Element] = [], change: (inout Checked) -> Void = { _ in }
    ) throws {
        let h = Self.health(for: snapshot)
        try row(
            .result(id, .ok(h)), at: time,
            [
                .arm(.stable, after: 60), .publication, .status, .command(.sleepAssertion(true)),
                .arm(.audit, after: 60), .armAt(.countdown, countdown), .command(.probe(generation: probe, snapshot)),
                .command(.emit(.info, "Connected."))
            ] + next
        ) {
            $0.health = h
            $0.phase = .connected
            $0.transportHealth = .stabilizing
            $0.pendingDetail = nil
            change(&$0)
        }
    }
}

extension MachineTests {
    @Test func newerConfigurationAndCancellation() throws {
        var trace = try SessionTrace()
        try trace.start()
        try trace.configuring()
        let replacement = SessionTrace.sameHostReplacement
        try trace.row(.native(1, .connected(replacement)), [.command(.cancelNetwork)]) { $0.tunnel = replacement }
        try trace.row(.result(1, .cancelled), [.enforce(.configuration, 2, .split, replacement)])
        let reason: Message = "The VPN did not connect in time, so the attempt was cancelled."
        try trace.teardown(
            .event(.launcherCancel), stop: .init(origin: .launcherCancel, failure: reason),
            reports: [.note("Stopping VPN: launcher cancellation.", .connecting), .note(reason, .connecting)])
        try trace.row(.result(2, .ok(SessionTrace.health(for: replacement))), [.command(.withdrawDNS)])
        try trace.cleanup(outcome: .cancelled, exit: 1)
    }

    @Test func startupEnforcement() throws {
        for (result, reason) in [
            (EnforceResult.settling("settling"), Message("settling")), (.failed("failure"), "failure"), (.tunnelMissing, SessionTrace.missingTunnel)
        ] {
            var trace = try SessionTrace()
            try trace.start()
            try trace.configuring()
            try trace.failure(
                .result(1, result), event: "CONFIGURATION_FAILED", reason: "Could not complete the split-tunnel configuration: \(reason)",
                phase: .connecting, drain: [.command(.withdrawDNS)])
        }
        var trace = try SessionTrace()
        try trace.connect()
        try trace.row(.event(.launcherCancel), [])
        try trace.row(.event(.launcherGone), [])
    }

    @Test func overrunAndHandoff() throws {
        var trace = try SessionTrace()
        try trace.connect()
        try trace.managedRestart()
        try trace.withdraw()
        let reason = SessionTrace.overrun, alert = Alert(style: .critical, message: reason)
        try trace.row(
            .timer(.workerStop),
            [
                .note("Stopping VPN: WORKER_OVERRUN.", .disconnecting), .note(reason, .disconnecting),
                .command(.cancel(.outage)), .publication, .command(.restore)
            ]
        ) {
            $0.phase = .tearingDown(.restoring)
            $0.workerOverrun = true
            $0.restart = nil
            $0.detail = reason
            $0.stop = .init(origin: .failure(event: "WORKER_OVERRUN"), failure: reason)
            $0.pendingAlert = alert
        }
        try trace.restored(keep: false)
        try trace.finish(alert: alert, exit: 1)
    }

    @Test func floodAndWaiterLifetime() throws {
        var trace = try SessionTrace()
        try trace.start()
        for client in 1...10_000 {
            let id = UInt64(client)
            if client.isMultiple(of: 2) {
                try trace.row(.request(.split, id), [.reply(id, .pendingCancelled(current: .split, connected: false)), .publication, .status]) {
                    $0.pending = nil
                    $0.pendingMode = nil
                    $0.pendingDetail = nil
                }
            } else {
                try trace.row(.request(.full, id), [.reply(id, .queuedUntilConnected(.full)), .publication, .status]) {
                    $0.pending = .init(target: .full)
                    $0.pendingMode = .full
                    $0.pendingDetail = SessionTrace.queuedDetail(.full)
                }
            }
        }
        try trace.configuring()
        try trace.commit()
        try trace.applying(client: 0)
        for client in 1...10_000 {
            let id = ClientID(raw: UInt64(client))
            try trace.row(.request(.full, id.raw), []) { $0.applying?.waiters.append(id) }
            try trace.row(.event(.controlGone(id)), []) { $0.applying?.waiters = [ClientID(raw: 0)] }
        }
        try trace.switchOK(2, target: .full, replies: [.reply(0, .applied(.full))])
    }

    @Test func stopBetweenRestartAndRetirement() throws {
        var trace = try SessionTrace()
        try trace.start()
        try trace.auth()
        try trace.present("https://cwru.openvpn.com/", retry: true, frames: [.status])
        try trace.teardown(.event(.interface(.retrySignIn)), restart: .signInRetry, reports: []) { $0.retryUsed = true }
        try trace.withdraw()
        try trace.stopped()
        try trace.restored(keep: true)
        try trace.row(.event(.interface(.disconnect)), [.note("Stopping VPN: user request.", .disconnecting)]) {
            $0.restart = nil
            $0.stop = .init(origin: .user, failure: nil)
        }
        try trace.row(.event(.retired(nil)), [.command(.publish(nil)), .command(.retire(keepEmpty: false))])
        try trace.finish(outcome: .stopped, exit: 0)
    }

    @Test func countdownAndWake() throws {
        var trace = try SessionTrace()
        try trace.start()
        try trace.row(.event(.power(.didWake)), [])
        try trace.configuring()
        try trace.commit()
        try trace.row(
            .timer(.countdown),
            [
                .command(
                    .ui(
                        .alert(
                            Alert(style: .informational, message: "The estimated session time has elapsed. The server may end the connection soon.")))
                )
            ]
        ) { $0.countdownShown = true }
        try trace.row(.event(.power(.willSleep)), [])
        let alert = Alert(style: .critical, message: SessionTrace.wake)
        try trace.wake()
        try trace.cleanup(alert: alert, exit: 0)
    }

    @Test func countdownDuringSleepAndStopBeforePrepared() throws {
        var trace = try SessionTrace()
        try trace.connect()
        try trace.row(.event(.power(.willSleep)), [])
        try trace.row(.timer(.countdown), [])
        let alert = Alert(style: .critical, message: SessionTrace.wake)
        try trace.wake()
        try trace.cleanup(alert: alert, exit: 0)
        var early = try SessionTrace()
        try early.teardown(
            .event(.signal(15)), stop: .init(origin: .signal(15), failure: nil),
            reports: [.note("Stopping VPN: signal 15.", .connecting)], frames: [.publication], step: .retiring, drain: [])
        try early.row(.event(.prepared(early.preparation)), [.command(.publish(nil)), .command(.retire(keepEmpty: false))])
    }
}

extension SessionTrace {
    static var assignReports: [Element] { [.command(.ui(.closeAuthentication)), .command(.emit(.info, "Sign-in complete. Finalizing connection."))] }

    mutating func wake() throws {
        try teardown(
            .event(.power(.didWake)), stop: .init(origin: .wake, failure: nil),
            reports: [.note("Stopping VPN: system wake.")], alert: Alert(style: .critical, message: Self.wake))
    }
    mutating func recoveryExit(restore: Bool, reason: Message, first: StartupOutcome? = nil, waiter: UInt64? = nil) throws {
        let message: Message = restore ? reason : "Could not retire the session record: \(reason)"
        let alert = Alert(
            style: .critical,
            message:
                "\(message) Run ovpnd to retry restoring routes and DNS, or sudo \"/opt/cwru ovpn/cwru-ovpn\" disconnect --force to also renew DHCP.")
        var prefix: [Element] =
            restore
            ? [
                .command(.publish(StatusProjection(session: session, phase: .recoveryRequired, recoveryMessage: reason))),
                .command(.log(.event(name: "CLEANUP_FAILED", isError: true, isFatal: true, phase: .recoveryRequired)))
            ] : []
        if let waiter { prefix.append(.reply(waiter, .stopped(recovery: message))) }
        try finish(restore ? .event(.restored(reason)) : .event(.retired(reason)), outcome: first, alert: alert, exit: 1, prefix: prefix)
    }
    mutating func assignRebuild(cancel: Bool) throws {
        try row(
            .native(declared.instance, Self.assignIP),
            [.nativeLog("ASSIGN_IP", .connected)] + (cancel ? [.command(.cancelNetwork)] : []) + [.arm(.outage, after: 600), .publication, .status]
        ) {
            $0.tunnel = nil
            $0.transportHealth = .reconnecting
        }
    }
}

extension MachineTests {
    @Test func preparationAndCleanupFailures() throws {
        for armed in [false, true] {
            var trace = try SessionTrace()
            try trace.row(.event(.prepared(trace.preparation)), [.command(.startWatchdog), .command(.startInterface)])
            if armed { try trace.row(.event(.watchdogArmed), []) }
            let reason: Message = "helper failed"
            try trace.teardown(
                .event(.interfaceReady(reason)), stop: .init(origin: .failure(event: "INTERFACE_FAILED"), failure: reason),
                reports: [.note("Stopping VPN: INTERFACE_FAILED.", .connecting), .note(reason, .connecting)], frames: [.publication],
                step: armed ? .restoring : .retiring,
                drain: armed ? [.command(.restore)] : [.command(.publish(nil)), .command(.retire(keepEmpty: false))])
            if armed { try trace.restored(keep: false) }
            try trace.finish(outcome: .failed(reason), exit: 1)
        }
        for recover in [false, true] {
            var trace = try SessionTrace()
            try trace.connect()
            try trace.wake()
            try trace.withdraw()
            try trace.stopped()
            if !recover { try trace.restored(keep: false) }
            try trace.recoveryExit(restore: recover, reason: recover ? "restore failed" : "retire failed")
        }
        var trace = try SessionTrace()
        try trace.teardown(
            .event(.preparationFailed("bad profile")), stop: .init(origin: .failure(event: "PREPARATION_FAILED"), failure: "bad profile"),
            reports: [.note("Stopping VPN: PREPARATION_FAILED.", .connecting), .note("bad profile", .connecting)], frames: [.publication],
            step: .retiring,
            drain: [.command(.publish(nil)), .command(.retire(keepEmpty: false))])
    }

    @Test func fatalEventsAndDetachedAlerts() throws {
        let cases: [(TunnelEvent, String, Message?)] = [
            (
                .state(.authFailed, name: "AUTH_FAILED", info: "never copy this", isError: true, isFatal: true), "AUTH_FAILED",
                "VPN disconnected because authentication failed. Reconnect to sign in again."
            ),
            (
                .state(.sessionExpired, name: "SESSION_EXPIRED", info: "never copy this", isError: true, isFatal: true), "SESSION_EXPIRED",
                "VPN disconnected because the server-side session expired. Reconnect to sign in again."
            ),
            (.state(.other, name: "CORE_EXIT", info: "never copy this", isError: true, isFatal: true), "CORE_EXIT", SessionTrace.workerExit),
            (
                .state(.other, name: "CORE_STATUS", info: "never copy this", isError: true, isFatal: true), "CORE_STATUS",
                "VPN disconnected after fatal OpenVPN event CORE_STATUS."
            ),
            (.state(.disconnected, name: "DISCONNECTED", info: "", isError: false, isFatal: false), "DISCONNECTED", nil),
            (.rejected("Invalid tunnel snapshot."), "INVALID_TUNNEL_EVENT", "Invalid tunnel snapshot.")
        ]
        for (event, name, reason) in cases {
            for foreground in [true, false] {
                var trace = try SessionTrace(foreground: foreground)
                try trace.connect()
                let alert = foreground ? nil : reason.map { Alert(style: .critical, message: $0) }
                var reports: [SessionTrace.Element] = []
                if case .state(_, let n, _, let error, let fatal) = event {
                    reports.append(.command(.log(.event(name: n, isError: error, isFatal: fatal, phase: .connected))))
                }
                reports.append(.note("Stopping VPN: \(event: name)."))
                if let reason {
                    reports.append(.note(reason))
                    if foreground { reports.append(.command(.emit(.error, reason))) }
                }
                try trace.teardown(.native(1, event), stop: .init(origin: .failure(event: name), failure: reason), reports: reports, alert: alert)
                try trace.cleanup(alert: alert, exit: reason == nil ? 0 : 1)
            }
        }
    }

    @Test func startupInvalidation() throws {
        var base = try SessionTrace()
        try base.start()
        try base.configuring()
        for event in [SessionTrace.reconnecting, SessionTrace.assignIP] {
            var trace = base
            let assign = event == SessionTrace.assignIP
            try trace.invalidate(event, at: trace.now + .seconds(8), extra: assign ? SessionTrace.assignReports : [])
            if assign {
                var twice = trace
                try twice.row(.native(1, event), [.nativeLog("ASSIGN_IP", .connecting)] + SessionTrace.assignReports)
                var fatal = trace
                let msg: Message = "VPN disconnected after fatal OpenVPN event TUN_SETUP_FAILED."
                try fatal.failure(
                    .native(1, .state(.other, name: "TUN_SETUP_FAILED", info: "", isError: true, isFatal: true)), event: "TUN_SETUP_FAILED",
                    reason: msg, phase: .connecting,
                    prefix: [.command(.log(.event(name: "TUN_SETUP_FAILED", isError: true, isFatal: true, phase: .connecting)))])
                try fatal.row(.result(1, .cancelled), [.command(.withdrawDNS)])
                var early = trace
                try early.row(.native(1, .connected(SessionTrace.newer)), [.command(.cancel(.connecting)), .publication, .status]) {
                    $0.phase = .connecting(.configuring)
                    $0.tunnel = SessionTrace.newer
                }
                try early.row(.result(1, .ok(SessionTrace.health())), [.enforce(.configuration, 2, .split, SessionTrace.newer)])
            }
            for result in retiredResultCases() {
                var branch = trace
                try branch.row(.result(1, result), migrationBinding(result))
                try branch.configuring(SessionTrace.newer, id: 2)
                try branch.commit(2, snapshot: SessionTrace.newer)
            }
            try trace.row(.staleTimer(.connecting), [])
            try trace.failure(.timer(.connecting), event: "CONNECT_TIMEOUT", reason: SessionTrace.timeout, phase: .connecting)
            try trace.row(.result(1, .cancelled), [.command(.withdrawDNS)])
            try trace.cleanup(outcome: .failed(SessionTrace.timeout), exit: 1)
        }
    }

    @Test func obsoleteSnapshotResults() throws {
        let next = SessionTrace.newer
        for audit in [false, true] {
            for result in retiredResultCases() {
                var trace = try SessionTrace()
                if audit {
                    try trace.connect()
                    try trace.audit(2)
                } else {
                    try trace.start()
                    try trace.configuring()
                }
                let id: UInt64 = audit ? 2 : 1
                let batch: [SessionTrace.Element] =
                    audit ? [.command(.cancelNetwork), .publication, .status] : [.publication, .status, .command(.cancelNetwork)]
                try trace.row(.native(1, .connected(next)), batch) {
                    $0.tunnel = next
                    $0.auditDue = audit
                }
                try trace.row(.native(1, .connected(next)), [])
                try trace.row(.result(id, result), migrationBinding(result) + [.enforce(audit ? .audit : .configuration, id + 1, .split, next)]) {
                    $0.auditDue = false
                }
                if case .migrated = result {
                    if audit { try trace.audited(id + 1, snapshot: next, probe: 2) } else { try trace.commit(id + 1, snapshot: next) }
                } else {
                    let reason: Message =
                        audit
                        ? "The route health check failed: current failure. Disconnecting to restore normal network settings."
                        : "Could not complete the split-tunnel configuration: current failure"
                    try trace.failure(
                        .result(id + 1, .failed("current failure")), event: audit ? "ROUTE_HEALTH_FAILED" : "CONFIGURATION_FAILED",
                        reason: reason, phase: audit ? .connected : .connecting, alert: audit, drain: [.command(.withdrawDNS)])
                }
            }
        }
        for invalidate in [false, true] {
            for result in [EnforceResult.ok(SessionTrace.health()), .cancelled] {
                var trace = try SessionTrace()
                try trace.start()
                try trace.configuring()
                if invalidate { try trace.invalidate(SessionTrace.reconnecting) }
                try trace.row(
                    .native(1, .connected(Fixtures.tunnel)),
                    invalidate ? [.command(.cancel(.connecting)), .publication, .status] : [.command(.cancelNetwork)]
                ) {
                    $0.phase = .connecting(.configuring)
                    $0.tunnel = Fixtures.tunnel
                }
                try trace.row(.result(1, result), [.enforce(.configuration, 2, .split, Fixtures.tunnel)])
            }
        }
    }

    @Test func obsoleteMigrationThrottle() throws {
        var trace = try SessionTrace()
        try trace.connect()
        try trace.audit(2)
        var first = trace.now
        for i in 0..<3 {
            try trace.row(.native(1, .connected(SessionTrace.newer)), [.command(.cancelNetwork)] + (i == 0 ? [.publication, .status] : [])) {
                $0.tunnel = SessionTrace.newer
                $0.auditDue = true
            }
            let id = UInt64(i + 2)
            let reading = i == 0 ? trace.now + .milliseconds(1) : first + .seconds(i == 1 ? 9 : 10)
            if i == 0 { first = reading }
            try trace.row(
                .result(id, .migrated(SessionTrace.health(), physicalIndex: 8, transportAffecting: true)), at: reading,
                [.command(.setTransportInterface(8))] + (i == 1 ? [] : [.command(.reconnectTunnel(instance: 1))]) + [
                    .enforce(.audit, id + 1, .split, SessionTrace.newer)
                ]
            ) { $0.auditDue = false }
        }
    }

    @Test func startupEvidenceAndAuthenticationDisplay() throws {
        var trace = try SessionTrace()
        try trace.start()
        try trace.auth()
        try trace.present("https://cwru.openvpn.com/", retry: true, frames: [.status])
        try trace.configuring(prefix: [.command(.ui(.closeAuthentication)), .command(.cancel(.signIn))])
        try trace.row(.event(.interface(.retrySignIn)), [])
        try trace.auth("timeout 60", after: 60, prefix: [.command(.cancelNetwork)], launch: false) { $0.tunnel = nil }
        try trace.row(.result(1, .ok(SessionTrace.health())), [])
        try trace.row(.staleTimer(.signIn), [])
        try trace.failure(.timer(.signIn), event: "AUTH_TIMEOUT", reason: SessionTrace.expired, phase: .authPending)
        var endpoint = try SessionTrace()
        try endpoint.start()
        try endpoint.row(.native(1, .endpoint(request: 7, address: "192.0.2.2")), [.command(.protectTransport(request: 7, address: "192.0.2.2"))])
        try endpoint.row(.native(1, .connected(Fixtures.tunnel)), [.command(.cancel(.connecting)), .publication, .status]) {
            $0.phase = .connecting(.configuring)
            $0.tunnel = Fixtures.tunnel
        }
        try endpoint.invalidate(SessionTrace.reconnecting, cancellation: false)
        try endpoint.row(
            .event(.transportProtected(request: 7, .ready(SessionTrace.physical, transportAddresses: [], migrated: false))),
            [
                .command(.setTransportInterface(4)), .command(.resolveEndpoint(instance: 1, request: 7, allowed: true)),
                .note("Prepared VPN transport endpoint 192.0.2.2 via en0.", .connecting)
            ])
    }

    @Test func retiredConfigurationAfterAuthenticationDemand() throws {
        var trace = try SessionTrace()
        try trace.start()
        try trace.configuring()
        try trace.auth("timeout 60", after: 60, prefix: [.command(.cancelNetwork)]) { $0.tunnel = nil }
        for result in retiredResultCases() {
            var branch = trace
            try branch.row(.result(1, result), migrationBinding(result))
            try branch.configuring(SessionTrace.newer, id: 2, prefix: [.command(.ui(.closeAuthentication)), .command(.cancel(.signIn))])
            try branch.commit(2, snapshot: SessionTrace.newer)
        }
        try trace.row(.result(1, .failed("x")), [])
        try trace.failure(.timer(.signIn), event: "AUTH_TIMEOUT", reason: SessionTrace.expired, phase: .authPending)
    }

    @Test func nativeEvidenceEndsRecovery() throws {
        for restart in [false, true] {
            var trace = try SessionTrace()
            try trace.connect()
            let countdown = trace.now + .seconds(43_140)
            if restart {
                try trace.managedRestart()
                try trace.handoff()
                try trace.configuring(id: 2)
                try trace.invalidate(SessionTrace.reconnecting)
                try trace.row(.result(2, .ok(SessionTrace.health())), [])
                try trace.configuring(id: 3)
                try trace.recommit(3, snapshot: Fixtures.tunnel, countdown: countdown, probe: 2, at: trace.now + .seconds(7))
            } else {
                try trace.reconnect()
                try trace.audited(2)
                try trace.stabilize(Fixtures.tunnel, id: 3)
            }
            let id: UInt64 = restart ? 2 : 1
            let batch: [SessionTrace.Element] =
                restart ? [.command(.cancel(.audit)), .enforce(.audit, 4, .split, Fixtures.tunnel)] : [.command(.cancelNetwork)]
            try trace.row(.native(id, .connected(Fixtures.tunnel)), at: trace.now + .seconds(30), batch) { $0.auditDue = !restart }
            try trace.stable()
        }
    }

    @Test func failedStarts() throws {
        let msg: Message = "The OpenVPN client could not start."
        var base = try SessionTrace()
        try base.start()
        try base.row(.stale(.tunnelStartFailed(instance: 9, msg)), [])
        var stopped = base
        try stopped.failure(.native(1, .stopped), event: "CORE_EXIT", reason: SessionTrace.workerExit, phase: .connecting)
        try stopped.row(.stale(.tunnelStartFailed(instance: 1, msg)), [])
        for stopFirst in [false, true] {
            var trace = base
            if stopFirst {
                try trace.signal(phase: .connecting)
                try trace.row(.event(.tunnelStartFailed(instance: 1, msg)), [])
            } else {
                try trace.failure(.event(.tunnelStartFailed(instance: 1, msg)), event: "CORE_START_FAILED", reason: msg, phase: .connecting)
            }
            try trace.withdraw()
            try trace.restored(keep: false)
            try trace.finish(outcome: stopFirst ? .stopped : .failed(msg), exit: stopFirst ? 0 : 1)
        }
        try base.signal(phase: .connecting)
        try base.withdraw()
        try base.row(.event(.tunnelStartFailed(instance: 1, msg)), [.command(.cancel(.workerStop)), .command(.restore)]) {
            $0.phase = .tearingDown(.restoring)
        }
        try base.row(.staleTimer(.workerStop), [])
        var trace = try SessionTrace()
        try trace.connect()
        try trace.managedRestart()
        try trace.handoff()
        try trace.failure(.event(.tunnelStartFailed(instance: 2, msg)), event: "CORE_START_FAILED", reason: msg, phase: .connecting, alert: true)
        try trace.withdraw()
        try trace.restored(keep: false)
        try trace.finish(alert: .init(style: .critical, message: msg), exit: 1)
    }

    @Test func firstFailureAndRecoveryAlert() throws {
        for restore in [false, true] {
            var trace = try SessionTrace()
            try trace.start()
            let msg = SignInURLError.unsupportedURLMethod.message
            try trace.failure(.native(1, .info("OPEN_URL:x")), event: "UNSUPPORTED_AUTH_METHOD", reason: msg, phase: .connecting)
            try trace.row(.event(.control(.init(raw: 1), .stop)), [.command(.control(.init(raw: 1), .stopping, close: false))]) {
                $0.stopWaiters = [ClientID(raw: 1)]
            }
            try trace.withdraw()
            try trace.stopped()
            if !restore { try trace.restored(keep: false) }
            try trace.recoveryExit(restore: restore, reason: restore ? "restore failed" : "retire failed", first: .failed(msg), waiter: 1)
        }
    }
}

extension MachineTests {
    @Test func configurationResultBeforeRebuild() throws {
        let s = Fixtures.tunnel, newer = SessionTrace.newer
        var trace = try SessionTrace()
        try trace.start()
        try trace.configuring()
        var missing = trace
        try missing.failure(
            .result(1, .tunnelMissing), event: "CONFIGURATION_FAILED",
            reason: "Could not complete the split-tunnel configuration: \(SessionTrace.missingTunnel)", phase: .connecting,
            drain: [.command(.withdrawDNS)])
        try missing.row(.native(1, SessionTrace.assignIP), [.nativeLog("ASSIGN_IP", .disconnecting)])
        try missing.row(.native(1, .connected(newer)), [])
        try trace.commit()
        var persisted = trace
        try persisted.row(.native(1, .connected(s)), [.command(.cancel(.audit)), .enforce(.audit, 2, .split, s)])
        for auditing in [false, true] {
            var branch = trace
            if auditing { try branch.audit(2) }
            try branch.assignRebuild(cancel: auditing)
            if auditing {
                for result in retiredResultCases() {
                    var fork = branch
                    try fork.row(.result(2, result), migrationBinding(result))
                }
                try branch.row(.result(2, .tunnelMissing), [])
            }
            var held = branch
            try held.row(.event(.networkChanged(.configuration)), auditing ? [] : [.command(.cancel(.audit))]) { $0.auditDue = true }
            try held.row(.native(1, SessionTrace.assignIP), [.nativeLog("ASSIGN_IP", .connected)])
            var deferred = held
            try deferred.row(
                .request(.full, 1), [.note(SessionTrace.deferredNote), .reply(1, .deferred(SessionTrace.deferred)), .publication, .status]
            ) {
                $0.pending = .init(target: .full, deferral: SessionTrace.deferred)
                $0.pendingMode = .full
                $0.pendingDetail = SessionTrace.deferred
            }
            var expired = branch
            try expired.failure(.timer(.outage), event: "TRANSPORT_OUTAGE", reason: SessionTrace.outage, phase: .connected, alert: true)
            let id: UInt64 = auditing ? 3 : 2
            try branch.stabilize(newer, id: id)
            try branch.audited(id, snapshot: newer, probe: 2)
        }
    }

    @Test func teardownEntry() throws {
        let endpoint = TunnelEvent.endpoint(request: 3, address: "192.0.2.9")
        let denied: [SessionTrace.Element] = [.command(.resolveEndpoint(instance: 1, request: 3, allowed: false)), .command(.withdrawDNS)]
        var idle = try SessionTrace()
        try idle.connect()
        var audit = idle
        try audit.audit(2)
        try audit.row(.native(1, endpoint), [])
        try audit.teardown(
            .event(.control(.init(raw: 1), .stop)), stop: .init(origin: .user, failure: nil),
            reports: [.command(.control(.init(raw: 1), .stopping, close: false)), .note("Stopping VPN: user request.")]
        ) { $0.stopWaiters = [.init(raw: 1)] }
        try audit.row(.result(2, .tunnelMissing), denied)
        for restart in [false, true] {
            var p = idle
            try p.row(.native(1, endpoint), [.command(.protectTransport(request: 3, address: "192.0.2.9"))])
            if restart {
                try p.managedRestart()
                try p.row(
                    .event(.watchdogLost),
                    [
                        .note("Stopping VPN: WATCHDOG_LOST.", .disconnecting), .note(SessionTrace.watchdog, .disconnecting),
                        .command(.cancel(.outage)), .publication
                    ]
                ) {
                    $0.restart = nil
                    $0.stop = .init(origin: .failure(event: "WATCHDOG_LOST"), failure: SessionTrace.watchdog)
                    $0.detail = SessionTrace.watchdog
                    $0.pendingAlert = Alert(style: .critical, message: SessionTrace.watchdog)
                }
            } else {
                try p.signal()
            }
            try p.row(
                .event(
                    .transportProtected(
                        request: 3, restart ? .cancelled : .ready(SessionTrace.physical, transportAddresses: ["192.0.2.9"], migrated: false))), denied
            )
        }
        let config = try AppConfig(data: Data(#"{"dnsBootstrapServers":["1.1.1.1"]}"#.utf8))
        var install = try SessionTrace(config: config, host: "192.0.2.12")
        try install.start(retry: true)
        try install.auth()
        try install.present(lookup: true)
        try install.row(.event(.signInDNSChecked(generation: 1, sinkholed: true)), [.command(.installBootstrap(generation: 1))])
        try install.signal(phase: .authPending)
        try install.row(.event(.bootstrapInstalled(generation: 1, error: nil)), [.command(.withdrawDNS)])
        var retired = idle
        try retired.audit(2)
        try retired.assignRebuild(cancel: true)
        try retired.signal()
        try retired.row(.result(2, .tunnelMissing), [.command(.withdrawDNS)])
        try idle.signal()
    }

    @Test func retiredRollbackAfterWorkerExit() throws {
        var trace = try SessionTrace()
        try trace.connect()
        try trace.startRollback(menu: false, reverse: true)
        try trace.managedRestart(reports: [.reply(1, .rolledBack("original")), .reply(2, .alreadyConnecting(.split))])
        try trace.row(.native(1, .stopped), [])
        let results: [EnforceResult] = [
            .ok(SessionTrace.health()), .migrated(SessionTrace.health(), physicalIndex: 8, transportAffecting: true),
            .settling("x"), .failed("x"), .tunnelMissing, .cancelled
        ]
        for result in results {
            var branch = trace
            try branch.row(.result(3, result), [.command(.withdrawDNS)])
            try branch.withdraw()
            try branch.restored(keep: true)
            try branch.resume()
        }
    }
}
