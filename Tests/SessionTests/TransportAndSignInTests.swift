import Foundation
import Model
import Networking
@testable import Session
import TestSupport
import Testing
import Tunnel

struct TransportAndSignInTests {}

private typealias Element = SessionTrace.Element
private let s3 = Fixtures.tunnel, s5 = SessionTrace.newer
private let login = "https://cwru.openvpn.com/login", address = "192.0.2.9"
private let unavailable: Message = "CWRU data-path check failed for both fixed CWRU DNS endpoints. Reconnect after the network stabilizes."

private struct TeardownAlreadyInProgress: Error, CustomStringConvertible {
    let sourceLocation: SourceLocation
    var description: String { "\(sourceLocation): Cannot begin another teardown with cleanup outstanding" }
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
        _ snapshot: TunnelSnapshot = Fixtures.tunnel, id: UInt64 = 1, prefix: [Element] = []
    ) throws {
        let mode = declared.mode
        var timers: [Element] = []
        for timer in [TimerID.connecting, .bootstrapRetry] where deadlines[timer] != nil { timers.append(.command(.cancel(timer))) }
        try row(.native(declared.instance, .connected(snapshot)), prefix + timers + [.publication, .status, .enforce(.configuration, id, mode, snapshot)]) {
            $0.phase = .connecting(.configuring)
            $0.tunnel = snapshot
            $0.presenting = false
            $0.signInURL = nil
            $0.canRetrySignIn = false
        }
    }

    mutating func commit(
        _ id: UInt64 = 1, snapshot: TunnelSnapshot = Fixtures.tunnel, at time: Instant? = nil,
        follow: [Element] = [], change: (inout Checked) -> Void = { _ in }
    ) throws {
        let h = Self.health(for: snapshot)
        var batch: [Element] = [
            .publication, .command(.launch(.outcome(.connected))), .status, .command(.sleepAssertion(true)),
            .arm(.audit, after: 60), .arm(.countdown, after: 43_140)
        ]
        if declared.mode == .split { batch.append(.command(.probe(generation: 1, snapshot))) }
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
            throw TeardownAlreadyInProgress(sourceLocation: sourceLocation)
        default: break
        }
        var commands = prefix + reports
        let cancellationOrder: [TimerID] = [.connecting, .bootstrapRetry, .signIn, .audit, .outage, .stable, .countdown]
        for timer in cancellationOrder + [.probeRetry] where deadlines[timer] != nil {
            if case .timer(timer) = input { continue }
            if restart != nil && timer == .outage { continue }
            commands.append(.command(.cancel(timer)))
        }
        commands += [.command(.sleepAssertion(false)), .command(.ui(.closeAuthentication))] + frames
        if let drain {
            commands += drain
        } else {
            if transaction == nil { commands.append(.command(.withdrawDNS)) } else if !cancelled { commands.append(.command(.cancelNetwork)) }
        }
        try row(input, at: time, commands, {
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
        }, sourceLocation: sourceLocation)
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

    mutating func signal(_ n: Int32 = 15, phase: SessionPhase = .connected, replies: [Element] = []) throws {
        try teardown(
            .event(.signal(n)), stop: Stop(origin: .signal(n), failure: nil),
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

    mutating func audit(_ id: UInt64, mode: AppTunnelMode = .split, signIn: Bool = false) throws {
        let cancels: [Element] = deadlines[.audit] == nil ? [] : [.command(.cancel(.audit))]
        try row(.event(.networkChanged(.configuration)), cancels + [.enforce(.audit, id, mode, s3, signInPending: signIn)])
    }

    mutating func audited(
        _ id: UInt64, snapshot: TunnelSnapshot = Fixtures.tunnel, probe: UInt64? = nil,
        prefix: [Element] = [], follow: [Element] = [], status: Bool = false, change: (inout Checked) -> Void = { _ in }
    ) throws {
        let h = Self.health(for: snapshot)
        let probes: [Element] = probe.map { [.command(.probe(generation: $0, snapshot))] } ?? []
        try row(.result(id, .ok(h)), prefix + [.arm(.audit, after: 60)] + probes + follow + [.publication] + (status ? [.status] : [])) {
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
        reports: [Element], next: [Element] = [], change: (inout Checked) -> Void = { _ in }
    ) throws {
        let h = Self.health(for: snapshot)
        try row(.result(id, .ok(h)), reports + next + [.publication]) {
            $0.health = h
            $0.applying = nil
            $0.rollback = nil
            $0.detail = reason
            change(&$0)
        }
    }

    mutating func reconnect(_ id: UInt64? = 2) throws {
        var expected: [Element] = [.nativeLog("RECONNECTING", .connected), .arm(.outage, after: 600)]
        if deadlines[.audit] != nil { expected.append(.command(.cancel(.audit))) }
        if let id { expected.append(.enforce(.audit, id, declared.mode, Fixtures.tunnel)) }
        try row(.native(declared.instance, Self.reconnecting), expected + [.publication, .status]) {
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
        prefix: [Element] = [], change: (inout Checked) -> Void = { _ in }
    ) throws {
        var batch = prefix + [.arm(.stable, after: 60)]
        if deadlines[.audit] != nil { batch.append(.command(.cancel(.audit))) }
        batch.append(.enforce(purpose, id, target, snapshot))
        try row(.native(declared.instance, .connected(snapshot)), batch + [.publication, .status]) {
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
            $0.transportHealth = .reconnecting
            $0.localFailures = 2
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

extension SessionTrace {
    mutating func queue(_ target: AppTunnelMode, client: UInt64?, shown: AppTunnelMode?, frames: [Element] = [.publication, .status]) throws {
        let input: Input = client.map { .request(target, $0) } ?? .event(.interface(.selectMode(target)))
        let pending = Request(target: target, menuStarted: client == nil, waiters: client.map { [ClientID(raw: $0)] } ?? [])
        try row(input, frames) {
            $0.pending = pending
            $0.pendingMode = shown
        }
    }

    mutating func reconnectAndDefer(_ auditID: UInt64, client: UInt64?, probe: UInt64? = nil) throws {
        try reconnect(auditID)
        try queue(.full, client: client, shown: .full)
        let reports: [Element] = [.note(Self.deferredNote)] + (client.map { [.reply($0, .deferred(Self.deferred))] } ?? [])
        try audited(auditID, probe: probe, follow: reports) {
            $0.pending?.waiters = []
            $0.pending?.deferral = Self.deferred
            $0.pendingDetail = Self.deferred
        }
    }

    mutating func dispatchDeferred(_ id: UInt64) throws {
        try stabilize(s3, id: id, purpose: .applying, target: .full) {
            $0.applying = $0.pending
            $0.applying?.deferral = nil
            $0.pending = nil
            $0.pendingDetail = nil
        }
    }

    mutating func startRollback(menu: Bool, reverse: Bool = false) throws {
        try applying(client: menu ? nil : 1)
        if reverse { try queue(.split, client: 2, shown: nil) }
        try rollingBack(frames: reverse ? [] : [.publication, .status])
    }

    mutating func protect(_ request: UInt64, address: String, queued: Bool = false) throws {
        try row(
            .native(declared.instance, .endpoint(request: request, address: address)),
            queued ? [] : [.command(.protectTransport(request: request, address: address))])
    }

    mutating func probeMiss(_ generation: UInt64, next: UInt64) throws {
        try row(.event(.probed(generation: generation, reachableHost: nil)), [.command(.probe(generation: next, s3))])
    }

    mutating func confirmed(
        _ generation: UInt64, at time: Instant? = nil, emit: Bool, frames: [Element] = [.publication, .status]
    ) throws {
        var batch: [Element] = [.command(.log(.event(name: "DATA_PATH_DEGRADED", isError: true, isFatal: false, phase: .connected)))]
        if deadlines[.outage] == nil { batch.append(.arm(.outage, after: 600)) }
        if deadlines[.stable] != nil { batch.append(.command(.cancel(.stable))) }
        batch.append(.arm(.probeRetry, after: 30))
        if emit { batch.append(.command(.emit(.error, unavailable))) }
        try row(.event(.probed(generation: generation, reachableHost: nil)), at: time, batch + frames) { $0.transportHealth = .hostPathDegraded }
    }
}

extension TransportAndSignInTests {
    @Test func rollbackAcrossSnapshotReplacement() throws {
        var trace = try SessionTrace()
        try trace.connect()
        try trace.startRollback(menu: false)
        try trace.assignRebuild(cancel: true)
        try trace.row(.native(1, .connected(s5)), [.arm(.stable, after: 60), .command(.cancel(.audit)), .publication, .status]) {
            $0.tunnel = s5
            $0.transportHealth = .stabilizing
            $0.auditDue = true
        }
        try trace.row(.result(3, .cancelled), [.enforce(.rollback, 4, .split, s5)])
        try trace.queue(.full, client: 2, shown: .full)
        try trace.rollbackOK(
            4, reason: "original", snapshot: s5, reports: [.reply(1, .rolledBack("original"))], next: [.enforce(.applying, 5, .full, s5)]
        ) {
            $0.applying = $0.pending
            $0.pending = nil
        }
        try trace.switchOK(5, target: .full, snapshot: s5, replies: [.reply(2, .applied(.full))], next: [.enforce(.audit, 6, .full, s5)]) {
            $0.auditDue = false
        }
        try trace.stable()
    }

    @Test func rollbackReasonThroughRecoveryAndStop() throws {
        var base = try SessionTrace()
        try base.connect()
        try base.startRollback(menu: false)
        try base.rollbackOK(3, reason: "original", reports: [.reply(1, .rolledBack("original"))])
        var rebuild = base
        try rebuild.assignRebuild(cancel: false)
        try rebuild.stabilize(s5, id: 4)
        try rebuild.audited(4, snapshot: s5, probe: 2)
        try rebuild.stable()
        try rebuild.applying(id: 5, client: 2, snapshot: s5)
        try rebuild.switchOK(5, target: .full, snapshot: s5, replies: [.reply(2, .applied(.full))])

        var deferred = base
        try deferred.reconnectAndDefer(4, client: 2, probe: 2)
        try deferred.dispatchDeferred(5)
        try deferred.switchOK(5, target: .full, replies: [], next: [.enforce(.audit, 6, .full, s3)]) { $0.auditDue = false }
        var stopped = base
        try stopped.signal()
        var lost = base
        try lost.failure(.event(.watchdogLost), event: "WATCHDOG_LOST", reason: SessionTrace.watchdog, phase: .connected, alert: true)
        var restart = base
        try restart.managedRestart()

        var settling = base
        try settling.audit(4)
        try settling.row(.result(4, .settling("x")), [.arm(.outage, after: 600), .arm(.audit, after: 3), .publication, .status]) {
            $0.transportHealth = .networkSettling
        }
        try settling.row(.timer(.audit), [.enforce(.audit, 5, .split, s3)])
        try settling.audited(5, probe: 2, prefix: [.arm(.stable, after: 60)], status: true) { $0.transportHealth = .stabilizing }
        try settling.stable()
    }

    @Test func probeRecoveryFrames() throws {
        var trace = try SessionTrace()
        try trace.connect()
        try trace.probeMiss(1, next: 2)
        try trace.confirmed(2, emit: true)
        try trace.row(.timer(.probeRetry), [.command(.probe(generation: 3, s3))])
        try trace.row(
            .event(.probed(generation: 3, reachableHost: "192.0.2.8")),
            [.note("CWRU data-path check recovered via 192.0.2.8."), .arm(.stable, after: 60), .publication, .status]
        ) { $0.transportHealth = .stabilizing }
        try trace.stable()
    }

    @Test func menuRollbackAndTeardown() throws {
        var base = try SessionTrace()
        try base.connect()
        try base.startRollback(menu: true)
        var success = base
        try success.rollbackOK(3, reason: "original", reports: [.warning("Mode switch failed: original")])
        try success.applying(id: 4, client: nil)
        try success.switchOK(4, target: .full, replies: [])
        var fail = base
        let reason: Message =
            "Mode switch failed, and restoring split-tunnel mode also failed. Disconnecting to avoid inconsistent routing or DNS. Switch error: original. Restore error: new"
        try fail.failure(
            .result(3, .failed("new")), event: "MODE_SWITCH_FAILED", reason: reason, phase: .connected, alert: true, drain: [.command(.withdrawDNS)])
        try fail.cleanup(alert: .init(style: .critical, message: reason), exit: 1)
        for restarting in [true, false] {
            var trace = base
            if restarting { try trace.managedRestart(reports: [.warning("Mode switch failed: original")]) } else { try trace.signal() }
            for result in retiredResultCases() {
                var branch = trace
                try branch.row(.result(3, result), [.command(.withdrawDNS)])
            }
        }
        var joined = try SessionTrace()
        try joined.connect()
        try joined.applying(client: nil)
        try joined.row(.request(.full, 1), []) { $0.applying?.waiters = [ClientID(raw: 1)] }
        try joined.rollingBack()
        try joined.rollbackOK(3, reason: "original", reports: [.reply(1, .rolledBack("original")), .warning("Mode switch failed: original")])
    }

    @Test func deferredMenuSwitchOwnership() throws {
        var base = try SessionTrace()
        try base.connect()
        try base.reconnectAndDefer(2, client: nil)
        var cancelled = base
        try cancelled.row(.request(.split, 1), [.reply(1, .pendingCancelled(current: .split, connected: true)), .publication, .status]) {
            $0.pending = nil
            $0.pendingMode = nil
            $0.pendingDetail = nil
        }
        try cancelled.stabilize(s3, id: 3)
        for replace in [false, true] {
            var trace = base
            if replace {
                try trace.row(.request(.full, 1), [.note(SessionTrace.deferredNote), .reply(1, .deferred(SessionTrace.deferred))]) {
                    $0.pending?.menuStarted = false
                }
            }
            try trace.dispatchDeferred(3)
            try trace.rollingBack(3, reason: "late")
            try trace.rollbackOK(
                4, reason: "late", reports: replace ? [] : [.warning("Mode switch failed: late")], next: [.enforce(.audit, 5, .split, s3)]
            ) { $0.auditDue = false }
        }
    }

    @Test func watchdogAndSignalReports() throws {
        for foreground in [false, true] {
            for watchdog in [false, true] {
                var trace = try SessionTrace(foreground: foreground)
                try trace.connect()
                if watchdog {
                    try trace.failure(
                        .event(.watchdogLost), event: "WATCHDOG_LOST", reason: SessionTrace.watchdog, phase: .connected, alert: true,
                        foreground: foreground)
                } else {
                    try trace.signal()
                }
                let alert = watchdog && !foreground ? Alert(style: .critical, message: SessionTrace.watchdog) : nil
                try trace.cleanup(alert: alert, exit: watchdog ? 1 : 0)
            }
        }
    }

    @Test func probeThrottleAcrossRestart() throws {
        var trace = try SessionTrace()
        try trace.connect()
        let countdown = trace.now + .seconds(43_140)
        try trace.probeMiss(1, next: 2)
        try trace.confirmed(2, emit: true)
        let warning = trace.now
        try trace.managedRestart()
        try trace.row(.staleTimer(.probeRetry), [])
        try trace.handoff()
        try trace.configuring(id: 2)
        try trace.recommit(2, snapshot: s3, countdown: countdown, probe: 3)
        try trace.row(.stale(.probed(generation: 2, reachableHost: nil)), [])
        try trace.probeMiss(3, next: 4)
        try trace.confirmed(4, emit: false)
        try trace.row(.timer(.probeRetry), [.command(.probe(generation: 5, s3))])
        try trace.probeMiss(5, next: 6)
        try trace.confirmed(6, at: warning + .seconds(300), emit: true, frames: [])
    }

    @Test func restartAnswersModeWaiters() throws {
        enum Slots: CaseIterable { case applying, reverse, deferredFull, deferredSplit }
        for slots in Slots.allCases {
            var trace = try SessionTrace()
            try trace.connect()
            let deadline = trace.now + .seconds(43_140)
            let retain = slots == .applying || slots == .deferredFull
            let old: UInt64? = slots == .deferredFull ? nil : slots == .deferredSplit ? 3 : 2
            let entry: [Element] =
                switch slots {
                case .applying: [.reply(1, .queuedUntilConnected(.full))]
                case .reverse: [.reply(1, .superseded), .reply(2, .alreadyConnecting(.split))]
                default: []
                }
            if slots == .deferredFull {
                try trace.reconnectAndDefer(2, client: 1)
            } else {
                try trace.applying()
                if slots != .applying { try trace.queue(.split, client: 2, shown: nil) }
                if slots == .deferredSplit {
                    try trace.reconnect(nil)
                    try trace.deferReverse(.settling("settling"))
                }
            }
            try trace.managedRestart(
                alreadyRecovering: slots == .deferredFull || slots == .deferredSplit, reports: entry,
                pending: retain ? .init(target: .full) : nil)
            if retain {
                var stop = trace
                try stop.row(
                    .event(.signal(15)), [.note("Stopping VPN: signal 15.", .disconnecting), .command(.cancel(.outage)), .publication, .status]
                ) {
                    $0.stop = .init(origin: .signal(15), failure: nil)
                    $0.restart = nil
                    $0.pending = nil
                    $0.pendingMode = nil
                    $0.pendingDetail = nil
                }
                if let old { try stop.row(.result(old, .cancelled), [.command(.withdrawDNS)]) }
            }
            if let old { try trace.row(.result(old, .cancelled), [.command(.withdrawDNS)]) }
            try trace.withdraw()
            try trace.stopped()
            var failed = trace
            try failed.recoveryExit(restore: true, reason: "restore failed")
            try trace.restored(keep: true)
            var failedRetire = trace
            try failedRetire.recoveryExit(restore: false, reason: "retire failed")
            try trace.resume()
            let configID: UInt64 = slots == .deferredSplit ? 4 : 3
            try trace.configuring(s5, id: configID)
            try trace.recommit(
                configID, snapshot: s5, countdown: deadline, probe: 2,
                next: retain ? [.enforce(.applying, configID + 1, .full, s5)] : []
            ) {
                $0.applying = retain ? .init(target: .full) : nil
                $0.pending = nil
            }
        }
    }
}

extension SessionTrace {
    mutating func deferReverse(_ result: EnforceResult) throws {
        let why: Message = "The switch to split-tunnel mode is queued because the VPN connection is recovering. It will apply automatically."
        try row(
            .result(2, result),
            [
                .reply(1, .superseded), .note("Deferred mode switch to split-tunnel because the VPN connection is recovering."),
                .reply(2, .deferred(why)), .enforce(.audit, 3, .split, Fixtures.tunnel)
            ]
        ) {
            $0.applying = nil
            $0.pending?.waiters = []
            $0.pending?.deferral = why
            $0.auditDue = false
        }
    }
}

private func bootstrapConfig(systemAuth: Bool = false) throws -> AppConfig {
    try AppConfig(
        data: Data((systemAuth ? #"{"dnsBootstrapServers":["1.1.1.1"],"webAuthSession":"system"}"# : #"{"dnsBootstrapServers":["1.1.1.1"]}"#).utf8))
}

extension SessionTrace {
    mutating func resolveFirst(sinkholed: Bool = false, override: String? = nil) throws {
        var commands: [Element] = []
        if sinkholed {
            commands.append(
                .note(
                    override == nil
                        ? "This network blocks DNS for the VPN gateway, and the configured DNS bootstrap servers did not respond. Continuing with the system resolver."
                        : "This network blocks DNS for the VPN gateway. Connecting with the address from the configured DNS bootstrap servers.",
                    .connecting))
        }
        try row(
            .event(.gatewayResolved(attempt: 1, sinkholed: sinkholed, address: override)),
            commands + [.command(.startTunnel(instance: 1, serverOverride: override)), .arm(.connecting, after: 60), .arm(.bootstrapRetry, after: 3)]
        ) { $0.serverOverride = override }
    }

    mutating func showAfterDNS(
        _ input: Input, generation: UInt64, text: String = login, ephemeral: Bool = false,
        retry: Bool = false, prefix: [Element] = [], frames: [Element] = []
    ) throws {
        let url = URL(string: text + (text.contains("?") ? "&" : "?") + "embedded=true")!
        try row(
            input,
            prefix + [
                .command(.ui(.authenticate(url: url, ephemeral: ephemeral, generation: generation))),
                .command(.emit(.info, "Opening sign-in window."))
            ] + frames
        ) {
            $0.presenting = true
            $0.canRetrySignIn = retry
        }
    }

    mutating func retrySignIn() throws {
        try teardown(.event(.interface(.retrySignIn)), restart: .signInRetry, reports: []) { $0.retryUsed = true }
    }
}

extension TransportAndSignInTests {
    @Test func signInFailures() throws {
        let cases: [(String, SignInURLError, String)] = [
            ("OPEN_URL:x", .unsupportedURLMethod, "UNSUPPORTED_AUTH_METHOD"),
            ("CR_TEXT:x", .unsupportedPrompt, "UNSUPPORTED_AUTH_CHALLENGE"), ("WEB_AUTH:broken", .invalidRequest, "INVALID_AUTH_REQUEST")
        ]
        for app in [false, true] {
            for (text, error, event) in cases {
                for phase in [SessionPhase.connecting, .authPending, .connected] {
                    var trace = try SessionTrace()
                    if phase == .connected {
                        try trace.connect()
                    } else {
                        try trace.start()
                        if phase == .authPending { try trace.auth() }
                    }
                    try trace.failure(
                        .native(1, app ? .appControl("p:" + text) : .info(text)), event: event, reason: error.message, phase: phase,
                        alert: phase == .connected)
                    try trace.cleanup(
                        outcome: phase == .connected ? nil : .failed(error.message),
                        alert: phase == .connected ? .init(style: .critical, message: error.message) : nil, exit: 1)
                }
            }
            var trace = try SessionTrace()
            try trace.start()
            try trace.auth()
            for t in ["hello", " OPEN_URL:x"] { try trace.row(.native(1, app ? .appControl("p:" + t) : .info(t)), []) }
            try trace.row(.native(1, .appControl("OPEN_URL:x")), [])
            try trace.failure(.timer(.signIn), event: "AUTH_TIMEOUT", reason: SessionTrace.expired, phase: .authPending)
        }
    }

    @Test func signInDuringTeardown() throws {
        for restart in [false, true] {
            var trace = try SessionTrace()
            try trace.start()
            try trace.auth()
            try trace.present(retry: true, frames: [.status])
            let reason = SignInURLError.unsupportedURLMethod.message
            if restart {
                try trace.retrySignIn()
            } else {
                try trace.failure(.native(1, .info("OPEN_URL:x")), event: "UNSUPPORTED_AUTH_METHOD", reason: reason, phase: .authPending)
            }
            for step in 0..<4 {
                for text in ["OPEN_URL:x", "CR_TEXT:x", "WEB_AUTH::" + login] {
                    for app in [false, true] {
                        let event = SessionEvent.tunnel(instance: 1, app ? .appControl("p:" + text) : .info(text))
                        try trace.row(step < 2 ? .event(event) : .stale(event), [])
                    }
                }
                switch step {
                case 0: try trace.withdraw()
                case 1: try trace.stopped()
                case 2: try trace.restored(keep: restart)
                default: if restart { try trace.resume() } else { try trace.finish(outcome: .failed(reason), exit: 1) }
                }
            }
        }
    }

    @Test func signInURLBound() throws {
        for app in [true, false] {
            for size in [8192, 8193] {
                var trace = try SessionTrace()
                let text = login + String(repeating: "a", count: size - login.utf8.count)
                try trace.start()
                if size == 8192 {
                    try trace.present(text, app: app)
                } else {
                    try trace.failure(
                        .native(1, app ? .appControl("p:WEB_AUTH::" + text) : .info("WEB_AUTH::" + text)),
                        event: "INVALID_AUTH_REQUEST", reason: SignInURLError.invalidRequest.message, phase: .connecting)
                }
            }
        }
        var trace = try SessionTrace()
        try trace.start()
        try trace.failure(
            .native(1, .appControl("p:WEB_AUTH::https://evil.example/?secret=private")), event: "INVALID_AUTH_REQUEST",
            reason: SignInURLError.invalidRequest.message, phase: .connecting)
    }

    @Test func authDeadlinesAndRetry() throws {
        for (info, seconds) in [
            ("", 300), ("timeout 0", 300), ("timeout -1", 300), ("timeout 99999999999", 900), ("timeout 12,timeout 14", 300), ("other,timeout 42", 42)
        ] {
            var trace = try SessionTrace()
            try trace.start()
            try trace.auth(info, after: seconds)
            try trace.auth("timeout 1", from: .authPending, launch: false, frames: [])
        }
        var trace = try SessionTrace()
        try trace.start()
        try trace.auth()
        try trace.present(login + "?request=first", retry: true, frames: [.status])
        try trace.present(login + "?request=second", retry: true)
        try trace.row(.event(.interface(.signInCancelled(generation: 1))), [])
        try trace.row(.event(.interface(.signInFailed(generation: 1))), [])
        try trace.row(.event(.power(.willSleep)), [.status]) { $0.canRetrySignIn = false }
        try trace.row(.event(.interface(.retrySignIn)), [])
        try trace.row(.event(.power(.didWake)), [.status]) { $0.canRetrySignIn = true }
        try trace.retrySignIn()
        try trace.handoff()
        for stale in [TunnelEvent.connected(s3), .endpoint(request: 7, address: address), .stopped] {
            try trace.row(.stale(.tunnel(instance: 1, stale)), [.note("Ignored an event from retired OpenVPN instance 1.", .connecting)])
        }
        try trace.row(
            .stale(.tunnel(instance: 1, .state(.other, name: "OLD_FATAL", info: "private", isError: true, isFatal: true))),
            [.command(.log(.event(name: "OLD_FATAL", isError: true, isFatal: true, phase: .connecting)))])
        try trace.auth(launch: false)
        try trace.present()
        try trace.row(.event(.interface(.retrySignIn)), [])
        for cancel in [true, false] {
            var branch = trace
            try branch.failure(
                .event(.interface(cancel ? .signInCancelled(generation: 3) : .signInFailed(generation: 3))),
                event: cancel ? "AUTH_CANCELLED" : "AUTH_SESSION_FAILED", reason: cancel ? "Sign-in was cancelled." : "The sign-in session failed.",
                phase: .authPending)
        }
    }

    @Test func bootstrapDecisions() throws {
        let config = try bootstrapConfig(systemAuth: true)
        for host in [address, "2001:db8::1"] {
            var literal = try SessionTrace(config: config, host: host)
            try literal.start(retry: true)
            try literal.row(.timer(.bootstrapRetry), []) { $0.bootstrapRetryUsed = true }
        }
        var trace = try SessionTrace(config: config)
        try trace.start(lookup: true)
        try trace.row(.stale(.gatewayResolved(attempt: 8, sinkholed: true, address: "192.0.2.7")), [])
        try trace.resolveFirst(sinkholed: true, override: "192.0.2.7")
        var retry = trace
        try retry.row(.timer(.bootstrapRetry), [.command(.resolveGateway(attempt: 1, host: "vpn.case.edu", checkSinkhole: false))]) {
            $0.bootstrapRetryUsed = true
        }
        var unresolved = retry
        try unresolved.row(
            .event(.gatewayResolved(attempt: 1, sinkholed: false, address: nil)),
            [
                .note(
                    "Could not re-resolve the VPN gateway through the configured DNS bootstrap servers. Continuing with the system resolver.",
                    .connecting)
            ])
        try retry.teardown(
            .event(.gatewayResolved(attempt: 1, sinkholed: false, address: "192.0.2.8")), restart: .bootstrap(address: "192.0.2.8"), reports: [])
        try retry.handoff(override: "192.0.2.8", used: true)
        try trace.row(
            .native(1, .state(.getConfig, name: "GET_CONFIG", info: "", isError: false, isFatal: false)), [.nativeLog("GET_CONFIG", .connecting)]
        ) { $0.handshakeObserved = true }
        try trace.row(.timer(.bootstrapRetry), [])
        try trace.auth()
        let first = login + "?request=first"
        try trace.present(first, lookup: true)
        try trace.row(.stale(.signInDNSChecked(generation: 0, sinkholed: true)), [])
        var clear = trace
        try clear.showAfterDNS(
            .event(.signInDNSChecked(generation: 1, sinkholed: false)), generation: 1, text: first, ephemeral: true, retry: true, frames: [.status])
        try trace.row(.event(.signInDNSChecked(generation: 1, sinkholed: true)), [.command(.installBootstrap(generation: 1))])
        try trace.row(.stale(.bootstrapInstalled(generation: 0, error: nil)), [])
        for error in [nil, Message("bootstrap failed")] {
            var branch = trace
            try branch.showAfterDNS(
                .event(.bootstrapInstalled(generation: 1, error: error)), generation: 1, text: first, ephemeral: true, retry: true,
                prefix: error.map { [.note("Could not install scoped resolver files for the sign-in host: \($0)", .authPending)] } ?? [],
                frames: [.status])
            try branch.retrySignIn()
            try branch.handoff(override: "192.0.2.7", retry: true)
        }
        let second = login + "?request=second"
        try trace.present(second, lookup: true)
        try trace.showAfterDNS(
            .event(.signInDNSChecked(generation: 2, sinkholed: true)), generation: 2, text: second, ephemeral: true, retry: true, frames: [.status])
        try trace.row(.event(.bootstrapInstalled(generation: 1, error: nil)), [])
        try trace.row(.native(1, SessionTrace.assignIP), [.nativeLog("ASSIGN_IP", .authPending)] + SessionTrace.assignReports + [.status]) {
            $0.handshakeObserved = true
            $0.presenting = false
            $0.signInURL = nil
            $0.canRetrySignIn = false
        }
    }

    @Test func lateProbeForPreviousSnapshot() throws {
        var trace = try SessionTrace()
        try trace.connect()
        try trace.row(.native(1, .connected(s3)), [.command(.cancel(.audit)), .enforce(.audit, 2, .split, s3)])
        try trace.row(.event(.probed(generation: 1, reachableHost: nil)), [])
        try trace.audited(2, probe: 2)
    }

    @Test func currentRequestWhileCheckingDNS() throws {
        var trace = try SessionTrace(config: bootstrapConfig(), host: "192.0.2.12")
        try trace.start(retry: true)
        try trace.auth()
        try trace.present(lookup: true)
        try trace.failure(
            .event(.interface(.signInFailed(generation: 1))), event: "AUTH_SESSION_FAILED", reason: "The sign-in session failed.", phase: .authPending
        )
        try trace.row(.event(.signInDNSChecked(generation: 1, sinkholed: true)), [])
    }

    @Test func gatewayRetryAndAuthenticationAttempt() throws {
        var base = try SessionTrace(config: bootstrapConfig())
        try base.start(lookup: true)
        try base.resolveFirst()
        var early = base
        try early.present(lookup: true)
        try early.row(.timer(.bootstrapRetry), [])
        try early.showAfterDNS(.event(.signInDNSChecked(generation: 1, sinkholed: false)), generation: 1)
        var expired = early
        try expired.failure(.timer(.connecting), event: "CONNECT_TIMEOUT", reason: SessionTrace.timeout, phase: .connecting)
        try early.auth("timeout 60", after: 60) { $0.canRetrySignIn = true }
        try base.row(.timer(.bootstrapRetry), [.command(.resolveGateway(attempt: 1, host: "vpn.case.edu", checkSinkhole: false))]) {
            $0.bootstrapRetryUsed = true
        }
        try base.present(lookup: true)
        for stage in 0..<3 {
            var trace = base
            if stage > 0 { try trace.row(.event(.signInDNSChecked(generation: 1, sinkholed: true)), [.command(.installBootstrap(generation: 1))]) }
            if stage == 2 { try trace.showAfterDNS(.event(.bootstrapInstalled(generation: 1, error: nil)), generation: 1) }
            try trace.row(.event(.gatewayResolved(attempt: 1, sinkholed: false, address: "192.0.2.4")), [])
        }
    }

    @Test func connectedSignInDeadline() throws {
        var trace = try SessionTrace(config: bootstrapConfig())
        try trace.start(lookup: true)
        try trace.resolveFirst()
        try trace.configuring()
        try trace.commit()
        try trace.reconnect()
        try trace.audited(2)
        try trace.auth("timeout 60", after: 60, from: .connected, launch: false, frames: [])
        try trace.present(lookup: true)
        try trace.showAfterDNS(.event(.signInDNSChecked(generation: 1, sinkholed: false)), generation: 1)
        var expired = trace
        try expired.failure(.timer(.signIn), event: "AUTH_TIMEOUT", reason: SessionTrace.expired, phase: .connected, alert: true)
        try expired.cleanup(alert: .init(style: .critical, message: SessionTrace.expired), exit: 1)
        try trace.stabilize(s3, id: 3, prefix: [.command(.ui(.closeAuthentication)), .command(.cancel(.signIn))]) {
            $0.presenting = false
            $0.signInURL = nil
        }
        try trace.row(.staleTimer(.signIn), [])
        try trace.auth(from: .connected, prefix: [.command(.cancel(.stable))], launch: false) { $0.transportHealth = .reconnecting }
    }

    @Test func phaseSpecificTransportEvents() throws {
        for auth in [false, true] {
            var trace = try SessionTrace()
            try trace.start()
            if auth {
                try trace.auth("timeout 900", after: 900)
                try trace.present(retry: true, frames: [.status])
            }
            try trace.row(.native(1, SessionTrace.reconnecting), [.nativeLog("RECONNECTING", auth ? .authPending : .connecting)])
            for n in 0..<5 { try trace.row(.native(1, .localTransportFailure), at: trace.now + (n == 0 ? .milliseconds(1) : .seconds(5)), []) }
        }
        var trace = try SessionTrace()
        try trace.connect()
        try trace.auth(from: .connected, launch: false, frames: [])
        try trace.present()
        try trace.assignRebuild(cancel: false)
    }

    @Test func signInDuringConfiguration() throws {
        var base = try SessionTrace()
        try base.start()
        try base.configuring()
        try base.present()
        var a = base
        try a.invalidate(SessionTrace.assignIP, extra: SessionTrace.assignReports)
        try a.row(.event(.interface(.signInCancelled(generation: 1))), [])
        var b = base
        try b.invalidate(SessionTrace.reconnecting)
        try b.failure(.timer(.connecting), event: "CONNECT_TIMEOUT", reason: SessionTrace.timeout, phase: .connecting)
        var c = base
        try c.failure(
            .result(1, .failed("x")), event: "CONFIGURATION_FAILED", reason: "Could not complete the split-tunnel configuration: x",
            phase: .connecting, drain: [.command(.withdrawDNS)])
        var live = base
        try live.commit()
        try live.audit(2, signIn: true)
        var closed = live
        try closed.row(.native(1, .connected(s3)), [.command(.ui(.closeAuthentication)), .command(.cancelNetwork)]) {
            $0.signInURL = nil
            $0.presenting = false
            $0.auditDue = true
        }
        var cancelled = live
        try cancelled.failure(
            .event(.interface(.signInCancelled(generation: 1))), event: "AUTH_CANCELLED", reason: "Sign-in was cancelled.", phase: .connected,
            alert: true)
        for connected in [false, true] {
            var trace = connected ? live : base
            try trace.auth(
                "timeout 60", after: 60, from: connected ? .connected : .connecting, prefix: connected ? [] : [.command(.cancelNetwork)],
                launch: !connected, frames: connected ? [] : [.publication, .status]
            ) {
                if !connected {
                    $0.tunnel = nil
                    $0.canRetrySignIn = true
                }
            }
        }
    }

    @Test func signInLookupAcrossCommit() throws {
        var trace = try SessionTrace(config: bootstrapConfig())
        try trace.start(lookup: true)
        try trace.resolveFirst()
        try trace.configuring()
        try trace.present(lookup: true)
        let check = SessionEvent.signInDNSChecked(generation: 1, sinkholed: true)
        var early = trace
        try early.showAfterDNS(.event(check), generation: 1)
        try trace.commit()
        try trace.row(.event(check), [.command(.installBootstrap(generation: 1))])
        try trace.showAfterDNS(.event(.bootstrapInstalled(generation: 1, error: nil)), generation: 1)
    }
}

extension TransportAndSignInTests {
    @Test func endpointOrdering() throws {
        var trace = try SessionTrace()
        try trace.connect()
        try trace.audit(2)
        try trace.protect(41, address: address, queued: true)
        try trace.queue(.full, client: 1, shown: .full)
        try trace.row(.event(.networkChanged(.configuration)), []) { $0.auditDue = true }
        let h = SessionTrace.health()
        try trace.row(.result(2, .ok(h)), [.command(.protectTransport(request: 41, address: address)), .publication]) { $0.health = h }
        let ready = TransportProtection.ready(SessionTrace.physical, transportAddresses: [address], migrated: false)
        try trace.row(.stale(.transportProtected(request: 40, ready)), [])
        try trace.row(
            .event(.transportProtected(request: 41, ready)),
            [
                .command(.setTransportInterface(4)), .publication,
                .command(.resolveEndpoint(instance: 1, request: 41, allowed: true)), .note("Prepared VPN transport endpoint 192.0.2.9 via en0."),
                .enforce(.applying, 3, .full, s3)
            ]
        ) {
            $0.health?.transportAddresses = [address]
            $0.applying = $0.pending
            $0.pending = nil
        }
        try trace.switchOK(3, target: .full, replies: [.reply(1, .applied(.full))], next: [.enforce(.audit, 4, .full, s3)]) { $0.auditDue = false }
        for result in [
            TransportProtection.refused("protected by another route"), .ready(SessionTrace.migratedPhysical, transportAddresses: [], migrated: true)
        ] {
            var idle = try SessionTrace()
            try idle.connect()
            try idle.protect(4, address: address)
            let prefix: [Element] =
                if case .ready = result {
                    [
                        .command(.setTransportInterface(8)), .command(.resolveEndpoint(instance: 1, request: 4, allowed: true)),
                        .note("Prepared VPN transport endpoint 192.0.2.9 via en1.")
                    ]
                } else {
                    [
                        .command(.resolveEndpoint(instance: 1, request: 4, allowed: false)),
                        .note("Could not prepare VPN transport endpoint 192.0.2.9: protected by another route")
                    ]
                }
            try idle.row(.event(.transportProtected(request: 4, result)), prefix + [.command(.cancel(.audit)), .enforce(.audit, 2, .split, s3)])
        }
        for restart in [false, true] {
            var branch = try SessionTrace()
            try branch.start()
            try branch.auth()
            try branch.present(retry: true, frames: [.status])
            try branch.protect(7, address: address)
            if restart { try branch.retrySignIn() } else { try branch.signal(phase: .authPending) }
            for result in [ready, .cancelled, .refused("late")] {
                var waiting = branch
                try waiting.row(
                    .event(.transportProtected(request: 7, result)),
                    [.command(.resolveEndpoint(instance: 1, request: 7, allowed: false)), .command(.withdrawDNS)])
                try waiting.row(
                    .native(1, .endpoint(request: 8, address: address)), [.command(.resolveEndpoint(instance: 1, request: 8, allowed: false))])
            }
        }
        var marked = try SessionTrace()
        try marked.connect()
        try marked.protect(4, address: address)
        try marked.row(.native(1, .localTransportFailure), []) { $0.localFailures = 1 }
        try marked.row(
            .native(1, .localTransportFailure), at: marked.now + .seconds(3),
            [.arm(.outage, after: 600), .command(.reconnectTunnel(instance: 1)), .publication, .status]
        ) {
            $0.localFailures = 2
            $0.transportHealth = .reconnecting
        }
        try marked.queue(.full, client: 1, shown: .full)
        try marked.row(
            .event(.transportProtected(request: 4, ready)),
            [
                .command(.setTransportInterface(4)), .publication,
                .mark { $0.health?.transportAddresses = [address] }, .command(.resolveEndpoint(instance: 1, request: 4, allowed: true)),
                .note("Prepared VPN transport endpoint 192.0.2.9 via en0."), .note(SessionTrace.deferredNote),
                .reply(1, .deferred(SessionTrace.deferred)), .publication
            ]
        ) {
            $0.pending?.waiters = []
            $0.pending?.deferral = SessionTrace.deferred
            $0.pendingDetail = SessionTrace.deferred
        }
    }

    @Test func transportWindowsAndBudget() throws {
        for foreground in [false, true] {
            var trace = try SessionTrace(foreground: foreground)
            try trace.connect()
            let countdown = trace.now + .seconds(43_140)
            try trace.row(.native(1, .localTransportFailure), []) { $0.localFailures = 1 }
            let start = trace.now
            try trace.row(.native(1, .localTransportFailure), at: start + .seconds(2), []) { $0.localFailures = 2 }
            try trace.row(
                .native(1, .localTransportFailure), at: start + .seconds(3),
                [.arm(.outage, after: 600), .command(.reconnectTunnel(instance: 1)), .publication, .status]
            ) {
                $0.localFailures = 3
                $0.transportHealth = .reconnecting
            }
            try trace.row(.native(1, .localTransportFailure), at: start + .seconds(12), []) { $0.localFailures = 4 }
            try trace.row(.native(1, .localTransportFailure), at: start + .seconds(13), [.command(.reconnectTunnel(instance: 1))]) {
                $0.localFailures = 5
            }
            try trace.restartEntry(at: start + .seconds(20))
            try trace.handoff()
            try trace.configuring(id: 2)
            try trace.recommit(2, snapshot: s3, countdown: countdown, probe: 2)
            var stable = trace
            try stable.stable()
            try trace.managedRestart(count: 2)
            try trace.handoff()
            try trace.configuring(id: 3)
            try trace.recommit(3, snapshot: s3, countdown: countdown, probe: 3)
            try trace.windowPrefix()
            let reason = SessionTrace.exhaustion
            try trace.teardown(
                .native(3, .localTransportFailure), stop: .init(origin: .failure(event: "RECONNECT_EXHAUSTED"), failure: reason),
                at: trace.now + .seconds(5),
                reports: [.note("Stopping VPN: RECONNECT_EXHAUSTED."), .note(reason)] + (foreground ? [.command(.emit(.error, reason))] : []),
                alert: foreground ? nil : Alert(style: .critical, message: reason)
            ) { $0.localFailures = 5 }
        }
        var trace = try SessionTrace()
        try trace.connect()
        try trace.row(.event(.power(.willSleep)), [])
        try trace.windowPrefix()
        try trace.row(.native(1, .localTransportFailure), at: trace.now + .seconds(5), []) { $0.localFailures = 5 }
        try trace.row(.native(1, .localTransportFailure), at: trace.now + .seconds(61), []) { $0.localFailures = 1 }
        try trace.failure(.timer(.outage), event: "TRANSPORT_OUTAGE", reason: SessionTrace.outage, phase: .connected, alert: true)
    }

    @Test func budgetWindowExpires() throws {
        var trace = try SessionTrace()
        try trace.connect()
        let countdown = trace.now + .seconds(43_140)
        func reconnectWorker(_ id: UInt64) throws {
            try trace.handoff()
            try trace.configuring(id: id)
            try trace.recommit(id, snapshot: s3, countdown: countdown, probe: id)
        }
        try trace.managedRestart()
        let firstRestart = trace.now
        try reconnectWorker(2)
        try trace.managedRestart(count: 2)
        try reconnectWorker(3)
        try trace.windowPrefix(at: firstRestart + .seconds(880))
        try trace.restartEntry(at: firstRestart + .seconds(900))
        try reconnectWorker(4)
    }

    @Test func probeConfirmationAndThrottling() throws {
        var trace = try SessionTrace()
        try trace.connect()
        try trace.row(.stale(.probed(generation: 0, reachableHost: nil)), [])
        try trace.probeMiss(1, next: 2)
        try trace.confirmed(2, emit: true)
        let first = trace.now
        for i in [3, 5] {
            let id = UInt64(i)
            try trace.row(.timer(.probeRetry), [.command(.probe(generation: id, s3))])
            try trace.probeMiss(id, next: id + 1)
            try trace.confirmed(id + 1, at: i == 5 ? first + .seconds(300) : nil, emit: i == 5, frames: [])
        }
        try trace.row(.request(.full, 9), [.note(SessionTrace.deferredNote), .reply(9, .deferred(SessionTrace.deferred)), .publication, .status]) {
            $0.pending = .init(target: .full, deferral: SessionTrace.deferred)
            $0.pendingMode = .full
            $0.pendingDetail = SessionTrace.deferred
        }
        try trace.row(.timer(.probeRetry), [.command(.probe(generation: 7, s3))])
        try trace.row(
            .event(.probed(generation: 7, reachableHost: "192.0.2.8")),
            [
                .note("CWRU data-path check recovered via 192.0.2.8."),
                .arm(.stable, after: 60), .enforce(.applying, 2, .full, s3), .publication, .status
            ]
        ) {
            $0.transportHealth = .stabilizing
            $0.pending = nil
            $0.applying = .init(target: .full)
            $0.pendingDetail = nil
        }
        try trace.switchOK(2, target: .full, replies: [])
    }

    @Test func auditDeadlinesAndResults() throws {
        var trace = try SessionTrace()
        try trace.connect()
        try trace.row(.event(.networkChanged(.routes)), [.arm(.audit, after: 1)])
        try trace.row(.event(.networkChanged(.routes)), [])
        try trace.audit(2)
        try trace.row(.staleTimer(.audit), [])
        for missing in [true, false] {
            var branch = trace
            try branch.failure(
                .result(2, missing ? .tunnelMissing : .failed("policy error")), event: missing ? "TUNNEL_MISSING" : "ROUTE_HEALTH_FAILED",
                reason: missing
                    ? SessionTrace.missingTunnel : "The route health check failed: policy error. Disconnecting to restore normal network settings.",
                phase: .connected, alert: true, drain: [.command(.withdrawDNS)])
        }
        try trace.row(.result(2, .settling("network change")), [.arm(.outage, after: 600), .arm(.audit, after: 3), .publication, .status]) {
            $0.transportHealth = .networkSettling
        }
        try trace.row(.timer(.audit), [.enforce(.audit, 3, .split, s3)])
        for index in [UInt32(8), 9] {
            if index == 9 { try trace.audit(4) }
            let h = SessionTrace.health()
            let actions: [Element] = index == 8 ? [.command(.reconnectTunnel(instance: 1)), .arm(.stable, after: 60)] : []
            try trace.row(
                .result(index == 8 ? 3 : 4, .migrated(h, physicalIndex: index, transportAffecting: true)),
                [.command(.setTransportInterface(index))] + actions + [.arm(.audit, after: 60), .publication] + (index == 8 ? [.status] : [])
            ) {
                $0.health = h
                $0.transportHealth = .stabilizing
            }
        }
        try trace.auth(from: .connected, prefix: [.command(.cancel(.stable))], launch: false) { $0.transportHealth = .reconnecting }
        try trace.row(.staleTimer(.stable), [])
    }

    @Test func endpointInPreparationAndTeardown() throws {
        let event = TunnelEvent.endpoint(request: 5, address: address)
        var base = try SessionTrace()
        try base.row(.stale(.tunnel(instance: 0, event)), [.command(.resolveEndpoint(instance: 0, request: 5, allowed: false))])
        try base.start()
        try base.protect(5, address: address)
        try base.row(.event(.transportProtected(request: 5, .cancelled)), [.command(.resolveEndpoint(instance: 1, request: 5, allowed: false))])
        try base.auth()
        try base.present(retry: true, frames: [.status])
        for restart in [false, true] {
            var trace = base
            if restart { try trace.retrySignIn() } else { try trace.signal(2, phase: .authPending) }
            for step in 0...3 {
                let input = SessionEvent.tunnel(instance: 1, event)
                try trace.row(step < 2 ? .event(input) : .stale(input), [.command(.resolveEndpoint(instance: 1, request: 5, allowed: false))])
                switch step {
                case 0: try trace.withdraw()
                case 1: try trace.stopped()
                case 2: try trace.restored(keep: restart)
                default: if restart { try trace.resume() } else { try trace.finish(outcome: .stopped, exit: 0) }
                }
            }
        }
    }

    @Test func menuSwitchAfterWaitingForConnection() throws {
        for branch in 0..<3 {
            var trace = try SessionTrace()
            try trace.start()
            let menu = SessionEvent.interface(.selectMode(.full))
            let retained = SessionTrace.Request(target: .full, menuStarted: true)
            if branch == 0 {
                try trace.row(.event(menu), [.publication, .status]) {
                    $0.pending = retained
                    $0.pendingMode = .full
                    $0.pendingDetail = SessionTrace.queuedDetail(.full)
                }
            }
            try trace.configuring()
            try trace.commit(follow: branch == 0 ? [.enforce(.applying, 2, .full, s3)] : []) {
                if branch == 0 {
                    $0.pending = nil
                    $0.applying = retained
                }
            }
            if branch != 0 {
                let countdown = trace.now + .seconds(43_140)
                if branch == 2 { try trace.reconnectAndDefer(2, client: nil) } else { try trace.applying(client: nil) }
                try trace.managedRestart(alreadyRecovering: branch == 2, pending: retained)
                if branch == 1 { try trace.row(.result(2, .cancelled), [.command(.withdrawDNS)]) }
                try trace.handoff()
                try trace.configuring(s5, id: 3)
                try trace.recommit(3, snapshot: s5, countdown: countdown, probe: 2, next: [.enforce(.applying, 4, .full, s5)]) {
                    $0.pending = nil
                    $0.applying = retained
                }
            }
            let id: UInt64 = branch == 0 ? 2 : 4, snapshot = branch == 0 ? s3 : s5
            try trace.rollingBack(id, reason: "d", snapshot: snapshot)
            try trace.rollbackOK(id + 1, reason: "d", snapshot: snapshot, reports: [.warning("Mode switch failed: d")])
        }
    }
}

extension SessionTrace {
    mutating func replaceDuringSwitch(_ snapshot: TunnelSnapshot, frames: [Element]) throws {
        try row(.native(declared.instance, .connected(snapshot)), [.command(.cancelNetwork), .command(.cancel(.audit))] + frames) {
            $0.tunnel = snapshot
            $0.auditDue = true
        }
    }

    mutating func rollbackFailure(
        _ id: UInt64, result: EnforceResult, original: Message, reason: Message,
        waiter: UInt64, pendingWaiter: UInt64? = nil, endpoint: UInt64? = nil
    ) throws {
        let text: Message =
            "Mode switch failed, and restoring \(declared.mode.modeDescription) mode also failed. Disconnecting to avoid inconsistent routing or DNS. Switch error: \(original). Restore error: \(reason)"
        let replies: [Element] = pendingWaiter.map { [.reply($0, .stopping)] } ?? []
        let denial: [Element] = endpoint.map { [.command(.resolveEndpoint(instance: declared.instance, request: $0, allowed: false))] } ?? []
        try teardown(
            .result(id, result), stop: .init(origin: .failure(event: "MODE_SWITCH_FAILED"), failure: text),
            reports: [.reply(waiter, .failed(text)), .note("Stopping VPN: MODE_SWITCH_FAILED."), .note(text)] + replies,
            alert: .init(style: .critical, message: text), drain: denial + [.command(.withdrawDNS)])
    }

    mutating func deferredSwitch(_ id: UInt64, target: AppTunnelMode, result: EnforceResult, reason: Message, client: UInt64) throws {
        let text: Message = "The switch to \(target.modeDescription) mode is queued because \(reason). It will apply automatically."
        try row(
            .result(id, result),
            [
                .note("Deferred mode switch to \(target.modeDescription) because \(reason)."), .reply(client, .deferred(text)),
                .arm(.audit, after: 3), .publication
            ]
        ) {
            $0.applying = nil
            $0.pending = .init(target: target, deferral: text)
            $0.pendingDetail = text
        }
    }

    mutating func protectedReady(
        _ id: UInt64, requestAddress: String = "192.0.2.9", next: [Element] = [],
        change: (inout Checked) -> Void = { _ in }
    ) throws {
        try row(
            .event(.transportProtected(request: id, .ready(Self.physical, transportAddresses: [address], migrated: false))),
            [
                .command(.setTransportInterface(4)), .publication,
                .command(.resolveEndpoint(instance: declared.instance, request: id, allowed: true)),
                .note("Prepared VPN transport endpoint \(address: requestAddress) via en0.")
            ] + next
        ) {
            $0.health?.transportAddresses = [address]
            change(&$0)
        }
    }
}

extension TransportAndSignInTests {
    @Test func requestDispositions() throws {
        var trace = try SessionTrace()
        try trace.row(.request(.split, 1), [.reply(1, .alreadyConnecting(.split))])
        try trace.row(.event(.control(.init(raw: 1), .connect(mode: .full, configPath: "/cafe\u{301}"))), [.reply(1, .configMismatch)])
        try trace.row(
            .event(.control(.init(raw: 1), .connect(mode: .full, configPath: "/café"))), [.reply(1, .queuedUntilConnected(.full)), .publication]
        ) {
            $0.pending = .init(target: .full)
            $0.pendingMode = .full
            $0.pendingDetail = SessionTrace.queuedDetail(.full)
        }
        try trace.row(.request(.full, 2), [.reply(2, .queuedUntilConnected(.full))])
        try trace.row(.request(.split, 1), [.reply(1, .pendingCancelled(current: .split, connected: false)), .publication]) {
            $0.pending = nil
            $0.pendingMode = nil
            $0.pendingDetail = nil
        }
        try trace.connect()
        try trace.row(.request(.split, 1), [.reply(1, .alreadyConnected(.split))])
        try trace.audit(2)
        try trace.queue(.full, client: 1, shown: .full)
        try trace.row(.request(.full, 2), []) { $0.pending?.waiters.append(.init(raw: 2)) }
        try trace.row(.event(.controlGone(.init(raw: 2))), []) { $0.pending?.waiters = [.init(raw: 1)] }
        try trace.row(
            .request(.split, 2), [.reply(1, .superseded), .reply(2, .pendingCancelled(current: .split, connected: true)), .publication, .status]
        ) {
            $0.pending = nil
            $0.pendingMode = nil
        }
        try trace.queue(.full, client: nil, shown: .full)
        try trace.audited(2, follow: [.enforce(.applying, 3, .full, s3)]) {
            $0.applying = $0.pending
            $0.pending = nil
        }
        try trace.queue(.split, client: 2, shown: nil)
        try trace.row(.request(.full, 1), [.reply(2, .superseded), .publication, .status]) {
            $0.applying?.waiters = [.init(raw: 1)]
            $0.pending = nil
            $0.pendingMode = .full
        }
        try trace.queue(.split, client: 2, shown: nil)
        try trace.switchOK(3, target: .full, replies: [.reply(1, .applied(.full))], next: [.enforce(.applying, 4, .split, s3)]) {
            $0.applying = $0.pending
            $0.pending = nil
            $0.pendingMode = .split
        }
        try trace.switchOK(4, target: .split, replies: [.reply(2, .applied(.split))], probe: 2)
        try trace.signal(2)
        try trace.row(.request(.full, 2), [.reply(2, .stopping)])
    }

    @Test func rollbackAndDeferral() throws {
        for mode in AppTunnelMode.allCases {
            let target = mode.opposite
            var base = try SessionTrace(mode: mode)
            try base.connect()
            try base.applying(target)
            for (result, reason) in [
                (EnforceResult.settling("unavailable"), Message("the physical network is still settling")),
                (.tunnelMissing, "tunnel interface utun3 is unavailable")
            ] {
                var branch = base
                try branch.deferredSwitch(2, target: target, result: result, reason: reason, client: 1)
            }
            var deferred = base
            try deferred.queue(mode, client: 2, shown: nil)
            try deferred.row(.result(2, .tunnelMissing), [.reply(1, .superseded), .arm(.audit, after: 3), .enforce(.applying, 3, mode, s3)]) {
                $0.applying = $0.pending
                $0.pending = nil
            }
            try base.rollingBack(reason: "switch failure")
            for choice in AppTunnelMode.allCases {
                var trace = base
                try trace.queue(choice, client: 2, shown: choice == mode ? nil : choice, frames: choice == mode ? [] : [.publication, .status])
            }
            var completed = base
            try completed.rollbackOK(3, reason: "switch failure", reports: [.reply(1, .rolledBack("switch failure"))])
            try completed.applying(target, id: 4, client: 3)
            try completed.switchOK(4, target: target, replies: [.reply(3, .applied(target))], probe: target == .split ? 1 : nil)
            for (result, reason) in [
                (EnforceResult.failed("rollback failure"), Message("rollback failure")), (.tunnelMissing, SessionTrace.missingTunnel),
                (.settling("settling"), "settling"), (.cancelled, "The network transaction was cancelled.")
            ] {
                var trace = base
                try trace.rollbackFailure(3, result: result, original: "switch failure", reason: reason, waiter: 1)
            }
        }
    }

    @Test func endpointAcrossModeSlots() throws {
        let protect = Element.command(.protectTransport(request: 3, address: address))
        for rollback in [false, true] {
            var trace = try SessionTrace()
            try trace.connect()
            try trace.applying()
            if rollback { try trace.rollingBack(reason: "switch error") }
            try trace.protect(3, address: address, queued: true)
            if rollback {
                try trace.rollbackOK(3, reason: "switch error", reports: [.reply(1, .rolledBack("switch error"))], next: [protect])
            } else {
                try trace.switchOK(2, target: .full, replies: [.reply(1, .applied(.full))], next: [protect])
            }
            try trace.protectedReady(3)
        }
        for fails in [false, true] {
            var trace = try SessionTrace()
            try trace.connect()
            try trace.applying()
            try trace.protect(3, address: address, queued: true)
            try trace.rollingBack(reason: "switch error")
            try trace.row(.event(.networkChanged(.configuration)), [.command(.cancel(.audit))]) { $0.auditDue = true }
            try trace.queue(.full, client: 2, shown: .full)
            if fails {
                try trace.rollbackFailure(
                    3, result: .failed("rollback error"), original: "switch error", reason: "rollback error", waiter: 1, pendingWaiter: 2, endpoint: 3
                )
            } else {
                try trace.rollbackOK(3, reason: "switch error", reports: [.reply(1, .rolledBack("switch error"))], next: [protect])
                try trace.protectedReady(3, next: [.enforce(.applying, 4, .full, s3)]) {
                    $0.applying = $0.pending
                    $0.pending = nil
                }
                try trace.switchOK(4, target: .full, replies: [.reply(2, .applied(.full))], next: [.enforce(.audit, 5, .full, s3)]) {
                    $0.auditDue = false
                }
            }
        }
        var trace = try SessionTrace()
        try trace.start()
        try trace.protect(7, address: address)
        try trace.row(.native(1, .connected(s3)), [.command(.cancel(.connecting)), .publication, .status]) {
            $0.tunnel = s3
            $0.phase = .connecting(.configuring)
        }
        try trace.row(
            .event(.transportProtected(request: 7, .ready(SessionTrace.physical, transportAddresses: [address], migrated: false))),
            [
                .command(.setTransportInterface(4)), .command(.resolveEndpoint(instance: 1, request: 7, allowed: true)),
                .note("Prepared VPN transport endpoint 192.0.2.9 via en0.", .connecting), .enforce(.configuration, 1, .split, s3)
            ])
    }

    @Test func retainedReverseRequest() throws {
        let why: Message = "The switch to split-tunnel mode is queued because the VPN connection is recovering. It will apply automatically."
        for degraded in [false, true] {
            for result in [EnforceResult.failed("switch error"), .settling("settling"), .tunnelMissing] {
                var trace = try SessionTrace()
                try trace.connect()
                try trace.applying()
                try trace.queue(.split, client: 2, shown: nil)
                if degraded {
                    try trace.row(.native(1, .localTransportFailure), []) { $0.localFailures = 1 }
                    try trace.row(
                        .native(1, .localTransportFailure), at: trace.now + .seconds(3),
                        [.arm(.outage, after: 600), .command(.reconnectTunnel(instance: 1)), .publication, .status]
                    ) {
                        $0.localFailures = 2
                        $0.transportHealth = .reconnecting
                    }
                }
                if case .failed = result {
                    try trace.rollingBack(reason: "switch error", frames: [])
                    try trace.rollbackOK(3, reason: "switch error", reports: [.reply(1, .rolledBack("switch error")), .reply(2, .applied(.split))]) {
                        $0.pending = nil
                    }
                } else {
                    let effects: [Element] =
                        degraded
                        ? [.note("Deferred mode switch to split-tunnel because the VPN connection is recovering."), .reply(2, .deferred(why))]
                        : [.enforce(.applying, 3, .split, s3)]
                    try trace.row(.result(2, result), [.reply(1, .superseded), .arm(.audit, after: 3)] + effects) {
                        if degraded {
                            $0.applying = nil
                            $0.pending?.waiters = []
                            $0.pending?.deferral = why
                        } else {
                            $0.applying = $0.pending
                            $0.pending = nil
                        }
                    }
                    if degraded {
                        try trace.stabilize(s3, id: 3, purpose: .applying) {
                            $0.applying = .init(target: .split)
                            $0.pending = nil
                        }
                    }
                    let h = SessionTrace.health()
                    let replies: [Element] = degraded ? [] : [.reply(2, .applied(.split))]
                    try trace.row(
                        .result(3, .ok(h)),
                        replies + [.note("Mode switched to split-tunnel."), .command(.probe(generation: 2, s3))]
                            + (degraded ? [.enforce(.audit, 4, .split, s3)] : []) + [.publication]
                    ) {
                        $0.health = h
                        $0.applying = nil
                        $0.auditDue = false
                    }
                }
            }
        }
    }

    @Test func restartDuringRollback() throws {
        var base = try SessionTrace()
        try base.connect()
        let countdown = base.now + .seconds(43_140), reports: [Element] = [.reply(1, .rolledBack("original")), .reply(2, .alreadyConnecting(.split))]
        try base.startRollback(menu: false, reverse: true)
        var restarted = base
        try restarted.managedRestart(reports: reports)
        var drained = restarted
        try drained.row(.result(3, .tunnelMissing), [.command(.withdrawDNS)])
        try drained.row(.native(1, SessionTrace.assignIP), [.nativeLog("ASSIGN_IP", .disconnecting)])
        try drained.row(.native(1, .connected(s5)), [])
        var persisted = restarted
        try persisted.row(.native(1, .connected(s3)), [])
        try persisted.row(.result(3, .tunnelMissing), [.command(.withdrawDNS)])
        try restarted.row(.native(1, SessionTrace.assignIP), [.nativeLog("ASSIGN_IP", .disconnecting)])
        try restarted.row(.native(1, .connected(s5)), [])
        let results: [EnforceResult] = [
            .ok(SessionTrace.health()), .migrated(SessionTrace.health(), physicalIndex: 8, transportAffecting: true), .tunnelMissing, .failed("x"),
            .settling("settling"), .cancelled
        ]
        for result in results {
            var trace = restarted
            try trace.row(.result(3, result), [.command(.withdrawDNS)])
            try trace.handoff()
            try trace.configuring(s5, id: 4)
            try trace.recommit(4, snapshot: s5, countdown: countdown, probe: 2)
        }
        var invalid = base
        try invalid.assignRebuild(cancel: true)
        var live = invalid
        try live.row(.result(3, .tunnelMissing), [])
        try invalid.row(.native(1, .connected(s5)), [.arm(.stable, after: 60), .command(.cancel(.audit)), .publication, .status]) {
            $0.tunnel = s5
            $0.transportHealth = .stabilizing
            $0.auditDue = true
        }
        try invalid.managedRestart(reports: reports)
        try invalid.row(.result(3, .tunnelMissing), [.command(.withdrawDNS)])
        var failed = base
        try failed.rollbackFailure(3, result: .tunnelMissing, original: "original", reason: SessionTrace.missingTunnel, waiter: 1, pendingWaiter: 2)
        for n in 0..<5 { try failed.row(.native(1, .localTransportFailure), at: failed.now + (n == 0 ? .milliseconds(1) : .seconds(5)), []) }
        try failed.cleanup(alert: failed.declared.pendingAlert, exit: 1)
    }

    @Test func stopBeforeRollbackDrains() throws {
        var base = try SessionTrace()
        try base.connect()
        try base.startRollback(menu: false, reverse: true)
        var direct = base
        try direct.signal(replies: [.reply(2, .stopping), .reply(1, .stopping)])
        for result in retiredResultCases() {
            var trace = direct
            try trace.row(.result(3, result), [.command(.withdrawDNS)])
        }
        try base.managedRestart(reports: [.reply(1, .rolledBack("original")), .reply(2, .alreadyConnecting(.split))])
        for user in [false, true] {
            var stopped = base
            let reason = SessionTrace.watchdog, alert = user ? nil : Alert(style: .critical, message: reason)
            let input = user ? SessionEvent.control(.init(raw: 3), .stop) : .watchdogLost
            let reports: [Element] =
                user
                ? [.command(.control(.init(raw: 3), .stopping, close: false)), .note("Stopping VPN: user request.", .disconnecting)]
                : [.note("Stopping VPN: WATCHDOG_LOST.", .disconnecting), .note(reason, .disconnecting)]
            try stopped.row(.event(input), reports + [.command(.cancel(.outage))] + (user ? [] : [.publication])) {
                $0.stop = .init(origin: user ? .user : .failure(event: "WATCHDOG_LOST"), failure: user ? nil : reason)
                $0.restart = nil
                $0.detail = user ? nil : reason
                $0.pendingAlert = alert
                $0.stopWaiters = user ? [.init(raw: 3)] : []
            }
            try stopped.row(.stale(.enforced(transaction: 2, .cancelled)), [])
            for result in [EnforceResult.cancelled, .ok(SessionTrace.health())] {
                var trace = stopped
                try trace.row(.result(3, result), [.command(.withdrawDNS)])
                try trace.withdraw()
                try trace.stopped()
                try trace.restored(keep: false)
                try trace.finish(alert: alert, exit: user ? 0 : 1, prefix: user ? [.reply(3, .stopped(recovery: nil))] : [])
            }
        }
    }

    @Test func restartRetiresAuditSwitchAndConfiguration() throws {
        for applying in [true, false] {
            var base = try SessionTrace()
            try base.connect()
            if applying { try base.applying() } else { try base.audit(2) }
            try base.managedRestart(
                reports: applying ? [.reply(1, .queuedUntilConnected(.full))] : [], pending: applying ? .init(target: .full) : nil)
            let results: [EnforceResult] = applying ? retiredResultCases() : [
                .ok(SessionTrace.health(for: s3)), .migrated(SessionTrace.health(), physicalIndex: 8, transportAffecting: false),
                .settling("settling"), .tunnelMissing, .failed("x"), .cancelled
            ]
            for result in results {
                var trace = base
                try trace.row(.result(2, result), [.command(.withdrawDNS)])
            }
        }
        var trace = try SessionTrace()
        try trace.start()
        try trace.configuring()
        try trace.auth(prefix: [.command(.cancelNetwork)]) { $0.tunnel = nil }
        try trace.present(retry: true, frames: [.status])
        try trace.retrySignIn()
        try trace.row(.result(1, .failed("x")), [.command(.withdrawDNS)])
    }

    @Test func fullSwitchRetiresSplitProbes() throws {
        for confirming in [false, true] {
            var trace = try SessionTrace()
            try trace.connect()
            if confirming { try trace.probeMiss(1, next: 2) }
            let gen: UInt64 = confirming ? 2 : 1
            try trace.applying()
            try trace.row(.event(.probed(generation: gen, reachableHost: nil)), [])
            try trace.switchOK(2, target: .full, replies: [.reply(1, .applied(.full))])
            try trace.audit(3, mode: .full)
            try trace.audited(3)
            try trace.row(.stale(.probed(generation: gen, reachableHost: nil)), [])
            try trace.row(.request(.split, 2), at: trace.now + .seconds(600), [.enforce(.applying, 4, .split, s3), .publication, .status]) {
                $0.applying = .init(target: .split, waiters: [.init(raw: 2)])
                $0.pendingMode = .split
            }
        }
        var trace = try SessionTrace()
        try trace.connect()
        try trace.applying()
        try trace.reconnect(nil)
        try trace.switchOK(2, target: .full, replies: [.reply(1, .applied(.full))], next: [.enforce(.audit, 3, .full, s3)]) { $0.auditDue = false }
        try trace.audited(3)
        try trace.failure(.timer(.outage), event: "TRANSPORT_OUTAGE", reason: SessionTrace.outage, phase: .connected, alert: true)
    }

    @Test func deferralSurvivesAuditAndProbe() throws {
        var trace = try SessionTrace()
        try trace.connect()
        try trace.reconnectAndDefer(2, client: 1)
        try trace.audit(3)
        try trace.protect(3, address: address, queued: true)
        let h = SessionTrace.health()
        try trace.row(
            .result(3, .migrated(h, physicalIndex: 8, transportAffecting: false)),
            [
                .command(.setTransportInterface(8)), .arm(.audit, after: 60),
                .command(.protectTransport(request: 3, address: address)), .publication
            ]
        ) { $0.health = h }
        try trace.row(.event(.probed(generation: 1, reachableHost: "192.0.2.8")), [])
        try trace.protectedReady(3)
        try trace.dispatchDeferred(4)
    }
}

extension TransportAndSignInTests {
    @Test func switchOnReplacementSnapshot() throws {
        for rollback in [false, true] {
            var base = try SessionTrace()
            try base.connect()
            if rollback { try base.startRollback(menu: false, reverse: true) } else { try base.applying() }
            let id: UInt64 = rollback ? 3 : 2, target: AppTunnelMode = rollback ? .split : .full
            let purpose: SessionMachine.Enforcement = rollback ? .rollback : .applying
            for snapshot in [s3, s5] {
                var replaced = base
                try replaced.replaceDuringSwitch(snapshot, frames: snapshot == s3 ? [] : [.publication, .status])
                let migration = EnforceResult.migrated(SessionTrace.health(), physicalIndex: 8, transportAffecting: true)
                for result in retiredResultCases() + [migration] {
                    var trace = replaced
                    var prefix = migrationBinding(result)
                    if case .migrated(_, _, true) = result { prefix.append(.command(.reconnectTunnel(instance: 1))) }
                    try trace.row(.result(id, result), prefix + [.enforce(purpose, id + 1, target, snapshot)])
                    let next: [Element] = [.enforce(.audit, id + 2, target, snapshot)]
                    if rollback {
                        try trace.rollbackOK(
                            id + 1, reason: "original", snapshot: snapshot,
                            reports: [.reply(1, .rolledBack("original")), .reply(2, .applied(.split))], next: next
                        ) {
                            $0.pending = nil
                            $0.auditDue = false
                        }
                    } else {
                        try trace.switchOK(id + 1, target: .full, snapshot: snapshot, replies: [.reply(1, .applied(.full))], next: next) {
                            $0.auditDue = false
                        }
                    }
                }
            }
            var failed = base
            try failed.replaceDuringSwitch(s5, frames: [.publication, .status])
            try failed.row(.result(id, .ok(SessionTrace.health())), [.enforce(purpose, id + 1, target, s5)])
            if rollback {
                try failed.rollbackFailure(id + 1, result: .failed("new"), original: "original", reason: "new", waiter: 1, pendingWaiter: 2)
            } else {
                try failed.rollingBack(id + 1, reason: "new", snapshot: s5)
                try failed.rollbackOK(
                    id + 2, reason: "new", snapshot: s5, reports: [.reply(1, .rolledBack("new"))],
                    next: [.enforce(.audit, id + 3, .split, s5)]
                ) { $0.auditDue = false }
            }
            for replaceFirst in [true, false] {
                var trace = base
                try trace.assignRebuild(cancel: true)
                let result: EnforceResult = rollback ? .tunnelMissing : .ok(SessionTrace.health())
                if replaceFirst {
                    try trace.row(.native(1, .connected(s5)), [.arm(.stable, after: 60), .command(.cancel(.audit)), .publication, .status]) {
                        $0.tunnel = s5
                        $0.transportHealth = .stabilizing
                        $0.auditDue = true
                    }
                    try trace.row(.result(id, result), [.enforce(purpose, id + 1, target, s5)])
                } else {
                    try trace.row(.result(id, result), [])
                    try trace.stabilize(s5, id: id + 1, purpose: purpose, target: target)
                }
                if !rollback {
                    try trace.switchOK(
                        id + 1, target: .full, snapshot: s5, replies: [.reply(1, .applied(.full))],
                        next: [.enforce(.audit, id + 2, .full, s5)]
                    ) { $0.auditDue = false }
                }
            }
        }
    }

    @Test func obsoleteSwitchBeforeProtectionOrTeardown() throws {
        for rollback in [false, true] {
            var trace = try SessionTrace()
            try trace.connect()
            if rollback { try trace.startRollback(menu: false, reverse: true) } else { try trace.applying() }
            let id: UInt64 = rollback ? 3 : 2
            try trace.replaceDuringSwitch(s5, frames: [.publication, .status])
            var stopped = trace
            try stopped.signal(replies: (rollback ? [.reply(2, .stopping)] : []) + [.reply(1, .stopping)])
            try stopped.row(.result(id, .cancelled), [.command(.withdrawDNS)])
            try trace.protect(7, address: "192.0.2.7", queued: true)
            try trace.row(.result(id, .ok(SessionTrace.health())), [.enforce(rollback ? .rollback : .applying, id + 1, rollback ? .split : .full, s5)])
            let protect: [Element] = [.command(.protectTransport(request: 7, address: "192.0.2.7"))]
            if rollback {
                try trace.rollbackOK(
                    id + 1, reason: "original", snapshot: s5, reports: [.reply(1, .rolledBack("original")), .reply(2, .applied(.split))],
                    next: protect
                ) { $0.pending = nil }
            } else {
                try trace.switchOK(id + 1, target: .full, snapshot: s5, replies: [.reply(1, .applied(.full))], next: protect)
            }
        }
        for owed in [true, false] {
            var trace = try SessionTrace()
            try trace.connect()
            try trace.startRollback(menu: false, reverse: true)
            if owed {
                try trace.assignRebuild(cancel: true)
                try trace.row(.result(3, .tunnelMissing), [])
            } else {
                try trace.replaceDuringSwitch(s5, frames: [.publication, .status])
            }
            try trace.managedRestart(alreadyRecovering: owed, reports: [.reply(1, .rolledBack("original")), .reply(2, .alreadyConnecting(.split))])
            if !owed { try trace.row(.result(3, .cancelled), [.command(.withdrawDNS)]) }
        }
    }

    @Test func repeatedCurrentMode() throws {
        let why: Message = "The switch to split-tunnel mode is queued because the VPN connection is recovering. It will apply automatically."
        for result in [EnforceResult.settling("x"), .tunnelMissing] {
            var trace = try SessionTrace()
            try trace.connect()
            try trace.applying()
            try trace.queue(.split, client: 2, shown: nil)
            try trace.reconnect(nil)
            try trace.deferReverse(result)
            try trace.audited(3, probe: 2)
            for id: UInt64 in [3, 4] {
                try trace.row(
                    .request(.split, id),
                    [.note("Deferred mode switch to split-tunnel because the VPN connection is recovering."), .reply(id, .deferred(why))])
            }
            try trace.stabilize(s5, id: 4, purpose: .applying) {
                $0.applying = .init(target: .split)
                $0.pending = nil
            }
            let h = SessionTrace.health(for: s5)
            try trace.row(
                .result(4, .ok(h)),
                [.note("Mode switched to split-tunnel."), .command(.probe(generation: 3, s5)), .enforce(.audit, 5, .split, s5), .publication]
            ) {
                $0.health = h
                $0.applying = nil
                $0.auditDue = false
            }
        }
        var trace = try SessionTrace()
        try trace.connect()
        try trace.applying()
        try trace.queue(.split, client: 2, shown: nil)
        try trace.protect(7, address: "192.0.2.7", queued: true)
        try trace.row(
            .result(2, .settling("x")),
            [.reply(1, .superseded), .arm(.audit, after: 3), .command(.protectTransport(request: 7, address: "192.0.2.7"))]
        ) { $0.applying = nil }
        try trace.row(.request(.split, 3), []) { $0.pending?.waiters.append(.init(raw: 3)) }
        try trace.protectedReady(7, requestAddress: "192.0.2.7", next: [.enforce(.applying, 3, .split, s3)]) {
            $0.applying = $0.pending
            $0.pending = nil
        }
        let h = SessionTrace.health()
        try trace.row(
            .result(3, .ok(h)),
            [
                .reply(2, .applied(.split)), .reply(3, .applied(.split)), .note("Mode switched to split-tunnel."),
                .command(.probe(generation: 2, s3)), .publication
            ]
        ) {
            $0.applying = nil
            $0.health = h
        }
        try trace.reconnectAndDefer(4, client: 1)
        try trace.row(.request(.split, 2), [.reply(2, .pendingCancelled(current: .split, connected: true)), .publication, .status]) {
            $0.pending = nil
            $0.pendingDetail = nil
            $0.pendingMode = nil
        }
        try trace.row(.request(.split, 1), [.reply(1, .alreadyConnected(.split))])
    }

    @Test func repeatWaitsForSettlingAudit() throws {
        var trace = try SessionTrace()
        try trace.connect()
        try trace.applying()
        try trace.queue(.split, client: 2, shown: nil)
        try trace.row(.result(2, .settling("x")), [.reply(1, .superseded), .arm(.audit, after: 3), .enforce(.applying, 3, .split, s3)]) {
            $0.applying = $0.pending
            $0.pending = nil
        }
        let why: Message = "The switch to split-tunnel mode is queued because the physical network is still settling. It will apply automatically."
        try trace.row(
            .result(3, .settling("y")),
            [.note("Deferred mode switch to split-tunnel because the physical network is still settling."), .reply(2, .deferred(why))]
        ) {
            $0.applying = nil
            $0.pending = .init(target: .split, deferral: why)
        }
        try trace.row(.timer(.audit), [.enforce(.audit, 4, .split, s3)])
        try trace.row(.result(4, .settling("z")), [.arm(.outage, after: 600), .arm(.audit, after: 3), .publication, .status]) {
            $0.transportHealth = .networkSettling
        }
        try trace.row(.timer(.audit), [.enforce(.audit, 5, .split, s3)])
        try trace.queue(.split, client: 3, shown: nil, frames: [])
        try trace.audited(5, probe: 2, prefix: [.arm(.stable, after: 60)], follow: [.enforce(.applying, 6, .split, s3)], status: true) {
            $0.transportHealth = .stabilizing
            $0.applying = $0.pending
            $0.pending = nil
        }
        let h = SessionTrace.health()
        try trace.row(
            .result(6, .ok(h)),
            [.reply(3, .applied(.split)), .note("Mode switched to split-tunnel."), .command(.probe(generation: 3, s3)), .publication]
        ) {
            $0.applying = nil
            $0.health = h
        }
    }

    @Test func reconsiderDeferralOnReplacementAndStableExpiry() throws {
        var trace = try SessionTrace(mode: .full)
        try trace.connect()
        try trace.applying(.split)
        try trace.deferredSwitch(2, target: .split, result: .tunnelMissing, reason: "tunnel interface utun3 is unavailable", client: 1)
        try trace.row(.native(1, .connected(s5)), [.command(.cancel(.audit)), .enforce(.applying, 3, .split, s5), .publication, .status]) {
            $0.tunnel = s5
            $0.applying = .init(target: .split)
            $0.pending = nil
            $0.pendingDetail = nil
            $0.auditDue = true
        }
        try trace.switchOK(3, target: .split, snapshot: s5, replies: [], probe: 1, next: [.enforce(.audit, 4, .split, s5)]) { $0.auditDue = false }
        var stable = try SessionTrace(mode: .full)
        try stable.connect()
        try stable.reconnect()
        try stable.audited(2)
        try stable.stabilize(s3, id: 3, target: .full)
        try stable.audited(3)
        try stable.row(.request(.split, 2), at: stable.now + .seconds(59), [.enforce(.applying, 4, .split, s3), .publication, .status]) {
            $0.applying = .init(target: .split, waiters: [.init(raw: 2)])
            $0.pendingMode = .split
        }
        let why: Message = "The switch to split-tunnel mode is queued because the physical network is still settling. It will apply automatically."
        try stable.row(
            .result(4, .settling("x")),
            [.note("Deferred mode switch to split-tunnel because the physical network is still settling."), .reply(2, .deferred(why)), .publication]
        ) {
            $0.applying = nil
            $0.pending = .init(target: .split, deferral: why)
            $0.pendingDetail = why
        }
        try stable.stable(next: [.enforce(.applying, 5, .split, s3)]) {
            $0.applying = .init(target: .split)
            $0.pending = nil
            $0.pendingDetail = nil
        }
    }

    @Test func publishAfterDegradedDispatch() throws {
        for p in [SessionMachine.Enforcement.applying, .rollback, .audit] {
            var trace = try SessionTrace()
            try trace.connect()
            if p == .audit {
                try trace.audit(2)
            } else {
                try trace.applying()
                if p == .rollback { try trace.rollingBack() }
            }
            try trace.reconnect(nil)
            let target: AppTunnelMode = p == .applying ? .split : .full
            try trace.queue(target, client: 2, shown: p == .applying ? nil : .full)
            var h = SessionTrace.health()
            h.transportAddresses = ["192.0.2.88"]
            let why: Message =
                "The switch to \(target.modeDescription) mode is queued because the VPN connection is recovering. It will apply automatically."
            let mode: AppTunnelMode = p == .applying ? .full : .split
            let id: UInt64 = p == .rollback ? 3 : 2
            let reports: [Element] =
                switch p {
                case .applying: [.reply(1, .applied(.full)), .note("Mode switched to full-tunnel.")]
                case .rollback: [.reply(1, .rolledBack("original"))]
                default: []
                }
            try trace.row(
                .result(id, .ok(h)),
                reports + [
                    .note("Deferred mode switch to \(target.modeDescription) because the VPN connection is recovering."), .reply(2, .deferred(why)),
                    .enforce(.audit, id + 1, mode, s3), .publication
                ] + (p == .applying ? [.status] : [])
            ) {
                $0.mode = mode
                $0.health = h
                $0.applying = nil
                $0.pending?.waiters = []
                $0.pending?.deferral = why
                $0.pendingMode = target
                $0.pendingDetail = why
                $0.rollback = nil
                $0.detail = p == .rollback ? "original" : nil
                $0.auditDue = false
            }
        }
    }
}
