import Model
import Networking

extension SessionMachine {
    mutating func denyEndpoint() {
        if let endpoint = pendingEndpoint {
            commands.append(.resolveEndpoint(instance: instance, request: endpoint.request, allowed: false))
            pendingEndpoint = nil
        }
    }

    mutating func protected(_ request: UInt64, _ result: TransportProtection, at now: Instant) {
        guard work == .endpoint(request) else { return }
        let endpoint = pendingEndpoint!
        work = nil
        pendingEndpoint = nil
        if !liveTunnelPhase {
            commands.append(.resolveEndpoint(instance: instance, request: request, allowed: false))
        } else {
            switch result {
            case .ready(let physical, let addresses, let migrated):
                commands.append(.setTransportInterface(physical.index))
                if health != nil {
                    health?.transportAddresses = addresses
                    publish(projection)
                }
                commands.append(.resolveEndpoint(instance: instance, request: request, allowed: true))
                note("Prepared VPN transport endpoint \(address: endpoint.address) via \(interface: physical.interface).")
                if migrated && phase == .connected { scheduleAudit(at: now, now: now) }
            case .refused(let reason):
                commands.append(.resolveEndpoint(instance: instance, request: request, allowed: false))
                note("Could not prepare VPN transport endpoint \(address: endpoint.address): \(reason)")
                if phase == .connected { scheduleAudit(at: now, now: now) }
            case .cancelled: commands.append(.resolveEndpoint(instance: instance, request: request, allowed: false))
            }
        }
        advance()
    }

    mutating func scheduleAudit(at deadline: Instant, now: Instant) {
        if deadline <= now {
            cancel(.audit)
            auditDeadline = nil
            auditDue = true
        } else if !auditDue && (auditDeadline == nil || deadline < auditDeadline!) {
            auditDeadline = deadline
            arm(.audit, at: deadline)
        }
    }

    mutating func clearTransportDetail() {
        if case .transport = diagnostic { diagnostic = nil }
    }

    mutating func degrade(_ health: TransportHealth, at now: Instant) {
        if degradedSince == nil {
            degradedSince = now
            arm(.outage, at: now + .seconds(600))
        }
        if transportHealth == nil || transportHealth!.precedence < health.precedence {
            clearTransportDetail()
            transportHealth = health
            if health == .hostPathDegraded {
                diagnostic = .transport("The CWRU split-tunnel data path remains unavailable after route and DNS checks.")
            }
        }
        cancel(.stable)
    }

    static let nativeRecovery: Message = "OpenVPN reconnected. Verifying that the transport path remains stable."
    static let verifiedRecovery: Message = "The VPN path was verified again. Checking that it remains stable."

    mutating func stabilize(_ message: Message, at now: Instant) {
        guard let previous = transportHealth else { return }
        transportHealth = .stabilizing
        diagnostic = .transport(message)
        if previous != .stabilizing { arm(.stable, at: now + .seconds(60)) }
        pending?.deferral = nil
    }

    mutating func reconnect(at now: Instant) {
        guard lastCoreReconnect.map({ now - $0 >= .seconds(10) }) ?? true else { return }
        lastCoreReconnect = now
        commands.append(.reconnectTunnel(instance: instance))
    }

    mutating func localFailure(at now: Instant) {
        if localFailures == nil || now - localFailures!.start > .seconds(60) { localFailures = (now, 0) }
        localFailures!.count += 1
        let (start, count) = localFailures!
        if !asleep && count >= 5 && now - start >= .seconds(20) {
            if budget == nil || now - budget!.start >= .seconds(900) { budget = (now, 0) }
            if budget!.count == 2 {
                fail("RECONNECT_EXHAUSTED", "VPN recovery failed repeatedly. Automatic reconnect stopped to restore normal network settings. Reconnect when the network is stable.")
            } else {
                budget!.count += 1
                localFailures = nil
                degrade(.reconnecting, at: now)
                beginTeardown(restart: .managed)
            }
        } else if count >= 2 && now - start >= .seconds(3) {
            degrade(.reconnecting, at: now)
            reconnect(at: now)
        }
    }

    mutating func invalidateProbe() {
        probeOutstanding = false
        probeConfirming = false
        cancel(.probeRetry)
    }

    mutating func resetProbe() {
        invalidateProbe()
        lastProbeHealthy = true
    }

    mutating func startProbe() {
        guard mode == .split, !probeOutstanding, let tunnel else { return }
        cancel(.probeRetry)
        probeGeneration += 1
        probeOutstanding = true
        commands.append(.probe(generation: probeGeneration, tunnel))
    }

    mutating func probed(_ generation: UInt64, host: String?, at now: Instant) {
        guard probeOutstanding && probeGeneration == generation else { return }
        probeOutstanding = false
        if let host {
            if !lastProbeHealthy { note("CWRU data-path check recovered via \(address: host).") }
            lastProbeHealthy = true
            probeConfirming = false
            if transportHealth == .hostPathDegraded || transportHealth == .networkSettling { stabilize(Self.verifiedRecovery, at: now) }
            else { reconsiderDeferral() }
            advance()
        } else if probeConfirming {
            probeConfirming = false
            let message: Message = "CWRU data-path check failed for both fixed CWRU DNS endpoints. Reconnect after the network stabilizes."
            commands.append(.log(.event(name: "DATA_PATH_DEGRADED", isError: true, isFatal: false, phase: displayedPhase)))
            degrade(.hostPathDegraded, at: now)
            arm(.probeRetry, at: now + .seconds(30))
            if lastProbeAlert.map({ now - $0 >= .seconds(300) }) ?? true {
                lastProbeAlert = now
                commands.append(.emit(.error, message))
            }
        } else {
            lastProbeHealthy = false
            probeConfirming = true
            startProbe()
        }
    }
}
