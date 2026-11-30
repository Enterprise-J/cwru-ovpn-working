import COpenVPN3Wrapper
import Foundation
import Network

extension VPNController {
    func startRouteMonitorIfNeeded() throws {
        guard routeMonitor.pathMonitor == nil else {
            return
        }

        guard let observer = PhysicalNetworkObserver(handler: { [weak self] keys in
            guard let self,
                  !self.isStopRequested,
                  !self.isCleanupComplete else {
                return
            }
            if keys.contains("State:/Network/Interface/\(self.sessionState.physicalInterface)/IPv4") {
                self.routeMonitor.needsPhysicalRouteRefresh = true
            }
            self.scheduleRouteHealthCheck(reason: "system network configuration changed")
        }) else {
            throw VPNControllerError.operationFailed("Could not monitor physical IPv4 configuration.")
        }
        routeMonitor.physicalObserver = observer
        routeMonitor.routingObserver = try RoutingTableObserver { [weak self] in
            self?.scheduleRouteHealthCheck(reason: "routing table changed", delay: 1)
        }

        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            let status: String
            switch path.status {
            case .satisfied:
                status = "satisfied"
            case .requiresConnection:
                status = "requires-connection"
            case .unsatisfied:
                status = "unsatisfied"
            @unknown default:
                status = "unknown"
            }

            let interfaces = Set(path.availableInterfaces.map(\.name)).sorted().joined(separator: ", ")
            let reason = interfaces.isEmpty
                ? "network path changed (\(status))"
                : "network path changed (\(status); interfaces: \(interfaces))"

            Task { @MainActor [weak self] in
                self?.handlePathMonitorChange(reason: reason)
            }
        }
        monitor.start(queue: routeMonitor.queue)
        routeMonitor.pathMonitor = monitor
        routeMonitor.hasSeenInitialPathUpdate = false
        EventLog.append(note: "Started network path monitor.", phase: sessionState.phase)
        armRouteAudit()
    }

    func armRouteAudit() {
        armRouteHealthCheck(delay: Self.routeAuditIntervalSeconds)
    }

    func stopRouteMonitor() {
        routeMonitor.physicalObserver?.cancel()
        routeMonitor.physicalObserver = nil
        routeMonitor.routingObserver?.cancel()
        routeMonitor.routingObserver = nil
        routeMonitor.needsPhysicalRouteRefresh = false
        routeMonitor.pathMonitor?.cancel()
        routeMonitor.pathMonitor = nil
        routeMonitor.hasSeenInitialPathUpdate = false
        routeMonitor.generation += 1
        routeMonitor.deadline = nil
        flushSuppressedRouteHealthCheckLog()
        routeMonitor.lastLogReason = nil
        routeMonitor.lastLoggedAt = nil
        invalidateReachabilityProbe()
    }

    private func performRouteHealthCheck() {
        guard sessionState.connectedAt != nil, !isStopRequested, !isCleanupComplete else {
            return
        }
        armRouteAudit()

        guard let client, cwru_ovpn_client_is_running(client) else {
            requestStop(reason: "OpenVPN worker is no longer running",
                        failure: "The OpenVPN worker exited while the tunnel still appeared connected. Disconnecting to restore normal network settings.")
            return
        }

        do {
            switch try repairPhysicalNetworkChangeIfNeeded(reason: "route health check") {
            case .unchanged: break
            case .deferred: return
            case .migrated:
                handlePendingModeSwitch(trigger: "physical network recovery")
                return
            }

            var monitored = sessionState
            guard try routeManager.monitorTunnel(using: &monitored, persistPreparedState: persistPreparedNetworkState) else {
                requestStop(reason: "missing tunnel interface", failure: Self.missingTunnelFailure)
                return
            }
            sessionState = monitored
            saveStatusState()
            switch tunnelMode {
            case .split:
                scheduleReachabilityProbeIfNeeded(reason: "route health check")
            case .full:
                routeMonitor.resetControlChannelSettling()
                markVerifiedPathRecoveredIfNeeded()
            }
            handlePendingModeSwitch(trigger: "route health check")
        } catch where tunnelMode == .full && routeManager.canDeferFullTunnelFailure(error, using: sessionState) {
            let now = DispatchTime.now()
            if let retryAt = routeMonitor.controlChannelSettleRetryAt, now < retryAt {
                scheduleRouteHealthCheck(reason: "full-tunnel control channel is still settling",
                                         delay: Double(retryAt.uptimeNanoseconds - now.uptimeNanoseconds) / 1_000_000_000)
                return
            }
            guard routeMonitor.controlChannelSettleCount < Self.fullTunnelControlChannelSettleMaxRetries else {
                failRouteHealthCheck(error)
                return
            }
            routeMonitor.controlChannelSettleCount += 1
            routeMonitor.controlChannelSettleRetryAt = now + Self.transportReconnectSettleSeconds
            EventLog.append(note: "Full-tunnel control channel is still settling after a network change (attempt \(routeMonitor.controlChannelSettleCount) of \(Self.fullTunnelControlChannelSettleMaxRetries)). Waiting briefly before retrying.",
                            phase: sessionState.phase)
            requestOpenVPNTransportReconnect(reason: "full-tunnel control channel settling")
            scheduleRouteHealthCheck(reason: "full-tunnel control channel is still settling", delay: Self.transportReconnectSettleSeconds)
        } catch {
            failRouteHealthCheck(error)
        }
    }

    private func failRouteHealthCheck(_ error: Error) {
        requestStop(reason: "route health check failed closed",
                    failure: "The route health check failed: \(error.localizedDescription). Disconnecting to restore normal network settings.")
    }

    private func handlePathMonitorChange(reason: String) {
        if !routeMonitor.hasSeenInitialPathUpdate {
            routeMonitor.hasSeenInitialPathUpdate = true
            return
        }

        scheduleRouteHealthCheck(reason: reason)
    }

    func scheduleRouteHealthCheck(reason: String, delay: Double = 0) {
        if armRouteHealthCheck(delay: delay) {
            appendRouteHealthCheckLog(reason: reason)
        }
    }

    @discardableResult
    private func armRouteHealthCheck(delay: Double) -> Bool {
        guard sessionState.connectedAt != nil, !isStopRequested, !isCleanupComplete,
              let deadline = Self.routeHealthCheckSchedule(existingDeadline: routeMonitor.deadline,
                                                           proposed: .now() + delay) else {
            return false
        }

        routeMonitor.generation += 1
        let generation = routeMonitor.generation
        routeMonitor.deadline = deadline
        DispatchQueue.main.asyncAfter(deadline: deadline) { [weak self] in
            guard let self else {
                return
            }
            guard generation == self.routeMonitor.generation else {
                return
            }
            self.routeMonitor.deadline = nil
            self.performRouteHealthCheck()
        }
        return true
    }

    private func appendRouteHealthCheckLog(reason: String) {
        let now = Date()
        let plan = Self.routeHealthCheckLogPlan(reason: reason,
                                                lastReason: routeMonitor.lastLogReason,
                                                lastLoggedAt: routeMonitor.lastLoggedAt,
                                                suppressedCount: routeMonitor.suppressedLogCount,
                                                now: now)
        routeMonitor.lastLogReason = reason
        guard plan.shouldLog else {
            routeMonitor.suppressedLogCount = plan.suppressedCount
            return
        }
        routeMonitor.lastLoggedAt = now
        routeMonitor.suppressedLogCount = 0
        EventLog.append(note: Self.routeHealthCheckLogNote(reason: reason,
                                                           suppressedCount: plan.suppressedCount),
                        phase: sessionState.phase)
    }

    private func flushSuppressedRouteHealthCheckLog() {
        guard routeMonitor.suppressedLogCount > 0,
              let reason = routeMonitor.lastLogReason else {
            routeMonitor.suppressedLogCount = 0
            return
        }
        let suppressedCount = routeMonitor.suppressedLogCount
        routeMonitor.suppressedLogCount = 0
        EventLog.append(note: Self.routeHealthCheckLogNote(reason: reason, suppressedCount: suppressedCount),
                        phase: sessionState.phase)
    }

    func migratePhysicalNetworkStateIfNeeded(reason: String,
                                             rescheduleIfSettling: Bool) throws -> PhysicalNetworkMigrationOutcome {
        let physicalNetwork: PhysicalNetwork
        do {
            physicalNetwork = try routeManager.detectPhysicalNetwork()
            if routeMonitor.needsPhysicalRouteRefresh,
               try routeManager.physicalIPv4Addresses(interfaceName: physicalNetwork.interfaceName).isEmpty {
                throw RouteManagerError.missingPhysicalIPv4Address(physicalNetwork.interfaceName)
            }
        } catch {
            if rescheduleIfSettling {
                routeMonitor.needsPhysicalRouteRefresh = true
                try routeManager.validateSettlingNetworkSafety(using: sessionState)
                EventLog.append(note: "Physical network is still settling after \(reason): \(error.localizedDescription)",
                                phase: sessionState.phase)
                scheduleRouteHealthCheck(reason: "the physical network is still settling", delay: 3)
                return .deferred
            }
            throw VPNControllerError.operationFailed(
                "The physical network is still settling after \(reason): \(error.localizedDescription)"
            )
        }

        guard let physicalDNSConfiguration = try routeManager.serviceStore.activeService(for: physicalNetwork.interfaceName) else {
            if rescheduleIfSettling {
                try routeManager.validateSettlingNetworkSafety(using: sessionState)
                EventLog.append(note: "Could not read the active DNS service after \(reason). Waiting for the network to settle.",
                                phase: sessionState.phase)
                scheduleRouteHealthCheck(reason: "the active DNS service is still settling", delay: 3)
                return .deferred
            }
            throw VPNControllerError.operationFailed(
                "Could not read the active DNS service after \(reason)."
            )
        }

        if sessionState.tunnelMode == .full {
            try routeManager.assertFullTunnelSupported(physicalInterface: physicalNetwork.interfaceName,
                                                       ipv6Mode: physicalDNSConfiguration.ipv6Mode)
        }

        var migration = Self.sessionStateForPhysicalNetworkChange(currentState: sessionState,
                                                                  physicalNetwork: physicalNetwork,
                                                                  physicalDNSConfiguration: physicalDNSConfiguration,
                                                                  activeDefaultSearchDomains: try routeManager.captureActiveDefaultSearchDomains())
        let refreshPhysicalRoutes = routeMonitor.needsPhysicalRouteRefresh && !migration.transportAffecting
        guard migration.changed || refreshPhysicalRoutes else {
            return .unchanged
        }

        EventLog.append(note: "Captured physical network or DNS change after \(reason): \(sessionState.physicalGateway)/\(sessionState.physicalInterface) to \(physicalNetwork.gateway)/\(physicalNetwork.interfaceName).",
                        phase: sessionState.phase)
        if migration.shouldRestorePreviousService {
            var previous = sessionState
            try routeManager.restoreService(.dns, using: &previous, persistPreparedState: persistPreparedNetworkState)
            try routeManager.restoreService(.ipv6, using: &previous, persistPreparedState: persistPreparedNetworkState)
            migration.state.serviceMutations = previous.serviceMutations
        }

        sessionState = migration.state
        try saveState()
        if refreshPhysicalRoutes {
            var refreshedState = sessionState
            try routeManager.refreshPhysicalRoutes(using: &refreshedState,
                                                   persistPreparedState: persistPreparedNetworkState)
            sessionState = refreshedState
            try saveState()
        }
        routeMonitor.needsPhysicalRouteRefresh = false
        return .migrated(transportAffecting: migration.transportAffecting)
    }

    func repairPhysicalNetworkChangeIfNeeded(reason: String,
                                             reconnectTransport: Bool = true) throws -> PhysicalNetworkMigrationOutcome {
        let transportAffecting: Bool
        switch try migratePhysicalNetworkStateIfNeeded(reason: reason, rescheduleIfSettling: true) {
        case .unchanged:
            return .unchanged
        case .deferred:
            markTransportDegraded(.networkSettling,
                                  detail: "The physical network is unavailable. Waiting for it to settle.")
            return .deferred
        case .migrated(let affecting):
            transportAffecting = affecting
        }

        var updatedState = sessionState
        switch tunnelMode {
        case .split:
            try routeManager.applySplitTunnel(using: &updatedState,
                                              persistPreparedState: persistPreparedNetworkState)
        case .full:
            try routeManager.applyFullTunnelSafety(using: &updatedState,
                                                   persistPreparedState: persistPreparedNetworkState)
            routeMonitor.resetControlChannelSettling()
        }
        sessionState = updatedState
        try saveState()
        updateMenuBar()
        if tunnelMode == .full, !transportAffecting {
            markVerifiedPathRecoveredIfNeeded()
        }
        scheduleReachabilityProbeIfNeeded(reason: "physical network change")
        if transportAffecting && reconnectTransport {
            requestOpenVPNTransportReconnect(reason: "\(tunnelMode.modeDescription) physical network repair")
        }
        EventLog.append(note: "\(tunnelMode.displayName) repaired after physical network change.",
                        phase: sessionState.phase)
        return .migrated(transportAffecting: transportAffecting)
    }
}
