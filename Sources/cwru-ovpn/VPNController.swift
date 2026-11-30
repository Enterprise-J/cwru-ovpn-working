import COpenVPN3Wrapper
import Darwin
import Foundation
import Network

enum VPNControllerError: LocalizedError {
    case operationFailed(String)
    case missingSession
    case modeSwitchRollbackFailed(String)
    case unsafeSessionState(String)
    case cleanupFailed(String)

    var errorDescription: String? {
        switch self {
        case .operationFailed(let message), .modeSwitchRollbackFailed(let message),
             .unsafeSessionState(let message), .cleanupFailed(let message):
            return message
        case .missingSession:
            return "No active \(AppIdentity.executableName) session was found."
        }
    }
}

enum PhysicalNetworkMigrationOutcome {
    case unchanged
    case migrated(transportAffecting: Bool)
    case deferred
}

enum TransportRecoveryState: String, Codable, CaseIterable {
    case reconnecting
    case networkSettling
    case hostPathDegraded
    case stabilizing

    var precedence: Int {
        switch self {
        case .stabilizing: 0
        case .hostPathDegraded: 1
        case .networkSettling: 2
        case .reconnecting: 3
        }
    }

    mutating func beginStabilizing() -> Bool {
        guard self != .stabilizing else { return false }
        self = .stabilizing
        return true
    }

    mutating func interruptStabilization() -> Bool {
        guard self == .stabilizing else { return false }
        self = .reconnecting
        return true
    }
}

private struct NativeClientHandle: @unchecked Sendable {
    let pointer: OpaquePointer
}

private final class VPNEventRelay: @unchecked Sendable {
    private let lock = NSLock()
    private weak var owner: VPNController?
    private var generation = 0
    private var buffer = VPNEventBuffer()

    func configure(owner: VPNController?, generation: Int) {
        lock.lock()
        self.owner = owner
        self.generation = generation
        buffer = VPNEventBuffer()
        lock.unlock()
    }

    func clear(generation: Int) {
        configure(owner: nil, generation: generation)
    }

    func deliver(name: UnsafePointer<CChar>, info: UnsafePointer<CChar>?, isError: Bool, isFatal: Bool) {
        lock.lock()
        guard let owner else {
            lock.unlock()
            return
        }
        let shouldSchedule = buffer.append(
            name: VPNEventBuffer.readCString(name, maximumBytes: VPNEventBuffer.maximumNameBytes),
            info: VPNEventBuffer.readCString(info, maximumBytes: VPNEventBuffer.maximumInfoBytes),
            isError: isError, isFatal: isFatal, generation: generation)
        lock.unlock()
        if shouldSchedule {
            Task { @MainActor [weak owner] in
                owner?.handlePendingVPNEvents()
            }
        }
    }

    func drain() -> [VPNEventBuffer.Event] {
        lock.lock()
        defer { lock.unlock() }
        return buffer.drain()
    }
}

private func vpnEventTrampoline(_ context: UnsafeMutableRawPointer?,
                                _ name: UnsafePointer<CChar>?,
                                _ info: UnsafePointer<CChar>?,
                                _ isError: Bool,
                                _ isFatal: Bool) {
    guard let context, let name else {
        return
    }

    let relay = Unmanaged<VPNEventRelay>.fromOpaque(context).takeUnretainedValue()
    relay.deliver(name: name,
                  info: info,
                  isError: isError,
                  isFatal: isFatal)
}

struct RouteMonitorCoordinator {
    var pathMonitor: NWPathMonitor?
    var physicalObserver: PhysicalNetworkObserver?
    var routingObserver: RoutingTableObserver?
    var needsPhysicalRouteRefresh = false
    let queue = DispatchQueue(label: "cwru-ovpn.network-path-monitor", qos: .utility)
    var hasSeenInitialPathUpdate = false
    var generation = 0
    var deadline: DispatchTime?
    var lastLogReason: String?
    var lastLoggedAt: Date?
    var suppressedLogCount = 0
    var controlChannelSettleCount = 0
    var controlChannelSettleRetryAt: DispatchTime?

    mutating func resetControlChannelSettling() {
        controlChannelSettleCount = 0
        controlChannelSettleRetryAt = nil
    }
    var postConnectSettleCount = 0
    var postConnectGeneration = 0
}

struct TransportRecoveryTracker {
    let probeQueue = DispatchQueue(label: "cwru-ovpn.reachability-probe", qos: .utility)
    var isProbeInFlight = false
    var probeGeneration = 0
    var wasLastProbeHealthy = true
    var lastAlertAt: ContinuousClock.Instant?
    var lastReconnectAt: ContinuousClock.Instant?
    var degradedAt: ContinuousClock.Instant?
    var deadlineGeneration = 0
    var stableGeneration = 0
    var isManagedReconnectRequested = false
    var localFailures = VPNController.LocalTransportFailureWindow(startedAt: nil, count: 0)
}

struct WebAuthCoordinator {
    let resolveQueue = DispatchQueue(label: "cwru-ovpn.gateway-resolve", qos: .userInitiated)
    var presentationGeneration = 0
    var pendingRequest: WebAuthRequest?
    var isDNSOverrideInstalled = false
    var recovery = WebAuthRecovery()
    var bootstrapGeneration = 0
    var hasAttemptedBootstrapRetry = false
    var hasObservedHandshake = false
    var profileContent: String?
    var remoteHost: String?
    var serverOverride: String?
    var isPresenting = false
}

enum DaemonExecutionMode: Equatable {
    case foreground
    case detached
}

@MainActor
final class VPNController: NSObject {
    let intent: PrivilegedConnectIntent
    var tunnelMode: AppTunnelMode
    let routeManager: RouteManager
    var userInterface: InterfaceChannel<InterfaceAction, InterfaceUpdate>?
    var lastMenuSnapshot: MenuBarSnapshot?
    var routeMonitor = RouteMonitorCoordinator()
    var transport = TransportRecoveryTracker()
    var webAuth = WebAuthCoordinator()
    var sessionState: SessionState
    var client: OpaquePointer?
    private let vpnEventRelay = VPNEventRelay()
    private let nativeTeardown = DispatchGroup()
    private(set) var vpnEventGeneration = 0
    var menuBarRefreshTimer: Timer?
    private var reconnectLifecycleEventLogWindow = ReconnectLifecycleEventLogWindow(startedAt: nil,
                                                                                    eventNames: [])
    private var lastEventLogLine: (info: String, at: Date)?
    private var sleepAssertionID: PowerManagement.AssertionID?
    var isCleanupComplete = false
    var isStopRequested = false
    private var disconnectCleanupFallbackScheduled = false
    private var isHandlingConnectedEvent = false
    private var powerObserver: OpaquePointer?
    var isSystemAsleep = false
    var isDisconnectingAfterWake = false
    var pendingDisconnectAlertMessage: String?
    var hasShownSessionCountdownAlert = false
    let executionMode: DaemonExecutionMode
    let startupReporter: StartupReporter?
    let watchdog: CleanupWatchdogLink
    private var exitStatus: Int32 = EXIT_SUCCESS

    private let onFinish: (VPNController, ControllerOutcome) -> Void

    init(intent: PrivilegedConnectIntent,
         executionMode: DaemonExecutionMode,
         startupReporter: StartupReporter?,
         watchdog: CleanupWatchdogLink,
         onFinish: @escaping (VPNController, ControllerOutcome) -> Void) throws {
        let configuration = intent.configuration
        let tunnelMode = intent.tunnelMode
        let controllerPID = getpid()
        guard let controllerStartTime = processStartTime(controllerPID) else {
            throw VPNControllerError.operationFailed("Could not establish the VPN controller process identity.")
        }
        let routeManager = RouteManager(dnsBootstrapServers: configuration.effectiveDNSBootstrapServers)
        let physicalNetwork = try routeManager.detectPhysicalNetwork()
        guard let physicalDNSConfiguration = try routeManager.serviceStore.activeService(for: physicalNetwork.interfaceName) else {
            throw VPNControllerError.operationFailed(
                "Could not read the active macOS DNS service for VPN DNS isolation."
            )
        }
        let originalDefaultSearchDomains = try routeManager.captureActiveDefaultSearchDomains()
        if tunnelMode == .full {
            try routeManager.assertFullTunnelSupported(physicalInterface: physicalNetwork.interfaceName,
                                                       ipv6Mode: physicalDNSConfiguration.ipv6Mode)
        }
        self.intent = intent
        self.tunnelMode = tunnelMode
        self.routeManager = routeManager
        self.executionMode = executionMode
        self.onFinish = onFinish
        self.startupReporter = startupReporter
        self.watchdog = watchdog
        self.sessionState = SessionState(
            pid: controllerPID,
            executablePath: try ExecutionIdentity.currentExecutablePath(),
            processStartTime: controllerStartTime,
            phase: .connecting,
            profilePath: intent.profilePath,
            configFilePath: intent.configFilePath,
            startedAt: Date(),
            physicalGateway: physicalNetwork.gateway,
            physicalInterface: physicalNetwork.interfaceName,
            physicalServiceID: physicalDNSConfiguration.serviceID,
            originalDNSServers: physicalDNSConfiguration.dnsServers,
            originalSearchDomains: physicalDNSConfiguration.searchDomains,
            originalDefaultSearchDomains: originalDefaultSearchDomains,
            originalIPv6Mode: physicalDNSConfiguration.ipv6Mode,
            tunnelMode: tunnelMode,
            cleanupNeeded: false
        )
        super.init()
        self.vpnEventRelay.configure(owner: self, generation: vpnEventGeneration)
    }

    isolated deinit {
        menuBarRefreshTimer?.invalidate()
        removePowerObserver()
        shutdownOpenVPNClient()
    }

    func start(replacing previous: SessionState? = nil) throws {
        emit("Starting VPN in \(tunnelMode.modeDescription) mode.")
        try RuntimePaths.ensureHomeStateDirectory()
        guard let profileData = try RuntimePaths.readHomeStateFile(name: RuntimePaths.profileFileName,
                                                                   maximumBytes: ProfileManifest.maxProfileBytes) else {
            throw CLIError.missingProfile
        }
        try ProfileManifest.verifyApproved(profileData: profileData)
        let profile = try OpenVPNProfile(data: profileData)
        let effectiveConfigContent = try profile.connectContent()
        EventLog.startSession(profilePath: intent.profilePath)
        if let previous {
            sessionState = try SessionState.saveAtomically { current in
                guard let current, current.pid == previous.pid, current.processStartTime == previous.processStartTime,
                      !current.stopRequestedByUser else { throw POSIXError(.ECANCELED) }
                var next = sessionState
                next.modeReceipts = current.modeReceipts
                next.modeRequest = current.modeRequest
                return next
            }
        } else {
            try sessionState.create()
        }
        startupReporter?.onCancel { [weak self] in
            self?.requestStop(reason: "the launcher cancelled the startup", failure: Self.startupCancelledMessage)
        }

        do {
            try startCleanupWatchdog()
            try saveState { $0.cleanupNeeded = true }
            try startUserInterface()
            updateMenuBar()
            EventLog.append(note: "Starting VPN client.", phase: sessionState.phase)
            let eventLogPath = try RuntimePaths.eventLogFile.path
            emit("Event log: \(eventLogPath)", level: .debug)
            removeStaleWebAuthDNSOverride()
            try installPowerObserver()
            webAuth.profileContent = effectiveConfigContent
            webAuth.remoteHost = profile.firstRemoteHost
            armConnectingDeadline()
            try prepareOpenVPNClient(profileContent: effectiveConfigContent)
        } catch {
            requestStop(reason: "startup failed", failure: error.localizedDescription)
        }
    }

    func launchOpenVPNClient(profileContent: String, serverOverride: String?) throws {
        guard let client = cwru_ovpn_client_create() else {
            throw VPNControllerError.operationFailed("OpenVPN 3 client allocation failed")
        }
        self.client = client

        vpnEventGeneration += 1
        vpnEventRelay.configure(owner: self, generation: vpnEventGeneration)
        cwru_ovpn_client_set_event_callback(client, vpnEventTrampoline, Unmanaged.passUnretained(vpnEventRelay).toOpaque())

        var errorPointer: UnsafeMutablePointer<CChar>?
        let started = profileContent.withCString { configCString in
            AppIdentity.reportedClientVersion.withCString { guiCString in
                Self.supportedSSOMethods.withCString { ssoCString in
                    (serverOverride ?? "").withCString { serverOverrideCString in
                        cwru_ovpn_client_start(client, configCString, guiCString, ssoCString, serverOverrideCString, &errorPointer)
                    }
                }
            }
        }

        if !started {
            let message = errorPointer.map { String(cString: $0) } ?? "OpenVPN 3 failed to start"
            if let errorPointer {
                cwru_ovpn_string_free(errorPointer)
            }
            shutdownOpenVPNClient()
            throw VPNControllerError.operationFailed(message)
        }
        webAuth.serverOverride = serverOverride
        armConnectingDeadline()
    }

    @discardableResult
    func shutdownOpenVPNClient() -> Bool {
        if let activeClient = client {
            client = nil
            webAuth.pendingRequest = nil
            vpnEventGeneration += 1
            vpnEventRelay.clear(generation: vpnEventGeneration)
            cwru_ovpn_client_stop(activeClient)
            let worker = NativeClientHandle(pointer: activeClient)
            let relay = vpnEventRelay
            let teardown = nativeTeardown
            teardown.enter()
            Thread.detachNewThread {
                cwru_ovpn_client_destroy(worker.pointer)
                withExtendedLifetime(relay) {}
                teardown.leave()
            }
        }
        guard nativeTeardown.wait(timeout: .now() + .seconds(Self.nativeShutdownSeconds)) == .success else {
            EventLog.append(note: "The OpenVPN worker did not stop within \(Self.nativeShutdownSeconds) seconds. Continuing cleanup while it finishes.",
                            phase: sessionState.phase)
            return false
        }
        return true
    }

    func handleEvent(name: String, info: String, isError: Bool, isFatal: Bool) {
        if isStopRequested && name != "DISCONNECTED" {
            EventLog.append(eventName: name,
                            info: info,
                            isError: isError,
                            isFatal: isFatal,
                            phase: sessionState.phase)
            return
        }

        if name == "CONNECTED" {
            webAuth.hasObservedHandshake = true
            routeMonitor.postConnectGeneration += 1
            do {
                let snapshot = try JSONDecoder().decode(TunnelConnectionSnapshot.self, from: Data(info.utf8))
                handleConnected(snapshot)
            } catch {
                failSession(event: "CONFIGURATION_FAILED", message: error.localizedDescription)
            }
            return
        }
        let persistStatusEvent = shouldPersistStatusEvent(name: name, info: info, isError: isError, isFatal: isFatal)
        if persistStatusEvent {
            sessionState.lastEventName = name
            let redactedInfo = redactForDisplay(info)
            sessionState.diagnosticDetail = redactedInfo.isEmpty ? nil : redactedInfo
        }
        recordFatalDisconnectIfNeeded(name: name, info: info, isFatal: isFatal)
        if shouldAppendEventToEventLog(name: name, info: info, isError: isError, isFatal: isFatal) {
            EventLog.append(eventName: name,
                            info: info,
                            isError: isError,
                            isFatal: isFatal,
                            phase: sessionState.phase)
        }
        if persistStatusEvent {
            saveStatusState()
        }
        updateMenuBar()

        if Self.isOpenVPNGatewayProgressEvent(name) {
            webAuth.hasObservedHandshake = true
        }

        switch name {
        case "LOG":
            if Self.isLocalTransportFailureLog(info) {
                handleLocalTransportFailure()
            }
            if Self.isOpenVPNNetworkLifecycleLog(info) {
                scheduleRouteHealthCheck(reason: "OpenVPN network status update")
            }
            if shouldSurfaceLogLine(info) {
                emit(redactForDisplay(info), level: .debug)
            }
        case "TRANSPORT_ENDPOINT":
            prepareTransportEndpoint(info)
        case "RECONNECTING":
            routeMonitor.postConnectGeneration += 1
            markTransportDegraded(.reconnecting,
                                  detail: "OpenVPN is reconnecting after its transport path failed.")
            scheduleRouteHealthCheck(reason: "OpenVPN reconnecting")
        case "AUTH_PENDING":
            routeMonitor.postConnectGeneration += 1
            if sessionState.transportHealth?.interruptStabilization() == true {
                transport.stableGeneration += 1
            }
            sessionState.phase = .authPending
            EventLog.append(note: "Authentication entered AUTH_PENDING.", phase: sessionState.phase)
            saveStatusState()
            startupReporter?.report(.authenticationPending)
            armAuthPendingDeadline(info: info)
            updateMenuBar()
        case "INFO":
            if !info.isEmpty {
                emit("INFO: \(redactForDisplay(info))", level: .debug)
            }
            handleInfoEvent(info)
        case "APP_CONTROL_MESSAGE":
            if !info.isEmpty {
                emit("APP_CONTROL_MESSAGE: \(redactForDisplay(info))", level: .debug)
            }
            if let bridgedInfo = extractInfoPayload(fromAppControlMessage: info) {
                handleInfoEvent(bridgedInfo)
            }
        case "ASSIGN_IP":
            routeMonitor.postConnectGeneration += 1
            emit("Sign-in complete. Finalizing connection.")
            EventLog.append(note: "Authentication completed. Finalizing tunnel setup.", phase: sessionState.phase)
            closeAuthenticationUI()
        case "DISCONNECTED":
            sessionState.phase = .disconnecting
            saveStatusState()
            updateMenuBar()
            completeCleanup()
        case "CORE_STATUS":
            if !info.isEmpty {
                emit(redactForDisplay(info), level: isFatal ? .error : .debug)
            }
        default:
            if isError || isFatal {
                emit("\(name): \(redactForDisplay(info))", level: .error)
            }
        }

        if shouldStopAfterFatalEvent(name: name, isFatal: isFatal) {
            requestStop(reason: "fatal OpenVPN event \(name)")
        }
    }

    fileprivate func handlePendingVPNEvents() {
        for payload in vpnEventRelay.drain() {
            guard payload.generation == vpnEventGeneration, !isCleanupComplete else {
                continue
            }
            handleEvent(name: payload.name, info: payload.info, isError: payload.isError, isFatal: payload.isFatal)
        }
    }

    private func handleConnected(_ snapshot: TunnelConnectionSnapshot) {
        do {
            guard try configureConnectedTunnel(snapshot) else {
                return
            }
            routeMonitor.postConnectSettleCount = 0
            routeMonitor.resetControlChannelSettling()
            markTransportRecoveredAfterConnectedEvent()
            handlePendingModeSwitch(trigger: "transport ready")
        } catch {
            handlePostConnectConfigurationFailure(error, snapshot: snapshot)
        }
    }

    private func configureConnectedTunnel(_ snapshot: TunnelConnectionSnapshot) throws -> Bool {
        guard client != nil else {
            return false
        }
        guard !isHandlingConnectedEvent else {
            return false
        }

        isHandlingConnectedEvent = true
        defer { isHandlingConnectedEvent = false }

        var connectedState = sessionState
        connectedState.tunnelName = snapshot.tunnelName
        connectedState.vpnIPv4 = snapshot.vpnIPv4.isEmpty ? nil : snapshot.vpnIPv4
        connectedState.vpnIPv6 = snapshot.vpnIPv6.isEmpty ? nil : snapshot.vpnIPv6
        connectedState.serverHost = snapshot.serverHost
        connectedState.connectedServerAddress = snapshot.serverIP
        connectedState.pushedDNS = snapshot.dns.withRelativeDomainNames
        connectedState.pendingTransportEndpoint = nil
        let connectedAt = connectedState.connectedAt ?? Date()

        sessionState = connectedState
        try saveState()
        updateMenuBar()

        switch tunnelMode {
        case .split:
            try routeManager.applySplitTunnel(using: &connectedState,
                                              persistPreparedState: persistPreparedNetworkState)
        case .full:
            try routeManager.applyFullTunnelSafety(using: &connectedState,
                                                   persistPreparedState: persistPreparedNetworkState)
        }

        guard !isCleanupComplete, !isStopRequested else {
            return false
        }
        connectedState.lastEventName = "CONNECTED"
        connectedState.diagnosticDetail = nil
        connectedState.modeRequest = sessionState.modeRequest
        connectedState.phase = .connected
        connectedState.connectedAt = connectedAt
        sessionState = connectedState
        try startRouteMonitorIfNeeded()
        webAuth.recovery.finish()

        do {
            try applyPendingModeSwitchIfNeeded(trigger: "post-connect")
        } catch {
            emit("Requested mode switch failed: \(error.localizedDescription)", level: .error)
        }

        guard !isCleanupComplete, !isStopRequested else {
            return false
        }

        try saveState()

        startSleepAssertionIfNeeded()
        if tunnelMode == .split {
            scheduleReachabilityProbeIfNeeded(reason: "initial split-tunnel connection")
        }

        closeAuthenticationUI()
        EventLog.append(note: tunnelMode == .split
                        ? "VPN tunnel connected and split-tunnel routes applied."
                        : "VPN tunnel connected in full-tunnel mode.",
                        phase: sessionState.phase)
        emit("Connected.")
        startupReporter?.report(.connected)
        updateMenuBar()
        return true
    }

    private func handlePostConnectConfigurationFailure(_ error: Error, snapshot: TunnelConnectionSnapshot) {
        if tunnelMode == .full,
           routeMonitor.postConnectSettleCount < Self.postConnectConfigurationSettleMaxRetries,
           !isStopRequested,
           !isCleanupComplete,
           routeManager.canDeferFullTunnelFailure(error, using: sessionState) {
            routeMonitor.postConnectSettleCount += 1
            EventLog.append(note: "Post-connect configuration failed while the network settles (attempt \(routeMonitor.postConnectSettleCount) of \(Self.postConnectConfigurationSettleMaxRetries)): \(error.localizedDescription). Retrying with fail-closed routes in place.",
                            phase: sessionState.phase)
            let generation = vpnEventGeneration
            let configurationGeneration = routeMonitor.postConnectGeneration
            DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(Self.postConnectConfigurationSettleDelaySeconds)) { [weak self] in
                guard let self else {
                    return
                }
                guard !self.isStopRequested,
                      !self.isCleanupComplete,
                      self.vpnEventGeneration == generation,
                      self.routeMonitor.postConnectGeneration == configurationGeneration,
                      self.sessionState.phase == .connecting || self.sessionState.phase == .authPending || self.sessionState.phase == .connected else {
                    return
                }
                self.handleConnected(snapshot)
            }
            return
        }

        EventLog.append(note: "Post-connect configuration failed: \(error.localizedDescription)",
                        phase: sessionState.phase)
        failSession(event: "CONFIGURATION_FAILED",
                    message: "Could not complete the \(tunnelMode.modeDescription) configuration: \(error.localizedDescription)")
    }

    func requestStop(reason: String, failure: String? = nil, reconnect: Bool = false) {
        guard !isCleanupComplete else {
            return
        }
        transport.isManagedReconnectRequested = reconnect
        if let failure {
            recordFailure(failure)
        }
        guard !isStopRequested else {
            return
        }
        isStopRequested = true
        EventLog.append(note: "Stopping VPN: \(reason).", phase: sessionState.phase)
        stopRouteMonitor()
        sessionState.phase = .disconnecting
        saveStatusState()
        updateMenuBar()
        guard let client else {
            completeCleanup()
            return
        }
        withdrawVPNDNSBeforeTunnelTeardown()
        scheduleDisconnectCleanupFallback(reason: "controller stop")
        cwru_ovpn_client_stop(client)
    }

    private func withdrawVPNDNSBeforeTunnelTeardown() {
        do {
            var state = sessionState
            let withdrawn = try routeManager.withdrawVPNDNS(using: &state, persistPreparedState: persistPreparedNetworkState)
            guard withdrawn else {
                throw VPNControllerError.cleanupFailed("VPN DNS withdrawal was not published before tunnel shutdown.")
            }
        } catch {
            exitStatus = EXIT_FAILURE
            transport.isManagedReconnectRequested = false
            EventLog.append(eventName: "DNS_WITHDRAWAL_FAILED",
                            info: "Could not confirm that VPN DNS was withdrawn before stopping the tunnel: \(error.localizedDescription)",
                            isError: true, isFatal: false, phase: sessionState.phase)
        }
    }

    private func armConnectingDeadline() {
        guard sessionState.phase == .connecting, !isStopRequested, !isCleanupComplete else {
            return
        }
        let generation = vpnEventGeneration
        scheduleDeadline(at: .now + .seconds(Self.connectingDeadlineSeconds)) { [weak self] in
            guard let self,
                  self.vpnEventGeneration == generation,
                  self.sessionState.phase == .connecting,
                  !self.isStopRequested,
                  !self.isCleanupComplete else {
                return
            }
            self.failSession(event: "CONNECT_TIMED_OUT",
                             message: Self.startupConnectTimeoutMessage)
        }
    }

    func failSession(event: String, message: String) {
        sessionState.lastEventName = event
        sessionState.diagnosticDetail = message
        saveStatusState()
        updateMenuBar()
        requestStop(reason: event, failure: message)
    }

    private func recordFailure(_ message: String) {
        exitStatus = EXIT_FAILURE
        emit(message, level: .error)
        EventLog.append(note: message, phase: sessionState.phase)
        if executionMode == .detached, startupReporter?.report(.failed(message)) != true {
            pendingDisconnectAlertMessage = pendingDisconnectAlertMessage ?? message
        }
    }

    func scheduleDeadline(at deadline: ContinuousClock.Instant,
                          execute: @escaping @MainActor @Sendable () -> Void) {
        Task { @MainActor in
            do { try await Task.sleep(until: deadline, clock: .continuous) }
            catch { return }
            execute()
        }
    }

    private func completeCleanup() {
        guard !isCleanupComplete else {
            return
        }
        isCleanupComplete = true
        stopRouteMonitor()
        stopSleepAssertion()
        EventLog.append(note: "Completing cleanup.", phase: sessionState.phase)
        if !isStopRequested {
            withdrawVPNDNSBeforeTunnelTeardown()
        }
        if !shutdownOpenVPNClient(), transport.isManagedReconnectRequested {
            transport.isManagedReconnectRequested = false
            recordFailure("The previous OpenVPN worker did not stop, so the VPN could not reconnect.")
        }
        if startupReporter?.report(.failed(pendingDisconnectAlertMessage ?? sessionState.diagnosticDetail ?? Self.endedBeforeConnecting)) == true {
            pendingDisconnectAlertMessage = nil
        }
        let reconnecting = transport.isManagedReconnectRequested
        let restoration = restoreNetworkConfiguration(keepingRecord: reconnecting)
        closeAuthenticationUI()
        menuBarRefreshTimer?.invalidate()
        menuBarRefreshTimer = nil
        userInterface?.close()
        userInterface = nil
        removePowerObserver()
        switch restoration {
        case .recoveryRequired(let alert):
            UserAlert.present(alert)
        case .restored where reconnecting:
            onFinish(self, .reconnect(mode: sessionState.requestedTunnelMode ?? tunnelMode, previous: sessionState))
            return
        case .retirementFailed(let detail) where reconnecting:
            UserAlert.present("Could not restart the VPN: \(detail)")
        case .restored, .retirementFailed:
            if let pendingDisconnectAlertMessage {
                UserAlert.present(pendingDisconnectAlertMessage)
            }
        }
        onFinish(self, .finished(exitStatus: exitStatus))
    }

    private enum Restoration {
        case restored
        case retirementFailed(String)
        case recoveryRequired(String)
    }

    private func restoreNetworkConfiguration(keepingRecord: Bool) -> Restoration {
        var restoring = sessionState
        if let failure = NetworkRecovery.restore(&restoring, routeManager: routeManager, renewDHCP: false, checkpoint: { next in
            try self.persistPreparedNetworkState(next)
        }) {
            exitStatus = EXIT_FAILURE
            sessionState.markRecoveryRequired(message: failure)
            saveStatusState()
            updateMenuBar()
            EventLog.append(eventName: "CLEANUP_FAILED", info: failure, isError: true, isFatal: false, phase: sessionState.phase)
            return .recoveryRequired(SessionPresentation.recoveryMessage(failure))
        }
        EventLog.append(note: "Restored pre-connection network configuration.", phase: sessionState.phase)
        do {
            if keepingRecord {
                try saveState { $0.cleanupNeeded = false }
            } else {
                try SessionState.retire()
            }
            return .restored
        } catch {
            exitStatus = EXIT_FAILURE
            let detail = "Could not retire the session record: \(error.localizedDescription)"
            EventLog.append(eventName: "CLEANUP_FAILED", info: detail, isError: true, isFatal: false, phase: sessionState.phase)
            return .retirementFailed(detail)
        }
    }

    private func scheduleDisconnectCleanupFallback(reason: String) {
        guard !disconnectCleanupFallbackScheduled else {
            return
        }
        disconnectCleanupFallbackScheduled = true

        DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(2)) { [weak self] in
            guard let self, !self.isCleanupComplete else {
                return
            }
            EventLog.append(note: "Completing cleanup after \(reason) without a DISCONNECTED event.",
                            phase: self.sessionState.phase)
            self.completeCleanup()
        }
    }

    func saveState(_ transform: (inout SessionState) -> Void = { _ in }) throws {
        let preparedState = try SessionState.saveAtomically { persistedState in
            var result = Self.sessionStateForSave(currentState: sessionState, persistedState: persistedState)
            transform(&result)
            return result
        }
        sessionState = preparedState
        if sessionState.stopRequestedByUser, !isStopRequested {
            DispatchQueue.main.async { [weak self] in
                self?.requestStop(reason: "disconnect requested")
            }
        }
    }

    func saveStatusState() {
        do {
            try saveState()
        } catch {
            EventLog.append(note: "Could not save VPN status: \(error.localizedDescription)", phase: sessionState.phase)
        }
    }

    func persistPreparedNetworkState(_ preparedState: SessionState) throws {
        sessionState = preparedState
        try saveState()
    }

    private func startCleanupWatchdog() throws {
        do {
            try watchdog.ensureRunning(for: sessionState, privacyMode: intent.configuration.privacyMode) { [weak self] in
                self?.handleWatchdogLoss()
            }
        } catch {
            throw VPNControllerError.operationFailed("Failed to start cleanup watchdog: \(error.localizedDescription)")
        }
    }

    private func handleWatchdogLoss() {
        guard !isStopRequested, !isCleanupComplete else {
            return
        }
        failSession(event: "WATCHDOG_EXITED", message: Self.watchdogLossFailure)
    }

    private func installPowerObserver() throws {
        powerObserver = cwru_power_observe_on_main_run_loop({ pointer, awake in
            guard let pointer else { return }
            let owner = Unmanaged<VPNController>.fromOpaque(pointer).takeUnretainedValue()
            MainActor.assumeIsolated {
                if awake { owner.handleDidWake() } else { owner.handleWillSleep() }
            }
        }, Unmanaged.passUnretained(self).toOpaque())
        guard powerObserver != nil else { throw VPNControllerError.operationFailed("Could not observe system sleep and wake.") }
    }

    private func removePowerObserver() {
        cwru_power_stop(powerObserver)
        powerObserver = nil
    }

    private func handleDidWake() {
        let transition = Self.workspaceSleepTransition(event: .didWake,
                                                       phase: sessionState.phase,
                                                       isStopRequested: isStopRequested,
                                                       isCleanupComplete: isCleanupComplete)
        isSystemAsleep = transition.isSystemAsleep
        guard transition.shouldDisconnect else {
            return
        }
        EventLog.append(note: "System woke from sleep. Disconnecting VPN.", phase: sessionState.phase)
        isDisconnectingAfterWake = true
        pendingDisconnectAlertMessage = pendingDisconnectAlertMessage
            ?? "VPN disconnected because your Mac slept. Reconnect when you are back online."
        requestStop(reason: "system wake")
    }

    private func handleWillSleep() {
        let transition = Self.workspaceSleepTransition(event: .willSleep,
                                                       phase: sessionState.phase,
                                                       isStopRequested: isStopRequested,
                                                       isCleanupComplete: isCleanupComplete)
        isSystemAsleep = transition.isSystemAsleep
        EventLog.append(note: "System will sleep.", phase: sessionState.phase)
    }

    private func shouldSurfaceLogLine(_ info: String) -> Bool {
        guard !info.isEmpty else {
            return false
        }

        let highSignalMarkers = [
            "AUTH_PENDING",
            "WEB_AUTH",
            "OPEN_URL",
            "CR_TEXT",
            "CONNECTED",
            "DISCONNECTED",
            "ERROR",
            "FATAL",
        ]
        return highSignalMarkers.contains { info.localizedCaseInsensitiveContains($0) }
    }

    private func shouldPersistStatusEvent(name: String, info: String, isError: Bool, isFatal: Bool) -> Bool {
        if isError || isFatal {
            return true
        }

        if name == "WAIT" || name == "TRANSPORT_ENDPOINT" {
            return false
        }
        if name == "RECONNECTING" {
            return sessionState.lastEventName != "RECONNECTING"
        }
        if transport.degradedAt != nil && name != "CONNECTED" && name != "DISCONNECTED" {
            return false
        }

        switch name {
        case "LOG":
            return shouldSurfaceLogLine(info)
        case "CORE_STATUS":
            return false
        default:
            return true
        }
    }

    private func shouldAppendEventToEventLog(name: String,
                                             info: String,
                                             isError: Bool,
                                             isFatal: Bool) -> Bool {
        guard !isError, !isFatal else {
            return true
        }
        switch name {
        case "WAIT", "RECONNECTING":
            let result = Self.evaluateReconnectLifecycleEventLog(window: reconnectLifecycleEventLogWindow,
                                                                 eventName: name,
                                                                 now: Date())
            reconnectLifecycleEventLogWindow = result.window
            return result.shouldLog
        case "LOG":
            let now = Date()
            if Self.isDuplicateLogLine(info, previous: lastEventLogLine, now: now) {
                return false
            }
            lastEventLogLine = (info: info, at: now)
            return true
        default:
            return true
        }
    }

    private func recordFatalDisconnectIfNeeded(name: String, info: String, isFatal: Bool) {
        guard let record = Self.fatalDisconnectRecord(name: name, info: info, isFatal: isFatal) else {
            return
        }

        recordFailure(record.alertMessage)
        sessionState.lastEventName = record.event
        sessionState.diagnosticDetail = record.alertMessage
    }

    private func shouldStopAfterFatalEvent(name: String, isFatal: Bool) -> Bool {
        guard isFatal,
              name != "DISCONNECTED",
              !isStopRequested,
              !isCleanupComplete else {
            return false
        }

        switch sessionState.phase {
        case .connecting, .authPending, .connected:
            return true
        case .disconnecting, .disconnected, .failed:
            return false
        }
    }

    private func extractInfoPayload(fromAppControlMessage info: String) -> String? {
        for prefix in ["WEB_AUTH:", "OPEN_URL:", "CR_TEXT:"] {
            if let range = info.range(of: prefix) {
                return String(info[range.lowerBound...])
            }
        }
        return nil
    }

    func emit(_ message: @autoclosure () -> String, level: ConsoleMessageLevel = .info) {
        guard intent.verbosity.includes(level), executionMode == .foreground else {
            return
        }

        if level == .error {
            fputs("\(redactSensitiveText(message()))\n", stderr)
        } else {
            print(redactSensitiveText(message()))
        }
    }

    private func startSleepAssertionIfNeeded() {
        guard intent.configuration.preventSleep else {
            EventLog.append(note: "System sleep is allowed. Skipping the system-sleep assertion.", phase: sessionState.phase)
            return
        }
        guard sleepAssertionID == nil else {
            return
        }

        do {
            sleepAssertionID = try PowerManagement.beginPreventUserIdleSystemSleepAssertion(
                reason: "Keep CWRU OpenVPN active while connected"
            )
            EventLog.append(note: "Preventing idle system sleep while the VPN is connected.",
                            phase: sessionState.phase)
        } catch {
            EventLog.append(note: "Failed to prevent system sleep: \(error.localizedDescription)",
                            phase: sessionState.phase)
            emit("Failed to prevent system sleep: \(error.localizedDescription)", level: .error)
        }
    }

    private func stopSleepAssertion() {
        if let sleepAssertionID {
            PowerManagement.endAssertion(sleepAssertionID)
        }
        sleepAssertionID = nil
    }

    private func redactForDisplay(_ value: String) -> String {
        if ["WEB_AUTH:", "OPEN_URL:", "CR_TEXT:", "CRV1:"].contains(where: value.contains) {
            return "Browser sign-in required."
        }

        return redactSensitiveText(value)
    }
}
