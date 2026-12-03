import Foundation
import Model
import Networking
import SystemAccess
import Tunnel

package struct ClientID: Hashable, Sendable {
    package let raw: UInt64
    package init(raw: UInt64) { self.raw = raw }
}

package enum StopOrigin: Sendable, Equatable { case user, signal(Int32), wake, launcherCancel, failure(event: String) }
package enum RestartKind: Sendable, Equatable { case managed, signInRetry, bootstrap(address: String) }
package enum TimerID: Hashable, Sendable, CaseIterable {
    case connecting, bootstrapRetry, signIn, audit, probeRetry, outage, stable, workerStop, countdown
}

package struct Preparation: Sendable {
    package let profile: PreparedProfile, physical: PhysicalNetwork
    package init(profile: PreparedProfile, physical: PhysicalNetwork) {
        self.profile = profile
        self.physical = physical
    }
}

package enum LogEntry: Sendable, Equatable {
    case sessionStart(profilePath: String)
    case event(name: Message, isError: Bool, isFatal: Bool, phase: SessionPhase)
    case note(Message, phase: SessionPhase?)
}

package enum SessionEvent: Sendable {
    case prepared(Preparation), preparationFailed(Message), watchdogArmed, watchdogLost
    case interfaceReady(Message?), interfaceLost, interface(UIAction)
    case launcherCancel, launcherGone
    case control(ClientID, ControlRequest), controlGone(ClientID)
    case signal(Int32), power(PowerEvent)
    case tunnel(instance: UInt64, TunnelEvent), tunnelStartFailed(instance: UInt64, Message)
    case gatewayResolved(attempt: UInt64, sinkholed: Bool, address: String?)
    case signInDNSChecked(generation: UInt64, sinkholed: Bool), bootstrapInstalled(generation: UInt64, error: Message?)
    case transportProtected(request: UInt64, TransportProtection)
    case networkChanged(NetworkChange), enforced(transaction: UInt64, EnforceResult)
    case probed(generation: UInt64, reachableHost: String?)
    case dnsWithdrawn(Message?), restored(Message?), retired(Message?)
    case timer(TimerID, token: UInt64)
}

package enum SessionCommand: Sendable, Equatable {
    case prepare, startWatchdog, retireWatchdog, startInterface
    case ui(UIUpdate), finishInterface(Alert?)
    case launch(LaunchReply), control(ClientID, ControlReply, close: Bool)
    case publish(StatusProjection?), log(LogEntry), emit(ConsoleMessageLevel, Message)
    case sleepAssertion(Bool), setTransportInterface(UInt32)
    case resolveGateway(attempt: UInt64, host: String, checkSinkhole: Bool)
    case startTunnel(instance: UInt64, serverOverride: String?), reconnectTunnel(instance: UInt64), stopTunnel(instance: UInt64)
    case protectTransport(request: UInt64, address: String), resolveEndpoint(instance: UInt64, request: UInt64, allowed: Bool)
    case checkSignInDNS(generation: UInt64, host: String), installBootstrap(generation: UInt64)
    case enforce(transaction: UInt64, AppTunnelMode, TunnelSnapshot, signInPending: Bool), cancelNetwork
    case probe(generation: UInt64, TunnelSnapshot)
    case withdrawDNS, restore, retire(keepEmpty: Bool)
    case arm(TimerID, token: UInt64, ContinuousClock.Instant), cancel(TimerID)
    case exit(Int32)
}

package protocol UserInterfaceHosting: Sendable {
    @MainActor func start(for owner: Account, session: UUID, holding lock: LifecycleLock, deliver: @escaping @MainActor (SessionEvent) -> Void)
    @MainActor func send(_ update: UIUpdate)
    @MainActor func finish(_ alert: Alert?, until deadline: ContinuousClock.Instant, completion: @escaping @MainActor () -> Void)
}
