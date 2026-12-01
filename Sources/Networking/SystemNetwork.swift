import Foundation
import Model

package protocol SystemNetwork: Sendable {
    func routes(_ family: Int32) throws -> [RouteEntry]
    func lookup(_ destination: String) throws -> RouteLookup?
    func add(_ route: RouteSpec) throws
    func delete(_ route: RouteSpec) throws
    func interfaces() throws -> [InterfaceInfo]
    func primaryInterface() throws -> String?
    func activeService(on interface: String) throws -> PhysicalService?
    func configuration(serviceID: String, kind: ServiceProtocol) throws -> ProtocolConfiguration?
    func replace(serviceID: String, kind: ServiceProtocol, expected: ProtocolConfiguration, desired: ProtocolConfiguration) throws
    func dynamicDNS(serviceID: String, dhcpOnly: Bool) throws -> (servers: [String], domains: [String])
    func resolvers() throws -> [ActiveDNSResolver]
    func usesCLAT(_ interface: String) throws -> Bool
    func flushDNS() throws
    func refreshDHCP(serviceID: String) throws
    func changes() -> AsyncStream<NetworkChange>
}

package protocol NetworkControlling: Sendable {
    func open(session: UUID, owner: uid_t, mode: AppTunnelMode) async throws -> PhysicalNetwork
    func changes() async -> AsyncStream<NetworkChange>
    func installBootstrapResolvers(_ servers: [String]) async throws
    func protectTransport(_ address: String) async -> TransportProtection
    func enforce(_ mode: AppTunnelMode, tunnel: TunnelSnapshot, signInPending: Bool) async -> EnforceResult
    func withdrawDNS() async -> Message?
    func restore(renewDHCP: Bool) async -> Message?
    func retire(keepingEmptyJournal: Bool) async throws
    func probe(_ tunnel: TunnelSnapshot) async -> String?
}
