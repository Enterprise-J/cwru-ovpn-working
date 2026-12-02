import Darwin
import Foundation
import Model
import SystemConfiguration

struct NetworkFailure: MessageError {
    let message: Message
    init(_ message: Message) { self.message = message }
    static let capacity = Self("The recovery record cannot hold this network change.")
    static let conflict = Self("Could not inspect the physical DNS configuration: The configuration was changed externally.")
    static let physical = Self("Could not determine a non-VPN default gateway. If this Mac is offline or behind a captive portal, join the network and finish any sign-in, then retry.")
    static let fullDNS = Self("Could not verify that any DNS server routes through the full tunnel.")
    static let splitDNS = Self("Split-tunnel DNS isolation could not be enforced.")
}

package struct RouteFlags: OptionSet, Sendable, Hashable {
    package let rawValue: Int32
    package init(rawValue: Int32) { self.rawValue = rawValue }
    package static let gateway = Self(rawValue: RTF_GATEWAY), host = Self(rawValue: RTF_HOST)
    package static let reject = Self(rawValue: RTF_REJECT), blackhole = Self(rawValue: RTF_BLACKHOLE)
    package static let isStatic = Self(rawValue: RTF_STATIC), cloning = Self(rawValue: RTF_CLONING)
    package static let linkLayer = Self(rawValue: RTF_LLINFO), wasCloned = Self(rawValue: RTF_WASCLONED)
    package static let interfaceScope = Self(rawValue: RTF_IFSCOPE)
    package var blocksTraffic: Bool { !intersection([.reject, .blackhole]).isEmpty }
}

package enum RouteGateway: Sendable, Hashable { case address(String), interface(UInt32), linkLayer }
package enum RouteDestination: Sendable, Hashable {
    case ipv4(CanonicalIPv4Route), ipv6(CanonicalIPv6Route), unrepresentable

    var text: String {
        switch self {
        case .ipv4(let route): route.routeString
        case .ipv6(let route): route.routeString
        case .unrepresentable: "?"
        }
    }
}
package enum RouteTarget: Sendable, Hashable { case interface(String), gateway(String), rejectLoopback }
package enum ServiceProtocol: String, Codable, Sendable { case dns = "DNS", ipv6 = "IPv6" }
package enum NetworkChange: Sendable, Equatable { case routes, configuration }
package enum TransportProtection: Sendable, Equatable {
    case ready(PhysicalNetwork, transportAddresses: [String], migrated: Bool)
    case refused(Message), cancelled
}
package enum EnforceResult: Sendable, Equatable {
    case ok(HealthInputs), migrated(HealthInputs, physicalIndex: UInt32, transportAffecting: Bool)
    case settling(Message), tunnelMissing, failed(Message), cancelled
}

package struct RouteEntry: Hashable, Sendable {
    package let destination: RouteDestination
    package let gateway: RouteGateway
    package let flags: RouteFlags
    package let interface: String

    package init(destination: RouteDestination, gateway: RouteGateway, flags: RouteFlags, interface: String) {
        self.destination = destination
        self.gateway = gateway
        self.flags = flags
        self.interface = interface
    }
}

package struct RouteSpec: Hashable, Sendable {
    package let destination: RouteDestination
    package let target: RouteTarget
    package let scopedTo: String?

    package init(destination: RouteDestination, target: RouteTarget, scopedTo: String?) {
        self.destination = destination
        self.target = target
        self.scopedTo = scopedTo
    }
}

package struct RouteLookup: Equatable, Sendable {
    package let gateway: String?
    package let interface: String
    package let isRejected: Bool

    package init(gateway: String?, interface: String, isRejected: Bool) {
        self.gateway = gateway
        self.interface = interface
        self.isRejected = isRejected
    }
}

package struct InterfaceInfo: Equatable, Sendable {
    package let name: String
    package let index: UInt32
    package let ipv4: [(address: UInt32, prefixLength: Int)]
    package let hasIPv6: Bool

    package init(name: String, index: UInt32, ipv4: [(address: UInt32, prefixLength: Int)], hasIPv6: Bool) {
        self.name = name
        self.index = index
        self.ipv4 = ipv4
        self.hasIPv6 = hasIPv6
    }
}

package struct PhysicalService: Sendable {
    package let serviceID: String
    package let dnsServers: [String]
    package let searchDomains: [String]
    package let ipv6Mode: String?

    package init(serviceID: String, dnsServers: [String], searchDomains: [String], ipv6Mode: String?) {
        self.serviceID = serviceID
        self.dnsServers = dnsServers
        self.searchDomains = searchDomains
        self.ipv6Mode = ipv6Mode
    }
}

package struct PhysicalNetwork: Equatable, Sendable {
    package let gateway: String
    package let interface: String
    package let index: UInt32

    package init(gateway: String, interface: String, index: UInt32) {
        self.gateway = gateway
        self.interface = interface
        self.index = index
    }
}

package struct ActiveDNSResolver: Equatable, Sendable {
    package var isScoped: Bool
    package var port: Int
    package var domain: String?
    package var nameServers: [String]
    package var searchDomains: [String]

    package init(isScoped: Bool, port: Int, domain: String?, nameServers: [String], searchDomains: [String]) {
        self.isScoped = isScoped
        self.port = port
        self.domain = domain
        self.nameServers = nameServers
        self.searchDomains = searchDomains
    }
}

package struct TransportRoute: Codable, Hashable, Sendable {
    package let address: String
    package let gateway: String
    package let interface: String

    package init(address: String, gateway: String, interface: String) {
        self.address = address
        self.gateway = gateway
        self.interface = interface
    }
}

package struct ServiceChange: Codable, Equatable, Sendable {
    package let serviceID: String
    package let kind: ServiceProtocol
    package let original: ProtocolConfiguration
    package var previous: ProtocolConfiguration
    package var desired: ProtocolConfiguration

    package init(serviceID: String, kind: ServiceProtocol, original: ProtocolConfiguration, previous: ProtocolConfiguration, desired: ProtocolConfiguration) {
        self.serviceID = serviceID
        self.kind = kind
        self.original = original
        self.previous = previous
        self.desired = desired
    }
}

extension ActiveDNSResolver {
    var isDefault: Bool { domain == nil || domain == "." }
}

extension InterfaceInfo {
    package static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.name == rhs.name && lhs.index == rhs.index && lhs.hasIPv6 == rhs.hasIPv6 && lhs.ipv4.elementsEqual(rhs.ipv4, by: ==)
    }
}

extension TransportRoute {
    var deletionFailure: NetworkFailure { NetworkFailure("Failed to delete the cwru-ovpn-owned route \(address: spec.destination.text).") }
    static func usableAddress(_ address: String) -> UInt32? {
        guard let ip = IPRoute.canonicalIPv4Address(address) else { return nil }
        let first = ip >> 24
        guard first > 0 && first != 127 && first < 224 else { return nil }
        return ip
    }
    static func spec(for address: UInt32, gateway: String, interface: String) -> RouteSpec {
        let destination = IPRoute.canonicalIPv4(IPRoute.ipv4String(fromAddress: address))!
        return RouteSpec(destination: .ipv4(destination), target: .gateway(gateway), scopedTo: interface)
    }
    var spec: RouteSpec { Self.spec(for: IPRoute.canonicalIPv4Address(address)!, gateway: gateway, interface: interface) }
}

extension RouteSpec {
    var installFailure: Message { "Failed to install the cwru-ovpn-managed route \(address: destination.text)." }
    static func reject(_ prefix: String) -> Self {
        Self(destination: .ipv6(IPRoute.canonicalIPv6(prefix)!), target: .rejectLoopback, scopedTo: nil)
    }
}

extension RouteEntry {
    package var isKernelCacheEntry: Bool { !flags.contains(.isStatic) && !flags.intersection([.wasCloned, .linkLayer]).isEmpty }
    package var isLinkLayerNeighbor: Bool { !flags.contains(.isStatic) && flags.contains([.host, .linkLayer]) && gateway == .linkLayer }

    func occupies(_ spec: RouteSpec) -> Bool {
        destination == spec.destination && (flags.contains(.interfaceScope) ? interface : nil) == spec.scopedTo
    }

    func matches(_ spec: RouteSpec) -> Bool {
        guard occupies(spec) else { return false }
        switch spec.target {
        case .interface(let name): return interface == name && !flags.blocksTraffic
        case .gateway(let address):
            return flags.contains([.host, .gateway, .interfaceScope, .isStatic]) && gateway == .address(address)
                && !flags.blocksTraffic && !flags.contains(.wasCloned)
        case .rejectLoopback:
            return interface == "lo0" && flags.contains([.reject, .isStatic]) && !flags.contains(.blackhole) && gateway == .address("::1")
        }
    }
}

package struct ProtocolConfiguration: Codable, Equatable, Sendable {
    package static let maximumPropertyListBytes = 2048
    package let enabled: Bool?, propertyList: Data?

    package init(enabled: Bool?, fields: [String: Any]?) throws {
        self.enabled = enabled
        propertyList = try fields.map { fields in
            var stored = fields
            stored.removeValue(forKey: kSCResvInactive as String)
            return try PropertyListSerialization.data(fromPropertyList: stored, format: .binary, options: 0)
        }
        if let propertyList, propertyList.count > Self.maximumPropertyListBytes { throw NetworkFailure.capacity }
    }

    package func fields() throws -> [String: Any]? {
        guard let propertyList else { return nil }
        guard enabled != nil, propertyList.count <= Self.maximumPropertyListBytes else { throw NetworkFailure.capacity }
        var format = PropertyListSerialization.PropertyListFormat.binary
        guard var fields = try PropertyListSerialization.propertyList(from: propertyList, format: &format) as? [String: Any],
              format == .binary else { throw NetworkFailure.capacity }
        fields.removeValue(forKey: kSCResvInactive as String)
        return fields
    }

    var ipv6Method: String? {
        get throws {
            guard let method = try fields()?[kSCPropNetIPv6ConfigMethod as String] as? String else { return nil }
            let bytes = method.trimmingCharacters(in: .whitespacesAndNewlines).utf8
            return String(decoding: bytes.map { (65...90).contains($0) ? $0 + 32 : $0 }, as: UTF8.self)
        }
    }

    private static func keys(_ kind: ServiceProtocol) -> [String] {
        kind == .dns ? [kSCPropNetDNSServerAddresses as String, kSCPropNetDNSSearchDomains as String] : [kSCPropNetIPv6ConfigMethod as String]
    }

    package func matches(_ other: Self, for kind: ServiceProtocol) throws -> Bool {
        let left = try fields(), right = try other.fields()
        return enabled == other.enabled && Self.keys(kind).allSatisfy { left?[$0] as? NSObject == right?[$0] as? NSObject }
    }

    package func replacingDNS(servers: [String], domains: [String]) throws -> Self {
        var dict = try fields() ?? [:]
        dict[kSCPropNetDNSServerAddresses as String] = servers
        dict[kSCPropNetDNSSearchDomains as String] = domains.isEmpty ? nil : domains
        return try Self(enabled: true, fields: dict)
    }

    package func merging(_ target: Self, from expected: Self, for kind: ServiceProtocol) throws -> Self {
        guard enabled == expected.enabled || enabled == target.enabled else { throw NetworkFailure.conflict }
        var live = try fields() ?? [:]
        let new = try target.fields(), old = try expected.fields()
        for key in Self.keys(kind) {
            let value = live[key] as? NSObject
            guard value == old?[key] as? NSObject || value == new?[key] as? NSObject else { throw NetworkFailure.conflict }
            live[key] = new?[key]
        }
        guard target.enabled != nil || live.isEmpty else { throw NetworkFailure.conflict }
        return try Self(enabled: target.enabled, fields: new == nil && live.isEmpty ? nil : live)
    }
}
