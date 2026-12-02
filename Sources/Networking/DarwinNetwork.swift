import Darwin
import Foundation
import Model
import SystemAccess

package struct DarwinNetwork: SystemNetwork {
    private let services: ServiceStore
    private let runner: CommandRunner

    package init(root: StateRoot, runner: CommandRunner) {
        services = ServiceStore(clientName: root.executable.lastPathComponent)
        self.runner = runner
    }

    package func routes(_ family: Int32) throws -> [RouteEntry] { try RouteSocket.decode(RouteSocket.dump(family), family: family) }
    package func lookup(_ destination: String) throws -> RouteLookup? { try RouteSocket.lookup(destination) }
    package func add(_ route: RouteSpec) throws { try RouteSocket.mutate(route, deleting: false) }
    package func delete(_ route: RouteSpec) throws { try RouteSocket.mutate(route, deleting: true) }

    static func ipv4Address(_ sa: UnsafeRawPointer, mask: UnsafeRawPointer) throws -> (UInt32, Int) {
        let size = MemoryLayout<sockaddr_in>.size
        let maskLength = Int(mask.loadUnaligned(as: UInt8.self))
        guard sa.loadUnaligned(as: UInt8.self) >= size, maskLength <= size else { throw RouteSocket.malformed }
        let bytes = UnsafeRawBufferPointer(start: mask, count: maskLength)
        let start = MemoryLayout<sockaddr_in>.offset(of: \.sin_addr)!
        guard let prefix = RouteSocket.prefix(bytes.dropFirst(start).prefix(MemoryLayout<in_addr>.size)) else { throw RouteSocket.malformed }
        let ip = sa.loadUnaligned(as: sockaddr_in.self).sin_addr.s_addr
        return (UInt32(bigEndian: ip), prefix)
    }

    package func interfaces() throws -> [InterfaceInfo] {
        struct Addresses {
            var index: UInt16?
            var ipv4 = [(address: UInt32, prefixLength: Int)](), hasIPv6 = false
        }
        var addresses = [[UInt8]: Addresses]()
        try RouteSocket.forEachInterface { item in
            guard let sa = item.ifa_addr else { return }
            guard let text = String(validatingCString: item.ifa_name) else { throw SystemFailure(EILSEQ) }
            let name = Array(text.utf8)
            switch Int32(sa.pointee.sa_family) {
            case AF_LINK:
                let bytes = UnsafeRawBufferPointer(start: sa, count: Int(sa.pointee.sa_len))
                addresses[name, default: Addresses()].index = try RouteSocket.linkHeader(bytes).sdl_index
            case AF_INET:
                guard let mask = item.ifa_netmask else { throw RouteSocket.malformed }
                addresses[name, default: Addresses()].ipv4.append(try Self.ipv4Address(sa, mask: mask))
            case AF_INET6: addresses[name, default: Addresses()].hasIPv6 = true
            default: break
            }
        }
        return addresses.compactMap { bytes, info in
            guard let index = info.index else { return nil }
            return .init(name: String(decoding: bytes, as: UTF8.self), index: UInt32(index), ipv4: info.ipv4, hasIPv6: info.hasIPv6)
        }
    }

    package func primaryInterface() throws -> String? { try services.primaryInterface() }
    package func activeService(on interface: String) throws -> PhysicalService? { try services.activeService(on: interface) }
    package func configuration(serviceID: String, kind: ServiceProtocol) throws -> ProtocolConfiguration? {
        try services.configuration(serviceID: serviceID, kind: kind)
    }
    package func replace(serviceID: String, kind: ServiceProtocol, expected: ProtocolConfiguration, desired: ProtocolConfiguration) throws {
        try services.replace(serviceID: serviceID, kind: kind, expected: expected, desired: desired)
    }
    package func dynamicDNS(serviceID: String, dhcpOnly: Bool) throws -> (servers: [String], domains: [String]) {
        try services.dynamicDNS(serviceID: serviceID, dhcpOnly: dhcpOnly)
    }
    package func refreshDHCP(serviceID: String) throws { try services.refreshDHCP(serviceID: serviceID) }

    package func resolvers() throws -> [ActiveDNSResolver] {
        try DNSPublication.parse(runner.run("/usr/sbin/scutil", ["--dns"], until: .now + .seconds(30)).stdout)
    }

    package func usesCLAT(_ interface: String) throws -> Bool {
        guard NetworkValidation.isSafeInterfaceName(interface) else { throw SystemFailure(EINVAL) }
        let output = try runner.run("/sbin/ifconfig", [interface], until: .now + .seconds(30)).stdout
        let folded = output.utf8.map { (65...90).contains($0) ? $0 + 32 : $0 }
        return folded.contains("clat46".utf8) || folded.contains("nat64 prefix".utf8)
    }

    package func flushDNS() throws {
        try runner.run("/usr/bin/dscacheutil", ["-flushcache"], until: .now + .seconds(30))
        try runner.run("/usr/bin/killall", ["-HUP", "mDNSResponder"], until: .now + .seconds(30))
    }

    package func changes() -> AsyncStream<NetworkChange> {
        AsyncStream(bufferingPolicy: .bufferingNewest(16)) { changes in
            let queue = DispatchQueue(label: "cwru-ovpn.network-changes")
            do {
                let service = try services.observe(on: queue, changes: changes)
                let route = try RouteSocket.observe(on: queue, changes: changes)
                changes.onTermination = { @Sendable _ in
                    route.cancel()
                    withExtendedLifetime(service) {}
                }
            } catch { changes.finish() }
        }
    }
}
