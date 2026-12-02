import Darwin
import Foundation
import Model
import Networking
import Synchronization
import SystemAccess
import SystemConfiguration

package final class FakeSystemNetwork: SystemNetwork {
    package enum Operation: Equatable, Sendable {
        case routes(Int32), lookup(String), add(RouteSpec), delete(RouteSpec), interfaces, primary, service(String)
        case configuration(String, ServiceProtocol), replace(String, ServiceProtocol), dynamic(String, Bool)
        case apply(String, ServiceProtocol), resolvers, clat(String), flush, refresh(String), changes
    }
    package struct Point: Equatable, Sendable {
        package let operation: Operation, after: Bool
    }
    package struct State: Sendable {
        package var routes: [RouteEntry], interfaces: [InterfaceInfo]
        package var primary: String?, serviceIDs: [String: String], configs: [String: [ServiceProtocol: ProtocolConfiguration]]
        package var invalidIPv4 = [RouteEntry](), invalidIPv6 = [RouteEntry]()
        package var unapplied = [String: [ServiceProtocol: ProtocolConfiguration]]()
        package var dynamicServers = ["192.168.1.1"], dynamicDomains = ["home.test"]
        package var dhcpServers = ["192.168.1.1"], dhcpDomains = ["home.test"]
        package var publication: [ActiveDNSResolver]?, lookups = [String: RouteLookup?]()
        package var clat = false, preserveDeletes = false
    }

    private struct FakeInspectionFailure: MessageError { let message: Message }

    private struct Trace {
        var log = [Point]()
        var hook: (@Sendable (Point) throws -> Void)?
        var pending: (any Error)?
    }
    private let state: Mutex<State>, trace = Mutex(Trace())
    private let streams = Mutex([UUID: AsyncStream<NetworkChange>.Continuation]())
    private let root: StateRoot

    package init(root: StateRoot) throws {
        self.root = root
        let dns = try ProtocolConfiguration(enabled: true, fields: [:])
        let ipv6 = try ProtocolConfiguration(enabled: true, fields: [kSCPropNetIPv6ConfigMethod as String: "Automatic"])
        let gateway = RouteEntry(destination: .ipv4(IPRoute.canonicalIPv4("0/0")!), gateway: .address("192.168.1.1"), flags: [.gateway, .isStatic], interface: "en0")
        let interfaces = [InterfaceInfo(name: "en0", index: 4, ipv4: [(IPRoute.canonicalIPv4Address("192.168.1.2")!, 24)], hasIPv6: true),
                          InterfaceInfo(name: "utun3", index: 9, ipv4: [(IPRoute.canonicalIPv4Address("129.22.1.9")!, 32)], hasIPv6: false),
                          InterfaceInfo(name: "lo0", index: 1, ipv4: [], hasIPv6: true)]
        state = Mutex(State(routes: [gateway], interfaces: interfaces, primary: "en0", serviceIDs: ["en0": "service-A"],
                            configs: ["service-A": [.dns: dns, .ipv6: ipv6]]))
    }

    package var snapshot: State { state.withLock { $0 } }
    package var log: [Point] { trace.withLock { $0.log } }
    package func edit(_ mutation: (inout State) -> Void) { state.withLock { mutation(&$0) } }
    package func record(_ hook: (@Sendable (Point) throws -> Void)? = nil) { trace.withLock { $0 = Trace(hook: hook) } }

    private func checkpoint(_ operation: Operation, after: Bool) throws {
        let point = Point(operation: operation, after: after)
        let hook = try trace.withLock { trace in
            if let pending = trace.pending { trace.pending = nil; throw pending }
            trace.log.append(point)
            return trace.hook
        }
        try hook?(point)
    }

    private func call<T>(_ op: Operation, _ body: () throws -> T) throws -> T {
        try checkpoint(op, after: false)
        let value = try body()
        try checkpoint(op, after: true)
        return value
    }

    package func routes(_ family: Int32) throws -> [RouteEntry] {
        try call(.routes(family)) {
            let state = snapshot
            return (family == AF_INET ? state.invalidIPv4 : state.invalidIPv6) + state.routes.filter {
                switch $0.destination {
                case .ipv4: family == AF_INET
                case .ipv6: family == AF_INET6
                case .unrepresentable: false
                }
            }
        }
    }

    package func lookup(_ destination: String) throws -> RouteLookup? {
        try call(.lookup(destination)) { () -> RouteLookup? in
            let s = snapshot
            guard !destination.utf8.contains(37) else { throw SystemFailure(EINVAL) }
            if let result = s.lookups[destination] { return result }
            var best: (RouteEntry, Int)?
            for route in s.routes where !route.flags.contains(.interfaceScope) {
                let prefix: Int
                switch route.destination {
                case .ipv4(let r):
                    guard destination == "default" ? r.prefixLength == 0 : IPRoute.canonicalIPv4Address(destination).map({ IPRoute.ipv4Address($0, isIn: r) }) == true else { continue }
                    prefix = r.prefixLength
                case .ipv6(let r):
                    guard destination != "default", IPRoute.ipv6Address(destination, isIn: r) else { continue }
                    prefix = r.prefixLength
                case .unrepresentable: continue
                }
                if prefix > best?.1 ?? -1 { best = (route, prefix) }
            }
            return best.map { entry, _ in
                let gateway: String? = if case .address(let ip) = entry.gateway { ip } else { nil }
                return RouteLookup(gateway: gateway, interface: entry.interface, isRejected: entry.flags.blocksTraffic)
            }
        }
    }

    private static func sameKey(_ entry: RouteEntry, _ route: RouteSpec) -> Bool {
        entry.destination == route.destination && (entry.flags.contains(.interfaceScope) ? entry.interface : nil) == route.scopedTo
    }

    package func add(_ route: RouteSpec) throws {
        try call(.add(route)) {
            state.withLock { state in
                state.routes.removeAll { Self.sameKey($0, route) && $0.isKernelCacheEntry }
                guard !state.routes.contains(where: { Self.sameKey($0, route) }) else { return }
                let name: String, gateway: RouteGateway
                var flags: RouteFlags = [.isStatic]
                switch route.target {
                case .interface(let tunnel): name = tunnel; gateway = .interface(state.interfaces.first { $0.name == name }!.index)
                case .rejectLoopback: name = "lo0"; gateway = .address("::1"); flags.formUnion([.gateway, .reject])
                case .gateway(let ip): name = route.scopedTo!; gateway = .address(ip); flags.insert(.gateway)
                }
                if route.scopedTo != nil { flags.insert(.interfaceScope) }
                switch route.destination {
                case .ipv4(let r) where r.prefixLength == 32: flags.insert(.host)
                case .ipv6(let r) where r.prefixLength == 128: flags.insert(.host)
                default: break
                }
                state.routes.append(.init(destination: route.destination, gateway: gateway, flags: flags, interface: name))
            }
            signal(.routes)
        }
    }

    package func delete(_ route: RouteSpec) throws {
        try call(.delete(route)) {
            edit { state in if !state.preserveDeletes { state.routes.removeAll { Self.sameKey($0, route) } } }
            signal(.routes)
        }
    }

    package func interfaces() throws -> [InterfaceInfo] { try call(.interfaces) { snapshot.interfaces } }
    package func primaryInterface() throws -> String? { try call(.primary) { snapshot.primary } }
    package func activeService(on interface: String) throws -> PhysicalService? {
        try call(.service(interface)) {
            let state = snapshot
            guard let id = state.serviceIDs[interface], let configs = state.configs[id] else { return nil }
            let dns = try configs[.dns]?.fields()
            let ipv6 = configs[.ipv6]
            let mode = try ipv6?.enabled == true ? ipv6?.fields()?[kSCPropNetIPv6ConfigMethod as String] as? String : "Off"
            return PhysicalService(serviceID: id, dnsServers: dns?[kSCPropNetDNSServerAddresses as String] as? [String] ?? [],
                                   searchDomains: dns?[kSCPropNetDNSSearchDomains as String] as? [String] ?? [], ipv6Mode: mode)
        }
    }

    package func configuration(serviceID: String, kind: ServiceProtocol) throws -> ProtocolConfiguration? {
        try call(.configuration(serviceID, kind)) {
            guard let configs = snapshot.configs[serviceID] else { return nil }
            return try configs[kind] ?? ProtocolConfiguration(enabled: nil, fields: nil)
        }
    }

    package func replace(serviceID: String, kind: ServiceProtocol, expected: ProtocolConfiguration, desired: ProtocolConfiguration) throws {
        try call(.replace(serviceID, kind)) {
            try state.withLock { state in
                guard let configs = state.configs[serviceID] else { throw SystemFailure(ENOENT) }
                let live = try configs[kind] ?? ProtocolConfiguration(enabled: nil, fields: nil)
                if state.unapplied[serviceID]?[kind] == nil { state.unapplied[serviceID, default: [:]][kind] = live }
                state.configs[serviceID]?[kind] = try live.merging(desired, from: expected, for: kind)
            }
            try call(.apply(serviceID, kind)) {
                edit { $0.unapplied[serviceID]?.removeValue(forKey: kind) }
                signal(.configuration)
            }
        }
    }

    package func dynamicDNS(serviceID: String, dhcpOnly: Bool) throws -> (servers: [String], domains: [String]) {
        try call(.dynamic(serviceID, dhcpOnly)) {
            let s = snapshot
            return dhcpOnly ? (s.dhcpServers, s.dhcpDomains) : (s.dynamicServers, s.dynamicDomains)
        }
    }

    package func resolvers() throws -> [ActiveDNSResolver] {
        try call(.resolvers) {
            let s = snapshot
            if let fixed = s.publication { return fixed }
            let fields = try s.primary.flatMap { s.serviceIDs[$0] }.flatMap { try (s.unapplied[$0]?[.dns] ?? s.configs[$0]?[.dns])?.fields() }
            var list = [ActiveDNSResolver(isScoped: false, port: 53, domain: nil, nameServers: fields?[kSCPropNetDNSServerAddresses as String] as? [String] ?? s.dynamicServers,
                                          searchDomains: fields?[kSCPropNetDNSSearchDomains as String] as? [String] ?? s.dynamicDomains)]
            let files = ResolverDirectory(root: root).scan()
            if let issue = files.failure { throw FakeInspectionFailure(message: issue) }
            for (name, bytes) in files.managed.sorted(by: { $0.key < $1.key }) {
                let servers = String(decoding: bytes, as: UTF8.self).split(separator: "\n").compactMap { line -> String? in
                    let fields = line.split(whereSeparator: \.isWhitespace)
                    return fields.count >= 2 && fields[0] == "nameserver" ? String(fields[1]) : nil
                }
                list.append(.init(isScoped: false, port: 53, domain: name, nameServers: servers, searchDomains: []))
            }
            for (name, servers) in files.independent where !servers.isEmpty {
                list.append(.init(isScoped: false, port: 53, domain: name, nameServers: servers, searchDomains: []))
            }
            return list
        }
    }

    package func usesCLAT(_ interface: String) throws -> Bool { try call(.clat(interface)) { snapshot.clat } }
    package func flushDNS() throws { try call(.flush) { signal(.configuration) } }
    package func refreshDHCP(serviceID: String) throws { try call(.refresh(serviceID)) { signal(.configuration) } }

    package func signal(_ change: NetworkChange) {
        for sink in streams.withLock({ Array($0.values) }) { sink.yield(change) }
    }

    package func changes() -> AsyncStream<NetworkChange> {
        let (events, sink) = AsyncStream<NetworkChange>.makeStream(bufferingPolicy: .bufferingNewest(16))
        do {
            try call(.changes) {
                let id = UUID()
                streams.withLock { $0[id] = sink }
                sink.onTermination = { [weak self] _ in _ = self?.streams.withLock { $0.removeValue(forKey: id) } }
            }
        } catch { trace.withLock { $0.pending = error }; sink.finish() }
        return events
    }
}
