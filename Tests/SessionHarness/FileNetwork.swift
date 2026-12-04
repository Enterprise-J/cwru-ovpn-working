import Darwin
import Foundation
import Model
import Networking
import Synchronization
import SystemAccess
import TestSupport

final class FileNetwork: SystemNetwork, Sendable {
    private struct Row: Codable {
        let destination: String, name: String, flags: Int32, gateway: String?, index: UInt32?, writer: ProcessStamp?

        init(_ entry: RouteEntry, writer: ProcessStamp?) {
            switch entry.destination {
            case .ipv4(let address): destination = address.routeString
            case .ipv6(let address): destination = address.routeString
            case .unrepresentable: preconditionFailure()
            }
            name = entry.interface
            flags = entry.flags.rawValue
            switch entry.gateway {
            case .address(let address): gateway = address; index = nil
            case .interface(let number): index = number; gateway = nil
            case .linkLayer: index = nil; gateway = nil
            }
            self.writer = writer
        }

        var entry: RouteEntry {
            let address = IPRoute.canonicalIPv4(destination).map(RouteDestination.ipv4) ?? .ipv6(IPRoute.canonicalIPv6(destination)!)
            return RouteEntry(destination: address, gateway: gateway.map(RouteGateway.address) ?? index.map(RouteGateway.interface) ?? .linkLayer,
                              flags: RouteFlags(rawValue: flags), interface: name)
        }
    }

    private struct Disk: Codable {
        var routes: [Row]
        var configs: [String: [ServiceProtocol: ProtocolConfiguration]]
        var count: Int
    }

    private let base: URL, root: StateRoot, model: FakeSystemNetwork
    private let killAt: Int?, endpointKill: String?, counting: Bool
    private let stamp: ProcessStamp

    init(root: StateRoot, base: URL, counting: Bool = false, killAt: Int? = nil, endpointKill: String? = nil) throws {
        self.root = root
        self.base = base
        self.counting = counting
        self.killAt = killAt
        self.endpointKill = endpointKill
        model = try FakeSystemNetwork(root: root)
        stamp = try Invoker.currentStamp()
    }

    private func locked<T>(_ body: (inout Disk) throws -> T) throws -> T {
        let lock = base.appending(path: "network.lock", directoryHint: .notDirectory)
        let fd = open(lock.path(percentEncoded: false), O_RDWR | O_CREAT | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw SystemFailure() }
        defer { close(fd) }
        guard flock(fd, LOCK_EX) == 0 else { throw SystemFailure() }
        let url = base.appending(path: "network.json", directoryHint: .notDirectory)
        var disk: Disk
        if try Fixtures.entryIsAbsent(at: url.path(percentEncoded: false)) {
            let initial = model.snapshot
            disk = Disk(routes: initial.routes.map { Row($0, writer: nil) }, configs: initial.configs, count: 0)
            try save(disk)
        } else { disk = try JSONDecoder().decode(Disk.self, from: Data(contentsOf: url)) }
        let previous = disk.routes.count
        disk.routes.removeAll { $0.writer.map { Invoker.liveness(of: $0) == .dead } ?? false }
        if previous != disk.routes.count { try save(disk) }
        if !counting, let point = endpointKill, point == "claim" || point == "route" {
            let witness = base.appending(path: "transport-" + point, directoryHint: .notDirectory)
            if try Fixtures.entryIsAbsent(at: witness.path(percentEncoded: false)) {
                guard case .loaded(let journal, _) = JournalStore.read(in: root),
                      let claim = journal.transportRoutes.first else { throw SystemFailure(EINVAL) }
                let present = disk.routes.contains { $0.name == claim.interface && $0.gateway == claim.gateway && $0.destination == claim.address + "/32" }
                try Fixtures.write(Data((present ? "claimed present" : "claimed absent").utf8), to: witness)
            }
        }
        model.edit {
            $0.routes = disk.routes.map(\.entry)
            $0.configs = disk.configs
        }
        return try body(&disk)
    }

    private func save(_ disk: Disk) throws {
        let file = base.appending(path: "network.json", directoryHint: .notDirectory)
        let staged = base.appending(path: "network.tmp", directoryHint: .notDirectory)
        try Fixtures.write(JSONEncoder().encode(disk), to: staged)
        guard rename(staged.path(percentEncoded: false), file.path(percentEncoded: false)) == 0 else { throw SystemFailure() }
    }

    func resetCount() throws { try locked { disk in disk.count = 0; try save(disk) } }

    private func checkpoint(_ disk: inout Disk, endpoint: String?) throws {
        guard counting else { return }
        disk.count += 1
        try save(disk)
        if let endpoint, endpoint == endpointKill { kill(getpid(), SIGKILL) }
        if killAt == disk.count { kill(getpid(), SIGKILL) }
    }

    private func mutate(endpoint: Bool = false, _ operation: () throws -> Void) throws {
        try locked { disk in
            try checkpoint(&disk, endpoint: endpoint ? "claim" : nil)
            try operation()
            let value = model.snapshot
            disk.routes = value.routes.map { entry in
                let writer = entry.interface == Fixtures.tunnel.name ? disk.routes.first { $0.entry == entry }?.writer ?? stamp : nil
                return Row(entry, writer: writer)
            }
            disk.configs = value.configs
            try save(disk)
            try checkpoint(&disk, endpoint: endpoint ? "route" : nil)
        }
    }

    func stoppedTunnel() throws {
        try locked { disk in
            disk.routes.removeAll { $0.writer == stamp }
            try save(disk)
        }
    }

    func routes(_ family: Int32) throws -> [RouteEntry] { try locked { _ in try model.routes(family) } }
    func lookup(_ destination: String) throws -> RouteLookup? { try locked { _ in try model.lookup(destination) } }
    func add(_ route: RouteSpec) throws {
        let endpoint: Bool = if case .gateway = route.target { true } else { false }
        try mutate(endpoint: endpoint) { try model.add(route) }
    }
    func delete(_ route: RouteSpec) throws { try mutate { try model.delete(route) } }
    func interfaces() throws -> [InterfaceInfo] { try model.interfaces() }
    func primaryInterface() throws -> String? { try model.primaryInterface() }
    func activeService(on interface: String) throws -> PhysicalService? { try locked { _ in try model.activeService(on: interface) } }
    func configuration(serviceID: String, kind: ServiceProtocol) throws -> ProtocolConfiguration? {
        try locked { _ in try model.configuration(serviceID: serviceID, kind: kind) }
    }
    func replace(serviceID: String, kind: ServiceProtocol, expected: ProtocolConfiguration, desired: ProtocolConfiguration) throws {
        try mutate { try model.replace(serviceID: serviceID, kind: kind, expected: expected, desired: desired) }
    }
    func dynamicDNS(serviceID: String, dhcpOnly: Bool) throws -> (servers: [String], domains: [String]) {
        try model.dynamicDNS(serviceID: serviceID, dhcpOnly: dhcpOnly)
    }
    func resolvers() throws -> [ActiveDNSResolver] { try locked { _ in try model.resolvers() } }
    func usesCLAT(_ interface: String) throws -> Bool { try model.usesCLAT(interface) }
    func flushDNS() throws { try mutate { try model.flushDNS() } }
    func refreshDHCP(serviceID: String) throws { try mutate { try model.refreshDHCP(serviceID: serviceID) } }
    func changes() -> AsyncStream<NetworkChange> { model.changes() }
}

