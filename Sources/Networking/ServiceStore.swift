import Foundation
import Model
import SystemAccess
import SystemConfiguration
import SystemConfiguration.SCDynamicStoreCopyDHCPInfo

struct ServiceStore {
    let clientName: String

    private func failure(_ code: Int32 = SCError()) -> NetworkFailure { NetworkFailure("System error \(code).") }

    private func preferences() throws -> SCPreferences {
        guard let prefs = SCPreferencesCreate(nil, clientName as CFString, nil) else { throw failure() }
        return prefs
    }

    private func store() throws -> SCDynamicStore {
        guard let store = SCDynamicStoreCreate(nil, clientName as CFString, nil, nil) else { throw failure() }
        return store
    }

    private static let globalIPv4 = SCDynamicStoreKeyCreateNetworkGlobalEntity(nil, kSCDynamicStoreDomainState, kSCEntNetIPv4) as String

    func primaryInterface() throws -> String? {
        guard let value = SCDynamicStoreCopyValue(try store(), Self.globalIPv4 as CFString) else {
            guard SCError() == kSCStatusNoKey else { throw failure() }
            return nil
        }
        guard let fields = value as? [String: Any] else { throw SystemFailure(EINVAL) }
        return fields[kSCDynamicStorePropNetPrimaryInterface as String] as? String
    }

    func activeService(on interface: String) throws -> PhysicalService? {
        guard let set = SCNetworkSetCopyCurrent(try preferences()),
              let items = SCNetworkSetCopyServices(set) else { throw failure() }
        guard let services = items as? [SCNetworkService] else { throw SystemFailure(EINVAL) }
        guard let snapshot = SCDynamicStoreCopyMultiple(try store(), [Self.globalIPv4] as CFArray, ["State:/Network/Service/[^/]+/IPv4"] as CFArray)
        else { throw failure() }
        return try activeService(on: interface, services: services, snapshot: snapshot)
    }

    func activeService(on interface: String, services: [SCNetworkService], snapshot: CFDictionary) throws -> PhysicalService? {
        var state = [[UInt8]: [String: Any]]()
        for (key, value) in snapshot as NSDictionary {
            guard let key = key as? String, let fields = value as? [String: Any] else { throw SystemFailure(EINVAL) }
            state[Array(key.utf8)] = fields
        }
        let primary = state[Array(Self.globalIPv4.utf8)]?[kSCDynamicStorePropNetPrimaryService as String] as? String
        var candidates = [(String, SCNetworkService)]()
        for service in services where SCNetworkServiceGetEnabled(service) {
            guard let id = SCNetworkServiceGetServiceID(service) as String?, let link = SCNetworkServiceGetInterface(service),
                  let active = state[Array("State:/Network/Service/\(id)/IPv4".utf8)],
                  let addresses = active[kSCPropNetIPv4Addresses as String] as? [String], !addresses.isEmpty else { continue }
            let name = active[kSCPropInterfaceName as String] as? String ?? SCNetworkInterfaceGetBSDName(link) as String?
            if name?.utf8.elementsEqual(interface.utf8) == true { candidates.append((id, service)) }
        }
        let preferred = primary.flatMap { id in candidates.first { $0.0.utf8.elementsEqual(id.utf8) } }
        guard let (id, service) = preferred ?? (candidates.count == 1 ? candidates.first : nil) else { return nil }
        let dns = try read(service, .dns).fields()
        let ipv6 = try read(service, .ipv6)
        return try .init(serviceID: id, dnsServers: list(kSCPropNetDNSServerAddresses, in: dns),
                         searchDomains: list(kSCPropNetDNSSearchDomains, in: dns),
                         ipv6Mode: ipv6.enabled == true ? ipv6.fields()?[kSCPropNetIPv6ConfigMethod as String] as? String : "Off")
    }

    private func list(_ key: CFString, in fields: [String: Any]?) throws -> [String] {
        guard let value = fields?[key as String] else { return [] }
        guard let strings = value as? [String] else { throw SystemFailure(EINVAL) }
        return strings
    }

    private func lease(_ store: SCDynamicStore, id: String) throws -> CFDictionary? {
        if let info = SCDynamicStoreCopyDHCPInfo(store, id as CFString) { return info }
        let code = SCError()
        guard code == kSCStatusNoKey || code == kSCStatusOK else { throw failure(code) }
        return nil
    }

    func dynamicDNS(serviceID: String, dhcpOnly: Bool) throws -> (servers: [String], domains: [String]) {
        let store = try store()
        if dhcpOnly {
            guard let info = try lease(store, id: serviceID) else { return ([], []) }
            func option(_ code: UInt8) -> Data? { DHCPInfoGetOptionData(info, code) as Data? }
            return (Self.servers(option(6)), Self.searchList(option(119)) + Self.domain(option(15)))
        }
        let key = SCDynamicStoreKeyCreateNetworkServiceEntity(nil, kSCDynamicStoreDomainState, serviceID as CFString, kSCEntNetDNS) as String
        guard let snapshot = SCDynamicStoreCopyMultiple(store, [key] as CFArray, nil) else { throw failure() }
        guard let values = snapshot as? [String: [String: Any]] else { throw SystemFailure(EINVAL) }
        return try (list(kSCPropNetDNSServerAddresses, in: values[key]), list(kSCPropNetDNSSearchDomains, in: values[key]))
    }

    static func servers(_ data: Data?) -> [String] {
        guard let data, (1...1024).contains(data.count), data.count.isMultiple(of: 4) else { return [] }
        return stride(from: data.startIndex, to: data.endIndex, by: 4).map { start in
            data[start..<start + 4].map(String.init).joined(separator: ".")
        }
    }

    static func domain(_ data: Data?) -> [String] {
        guard let data, data.count <= 1024 else { return [] }
        let bytes = data.prefix { $0 != 0 }
        guard (1...253).contains(bytes.count), let name = String(validating: bytes, as: UTF8.self) else { return [] }
        return [name]
    }

    static func searchList(_ data: Data?) -> [String] {
        guard let data, data.count <= 1024 else { return [] }
        let bytes = Array(data)
        var names = [String](), start = 0, count = 0
        while start < bytes.count {
            count += 1
            guard count <= 32 else { return [] }
            var cursor = start, afterPointer: Int?, pointers = 0
            var name = [UInt8]()
            while true {
                guard cursor < bytes.count else { return [] }
                let size = Int(bytes[cursor])
                if size == 0 {
                    start = afterPointer ?? cursor + 1
                    if !name.isEmpty { names.append(String(decoding: name, as: UTF8.self)) }
                    break
                }
                if size & 0xc0 == 0xc0 {
                    guard cursor + 1 < bytes.count, pointers < 8 else { return [] }
                    let target = ((size & 0x3f) << 8) | Int(bytes[cursor + 1])
                    guard target < cursor else { return [] }
                    afterPointer = afterPointer ?? cursor + 2
                    cursor = target
                    pointers += 1
                } else {
                    cursor += 1
                    guard size <= 63, size <= bytes.count - cursor else { return [] }
                    let label = bytes[cursor..<cursor + size]
                    guard label.allSatisfy({ (32...126).contains($0) && $0 != 46 }) else { return [] }
                    if !name.isEmpty { name.append(46) }
                    guard name.count + size <= 253 else { return [] }
                    name.append(contentsOf: label)
                    cursor += size
                }
            }
        }
        return names
    }

    func read(_ service: SCNetworkService, _ kind: ServiceProtocol) throws -> ProtocolConfiguration {
        guard let proto = SCNetworkServiceCopyProtocol(service, kind.rawValue as CFString) else {
            guard SCError() == kSCStatusNoKey else { throw failure() }
            return try .init(enabled: nil, fields: nil)
        }
        let fields = try SCNetworkProtocolGetConfiguration(proto).map { value in
            guard let fields = value as? [String: Any] else { throw SystemFailure(EINVAL) }
            return fields
        }
        return try .init(enabled: SCNetworkProtocolGetEnabled(proto), fields: fields)
    }

    func configuration(serviceID: String, kind: ServiceProtocol) throws -> ProtocolConfiguration? {
        guard let service = SCNetworkServiceCopy(try preferences(), serviceID as CFString) else {
            guard SCError() == kSCStatusNoKey else { throw failure() }
            return nil
        }
        return try read(service, kind)
    }

    func withPreferencesLock(now: () -> ContinuousClock.Instant = { .now }, acquire: () -> Bool,
                             release: () throws -> Void, operation: () throws -> Void) throws {
        let deadline = now() + .seconds(2)
        while !acquire() {
            let code = SCError()
            guard code == kSCStatusPrefsBusy, now() < deadline else { throw failure(code) }
            let next = min(now() + .milliseconds(50), deadline)
            while now() < next {
                let ms = now().duration(to: next) / .milliseconds(1)
                if poll(nil, 0, Int32(max(0, ms.rounded(.up)))) < 0 && errno != EINTR { throw SystemFailure() }
            }
            guard now() < deadline else { throw failure(code) }
        }
        try FileIO.withCleanup {
            guard now() < deadline else { throw SystemFailure(ETIMEDOUT) }
            try operation()
        } cleanup: { try release() }
    }

    func replace(serviceID: String, kind: ServiceProtocol, expected: ProtocolConfiguration, desired: ProtocolConfiguration) throws {
        let prefs = try preferences()
        try withPreferencesLock(acquire: { SCPreferencesLock(prefs, false) }, release: {
            guard SCPreferencesUnlock(prefs) else { throw failure() }
        }) {
            SCPreferencesSynchronize(prefs)
            guard let service = SCNetworkServiceCopy(prefs, serviceID as CFString) else { throw failure() }
            let live = try read(service, kind)
            let merged = try live.merging(desired, from: expected, for: kind)
            let fields = try merged.fields() as NSDictionary?
            if try live.fields() as NSDictionary? != fields || merged.enabled != live.enabled {
                let key = kind.rawValue as CFString
                if let enabled = merged.enabled {
                    if live.enabled == nil && !SCNetworkServiceAddProtocolType(service, key) { throw failure() }
                    guard let proto = SCNetworkServiceCopyProtocol(service, key),
                          SCNetworkProtocolSetConfiguration(proto, fields),
                          SCNetworkProtocolSetEnabled(proto, enabled) else { throw failure() }
                } else {
                    guard SCNetworkServiceRemoveProtocolType(service, key) else { throw failure() }
                }
                guard SCPreferencesCommitChanges(prefs) else { throw failure() }
            }
            guard SCPreferencesApplyChanges(prefs) else { throw failure() }
            guard let saved = try configuration(serviceID: serviceID, kind: kind), saved.enabled == merged.enabled,
                  try saved.fields() as NSDictionary? == fields else { throw NetworkFailure.conflict }
        }
    }

    func refreshDHCP(serviceID: String) throws {
        guard try lease(store(), id: serviceID) != nil else { return }
        guard let service = SCNetworkServiceCopy(try preferences(), serviceID as CFString),
              let interface = SCNetworkServiceGetInterface(service),
              SCNetworkInterfaceForceConfigurationRefresh(interface) else { throw failure() }
    }

    final class Observation: @unchecked Sendable {
        let store: SCDynamicStore
        init(_ store: SCDynamicStore) { self.store = store }
        deinit { SCDynamicStoreSetDispatchQueue(store, nil) }
    }

    private final class Handler {
        let changes: AsyncStream<NetworkChange>.Continuation
        init(_ changes: AsyncStream<NetworkChange>.Continuation) { self.changes = changes }
    }

    func observe(on queue: DispatchQueue, changes: AsyncStream<NetworkChange>.Continuation) throws -> Observation {
        let handler = Handler(changes)
        var context = SCDynamicStoreContext(version: 0, info: Unmanaged.passUnretained(handler).toOpaque(),
                                            retain: { UnsafeRawPointer(Unmanaged<Handler>.fromOpaque($0).retain().toOpaque()) },
                                            release: { Unmanaged<Handler>.fromOpaque($0).release() }, copyDescription: nil)
        let store = withExtendedLifetime(handler) {
            SCDynamicStoreCreate(nil, clientName as CFString, { _, _, info in
                Unmanaged<Handler>.fromOpaque(info!).takeUnretainedValue().changes.yield(.configuration)
            }, &context)
        }
        let patterns = ["^State:/Network/(Interface|Service)/[^/]+/(IPv4|IPv6|DNS)$", "^State:/Network/Global/(IPv4|IPv6|DNS)$",
                        "^Setup:/Network/(Global|Service/[^/]+)/(IPv4|IPv6|DNS)$"]
        guard let store, SCDynamicStoreSetNotificationKeys(store, nil, patterns as CFArray),
              SCDynamicStoreSetDispatchQueue(store, queue) else { throw failure() }
        return Observation(store)
    }
}
