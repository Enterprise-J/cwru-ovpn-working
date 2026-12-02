import Darwin
import Foundation
import Model
import SystemAccess

package struct Journal: Codable, Equatable, Sendable {
    package struct Physical: Codable, Equatable, Sendable {
        package let interface: String, serviceID: String
    }

    package struct Withdrawal: Codable, Equatable, Sendable {
        package var serviceID: String, servers: [String], searchDomains: [String]
        package var baselineServers: [String], baselineSearchDomains: [String], baselineDefaultSearchDomains: [String]
    }

    package let session: UUID, owner: uid_t
    package var physical: Physical?
    package var resolverDomains = [String](), serviceChanges = [ServiceChange](), ipv6Rejects = [String]()
    package var dnsWithdrawal: Withdrawal?
    package var transportRoutes = [TransportRoute]()

    enum CodingKeys: String, CodingKey, CaseIterable {
        case session, owner, physical, resolverDomains, serviceChanges, ipv6Rejects, dnsWithdrawal, transportRoutes
    }

    var hasClaims: Bool {
        !resolverDomains.isEmpty || !serviceChanges.isEmpty || !ipv6Rejects.isEmpty || dnsWithdrawal != nil || !transportRoutes.isEmpty
    }

    func grows(from prior: Journal) -> Bool {
        session != prior.session || owner != prior.owner || (physical != nil && physical != prior.physical)
            || (dnsWithdrawal != nil && dnsWithdrawal != prior.dnsWithdrawal)
            || !resolverDomains.allSatisfy(prior.resolverDomains.contains) || !ipv6Rejects.allSatisfy(prior.ipv6Rejects.contains)
            || !serviceChanges.allSatisfy(prior.serviceChanges.contains) || !transportRoutes.allSatisfy(prior.transportRoutes.contains)
    }

    static let halves = ["::/1", "8000::/1"]

    private static func serviceID(_ value: String) -> Bool {
        !value.isEmpty && value.utf8.count <= 256 && !value.utf8.contains(47) && NetworkValidation.isPrintable(value)
    }

    private static func physicalInterface(_ name: String) -> Bool {
        name.utf8.count <= 15 && NetworkValidation.isSafeInterfaceName(name) && !NetworkValidation.isNonPhysicalUplinkInterface(name)
    }

    private static func accepts(_ value: Physical) -> Bool { physicalInterface(value.interface) && serviceID(value.serviceID) }

    private static func accepts(_ value: TransportRoute) -> Bool {
        TransportRoute.usableAddress(value.address) != nil && NetworkValidation.isValidIPv4Address(value.gateway) && physicalInterface(value.interface)
    }

    private static func accepts(_ value: ServiceChange) -> Bool {
        guard serviceID(value.serviceID) else { return false }
        do {
            for configuration in [value.original, value.previous, value.desired] { _ = try configuration.fields() }
            return true
        } catch { return false }
    }

    private static func accepts(_ value: Withdrawal) -> Bool {
        serviceID(value.serviceID) && value.servers.count <= 24 && value.searchDomains.count <= 40
            && value.baselineServers.count <= 16 && value.baselineSearchDomains.count <= 16 && value.baselineDefaultSearchDomains.count <= 16
            && (value.servers + value.baselineServers).allSatisfy(NetworkValidation.isValidIPAddress)
            && (value.searchDomains + value.baselineSearchDomains + value.baselineDefaultSearchDomains).allSatisfy(NetworkValidation.isValidDomainName)
    }

    private struct Element<T: Decodable>: Decodable {
        let value: T?
        init(from decoder: any Decoder) { value = try? T(from: decoder) }
    }

    fileprivate struct Claims: Decodable {
        var journal: Journal
        var invalid = 0

        init(from decoder: any Decoder) throws {
            let c = try strictContainer(decoder, keyedBy: CodingKeys.self)
            let session = try c.decode(UUID.self, forKey: .session), owner = try c.decode(uid_t.self, forKey: .owner)
            self.init(session: session, owner: owner)
            func values<T: Decodable>(_ type: T.Type, _ key: CodingKeys) throws -> [T?] {
                try c.decode([Element<T>].self, forKey: key).map(\.value)
            }
            if c.contains(.physical) {
                journal.physical = checked(try c.decode(Element<Physical>.self, forKey: .physical).value, by: Journal.accepts)
            }
            if c.contains(.dnsWithdrawal) {
                journal.dnsWithdrawal = checked(try c.decode(Element<Withdrawal>.self, forKey: .dnsWithdrawal).value, by: Journal.accepts)
            }
            filter(domains: try values(String.self, .resolverDomains), changes: try values(ServiceChange.self, .serviceChanges),
                   rejects: try values(String.self, .ipv6Rejects), transports: try values(TransportRoute.self, .transportRoutes))
        }

        private init(session: UUID, owner: uid_t) { journal = Journal(session: session, owner: owner) }

        init(checking value: Journal) {
            self.init(session: value.session, owner: value.owner)
            if let physical = value.physical { journal.physical = checked(physical, by: Journal.accepts) }
            if let withdrawal = value.dnsWithdrawal { journal.dnsWithdrawal = checked(withdrawal, by: Journal.accepts) }
            filter(domains: value.resolverDomains, changes: value.serviceChanges, rejects: value.ipv6Rejects, transports: value.transportRoutes)
        }

        private mutating func checked<T>(_ value: T?, by rule: (T) -> Bool) -> T? {
            guard let value, rule(value) else { invalid += 1; return nil }
            return value
        }

        private mutating func filter(domains: [String?],
                                     changes: [ServiceChange?], rejects: [String?], transports: [TransportRoute?]) {
            func accepted<T>(_ values: [T?], cap: Int, validate: (T) -> Bool, equal: (T, T) -> Bool) -> [T] {
                var result = [T]()
                for (index, item) in values.enumerated() {
                    if index < cap, let item, validate(item), !result.contains(where: { equal($0, item) }) {
                        result.append(item)
                    } else { invalid += 1 }
                }
                return result
            }
            journal.resolverDomains = accepted(domains, cap: 32, validate: ResolverDirectory.validDomain, equal: ==)
            journal.serviceChanges = accepted(changes, cap: 4, validate: Journal.accepts) { $0.kind == $1.kind && $0.serviceID == $1.serviceID }
            journal.ipv6Rejects = accepted(rejects, cap: 2, validate: Journal.halves.contains, equal: ==)
            journal.transportRoutes = accepted(transports, cap: 4, validate: Journal.accepts, equal: ==)
        }
    }
}

package enum JournalRead: Sendable { case absent, loaded(Journal, invalidClaims: Int), unreadable(Message) }

package enum JournalStore {
    private static let limit = 65536

    package static func read(in root: StateRoot) -> JournalRead {
        read(in: root, ownedBy: root.systemOwner)
    }

    static func read(in root: StateRoot, ownedBy owner: FileOwner) -> JournalRead {
        do {
            let data = try root.withStateDirectory(create: false) {
                try SecureFile.readRegularFile(in: $0, name: StateRoot.journalName, owner: owner, mode: 0o600, maximumBytes: limit)
            }
            let claims = try StrictJSON.decode(Journal.Claims.self, from: data)
            return .loaded(claims.journal, invalidClaims: claims.invalid)
        } catch let error as SystemFailure where error.code == ENOENT { return .absent }
        catch { return .unreadable(Message(error)) }
    }

    package static func write(_ journal: Journal, durable: Bool, in root: StateRoot, holding lock: LifecycleLock) throws {
        guard Journal.Claims(checking: journal).invalid == 0 else { throw NetworkFailure.capacity }
        try writeEncoded(StrictJSON.encode(journal), durable: durable, in: root, holding: lock)
    }

    static func writeEncoded(_ data: Data, durable: Bool, in root: StateRoot, holding lock: LifecycleLock) throws {
        guard data.count <= limit else { throw NetworkFailure.capacity }
        try withExtendedLifetime(lock) {
            try root.withStateDirectory(create: true) {
                try AnchoredFileIO.writeOwnedRegularFileAtomically(data, in: $0, name: StateRoot.journalName, owner: root.systemOwner, durable: durable)
            }
        }
    }

    package static func remove(in root: StateRoot, holding lock: LifecycleLock) throws {
        do {
            try withExtendedLifetime(lock) {
                try root.withStateDirectory(create: false) { fd in
                    try AnchoredFileIO.removeFileIfPresent(in: fd, name: StateRoot.journalName)
                    guard fsync(fd) == 0 else { throw SystemFailure() }
                }
            }
        } catch let error as SystemFailure where error.code == ENOENT { return }
    }
}
