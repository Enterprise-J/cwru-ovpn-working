import Darwin
import Foundation
import Model
import SystemAccess

package enum ResolverFileStatus: Equatable, Sendable { case missing, matching, different }

package struct ResolverScan: Sendable {
    package var managed = [String: Data]()
    package var independent = [String: [String]]()
    var stagedDomains = Set<String>()
    package var conflicts = [String: String]()
    package var failure: Message?

    var domainsToRecover: [String] { Set(managed.keys).union(stagedDomains).sorted() }
}

package struct ResolverDirectory: Sendable {
    package static let marker = "# Managed by cwru-ovpn; removed on disconnect. Do not edit."
    package static let maximumFileBytes = 4096
    private let root: StateRoot
    package init(root: StateRoot) { self.root = root }

    static func validDomain(_ domain: String) -> Bool {
        domain.utf8.count <= 210 && NetworkValidation.isValidDomainName(domain) && (try? AnchoredFileIO.validateComponent(domain)) != nil
    }

    private func directory<T>(create: Bool = false, _ body: (Int32) throws -> T) throws -> T? {
        let url = root.resolverDirectory
        return try AnchoredFileIO.withAncestor(at: url.deletingLastPathComponent(), systemOwner: root.systemOwner, requireSystemOwner: true) { parent in
            var entered = false
            do {
                return try AnchoredFileIO.withExistingDirectory(in: parent, name: url.lastPathComponent, owner: root.systemOwner) {
                    entered = true
                    return try body($0)
                }
            } catch let e as SystemFailure where e.code == ENOENT && !entered {
                guard create else { return nil }
                return try AnchoredFileIO.withDirectory(in: parent, name: url.lastPathComponent, owner: root.systemOwner, mode: 0o755, create: true, body)
            }
        }
    }

    static func bytes(domain: String, servers: [String]) -> Data {
        Data(([marker] + servers.map { "nameserver \($0)" } + ["domain \(domain)", "search_order 1", ""]).joined(separator: "\n").utf8)
    }

    package func contents(domain: String, nameServers: [String]) -> Data { Self.bytes(domain: domain, servers: nameServers) }

    static func nameServers(in data: Data) -> [String] {
        DNSPublication.addresses(data.split(whereSeparator: { $0 == 10 || $0 == 13 }).compactMap { line in
            let fields = line.split(maxSplits: 2) { $0 == 32 || $0 == 9 }
            guard fields.count >= 2, fields[0].elementsEqual("nameserver".utf8) else { return nil }
            return String(validating: fields[1], as: UTF8.self)
        })
    }

    private enum File {
        case missing, managed(Data), independent(Data?), partial

        var isIndependent: Bool { if case .independent = self { true } else { false } }

        var independentServers: [String]? {
            guard case .independent(let data?) = self else { return nil }
            return ResolverDirectory.nameServers(in: data)
        }
    }

    private func file(_ name: String, in fd: Int32, staged: Bool = false) throws -> File {
        let file = openat(fd, name, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW)
        if file == -1 {
            if errno == ENOENT { return .missing }
            if errno == ELOOP || errno == EOPNOTSUPP { return .independent(nil) }
            throw SystemFailure()
        }
        defer { close(file) }
        let info: stat
        do { info = try SecureFile.regularFileInfo(file, owner: root.systemOwner) }
        catch let error as SystemFailure where [EFTYPE, EMLINK, EPERM].contains(error.code) { return .independent(nil) }
        let mode = info.st_mode & 0o7777
        guard info.st_size <= Self.maximumFileBytes, mode == 0o644 || (staged && name.hasSuffix(".tmp") && mode == 0o600) else {
            return .independent(nil)
        }
        let data = try FileIO.readAll(from: file, maximumBytes: Self.maximumFileBytes)
        if data.starts(with: (Self.marker + "\n").utf8) { return .managed(data) }
        if staged && Self.marker.utf8.starts(with: data) { return .partial }
        return .independent(data)
    }

    private var directoryFull: NetworkFailure {
        NetworkFailure("Installing these resolver files would exceed the 1,024-entry directory limit.")
    }

    private func names(_ fd: Int32) throws -> [[UInt8]: String] {
        let listed = try AnchoredFileIO.names(in: fd, maximumEntries: 1025)
        guard listed.count <= 1024 else {
            throw NetworkFailure("/etc/resolver holds more than 1,024 entries, so its files cannot be checked.")
        }
        return Dictionary(uniqueKeysWithValues: listed.map { (Array($0.utf8), $0) })
    }

    private func listedFile(_ domain: String, in fd: Int32, names: [[UInt8]: String]) throws -> File {
        guard let stored = names[Array(domain.utf8)] else { return .missing }
        return try file(stored, in: fd)
    }

    private func stagedDomain(_ name: String) -> String? {
        let parts = name.utf8.split(separator: 46, omittingEmptySubsequences: false)
        guard parts.count >= 4, parts[0].isEmpty, let suffix = parts.last,
              suffix.elementsEqual("tmp".utf8) || suffix.elementsEqual("remove".utf8) else { return nil }
        let uuid = parts[parts.count - 2]
        guard uuid.count == 36, UUID(uuidString: String(decoding: uuid, as: UTF8.self)) != nil else { return nil }
        let domain = String(decoding: Array(parts.dropFirst().dropLast(2).joined(separator: [46])), as: UTF8.self)
        return Self.validDomain(domain) ? domain : nil
    }

    package func scan() -> ResolverScan {
        var scan = ResolverScan()
        do {
            _ = try directory { fd in
                let listed = try names(fd)
                for name in listed.values {
                    if let domain = stagedDomain(name) {
                        if case .independent = try file(name, in: fd, staged: true), case .independent = try listedFile(domain, in: fd, names: listed) {
                            scan.conflicts[name] = domain
                        } else { scan.stagedDomains.insert(domain) }
                    } else if Self.validDomain(name) {
                        switch try file(name, in: fd) {
                        case .managed(let bytes): scan.managed[name] = bytes
                        case let entry where entry.isIndependent: scan.independent[name] = entry.independentServers ?? []
                        default: break
                        }
                    }
                }
            }
        } catch { scan.failure = Message(error) }
        return scan
    }

    private func check(_ domain: String) throws {
        guard Self.validDomain(domain) else { throw NetworkFailure("The resolver domain is invalid.") }
    }

    package func status(of domain: String, expecting contents: Data) throws -> ResolverFileStatus {
        try check(domain)
        return try directory { fd -> ResolverFileStatus in
            switch try listedFile(domain, in: fd, names: names(fd)) {
            case .missing: .missing
            case .managed(let data) where data == contents: .matching
            default: .different
            }
        } ?? .missing
    }

    package func unmanagedServers(for domain: String) throws -> [String]? {
        try check(domain)
        return try directory { fd in
            try listedFile(domain, in: fd, names: names(fd)).independentServers
        } ?? nil
    }

    private func conflict(_ name: String) -> NetworkFailure {
        NetworkFailure("A resolver file for '\(host: name)' already exists and was not created by cwru-ovpn. Remove or back up /etc/resolver/\(host: name) and reconnect.")
    }

    struct RecoveryResult {
        var names: [[UInt8]: String]
        var removed = [String]()
        var firstError: (any Error)?
    }

    func recover(_ fd: Int32, changed: () -> Void) throws -> RecoveryResult {
        var result = try RecoveryResult(names: names(fd))
        for name in result.names.values.sorted(by: { $0.utf8.lexicographicallyPrecedes($1.utf8) }) {
            try Task.checkCancellation()
            do { try recover(name, in: fd, result: &result, changed: changed) }
            catch is CancellationError { throw CancellationError() }
            catch { if result.firstError == nil { result.firstError = error } }
        }
        return result
    }

    private func recover(_ name: String, in fd: Int32, result: inout RecoveryResult, changed: () -> Void) throws {
        guard let domain = stagedDomain(name) else {
            if Self.validDomain(name), name != NetworkValidation.normalizedDomain(name),
               try removeManaged(name, in: fd, changed: changed) {
                result.names[Array(name.utf8)] = nil
                result.removed.append(name)
            }
            return
        }
        func moveBack() throws {
            try Task.checkCancellation()
            changed()
            try AnchoredFileIO.rename(name, in: fd, to: domain, in: fd, exchange: false)
            result.names[Array(name.utf8)] = nil
            result.names[Array(domain.utf8)] = domain
        }
        switch try file(name, in: fd, staged: true) {
        case .missing: return
        case .managed where name.hasSuffix(".remove") && domain == NetworkValidation.normalizedDomain(domain):
            if case .missing = try listedFile(domain, in: fd, names: result.names) { try moveBack(); return }
        case .managed, .partial: break
        case .independent:
            switch try listedFile(domain, in: fd, names: result.names) {
            case .missing: try moveBack(); return
            case .managed:
                try Task.checkCancellation()
                changed()
                try AnchoredFileIO.rename(name, in: fd, to: domain, in: fd, exchange: true)
                result.removed.append(domain)
                try AnchoredFileIO.removeFileIfPresent(in: fd, name: name)
                result.names[Array(name.utf8)] = nil
                return
            default: return
            }
        }
        try Task.checkCancellation()
        try AnchoredFileIO.removeFileIfPresent(in: fd, name: name)
        result.names[Array(name.utf8)] = nil
    }

    func verifyExchange(domain: String, staged: String, in fd: Int32) throws {
        do {
            guard case .managed = try file(staged, in: fd) else { throw conflict(domain) }
        } catch {
            try AnchoredFileIO.rename(staged, in: fd, to: domain, in: fd, exchange: true)
            try discard(staged, in: fd, after: error)
        }
        try AnchoredFileIO.removeFileIfPresent(in: fd, name: staged)
    }

    private func discard(_ staged: String, in fd: Int32, after error: any Error) throws -> Never {
        try FileIO.withCleanup({ throw error }, cleanup: { _ = try AnchoredFileIO.removeFileIfPresent(in: fd, name: staged) })
    }

    package func install(_ domains: [String], nameServers: [String]) throws -> Bool {
        var changed = false
        try install(domains, nameServers: DNSPublication.addresses(nameServers)) { changed = true }
        return changed
    }

    func install(_ domains: [String], nameServers: [String], changed: () -> Void) throws {
        guard domains.isEmpty || !nameServers.isEmpty else { throw NetworkFailure("The fixed scoped DNS policy has no DNS servers.") }
        try Task.checkCancellation()
        _ = try directory(create: !domains.isEmpty) { fd in
            let recovery = try recover(fd, changed: changed)
            if let error = recovery.firstError { throw error }
            var pending = [(domain: String, data: Data, replacing: Bool)]()
            var visited = Set<String>()
            for domain in domains {
                try check(domain)
                guard domain == NetworkValidation.normalizedDomain(domain) else { throw NetworkFailure("The resolver domain is invalid.") }
                guard visited.insert(domain).inserted else { continue }
                let data = contents(domain: domain, nameServers: nameServers)
                guard data.count <= Self.maximumFileBytes else { throw NetworkFailure.capacity }
                switch try listedFile(domain, in: fd, names: recovery.names) {
                case .missing: pending.append((domain, data, false))
                case .managed(let old):
                    if old != data { pending.append((domain, data, true)) }
                default: throw conflict(domain)
                }
            }
            guard recovery.names.count + pending.count <= 1024 else { throw directoryFull }
            for (name, data, replacing) in pending {
                try Task.checkCancellation()
                let staged = try AnchoredFileIO.stageFile(data, in: fd, for: name, owner: root.systemOwner, mode: 0o644)
                do {
                    try Task.checkCancellation()
                    changed()
                    try AnchoredFileIO.rename(staged, in: fd, to: name, in: fd, exchange: replacing)
                } catch let error as SystemFailure where !replacing && error.code == EEXIST {
                    try discard(staged, in: fd, after: conflict(name))
                } catch { try discard(staged, in: fd, after: error) }
                if replacing { try verifyExchange(domain: name, staged: staged, in: fd) }
            }
        }
    }

    func verifyRemoval(domain: String, staged: String, original: Data, in fd: Int32) throws {
        do {
            guard case .managed(original) = try file(staged, in: fd) else { throw conflict(domain) }
        } catch {
            try AnchoredFileIO.rename(staged, in: fd, to: domain, in: fd, exchange: false)
            throw error
        }
        try AnchoredFileIO.removeFileIfPresent(in: fd, name: staged)
    }

    private func removeManaged(_ domain: String, in fd: Int32, changed: () -> Void) throws -> Bool {
        guard case .managed(let original) = try file(domain, in: fd) else { return false }
        try Task.checkCancellation()
        let staged = ".\(domain).\(UUID().uuidString).remove"
        changed()
        try AnchoredFileIO.rename(domain, in: fd, to: staged, in: fd, exchange: false)
        try verifyRemoval(domain: domain, staged: staged, original: original, in: fd)
        return true
    }

    package func remove(_ domains: [String]) throws -> [String] {
        try remove(domains, changed: {})
    }

    @discardableResult
    func remove(_ domains: [String], changed: () -> Void) throws -> [String] {
        try directory { fd in
            var recovery = try recover(fd, changed: changed)
            var visited = Set<[UInt8]>()
            for domain in domains {
                try Task.checkCancellation()
                do {
                    try check(domain)
                    let bytes = Array(domain.utf8)
                    if visited.insert(bytes).inserted, domain == NetworkValidation.normalizedDomain(domain), recovery.names[bytes] != nil,
                       try removeManaged(domain, in: fd, changed: changed) {
                        recovery.removed.append(domain)
                    }
                } catch is CancellationError { throw CancellationError() }
                catch { if recovery.firstError == nil { recovery.firstError = error } }
            }
            if let error = recovery.firstError { throw error }
            return recovery.removed
        } ?? []
    }
}
