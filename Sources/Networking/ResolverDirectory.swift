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
        NetworkValidation.isValidDomainName(domain) && (try? AnchoredFileIO.validateComponent(domain)) != nil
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

    private enum File {
        case missing, managed(Data), independent(Data?), partial

        var isIndependent: Bool { if case .independent = self { true } else { false } }

        var independentServers: [String]? {
            guard case .independent(let data?) = self, let contents = String(data: data, encoding: .utf8) else { return nil }
            return contents.split(whereSeparator: \.isNewline).compactMap { line in
                let fields = line.split { $0 == " " || $0 == "\t" }
                guard fields.count >= 2, fields[0] == "nameserver" else { return nil }
                let ip = String(fields[1])
                return NetworkValidation.isValidIPAddress(ip) ? ip : nil
            }
        }
    }

    private func file(_ name: String, in fd: Int32, staged: Bool = false) throws -> File {
        let file = openat(fd, name, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW)
        if file == -1 {
            if errno == ENOENT { return .missing }
            if errno == ELOOP { return .independent(nil) }
            throw SystemFailure()
        }
        defer { close(file) }
        let info: stat
        do { info = try SecureFile.regularFileInfo(file, owner: nil) }
        catch {
            var object = stat()
            guard fstat(file, &object) == 0 else { throw SystemFailure() }
            if object.st_mode & S_IFMT != S_IFREG || object.st_nlink != 1 || object.st_mode & 0o022 != 0 { return .independent(nil) }
            throw error
        }
        guard info.st_size <= Self.maximumFileBytes else { return .independent(nil) }
        let data = try FileIO.readAll(from: file, maximumBytes: Self.maximumFileBytes)
        let mode = info.st_mode & 0o7777
        let owned = info.st_uid == root.systemOwner.uid && info.st_gid == root.systemOwner.gid
        if owned && (mode == 0o644 || (staged && name.hasSuffix(".tmp") && mode == 0o600)) {
            if data.starts(with: (Self.marker + "\n").utf8) { return .managed(data) }
            if staged, data.count < Self.marker.utf8.count, Self.marker.utf8.starts(with: data) { return .partial }
        }
        return .independent(data)
    }

    private func names(_ fd: Int32) throws -> [String] {
        let listed = try AnchoredFileIO.names(in: fd, maximumEntries: 1025)
        guard listed.count <= 1024 else {
            throw NetworkFailure("/etc/resolver holds more than 1,024 entries, so its files cannot be checked.")
        }
        return listed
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
                for name in try names(fd) {
                    if let domain = stagedDomain(name) {
                        if case .independent = try file(name, in: fd, staged: true), case .independent = try file(domain, in: fd) {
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
            switch try file(domain, in: fd) {
            case .missing: .missing
            case .managed(let data) where data == contents: .matching
            default: .different
            }
        } ?? .missing
    }

    package func unmanagedServers(for domain: String) throws -> [String]? {
        try check(domain)
        return try directory { try file(domain, in: $0).independentServers } ?? nil
    }

    private func conflict(_ name: String) -> NetworkFailure {
        NetworkFailure("A resolver file for '\(host: name)' already exists and was not created by cwru-ovpn. Remove or back up /etc/resolver/\(host: name) and reconnect.")
    }

    func recover(_ fd: Int32) throws {
        for staged in try names(fd).sorted() {
            guard let domain = stagedDomain(staged) else { continue }
            switch try file(staged, in: fd, staged: true) {
            case .missing: continue
            case .managed where staged.hasSuffix(".remove"):
                if case .missing = try file(domain, in: fd) {
                    try AnchoredFileIO.rename(staged, in: fd, to: domain, in: fd, exchange: false)
                    continue
                }
            case .managed, .partial: break
            case .independent:
                switch try file(domain, in: fd) {
                case .missing:
                    try AnchoredFileIO.rename(staged, in: fd, to: domain, in: fd, exchange: false)
                    continue
                case .managed: try AnchoredFileIO.rename(staged, in: fd, to: domain, in: fd, exchange: true)
                default: continue
                }
            }
            try AnchoredFileIO.removeFileIfPresent(in: fd, name: staged)
        }
    }

    func verifyExchange(domain: String, staged: String, in fd: Int32) throws {
        do {
            guard case .managed = try file(staged, in: fd) else { throw conflict(domain) }
        } catch {
            try AnchoredFileIO.rename(staged, in: fd, to: domain, in: fd, exchange: true)
            try AnchoredFileIO.removeFileIfPresent(in: fd, name: staged)
            throw error
        }
        try AnchoredFileIO.removeFileIfPresent(in: fd, name: staged)
    }

    package func install(_ domains: [String], nameServers: [String]) throws -> Bool {
        guard domains.isEmpty || !nameServers.isEmpty else { throw NetworkFailure("The fixed scoped DNS policy has no DNS servers.") }
        return try directory(create: !domains.isEmpty) { fd in
            try recover(fd)
            var pending = [(String, Data)]()
            for domain in domains.uniqued() {
                try check(domain)
                let data = contents(domain: domain, nameServers: nameServers)
                guard data.count <= Self.maximumFileBytes else { throw NetworkFailure.capacity }
                switch try file(domain, in: fd) {
                case .missing: pending.append((domain, data))
                case .managed(let old): if old != data { pending.append((domain, data)) }
                default: throw conflict(domain)
                }
            }
            for (name, data) in pending {
                try Task.checkCancellation()
                let staged = try AnchoredFileIO.stageFile(data, in: fd, for: name, owner: root.systemOwner, mode: 0o644)
                do { try AnchoredFileIO.rename(staged, in: fd, to: name, in: fd, exchange: false) }
                catch let e as SystemFailure where e.code == EEXIST {
                    do {
                        guard case .managed = try file(name, in: fd) else { throw conflict(name) }
                        try AnchoredFileIO.rename(staged, in: fd, to: name, in: fd, exchange: true)
                    } catch {
                        try AnchoredFileIO.removeFileIfPresent(in: fd, name: staged)
                        throw error
                    }
                    try verifyExchange(domain: name, staged: staged, in: fd)
                }
            }
            return !pending.isEmpty
        } ?? false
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

    package func remove(_ domains: [String]) throws -> [String] {
        try directory { fd in
            try recover(fd)
            var removed = [String]()
            for domain in domains.uniqued() {
                try check(domain)
                guard case .managed(let original) = try file(domain, in: fd) else { continue }
                try Task.checkCancellation()
                let staged = ".\(domain).\(UUID().uuidString).remove"
                try AnchoredFileIO.rename(domain, in: fd, to: staged, in: fd, exchange: false)
                try verifyRemoval(domain: domain, staged: staged, original: original, in: fd)
                removed.append(domain)
            }
            return removed
        } ?? []
    }
}
