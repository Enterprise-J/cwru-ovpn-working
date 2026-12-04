import Darwin
import Foundation
import Model
import SystemAccess

package final class EventLog: Sendable {
    package static let maximumBytes = 5 * 1024 * 1024
    private static let recordLimit = 64 * 1024
    private let owner: Account, root: StateRoot

    package init(owner: Account, root: StateRoot) {
        self.owner = owner
        self.root = root
    }

    private struct Record: Encodable {
        let kind: String
        var timestamp = Date().formatted(.iso8601)
        var profilePath: Message?, name: Message?, isError: Bool?, isFatal: Bool?, phase: SessionPhase?, message: Message?
    }

    package func append(_ entry: LogEntry) {
        let record: Record = switch entry {
        case .sessionStart(let path): Record(kind: "session_start", profilePath: "\(path: path)")
        case .event(let name, let error, let fatal, let phase): Record(kind: "vpn_event", name: name, isError: error, isFatal: fatal, phase: phase)
        case .note(let message, let phase): Record(kind: "note", phase: phase, message: message)
        }
        func line(_ record: Record) throws -> Data {
            var bytes = try StrictJSON.encode(record)
            bytes.append(10)
            return bytes
        }
        do {
            let bytes = try line(record)
            let identity = FileOwner(uid: owner.uid, gid: owner.gid)
            try root.withUserState(of: owner, create: false) { directory in
                let name = StateRoot.eventLogName
                func withLockedFile<T>(_ body: (Int32) throws -> T) throws -> T {
                    let fd = try AnchoredFileIO.openOwnedRegularFileForAppend(in: directory, name: name, owner: identity)
                    defer { close(fd) }
                    try AnchoredFileIO.lock(fd, in: directory, name: name)
                    return try body(fd)
                }
                let replaced = try withLockedFile { fd in
                    let size = try SecureFile.regularFileInfo(fd, owner: identity, mode: 0o600).st_size
                    if size <= Self.maximumBytes - bytes.count {
                        try FileIO.writeAll(bytes, to: fd)
                        return false
                    }
                    let limit = Self.maximumBytes + Self.recordLimit
                    var saved = Data()
                    if size <= limit {
                        saved = Self.compacted(try FileIO.readAll(from: fd, maximumBytes: limit))
                        saved.append(try line(Record(kind: "note", message: "Event log reached its size limit and was compacted while retaining failure evidence.")))
                    }
                    try AnchoredFileIO.writeOwnedRegularFileAtomically(saved, in: directory, name: name, owner: identity)
                    return true
                }
                if replaced {
                    try withLockedFile { fd in
                        let size = try SecureFile.regularFileInfo(fd, owner: identity, mode: 0o600).st_size
                        if size <= Self.maximumBytes - bytes.count { try FileIO.writeAll(bytes, to: fd) }
                    }
                }
            }
        } catch { return }
    }

    private static func compacted(_ data: Data) -> Data {
        let session = Data(#""kind":"session_start""#.utf8)
        let error = Data(#""isError":true"#.utf8), fatal = Data(#""isFatal":true"#.utf8)
        let after = data.range(of: session, options: .backwards)?.lowerBound ?? data.startIndex
        let start = data[..<after].lastIndex(of: 10).map { $0 + 1 } ?? data.startIndex
        var result = Data(), firstFailure: Int?, index = start
        while let end = data[index...].firstIndex(of: 10) {
            let line = data[index...end]
            if end - index <= recordLimit {
                if firstFailure == nil, line.range(of: error) != nil || line.range(of: fatal) != nil { firstFailure = index }
                if end < start + maximumBytes / 5 || index >= data.endIndex - maximumBytes / 2 ||
                    firstFailure.map({ end < $0 + maximumBytes / 10 }) == true { result.append(line) }
            }
            index = end + 1
        }
        return result
    }

    package static func tail(for owner: Account, count: Int, in root: StateRoot) throws -> [String] {
        do {
            let bytes = try root.withUserState(of: owner, create: false) {
                try SecureFile.readRegularFile(in: $0, name: StateRoot.eventLogName, owner: FileOwner(uid: owner.uid, gid: owner.gid),
                                               mode: 0o600, maximumBytes: maximumBytes + recordLimit)
            }
            guard !bytes.isEmpty else { return [] }
            var lines = bytes.split(separator: 10, omittingEmptySubsequences: false)[...]
            if bytes.last == 10 { lines = lines.dropLast() }
            return try lines.suffix(count).map {
                guard let line = String(validating: $0, as: UTF8.self) else { throw JSONFault.encoding }
                return line
            }
        } catch let error as SystemFailure where error.code == ENOENT { return [] }
    }
}
