import Darwin
import Foundation
import Model
import SystemAccess

package enum StatusRead: Sendable { case absent, loaded(StatusProjection), invalid(Message) }

package enum StatusStore {
    package static let maximumBytes = 16 * 1024

    package static func read(for owner: Account, in root: StateRoot) -> StatusRead {
        do {
            let data = try root.withUserState(of: owner, create: false) {
                try SecureFile.readRegularFile(in: $0, name: StateRoot.statusName, owner: FileOwner(uid: owner.uid, gid: owner.gid),
                                               mode: 0o600, maximumBytes: maximumBytes)
            }
            return .loaded(try StrictJSON.decode(StatusProjection.self, from: data))
        } catch let error as SystemFailure where error.code == ENOENT { return .absent }
        catch { return .invalid(Message(error)) }
    }

    package static func write(_ projection: StatusProjection, for owner: Account, in root: StateRoot) throws {
        let data = try StrictJSON.encode(projection)
        guard data.count <= maximumBytes else { throw NetworkFailure("The status file is too large.") }
        try root.withUserState(of: owner, create: false) {
            try AnchoredFileIO.writeOwnedRegularFileAtomically(data, in: $0, name: StateRoot.statusName, owner: FileOwner(uid: owner.uid, gid: owner.gid))
        }
    }

    package static func remove(for owner: Account, in root: StateRoot) {
        _ = try? root.withUserState(of: owner, create: false) { try AnchoredFileIO.removeFileIfPresent(in: $0, name: StateRoot.statusName) }
    }
}
