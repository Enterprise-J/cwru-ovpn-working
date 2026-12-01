import Darwin
import Foundation

package enum SecureFile {
    private static let readFlags = O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC

    @discardableResult
    package static func regularFileInfo(_ descriptor: Int32, owner: FileOwner?, mode: mode_t? = nil) throws -> stat {
        try regularFileInfo(descriptor, uid: owner?.uid, gid: owner?.gid, mode: mode)
    }

    private static func regularFileInfo(_ descriptor: Int32, uid: uid_t?, gid: gid_t?, mode: mode_t?) throws -> stat {
        let info = try FileIO.info(descriptor)
        guard info.st_mode & S_IFMT == S_IFREG else { throw SystemFailure(EFTYPE) }
        guard info.st_nlink == 1 else { throw SystemFailure(EMLINK) }
        guard uid.map({ info.st_uid == $0 }) ?? true, gid.map({ info.st_gid == $0 }) ?? true,
              mode.map({ info.st_mode & 0o7777 == $0 }) ?? true,
              info.st_mode & 0o022 == 0 else { throw SystemFailure(EPERM) }
        try FileIO.assertNoModifyingACL(descriptor)
        return info
    }

    private static func read(owning descriptor: Int32, uid: uid_t?, gid: gid_t?, mode: mode_t?, maximumBytes: Int) throws -> Data {
        _ = try FileIO.checked(descriptor)
        defer { close(descriptor) }
        let info = try regularFileInfo(descriptor, uid: uid, gid: gid, mode: mode)
        guard info.st_size <= maximumBytes else { throw SystemFailure(EFBIG) }
        return try FileIO.readAll(from: descriptor, maximumBytes: maximumBytes)
    }

    package static func readRegularFile(in directory: Int32, name: String, owner: FileOwner?, mode: mode_t? = nil,
                                        maximumBytes: Int) throws -> Data {
        try AnchoredFileIO.validateComponent(name)
        return try read(owning: openat(directory, name, readFlags), uid: owner?.uid, gid: owner?.gid, mode: mode,
                        maximumBytes: maximumBytes)
    }

    package static func readRegularFile(at url: URL, uid: uid_t? = nil, gid: gid_t? = nil, mode: mode_t? = nil,
                                        maximumBytes: Int) throws -> Data {
        let path = url.path(percentEncoded: false)
        guard !path.utf8.contains(0) else { throw SystemFailure(EINVAL) }
        return try read(owning: open(path, readFlags), uid: uid, gid: gid, mode: mode, maximumBytes: maximumBytes)
    }
}
