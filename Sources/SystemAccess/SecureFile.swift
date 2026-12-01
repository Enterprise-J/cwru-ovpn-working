import Darwin
import Foundation

package enum SecureFile {
    @discardableResult
    package static func regularFileInfo(_ descriptor: Int32, owner: FileOwner?, mode: mode_t? = nil) throws -> stat {
        let info = try FileIO.info(descriptor)
        guard info.st_mode & S_IFMT == S_IFREG else { throw SystemFailure(EFTYPE) }
        guard info.st_nlink == 1 else { throw SystemFailure(EMLINK) }
        guard owner.map({ info.st_uid == $0.uid && info.st_gid == $0.gid }) ?? true,
              mode.map({ info.st_mode & 0o7777 == $0 }) ?? true,
              info.st_mode & 0o022 == 0 else { throw SystemFailure(EPERM) }
        try FileIO.assertNoModifyingACL(descriptor)
        return info
    }

    package static func readRegularFile(in directory: Int32, name: String, owner: FileOwner?, mode: mode_t? = nil,
                                        maximumBytes: Int) throws -> Data {
        try AnchoredFileIO.validateComponent(name)
        let descriptor = try FileIO.checked(openat(directory, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC))
        defer { close(descriptor) }
        let info = try regularFileInfo(descriptor, owner: owner, mode: mode)
        guard info.st_size <= maximumBytes else { throw SystemFailure(EFBIG) }
        return try FileIO.readAll(from: descriptor, maximumBytes: maximumBytes)
    }
}
