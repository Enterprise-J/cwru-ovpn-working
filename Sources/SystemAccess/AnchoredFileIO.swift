import Darwin
import Foundation

package enum AnchoredFileIO {
    private static let directoryFlags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC

    package static func validateComponent(_ name: String) throws {
        guard !name.isEmpty, name != ".", name != "..", !name.utf8.contains(0), !name.utf8.contains(47) else {
            throw SystemFailure(EINVAL)
        }
    }

    private static func decide(_ descriptor: Int32, uid: uid_t, gid: gid_t?, mode: mode_t?) throws {
        let info = try FileIO.info(descriptor)
        guard info.st_uid == uid, gid.map({ info.st_gid == $0 }) ?? true, info.st_mode & 0o022 == 0,
              mode.map({ info.st_mode & 0o7777 == $0 }) ?? true else { throw SystemFailure(EPERM) }
        try FileIO.assertNoModifyingACL(descriptor)
    }

    package static func withAncestor<T>(at directory: URL, systemOwner: FileOwner, _ body: (Int32) throws -> T) throws -> T {
        let path = directory.path(percentEncoded: false)
        guard path.hasPrefix("/") else { throw SystemFailure(EINVAL) }
        var descriptor = try FileIO.checked(open("/", directoryFlags))
        defer { close(descriptor) }
        try decide(descriptor, uid: FileOwner.root.uid, gid: nil, mode: nil)
        var owner = FileOwner.root.uid
        for component in path.split(separator: "/") {
            let name = String(component)
            try validateComponent(name)
            let child = try FileIO.checked(openat(descriptor, name, directoryFlags))
            close(descriptor)
            descriptor = child
            if owner != systemOwner.uid, try FileIO.info(child).st_uid == systemOwner.uid { owner = systemOwner.uid }
            try decide(child, uid: owner, gid: nil, mode: nil)
        }
        return try body(descriptor)
    }

    private static func openDirectory<T>(in parent: Int32, name: String, owner: FileOwner, mode: mode_t?,
                                         createdMode: mode_t?, _ body: (Int32) throws -> T) throws -> T {
        let descriptor = try FileIO.checked(openat(parent, name, directoryFlags))
        defer { close(descriptor) }
        if let createdMode {
            guard try FileIO.info(descriptor).st_uid == geteuid() else { throw SystemFailure(EPERM) }
            try setOwner(owner, mode: createdMode, on: descriptor)
        }
        try decide(descriptor, uid: owner.uid, gid: owner.gid, mode: mode)
        return try body(descriptor)
    }

    package static func withExistingDirectory<T>(in parent: Int32, name: String, owner: FileOwner,
                                                 _ body: (Int32) throws -> T) throws -> T {
        try validateComponent(name)
        return try openDirectory(in: parent, name: name, owner: owner, mode: nil, createdMode: nil, body)
    }

    package static func withDirectory<T>(in parent: Int32, name: String, owner: FileOwner, mode: mode_t,
                                         create: Bool, _ body: (Int32) throws -> T) throws -> T {
        try validateComponent(name)
        var createdMode: mode_t?
        if create {
            if mkdirat(parent, name, mode) == 0 { createdMode = mode }
            else if errno != EEXIST { throw SystemFailure() }
        }
        return try openDirectory(in: parent, name: name, owner: owner, mode: mode, createdMode: createdMode, body)
    }

    private static func setOwner(_ owner: FileOwner, mode: mode_t, on descriptor: Int32) throws {
        try FileIO.checked(fchown(descriptor, owner.uid, owner.gid))
        try FileIO.checked(fchmod(descriptor, mode))
    }

    static func openOwnedFile(in directory: Int32, name: String, owner: FileOwner, flags: Int32) throws -> Int32 {
        try validateComponent(name)
        let access = flags | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC
        var descriptor = openat(directory, name, access | O_CREAT | O_EXCL, 0o600)
        let created = descriptor >= 0
        if !created {
            guard errno == EEXIST else { throw SystemFailure() }
            descriptor = try FileIO.checked(openat(directory, name, access))
        }
        do {
            if created { try setOwner(owner, mode: 0o600, on: descriptor) }
            try SecureFile.regularFileInfo(descriptor, owner: owner, mode: 0o600)
            return descriptor
        } catch {
            close(descriptor)
            throw error
        }
    }

    package static func openOwnedRegularFileForAppend(in directory: Int32, name: String, owner: FileOwner) throws -> Int32 {
        try openOwnedFile(in: directory, name: name, owner: owner, flags: O_RDWR | O_APPEND)
    }

    static func verifyLinked(_ descriptor: Int32, in directory: Int32, name: String) throws {
        let info = try FileIO.info(descriptor)
        var linked = stat()
        try FileIO.checked(fstatat(directory, name, &linked, AT_SYMLINK_NOFOLLOW))
        guard linked.st_ino == info.st_ino, linked.st_dev == info.st_dev, info.st_nlink == 1 else {
            throw SystemFailure(ESTALE)
        }
    }

    package static func writeOwnedRegularFileAtomically(_ data: Data, in directory: Int32, name: String,
                                                        owner: FileOwner, mode: mode_t = 0o600,
                                                        durable: Bool = false) throws {
        try replace(data, in: directory, name: name, owner: owner, mode: mode,
                    sync: durable ? { fd in _ = try FileIO.checked(fcntl(fd, F_FULLFSYNC)) } : nil)
    }

    static func replace(_ data: Data, in directory: Int32, name: String, owner: FileOwner, mode: mode_t,
                        sync: ((Int32) throws -> Void)?) throws {
        try validateComponent(name)
        let existing = openat(directory, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        if existing >= 0 {
            defer { close(existing) }
            let info = try SecureFile.regularFileInfo(existing, owner: owner, mode: mode)
            if sync == nil, info.st_size == data.count, try FileIO.readAll(from: existing, maximumBytes: data.count) == data {
                try verifyLinked(existing, in: directory, name: name)
                return
            }
        } else if errno != ENOENT { throw SystemFailure() }
        let temporary = ".\(name).\(UUID().uuidString).tmp"
        let descriptor = try FileIO.checked(openat(directory, temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode))
        defer { close(descriptor) }
        do {
            try setOwner(owner, mode: mode, on: descriptor)
            try SecureFile.regularFileInfo(descriptor, owner: owner, mode: mode)
            try FileIO.writeAll(data, to: descriptor)
            try sync?(descriptor)
            try FileIO.checked(renameat(directory, temporary, directory, name))
        } catch {
            _ = try removeFileIfPresent(in: directory, name: temporary)
            throw error
        }
        try verifyLinked(descriptor, in: directory, name: name)
        if sync != nil { try FileIO.checked(fsync(directory)) }
    }

    @discardableResult
    package static func removeFileIfPresent(in directory: Int32, name: String) throws -> Bool {
        try validateComponent(name)
        if unlinkat(directory, name, 0) == 0 { return true }
        if errno == ENOENT { return false }
        throw SystemFailure()
    }

    package static func removeEmptyDirectory(in directory: Int32, name: String) throws {
        try validateComponent(name)
        try FileIO.checked(unlinkat(directory, name, AT_REMOVEDIR))
    }

    package static func names(in directory: Int32, maximumEntries: Int) throws -> [String] {
        let descriptor = try FileIO.checked(openat(directory, ".", directoryFlags))
        guard let stream = fdopendir(descriptor) else {
            let failure = SystemFailure()
            close(descriptor)
            throw failure
        }
        defer { closedir(stream) }
        var names = [String]()
        while true {
            errno = 0
            guard let entry = readdir(stream) else {
                if errno != 0 { throw SystemFailure() }
                return names
            }
            let length = Int(entry.pointee.d_namlen)
            let name = withUnsafeBytes(of: &entry.pointee.d_name) { String(bytes: $0.prefix(length), encoding: .utf8) }
            guard let name else { throw SystemFailure(EILSEQ) }
            if name == "." || name == ".." { continue }
            guard names.count < maximumEntries else { throw SystemFailure(EFBIG) }
            names.append(name)
        }
    }
}
