import Darwin
import Foundation

package enum AnchoredFileIO {
    private static let directoryFlags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC

    package static func validateComponent(_ name: String) throws {
        guard !name.isEmpty, name != ".", name != "..", !name.utf8.contains(0), !name.utf8.contains(47) else {
            throw SystemFailure(EINVAL)
        }
    }

    package static func containsEntry(in directory: Int32, name: String) throws -> Bool {
        try validateComponent(name)
        var info = stat()
        if fstatat(directory, name, &info, AT_SYMLINK_NOFOLLOW) == 0 { return true }
        if errno == ENOENT { return false }
        throw SystemFailure()
    }

    private static func decide(_ descriptor: Int32, info: stat, uid: uid_t, gid: gid_t?, mode: mode_t?) throws {
        guard info.st_uid == uid, gid.map({ info.st_gid == $0 }) ?? true, info.st_mode & 0o022 == 0,
              mode.map({ info.st_mode & 0o7777 == $0 }) ?? true else { throw SystemFailure(EPERM) }
        try FileIO.assertNoModifyingACL(descriptor)
    }

    package static func withAncestor<T>(at directory: URL, systemOwner: FileOwner, requireSystemOwner: Bool = false,
                                        _ body: (Int32) throws -> T) throws -> T {
        let path = directoryPath(directory).utf8
        guard path.first == 47 else { throw SystemFailure(EINVAL) }
        var descriptor = try FileIO.checked(open("/", directoryFlags))
        defer { close(descriptor) }
        var info = try FileIO.info(descriptor)
        var owner = FileOwner.root.uid
        var names = path.split(separator: 47).makeIterator()
        var name = names.next()
        while true {
            let last = name == nil && requireSystemOwner
            try decide(descriptor, info: info, uid: last ? systemOwner.uid : owner,
                       gid: last ? systemOwner.gid : nil, mode: nil)
            guard let component = name else { break }
            let childName = String(decoding: component, as: UTF8.self)
            try validateComponent(childName)
            let child = try FileIO.checked(openat(descriptor, childName, directoryFlags))
            close(descriptor)
            descriptor = child
            name = names.next()
            info = try FileIO.info(child)
            if info.st_uid == systemOwner.uid { owner = systemOwner.uid }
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
        try decide(descriptor, info: FileIO.info(descriptor), uid: owner.uid, gid: owner.gid, mode: mode)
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

    package static func lock(_ descriptor: Int32, in directory: Int32, name: String) throws {
        try FileIO.checked(flock(descriptor, LOCK_EX | LOCK_NB))
        try verifyLinked(descriptor, in: directory, name: name)
    }

    private static func verifyLinked(_ descriptor: Int32, in directory: Int32, name: String) throws {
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
        try replace(data, in: directory, name: name, owner: owner, mode: mode, sync: fileSync(durable: durable))
    }

    static func replace(_ data: Data, in directory: Int32, name: String, owner: FileOwner, mode: mode_t,
                        sync: ((Int32) throws -> Void)?) throws {
        try validateComponent(name)
        let existing = openat(directory, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        if existing >= 0 {
            defer { close(existing) }
            try SecureFile.regularFileInfo(existing, owner: owner, mode: mode)
        } else if errno != ENOENT { throw SystemFailure() }
        _ = try stage(data, in: directory, for: name, owner: owner, mode: mode, sync: sync, replace: true)
        if sync != nil { try FileIO.checked(fsync(directory)) }
    }

    package static func stageFile(_ data: Data, in directory: Int32, for name: String, owner: FileOwner, mode: mode_t,
                                  durable: Bool = false) throws -> String {
        try validateComponent(name)
        return try stage(data, in: directory, for: name, owner: owner, mode: mode, sync: fileSync(durable: durable))
    }

    package static func stageReplacement(_ data: Data, in directory: Int32, of name: String, owner: FileOwner) throws -> String {
        try validateComponent(name)
        let source = try FileIO.checked(openat(directory, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK))
        defer { close(source) }
        let info = try SecureFile.regularFileInfo(source, owner: owner)
        return try stage(data, in: directory, for: name, owner: owner, mode: info.st_mode & 0o7777, metadataFrom: source)
    }

    private static func fileSync(durable: Bool) -> ((Int32) throws -> Void)? {
        durable ? { fd in _ = try FileIO.checked(fcntl(fd, F_FULLFSYNC)) } : nil
    }

    private static func stage(_ data: Data, in directory: Int32, for name: String, owner: FileOwner, mode: mode_t,
                              metadataFrom source: Int32? = nil, sync: ((Int32) throws -> Void)? = nil,
                              replace: Bool = false) throws -> String {
        let staged = ".\(name).\(UUID().uuidString).tmp"
        let descriptor = try FileIO.checked(openat(directory, staged, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600))
        var published = false
        do {
            try FileIO.withCleanup {
                if let source, fcopyfile(source, descriptor, nil, copyfile_flags_t(COPYFILE_METADATA)) != 0 { throw SystemFailure() }
                try setOwner(owner, mode: mode, on: descriptor)
                try SecureFile.regularFileInfo(descriptor, owner: owner, mode: mode)
                try FileIO.writeAll(data, to: descriptor)
                try sync?(descriptor)
                if replace {
                    try FileIO.checked(renameat(directory, staged, directory, name))
                    published = true
                    try verifyLinked(descriptor, in: directory, name: name)
                }
            } cleanup: {
                try FileIO.checked(close(descriptor))
            }
        } catch {
            if !published { unlinkat(directory, staged, 0) }
            throw error
        }
        return staged
    }

    package static func rename(_ name: String, in source: Int32, to newName: String, in destination: Int32,
                               exchange: Bool) throws {
        try validateComponent(name)
        try validateComponent(newName)
        try FileIO.checked(renameatx_np(source, name, destination, newName, UInt32(exchange ? RENAME_SWAP : RENAME_EXCL)))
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

    package static func names(in directory: Int32, maximumEntries: Int, requireComplete: Bool = false) throws -> [String] {
        let descriptor = try FileIO.checked(openat(directory, ".", directoryFlags))
        guard let stream = fdopendir(descriptor) else {
            let failure = SystemFailure()
            close(descriptor)
            throw failure
        }
        defer { closedir(stream) }
        var names = [String]()
        while requireComplete || names.count < maximumEntries {
            errno = 0
            guard let entry = readdir(stream) else {
                if errno != 0 { throw SystemFailure() }
                return names
            }
            let length = Int(entry.pointee.d_namlen)
            let start = UnsafeRawPointer(entry) + MemoryLayout<dirent>.offset(of: \.d_name)!
            let bytes = UnsafeRawBufferPointer(start: start, count: length)
            if bytes.elementsEqual(".".utf8) || bytes.elementsEqual("..".utf8) { continue }
            guard names.count < maximumEntries else { throw SystemFailure(EFBIG) }
            guard let name = String(validating: bytes, as: UTF8.self) else { throw SystemFailure(EILSEQ) }
            names.append(name)
        }
        return names
    }
}
