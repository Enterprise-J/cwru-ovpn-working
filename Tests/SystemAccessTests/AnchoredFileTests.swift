import Darwin
import Foundation
@testable import SystemAccess
import TestSupport
import Testing

struct AnchoredFileTests {
    private func acl(_ entry: String, on fd: Int32) throws {
        let text = "!#acl 1\ngroup:ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C:everyone:12:\(entry)\n"
        guard let acl = acl_from_text(text) else { throw SystemFailure() }
        defer { acl_free(UnsafeMutableRawPointer(acl)) }
        try FileIO.checked(acl_set_fd_np(fd, acl, ACL_TYPE_EXTENDED))
    }

    @Test func directoryOwnership() throws {
        try Fixtures.withRoot { root, account in
            #expect(throws: SystemFailure(ENOENT)) { try root.withUserState(of: account, create: false) { _ in } }
            try root.withUserState(of: account, create: true) { fd in
                let made = try FileIO.info(fd)
                #expect(made.st_uid == account.uid && made.st_gid == account.gid && made.st_mode & 0o7777 == 0o700)
                try FileIO.checked(fchmod(fd, 0o750))
            }
            #expect(throws: SystemFailure(EPERM)) { try root.withUserState(of: account, create: true) { _ in } }
            var existing = stat()
            try FileIO.checked(lstat(directoryPath(root.userState(of: account)), &existing))
            #expect(existing.st_uid == account.uid && existing.st_gid == account.gid && existing.st_mode & 0o7777 == 0o750)
            try FileIO.checked(symlink(directoryPath(root.userState(of: account)), directoryPath(root.stateDirectory)))
            #expect(throws: SystemFailure.self) { try root.withStateDirectory(create: true) { _ in } }
        }
    }

    @Test func literalAncestors() throws {
        try AnchoredFileIO.withAncestor(at: URL(filePath: "/private/etc"), systemOwner: .root) { fd in
            var named = stat()
            try FileIO.checked(lstat("/private/etc", &named))
            #expect(try FileIO.info(fd).st_ino == named.st_ino)
        }
        #expect(throws: SystemFailure.self) {
            try AnchoredFileIO.withAncestor(at: URL(filePath: "/etc"), systemOwner: .root) { _ in }
        }
        try Fixtures.withRoot { root, account in
            let base = root.home(of: account), parent = base.appending(path: "a"), child = parent.appending(path: "\u{0301}b")
            try Fixtures.makeDirectory(child)
            func walk() throws { try AnchoredFileIO.withAncestor(at: child, systemOwner: root.systemOwner) { _ in } }
            for directory in [parent, child] {
                let path = directoryPath(directory)
                try FileIO.checked(chmod(path, 0o770))
                #expect(throws: SystemFailure(EPERM)) { try walk() }
                try FileIO.checked(chmod(path, 0o700))
                let moved = directory.appendingPathExtension("real")
                try FileManager.default.moveItem(at: directory, to: moved)
                try FileIO.checked(symlink(directoryPath(moved), path))
                #expect(throws: SystemFailure.self) { try walk() }
                try FileIO.checked(unlink(path))
                try FileIO.checked(mkfifo(path, 0o600))
                #expect(throws: SystemFailure.self) { try walk() }
                try FileIO.checked(unlink(path))
                let file = base.appending(path: "file")
                try Fixtures.write(Data(), to: file)
                try FileIO.checked(link(file.path(percentEncoded: false), path))
                #expect(throws: SystemFailure.self) { try walk() }
                try FileIO.checked(unlink(path))
                try FileIO.checked(unlink(file.path(percentEncoded: false)))
                try FileManager.default.moveItem(at: moved, to: directory)
                let fd = try FileIO.checked(open(path, O_RDONLY | O_DIRECTORY))
                defer { close(fd) }
                for allowed in ["deny:write", "allow:read,execute,readattr"] {
                    try acl(allowed, on: fd)
                    try walk()
                }
                try acl("allow:write", on: fd)
                #expect(throws: SystemFailure(EPERM)) { try walk() }
                try acl("allow:read", on: fd)
            }
            #expect(throws: SystemFailure(EPERM)) {
                try AnchoredFileIO.withAncestor(at: child, systemOwner: .root) { _ in }
            }
        }
    }

    @Test func listedNamePreservesUTF8() throws {
        try Fixtures.withRoot { root, _ in
            try root.withStateDirectory(create: true) { dir in
                let name = "\u{FEFF}case.edu"
                try AnchoredFileIO.writeOwnedRegularFileAtomically(Data(), in: dir, name: name, owner: root.systemOwner)
                let names = try AnchoredFileIO.names(in: dir, maximumEntries: 1, requireComplete: true)
                #expect(names.map { Array($0.utf8) } == [Array(name.utf8)])
            }
        }
    }

    @Test func regularFileBoundary() throws {
        try Fixtures.withRoot { root, _ in
            try root.withStateDirectory(create: true) { dir in
                let name = "value"
                func read(_ owner: FileOwner, _ cap: Int = 4) throws -> Data {
                    try SecureFile.readRegularFile(in: dir, name: name, owner: owner, maximumBytes: cap)
                }
                try AnchoredFileIO.writeOwnedRegularFileAtomically(Data("abcd".utf8), in: dir, name: name, owner: root.systemOwner)
                #expect(try read(root.systemOwner).count == 4)
                #expect(throws: SystemFailure(EFBIG)) { try read(root.systemOwner, 3) }
                #expect(throws: SystemFailure(EPERM)) { try read(.root) }
                let fd = try FileIO.checked(openat(dir, name, O_RDONLY))
                defer { close(fd) }
                try FileIO.checked(fchmod(fd, 0o660))
                #expect(throws: SystemFailure(EPERM)) { try read(root.systemOwner) }
                try FileIO.checked(fchmod(fd, 0o600))
                for accepted in ["deny:write", "allow:read,execute,readattr,readextattr,readsecurity"] {
                    try acl(accepted, on: fd)
                    _ = try read(root.systemOwner)
                }
                try acl("allow:append", on: fd)
                #expect(throws: SystemFailure(EPERM)) { try read(root.systemOwner) }
                try FileIO.checked(linkat(dir, name, dir, "other", 0))
                #expect(throws: SystemFailure(EMLINK)) { try read(root.systemOwner) }
                try FileIO.checked(unlinkat(dir, name, 0))
                try FileIO.checked(symlinkat("other", dir, name))
                #expect(throws: SystemFailure(ELOOP)) { try read(root.systemOwner) }
                #expect(try AnchoredFileIO.removeFileIfPresent(in: dir, name: name))
                try FileIO.checked(mkfifo(root.stateDirectory.appending(path: name).path(percentEncoded: false), 0o600))
                #expect(throws: SystemFailure(EFTYPE)) { try read(root.systemOwner) }
                #expect(try Set(AnchoredFileIO.names(in: dir, maximumEntries: 2)) == ["other", name])
                let prefix = try AnchoredFileIO.names(in: dir, maximumEntries: 1)
                #expect(prefix.count == 1 && Set(prefix).isSubset(of: ["other", name]))
                #expect(throws: SystemFailure(EFBIG)) { try AnchoredFileIO.names(in: dir, maximumEntries: 1, requireComplete: true) }
                #expect(try AnchoredFileIO.removeFileIfPresent(in: dir, name: name))
                #expect(try FileIO.info(fd).st_nlink == 1)
            }
        }
    }

    @Test func stagedReplaceAndRemoval() throws {
        try Fixtures.withRoot { root, _ in
            try root.withStateDirectory(create: true) { dir in
                let data = Data("journal".utf8)
                var atHook: stat?
                try AnchoredFileIO.replace(data, in: dir, name: "journal.json", owner: root.systemOwner, mode: 0o640) { fd in
                    atHook = try FileIO.info(fd)
                    try FileIO.checked(fcntl(fd, F_FULLFSYNC))
                }
                let value = try #require(atHook)
                #expect(value.st_uid == root.systemOwner.uid && value.st_gid == root.systemOwner.gid && value.st_mode & 0o7777 == 0o640)
                let updated = Data("updated".utf8)
                try AnchoredFileIO.writeOwnedRegularFileAtomically(updated, in: dir, name: "journal.json", owner: root.systemOwner,
                                                                   mode: 0o640, durable: true)
                #expect(try SecureFile.readRegularFile(in: dir, name: "journal.json", owner: root.systemOwner,
                                                       mode: 0o640, maximumBytes: updated.count) == updated)
                #expect(try AnchoredFileIO.names(in: dir, maximumEntries: 1, requireComplete: true) == ["journal.json"])
                #expect(throws: SystemFailure(ESTALE)) {
                    try AnchoredFileIO.replace(data, in: dir, name: "journal.json", owner: root.systemOwner, mode: 0o640) { _ in
                        let names = try AnchoredFileIO.names(in: dir, maximumEntries: 2)
                        let staged = try #require(names.first { $0.hasSuffix(".tmp") })
                        try FileIO.checked(unlinkat(dir, staged, 0))
                        let other = try FileIO.checked(openat(dir, staged, O_CREAT | O_EXCL | O_WRONLY, 0o640))
                        defer { close(other) }
                        try FileIO.checked(fchmod(other, 0o640))
                    }
                }
                try AnchoredFileIO.withDirectory(in: dir, name: "folder", owner: root.systemOwner, mode: 0o700, create: true) { folder in
                    try FileIO.checked(symlinkat("value", folder, "link"))
                    #expect(throws: SystemFailure(ENOTEMPTY)) { try AnchoredFileIO.removeEmptyDirectory(in: dir, name: "folder") }
                    #expect(try AnchoredFileIO.names(in: folder, maximumEntries: 1) == ["link"])
                    try AnchoredFileIO.removeFileIfPresent(in: folder, name: "link")
                }
                try AnchoredFileIO.removeEmptyDirectory(in: dir, name: "folder")
            }
        }
    }

    @Test func stageFileAndRename() throws {
        try Fixtures.withRoot { root, _ in
            try root.withStateDirectory(create: true) { source in
                let owner = root.systemOwner, data = Data([1]), original = Data([2])
                #expect(throws: SystemFailure(EPERM)) {
                    try AnchoredFileIO.stageFile(data, in: source, for: "config", owner: .root, mode: 0o644)
                }
                #expect(try AnchoredFileIO.names(in: source, maximumEntries: 1).isEmpty)
                let staged = try AnchoredFileIO.stageFile(data, in: source, for: "config", owner: owner, mode: 0o644)
                let fields = staged.split(separator: ".", omittingEmptySubsequences: false)
                try #require(fields.count == 4)
                #expect(fields[0].isEmpty && fields[1] == "config" && UUID(uuidString: String(fields[2])) != nil && fields[3] == "tmp")
                func contents(_ dir: Int32, _ name: String) throws -> Data {
                    try SecureFile.readRegularFile(in: dir, name: name, owner: owner, mode: 0o644, maximumBytes: 1)
                }
                #expect(try contents(source, staged) == data)
                try AnchoredFileIO.withDirectory(in: source, name: "dest", owner: owner, mode: 0o700, create: true) { dest in
                    try AnchoredFileIO.writeOwnedRegularFileAtomically(original, in: dest, name: "config", owner: owner, mode: 0o644)
                    #expect(throws: SystemFailure(EEXIST)) {
                        try AnchoredFileIO.rename(staged, in: source, to: "config", in: dest, exchange: false)
                    }
                    #expect(try contents(source, staged) == data)
                    #expect(try contents(dest, "config") == original)
                    try AnchoredFileIO.rename(staged, in: source, to: "config", in: dest, exchange: true)
                    #expect(try contents(source, staged) == original)
                    #expect(try contents(dest, "config") == data)
                    try AnchoredFileIO.rename(staged, in: source, to: "saved", in: dest, exchange: false)
                    #expect(throws: SystemFailure(ENOENT)) { try contents(source, staged) }
                    #expect(try contents(dest, "saved") == original)
                }
            }
        }
    }

    @Test func stageReplacementCopiesMetadata() throws {
        try Fixtures.withRoot { root, _ in
            try root.withStateDirectory(create: true) { dir in
                let owner = root.systemOwner, attribute = "com.example.cwru-test"
                try AnchoredFileIO.writeOwnedRegularFileAtomically(Data([2]), in: dir, name: "rc", owner: owner, mode: 0o640)
                var value: UInt8 = 42
                try FileIO.checked(setxattr(root.stateDirectory.appending(path: "rc").path(percentEncoded: false), attribute, &value, 1, 0, 0))
                let data = Data([3])
                let staged = try AnchoredFileIO.stageReplacement(data, in: dir, of: "rc", owner: owner)
                #expect(try SecureFile.readRegularFile(in: dir, name: "rc", owner: owner, mode: 0o640, maximumBytes: 1) == Data([2]))
                #expect(try SecureFile.readRegularFile(in: dir, name: staged, owner: owner, mode: 0o640, maximumBytes: 1) == data)
                var copied: UInt8 = 0
                #expect(getxattr(root.stateDirectory.appending(path: staged).path(percentEncoded: false), attribute, &copied, 1, 0, 0) == 1 && copied == value)
            }
        }
    }
}
