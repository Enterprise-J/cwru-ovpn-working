import Darwin
import Foundation
import Model
import SystemAccess
import TestSupport
import Testing
@testable import Networking

struct ResolverDirectoryTests {
    @Test func installReplaceRemove() throws {
        try Fixtures.withRoot { root, _ in
            let files = ResolverDirectory(root: root), domain = "campus.test"
            let url = root.resolverDirectory.appending(path: domain)
            let content = files.contents(domain: domain, nameServers: ["1.2.3.4"])
            #expect(try files.status(of: domain, expecting: content) == .missing)
            #expect(try files.install([domain], nameServers: ["1.2.3.4"]))
            #expect(try files.status(of: domain, expecting: content) == .matching)
            #expect(try !files.install([domain], nameServers: ["1.2.3.4"]))
            #expect(try files.install([domain], nameServers: ["::1"]))
            #expect(try files.remove([domain]) == [domain])
            let independent = Data("search foo\nnameserver\t::1\n nameserver  192.0.2.3 extra\nnameserver nope\n".utf8)
            try independent.write(to: url)
            #expect(throws: NetworkFailure.self) { try files.install([domain], nameServers: ["::1"]) }
            #expect(try files.remove([domain]).isEmpty)
            #expect(try files.unmanagedServers(for: domain) == ["::1", "192.0.2.3"])
            #expect(try Data(contentsOf: url) == independent)
        }
    }

    @Test func verifyDisplacedAndRollbackRemoval() throws {
        try Fixtures.withRoot { root, _ in
            let files = ResolverDirectory(root: root), domain = "case.edu"
            let dir = root.resolverDirectory, url = dir.appending(path: domain)
            _ = try files.install([domain], nameServers: ["::1"])
            let original = try Data(contentsOf: url), independent = Data("independent".utf8)
            let fd = open(dir.path, O_RDONLY | O_DIRECTORY)
            defer { close(fd) }
            let stage = ".\(domain).\(UUID()).tmp"
            try independent.write(to: dir.appending(path: stage))
            #expect(throws: NetworkFailure.self) { try files.verifyExchange(domain: domain, staged: stage, in: fd) }
            #expect(try Data(contentsOf: url) == independent)
            let remove = ".\(domain).\(UUID()).remove"
            try AnchoredFileIO.rename(domain, in: fd, to: remove, in: fd, exchange: false)
            #expect(throws: NetworkFailure.self) { try files.verifyRemoval(domain: domain, staged: remove, original: original, in: fd) }
            #expect(try Data(contentsOf: url) == independent)
            #expect(try FileManager.default.contentsOfDirectory(atPath: dir.path) == [domain])
        }
    }

    @Test func interruptedStages() throws {
        try Fixtures.withRoot { root, _ in
            let files = ResolverDirectory(root: root), domain = "case.edu", dir = root.resolverDirectory
            _ = try files.install([domain], nameServers: ["::1"])
            let url = dir.appending(path: domain), managed = try Data(contentsOf: url), independent = Data("nameserver ::1\n".utf8)
            let fd = open(dir.path, O_RDONLY | O_DIRECTORY)
            defer { close(fd) }
            for suffix in ["tmp", "remove"] {
                let name = ".\(domain).\(UUID()).\(suffix)", stage = dir.appending(path: name)
                for bytes in [Data(), Data("# Managed".utf8), Data(ResolverDirectory.marker.utf8), managed] {
                    try bytes.write(to: stage)
                    try files.recover(fd)
                    #expect(!FileManager.default.fileExists(atPath: stage.path))
                }
                try FileManager.default.removeItem(at: url)
                if suffix == "remove" {
                    try managed.write(to: stage)
                    try files.recover(fd)
                    #expect(try Data(contentsOf: url) == managed)
                    try FileManager.default.removeItem(at: url)
                }
                try independent.write(to: stage)
                try files.recover(fd)
                #expect(try Data(contentsOf: url) == independent)
                try managed.write(to: url)
                try independent.write(to: stage)
                try files.recover(fd)
                #expect(try Data(contentsOf: url) == independent)
                try Data("other".utf8).write(to: stage)
                try files.recover(fd)
                #expect(files.scan().conflicts[name] == domain)
                #expect(try Data(contentsOf: stage) == Data("other".utf8))
                #expect(try Data(contentsOf: url) == independent)
                try FileManager.default.removeItem(at: stage)
                try managed.write(to: url)
            }
        }
    }

    @Test func unsafeObjectsAndScanLimit() throws {
        try Fixtures.withRoot { root, _ in
            let files = ResolverDirectory(root: root), dir = root.resolverDirectory, name = "case.edu"
            _ = try files.install([name], nameServers: ["::1"])
            let url = dir.appending(path: name)
            let large = files.contents(domain: name, nameServers: ["::1"]) + Data(repeating: 32, count: 4096)
            try large.write(to: url)
            func refused() throws {
                #expect(throws: NetworkFailure.self) { try files.install([name], nameServers: ["::1"]) }
                #expect(try files.remove([name]).isEmpty)
            }
            try refused()
            let target = dir.appending(path: "!target")
            try FileManager.default.moveItem(at: url, to: target)
            #expect(symlink(target.path, url.path) == 0)
            try refused()
            try FileManager.default.removeItem(at: url)
            try files.contents(domain: name, nameServers: ["::1"]).write(to: target)
            #expect(link(target.path, url.path) == 0)
            try refused()
            #expect(mkfifo(dir.appending(path: "!fifo").path, 0o600) == 0)
            _ = try files.install(["existing.test"], nameServers: ["::1"])
            for i in 4..<1024 { try Data().write(to: dir.appending(path: "!\(i)")) }
            #expect(files.scan().failure == nil)
            for domain in ["existing.test", "new.test"] {
                #expect(throws: NetworkFailure.self) { try files.install([domain], nameServers: ["::2"]) }
            }
            #expect(try FileManager.default.contentsOfDirectory(atPath: dir.path).count == 1024)
            try Data().write(to: dir.appending(path: "!last"))
            #expect(files.scan().failure == "/etc/resolver holds more than 1,024 entries, so its files cannot be checked.")
        }
    }
}

extension ResolverDirectoryTests {
    @Test func recoverableDomainLength() throws {
        try Fixtures.withRoot { root, _ in
            let dir = ResolverDirectory(root: root), name = String(repeating: "abc.", count: 52) + "ab", long = name + "c"
            #expect(try dir.install([name], nameServers: ["::1"]))
            #expect(try dir.remove([name]) == [name])
            #expect(throws: NetworkFailure.self) { try dir.install([long], nameServers: ["::1"]) }
            #expect(try FileManager.default.contentsOfDirectory(atPath: root.resolverDirectory.path).isEmpty)
            let url = root.resolverDirectory.appending(path: long)
            try dir.contents(domain: long, nameServers: ["::1"]).write(to: url)
            #expect(chmod(url.path, 0) == 0)
            let scan = dir.scan()
            #expect(scan.failure == nil && scan.managed.isEmpty && scan.independent.isEmpty)
        }
    }

    @Test func independentEvidence() throws {
        try Fixtures.withRoot { root, _ in
            let dir = ResolverDirectory(root: root), name = "case.edu", url = root.resolverDirectory.appending(path: name)
            _ = try dir.install(["managed.test"], nameServers: ["::1"])
            try Data("nameserver 192.0.2.2\n".utf8).write(to: url)
            #expect(chmod(url.path, 0o644) == 0)
            #expect(dir.scan().independent[name] == ["192.0.2.2"])
            #expect(chmod(url.path, 0o600) == 0)
            #expect(dir.scan().independent[name] == [])
            #expect(chmod(url.path, 0o644) == 0)
            let fd = open(url.path, O_RDONLY)
            guard fd != -1 else { throw SystemFailure() }
            defer { close(fd) }
            let text = "!#acl 1\ngroup:ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C:everyone:12:allow:append\n"
            guard let acl = acl_from_text(text) else { throw SystemFailure() }
            defer { acl_free(UnsafeMutableRawPointer(acl)) }
            guard acl_set_fd_np(fd, acl, ACL_TYPE_EXTENDED) == 0 else { throw SystemFailure() }
            let scan = dir.scan()
            #expect(scan.failure == nil && scan.independent[name] == [])
            #expect(throws: NetworkFailure.self) { try dir.install([name], nameServers: ["::1"]) }
            #expect(try dir.remove([name, "managed.test"]) == ["managed.test"])
            #expect(try Data(contentsOf: url) == Data("nameserver 192.0.2.2\n".utf8))
        }
    }

    @Test func batchRemovalKeepsFirstError() throws {
        try Fixtures.withRoot { root, _ in
            let files = ResolverDirectory(root: root)
            _ = try files.install(["last.test"], nameServers: ["::1"])
            #expect(throws: NetworkFailure.self) { try files.remove(["bad/name", "last.test"]) }
            #expect(files.scan().managed.isEmpty)
        }
    }
}

extension ResolverDirectoryTests {
    @Test func cancelledStageRecovery() async throws {
        try await Fixtures.withNetwork { root, _, _, _ in
            let files = ResolverDirectory(root: root), dir = root.resolverDirectory
            _ = try files.install(["case.edu"], nameServers: ["::1"])
            let stage = dir.appending(path: ".case.edu.\(UUID()).tmp")
            try Data(ResolverDirectory.marker.utf8).write(to: stage)
            let task = Task {
                let fd = open(dir.path, O_RDONLY | O_DIRECTORY)
                guard fd != -1 else { throw SystemFailure() }
                defer { close(fd) }
                withUnsafeCurrentTask { $0?.cancel() }
                try files.recover(fd)
            }
            await #expect(throws: CancellationError.self) { try await task.value }
            #expect(try Data(contentsOf: stage) == Data(ResolverDirectory.marker.utf8))
        }
    }
}

extension ResolverDirectoryTests {
    @Test func storedSpelling() throws {
        try Fixtures.withRoot { root, _ in
            let files = ResolverDirectory(root: root), dir = root.resolverDirectory
            let name = "Case.Edu", mixed = dir.appending(path: name)
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
            #expect(throws: NetworkFailure.self) { try files.install([name], nameServers: ["::1"]) }
            #expect(try FileManager.default.contentsOfDirectory(atPath: dir.path).isEmpty)
            let stale = files.contents(domain: name, nameServers: ["::2"])
            try stale.write(to: mixed)
            #expect(try files.install(["case.edu"], nameServers: ["::1"]))
            #expect(try FileManager.default.contentsOfDirectory(atPath: dir.path) == ["case.edu"])
            #expect(try Data(contentsOf: dir.appending(path: "case.edu")) == files.contents(domain: "case.edu", nameServers: ["::1"]))
            _ = try files.remove(["case.edu"])
            try stale.write(to: dir.appending(path: ".\(name).\(UUID()).remove"))
            _ = try files.remove([])
            #expect(try FileManager.default.contentsOfDirectory(atPath: dir.path).isEmpty)
            let independent = Data("nameserver ::2\n".utf8)
            try independent.write(to: mixed)
            do { _ = try files.install(["case.edu"], nameServers: ["::1"]) }
            catch let failure as NetworkFailure {
                #expect(failure.message == "A resolver file for 'case.edu' already exists and was not created by cwru-ovpn. Remove or back up /etc/resolver/case.edu and reconnect.")
            }
            _ = try files.remove(["case.edu", name])
            #expect(try FileManager.default.contentsOfDirectory(atPath: dir.path) == [name])
            #expect(try Data(contentsOf: mixed) == independent)
        }
    }

    @Test func stagingBoundInEitherOrder() throws {
        try Fixtures.withRoot { root, _ in
            let files = ResolverDirectory(root: root), dir = root.resolverDirectory
            _ = try files.install(["existing.test"], nameServers: ["::1"])
            for i in 1..<1023 { try Data().write(to: dir.appending(path: "!\(i)")) }
            for batch in [["existing.test", "new.test"], ["new.test", "existing.test"]] {
                #expect(throws: NetworkFailure.self) { try files.install(batch, nameServers: ["::2"]) }
                #expect(try files.status(of: "existing.test", expecting: files.contents(domain: "existing.test", nameServers: ["::1"])) == .matching)
                #expect(try FileManager.default.contentsOfDirectory(atPath: dir.path).count == 1023)
            }
            #expect(try files.install(["new.test"], nameServers: ["::2"]))
        }
    }
}
