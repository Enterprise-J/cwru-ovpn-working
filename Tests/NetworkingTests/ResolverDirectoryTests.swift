import Darwin
import Foundation
import Model
@testable import SystemAccess
import TestSupport
import Testing
@testable import Networking

func writeResolverFixture(_ data: Data, to url: URL) throws {
    try data.write(to: url)
    guard chmod(url.path(percentEncoded: false), 0o644) == 0 else { throw SystemFailure() }
}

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
            try writeResolverFixture(independent, to: url)
            #expect(throws: NetworkFailure.self) { try files.install([domain], nameServers: ["::1"]) }
            #expect(try files.remove([domain]).isEmpty)
            #expect(try files.unmanagedServers(for: domain) == ["::1", "192.0.2.3"])
            #expect(try Data(contentsOf: url) == independent)
        }
    }

    @Test func installAdmitsServersBeforeCreatingDirectory() throws {
        try Fixtures.withRoot { root, _ in
            let files = ResolverDirectory(root: root), domain = "case.edu"
            let invalid = "198.51.100.256"
            #expect(throws: NetworkFailure.self) { try files.install([domain], nameServers: [invalid]) }
            #expect(try Fixtures.entryIsAbsent(at: directoryPath(root.resolverDirectory)))
            _ = try files.install([domain], nameServers: [invalid, "001.001.001.001", "1.1.1.1"])
            let data = try Data(contentsOf: root.resolverDirectory.appending(path: domain))
            let lines = data.split(whereSeparator: { $0 == 13 || $0 == 10 })
            let records = lines.filter { line in
                line.split(maxSplits: 1, whereSeparator: { $0 == 32 || $0 == 9 }).first?.elementsEqual("nameserver".utf8) == true
            }
            #expect(records == [Data("nameserver 1.1.1.1".utf8)])
        }
    }

    @Test func unmanagedServerFields() throws {
        try Fixtures.withRoot { root, _ in
            let files = ResolverDirectory(root: root), domain = "case.edu"
            try FileManager.default.createDirectory(at: root.resolverDirectory, withIntermediateDirectories: false)
            let line = Data("nameserver 192.0.2.53".utf8)
            let cases: [(Data, [String])] = [
                (line + Data(" \u{0301}note".utf8), ["192.0.2.53"]),
                (Data([0xEF, 0xBB, 0xBF]) + line, []),
                (Data("nameserver\t::1\tnote\r\nnameserver 1.1.1.1\rnameserver 192.0.2.53\n".utf8), ["::1", "1.1.1.1", "192.0.2.53"]),
                (Data([0xFF, 0x0A]) + line, ["192.0.2.53"])
            ]
            for (bytes, expected) in cases {
                try writeResolverFixture(bytes, to: root.resolverDirectory.appending(path: domain))
                #expect(try files.unmanagedServers(for: domain) == expected)
            }
        }
    }

    @Test func entryAbsence() throws {
        try Fixtures.withRoot { root, _ in
            let path = directoryPath(root.resolverDirectory)
            guard symlink("missing", path) == 0 else { throw SystemFailure() }
            #expect(try !Fixtures.entryIsAbsent(at: path))
            guard unlink(path) == 0 else { throw SystemFailure() }
            #expect(try Fixtures.entryIsAbsent(at: path))
            try Data().write(to: root.lockFile)
            let child = root.lockFile.appending(path: "child")
            #expect(throws: SystemFailure(ENOTDIR)) { try Fixtures.entryIsAbsent(at: directoryPath(child)) }
        }
    }

    @Test func verifyDisplacedAndRollbackRemoval() throws {
        try Fixtures.withRoot { root, _ in
            let files = ResolverDirectory(root: root), domain = "case.edu"
            let dir = root.resolverDirectory, url = dir.appending(path: domain)
            _ = try files.install([domain], nameServers: ["::1"])
            let original = try Data(contentsOf: url), independent = Data("independent".utf8)
            let fd = open(directoryPath(dir), O_RDONLY | O_DIRECTORY)
            guard fd != -1 else { throw SystemFailure() }
            defer { close(fd) }
            let stage = ".\(domain).\(UUID()).tmp"
            try independent.write(to: dir.appending(path: stage))
            #expect(throws: NetworkFailure.self) { try files.verifyExchange(domain: domain, staged: stage, in: fd) }
            #expect(try Data(contentsOf: url) == independent)
            let remove = ".\(domain).\(UUID()).remove"
            try AnchoredFileIO.rename(domain, in: fd, to: remove, in: fd, exchange: false)
            #expect(throws: NetworkFailure.self) { try files.verifyRemoval(domain: domain, staged: remove, original: original, in: fd) }
            #expect(try Data(contentsOf: url) == independent)
            #expect(try FileManager.default.contentsOfDirectory(atPath: directoryPath(dir)) == [domain])
        }
    }

    @Test func interruptedStages() throws {
        try Fixtures.withRoot { root, _ in
            let files = ResolverDirectory(root: root), domain = "case.edu", dir = root.resolverDirectory
            _ = try files.install([domain], nameServers: ["::1"])
            let url = dir.appending(path: domain), managed = try Data(contentsOf: url), independent = Data("nameserver ::1\n".utf8)
            let fd = open(directoryPath(dir), O_RDONLY | O_DIRECTORY)
            guard fd != -1 else { throw SystemFailure() }
            defer { close(fd) }
            func recover() throws {
                let result = try files.recover(fd, changed: {})
                #expect(result.firstError == nil)
            }
            for suffix in ["tmp", "remove"] {
                let name = ".\(domain).\(UUID()).\(suffix)", stage = dir.appending(path: name)
                for bytes in [Data(), Data("# Managed".utf8), Data(ResolverDirectory.marker.utf8), managed] {
                    try writeResolverFixture(bytes, to: stage)
                    try recover()
                    #expect(try Fixtures.entryIsAbsent(at: directoryPath(stage)))
                }
                try FileManager.default.removeItem(at: url)
                if suffix == "remove" {
                    try writeResolverFixture(managed, to: stage)
                    try recover()
                    #expect(try Data(contentsOf: url) == managed)
                    try FileManager.default.removeItem(at: url)
                }
                try independent.write(to: stage)
                try recover()
                #expect(try Data(contentsOf: url) == independent)
                try writeResolverFixture(managed, to: url)
                try independent.write(to: stage)
                try recover()
                #expect(try Data(contentsOf: url) == independent)
                try Data("other".utf8).write(to: stage)
                try recover()
                #expect(files.scan().conflicts[name] == domain)
                #expect(try Data(contentsOf: stage) == Data("other".utf8))
                #expect(try Data(contentsOf: url) == independent)
                try FileManager.default.removeItem(at: stage)
                try writeResolverFixture(managed, to: url)
            }
        }
    }

    @Test func unsafeObjectsAndScanLimit() throws {
        try Fixtures.withRoot { root, _ in
            let files = ResolverDirectory(root: root), dir = root.resolverDirectory, name = "case.edu"
            _ = try files.install([name], nameServers: ["::1"])
            let url = dir.appending(path: name)
            let large = files.contents(domain: name, nameServers: ["::1"]) + Data(repeating: 32, count: 4096)
            try writeResolverFixture(large, to: url)
            func refused() throws {
                #expect(throws: NetworkFailure.self) { try files.install([name], nameServers: ["::1"]) }
                #expect(try files.remove([name]).isEmpty)
            }
            try refused()
            let target = dir.appending(path: "!target")
            try FileManager.default.moveItem(at: url, to: target)
            #expect(symlink(target.path(percentEncoded: false), url.path(percentEncoded: false)) == 0)
            try refused()
            try FileManager.default.removeItem(at: url)
            try writeResolverFixture(files.contents(domain: name, nameServers: ["::1"]), to: target)
            #expect(link(target.path(percentEncoded: false), url.path(percentEncoded: false)) == 0)
            try refused()
            #expect(mkfifo(dir.appending(path: "!fifo").path(percentEncoded: false), 0o600) == 0)
            _ = try files.install(["existing.test"], nameServers: ["::1"])
            for i in 4..<1024 { try Data().write(to: dir.appending(path: "!\(i)")) }
            #expect(files.scan().failure == nil)
            for domain in ["existing.test", "new.test"] {
                #expect(throws: NetworkFailure.self) { try files.install([domain], nameServers: ["::2"]) }
            }
            #expect(try FileManager.default.contentsOfDirectory(atPath: directoryPath(dir)).count == 1024)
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
            #expect(try FileManager.default.contentsOfDirectory(atPath: directoryPath(root.resolverDirectory)).isEmpty)
            let url = root.resolverDirectory.appending(path: long)
            try writeResolverFixture(dir.contents(domain: long, nameServers: ["::1"]), to: url)
            #expect(chmod(url.path(percentEncoded: false), 0) == 0)
            let scan = dir.scan()
            #expect(scan.failure == nil && scan.managed.isEmpty && scan.independent.isEmpty)
        }
    }

    @Test func independentEvidence() throws {
        try Fixtures.withRoot { root, _ in
            let dir = ResolverDirectory(root: root), name = "case.edu", url = root.resolverDirectory.appending(path: name)
            _ = try dir.install(["managed.test"], nameServers: ["::1"])
            try Data("nameserver 192.0.2.2\n".utf8).write(to: url)
            #expect(chmod(url.path(percentEncoded: false), 0o644) == 0)
            #expect(dir.scan().independent[name] == ["192.0.2.2"])
            #expect(chmod(url.path(percentEncoded: false), 0o600) == 0)
            #expect(dir.scan().independent[name] == [])
            #expect(chmod(url.path(percentEncoded: false), 0o644) == 0)
            let fd = open(url.path(percentEncoded: false), O_RDONLY)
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
            for first in [["bad/name"], ["K.test", "K.test"], ["K.test", "K.test"]] {
                _ = try files.install(["last.test"], nameServers: ["::1"])
                do {
                    _ = try files.remove(first + ["last.test"])
                    Issue.record("Removal accepted an invalid domain")
                } catch let failure as NetworkFailure {
                    #expect(failure.message == "The resolver domain is invalid.")
                }
                #expect(try FileManager.default.contentsOfDirectory(atPath: directoryPath(root.resolverDirectory)).isEmpty)
            }
        }
    }
}

extension ResolverDirectoryTests {
    @Test func cancelledStageRecovery() async throws {
        try await Fixtures.withNetwork { root, _, _, _ in
            let files = ResolverDirectory(root: root), dir = root.resolverDirectory
            _ = try files.install(["case.edu"], nameServers: ["::1"])
            let stage = dir.appending(path: ".case.edu.\(UUID()).tmp")
            try writeResolverFixture(Data(ResolverDirectory.marker.utf8), to: stage)
            let fd = open(directoryPath(dir), O_RDONLY | O_DIRECTORY)
            guard fd != -1 else { throw SystemFailure() }
            defer { close(fd) }
            let task = Task {
                withUnsafeCurrentTask { $0?.cancel() }
                _ = try files.recover(fd, changed: {})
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
            #expect(try FileManager.default.contentsOfDirectory(atPath: directoryPath(dir)).isEmpty)
            let stale = files.contents(domain: name, nameServers: ["::2"])
            try writeResolverFixture(stale, to: mixed)
            #expect(try files.install(["case.edu"], nameServers: ["::1"]))
            #expect(try FileManager.default.contentsOfDirectory(atPath: directoryPath(dir)) == ["case.edu"])
            #expect(try Data(contentsOf: dir.appending(path: "case.edu")) == files.contents(domain: "case.edu", nameServers: ["::1"]))
            _ = try files.remove(["case.edu"])
            try writeResolverFixture(stale, to: dir.appending(path: ".\(name).\(UUID()).remove"))
            _ = try files.remove([])
            #expect(try FileManager.default.contentsOfDirectory(atPath: directoryPath(dir)).isEmpty)
            let independent = Data("nameserver ::2\n".utf8)
            try independent.write(to: mixed)
            do { _ = try files.install(["case.edu"], nameServers: ["::1"]) }
            catch let failure as NetworkFailure {
                #expect(failure.message == "A resolver file for 'case.edu' already exists and was not created by cwru-ovpn. Remove or back up /etc/resolver/case.edu and reconnect.")
            }
            _ = try files.remove(["case.edu", name])
            #expect(try FileManager.default.contentsOfDirectory(atPath: directoryPath(dir)) == [name])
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
                #expect(try FileManager.default.contentsOfDirectory(atPath: directoryPath(dir)).count == 1023)
            }
            #expect(try files.install(["new.test"], nameServers: ["::2"]))
        }
    }
}

extension ResolverDirectoryTests {
    @Test(arguments: ["caſe.edu", "\u{FEFF}case.edu"]) func aliasOutsideDomainGrammar(_ alias: String) throws {
        try Fixtures.withRoot { root, _ in
            let files = ResolverDirectory(root: root), dir = root.resolverDirectory
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
            let domain = "case.edu", plain = dir.appending(path: domain)
            let original = files.contents(domain: alias, nameServers: ["::2"])
            try writeResolverFixture(original, to: dir.appending(path: alias))
            let scan = files.scan()
            #expect(scan.failure == nil && scan.managed.isEmpty && scan.independent.isEmpty && scan.stagedDomains.isEmpty && scan.conflicts.isEmpty)
            #expect(try files.remove([domain]).isEmpty)
            let aliasesPlainName = FileManager.default.fileExists(atPath: plain.path(percentEncoded: false))
            if aliasesPlainName {
                do {
                    _ = try files.install([domain], nameServers: ["::1"])
                    Issue.record("Installed over a resolver alias")
                } catch let failure as NetworkFailure {
                    #expect(failure.message == "A resolver file for 'case.edu' already exists and was not created by cwru-ovpn. Remove or back up /etc/resolver/case.edu and reconnect.")
                }
            } else {
                #expect(try files.install([domain], nameServers: ["::1"]))
                let installed = files.scan()
                #expect(installed.failure == nil && installed.managed == [domain: files.contents(domain: domain, nameServers: ["::1"])])
            }
            let listed = try AnchoredFileIO.withAncestor(at: dir, systemOwner: root.systemOwner) {
                try AnchoredFileIO.names(in: $0, maximumEntries: 2, requireComplete: true)
            }
            #expect(Set(listed) == (aliasesPlainName ? [alias] : [domain, alias]))
            #expect(try Data(contentsOf: dir.appending(path: alias)) == original)
        }
    }

    @Test func immutableStaleFile() throws {
        try Fixtures.withRoot { root, _ in
            let files = ResolverDirectory(root: root), dir = root.resolverDirectory
            _ = try files.install(["cwru.edu"], nameServers: ["::1"])
            let stale = dir.appending(path: "Case.Edu"), bytes = files.contents(domain: "Case.Edu", nameServers: ["::2"])
            try writeResolverFixture(bytes, to: stale)
            guard chflags(stale.path(percentEncoded: false), UInt32(UF_IMMUTABLE)) == 0 else { throw SystemFailure() }
            defer { #expect(chflags(stale.path(percentEncoded: false), 0) == 0) }
            #expect(throws: SystemFailure(EPERM)) { try files.remove(["cwru.edu"]) }
            #expect(try FileManager.default.contentsOfDirectory(atPath: directoryPath(dir)) == ["Case.Edu"])
            #expect(throws: SystemFailure(EPERM)) { try files.install(["new.test"], nameServers: ["::1"]) }
            #expect(try FileManager.default.contentsOfDirectory(atPath: directoryPath(dir)) == ["Case.Edu"])
            #expect(try Data(contentsOf: stale) == bytes)
        }
    }

    @Test func removalReportsStoredSpelling() throws {
        try Fixtures.withRoot { root, _ in
            let files = ResolverDirectory(root: root), name = "Case.Edu"
            try FileManager.default.createDirectory(at: root.resolverDirectory, withIntermediateDirectories: false)
            try writeResolverFixture(files.contents(domain: name, nameServers: ["::1"]), to: root.resolverDirectory.appending(path: name))
            #expect(try files.remove([name]) == [name])
        }
    }
}
