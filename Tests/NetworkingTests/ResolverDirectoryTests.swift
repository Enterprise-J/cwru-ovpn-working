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
                for bytes in [Data(), Data("# Managed".utf8), managed] {
                    try bytes.write(to: stage)
                    try files.recover(fd)
                    #expect(!FileManager.default.fileExists(atPath: stage.path))
                }
                try FileManager.default.removeItem(at: url)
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
            #expect(files.scan().failure == nil)
            for i in 3..<1025 { try Data().write(to: dir.appending(path: "!\(i)")) }
            #expect(files.scan().failure == "/etc/resolver holds more than 1,024 entries, so its files cannot be checked.")
        }
    }
}
