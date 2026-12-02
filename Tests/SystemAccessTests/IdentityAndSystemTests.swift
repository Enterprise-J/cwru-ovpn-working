import Darwin
import Foundation
import Model
@testable import SystemAccess
import Testing

struct IdentityAndSystemTests {
    @Test func sudoTuple() throws {
        let account = try Invoker.account(uid: getuid())
        let tuple = ["SUDO_USER": account.name, "SUDO_UID": String(account.uid), "SUDO_GID": String(account.gid)]
        #expect(try Invoker.current(privileged: true, environment: tuple) == account)
        let owner = Account(uid: account.uid, gid: account.gid, name: "user\u{212A}", home: account.home, shell: account.shell)
        let mismatch = #expect(throws: AccessFailure.self) { try Invoker.validateSudoIdentity(owner, name: "userK", gid: owner.gid) }
        #expect(mismatch?.message == "Refusing to use a mismatched sudo identity. SUDO_USER does not match the passwd entry for SUDO_UID.")
        try Invoker.validateSudoIdentity(owner, name: "user\u{212A}", gid: owner.gid)
        let keys = Array(tuple.keys)
        for mask in 1..<7 {
            let partial = keys.enumerated().reduce(into: [String: String]()) { subset, element in
                if mask & (1 << element.offset) != 0 { subset[element.element] = tuple[element.element] }
            }
            #expect(throws: AccessFailure.self) { try Invoker.current(privileged: true, environment: partial) }
        }
        let other = try Invoker.account(uid: 0)
        for (key, invalid) in [("SUDO_USER", other.name), ("SUDO_UID", String(other.uid)), ("SUDO_GID", String(other.gid)),
                               ("SUDO_UID", "invalid"), ("SUDO_GID", "invalid")] {
            var environment = tuple
            environment[key] = invalid
            #expect(throws: AccessFailure.self) { try Invoker.current(privileged: true, environment: environment) }
            #expect(try Invoker.current(privileged: false, environment: environment) == account)
        }
        var record = passwd(), match: UnsafeMutablePointer<passwd>?
        var buffer = [CChar](repeating: 0, count: 65536)
        try buffer.withUnsafeMutableBufferPointer { bytes in
            try #require(getpwuid_r(account.uid, &record, bytes.baseAddress!, bytes.count, &match) == 0 && match != nil)
            #expect(directoryPath(account.home) == String(cString: record.pw_dir))
            #expect(account.shell == String(cString: record.pw_shell))
        }
    }

    @Test func expandHome() {
        for (path, userResult, rootResult) in [
            ("~", "/Users/x", "/"), ("~/", "/Users/x/", "/"), ("~/a", "/Users/x/a", "/a"),
            ("~/\u{0301}", "/Users/x/\u{0301}", "/\u{0301}"), ("~a", "~a", "~a"), ("a/~", "a/~", "a/~"), ("/a", "/a", "/a")
        ] {
            for (home, expected) in [("/Users/x", userResult), ("/Users/x///", userResult), ("/", rootResult)] {
                let result = Invoker.expand(path, home: URL(filePath: home, directoryHint: .isDirectory))
                #expect(result.utf8.elementsEqual(expected.utf8))
            }
        }
        let empty = URL(filePath: "", directoryHint: .isDirectory)
        #expect(Invoker.expand("~", home: empty).utf8.elementsEqual(FileManager.default.currentDirectoryPath.utf8))
    }

    @Test func interfaceEnvironment() throws {
        for (spelling, expected) in [("/Users/x///", "/Users/x"), ("/", "/")] {
            let owner = Account(uid: 501, gid: 20, name: "x", home: URL(filePath: spelling, directoryHint: .isDirectory), shell: "/bin/sh")
            let home = try #require(UserProcess.environment(for: owner)["HOME"])
            #expect(home.utf8.elementsEqual(expected.utf8))
        }
    }

    @Test func stampAndLiveness() throws {
        let stamp = try Invoker.currentStamp()
        #expect(stamp.pid == getpid() && stamp.startSeconds > 0)
        #expect(Invoker.liveness(of: stamp) == .alive)
        #expect(Invoker.liveness(of: ProcessStamp(pid: Int32.max, startSeconds: 1, startMicroseconds: 0)) == .dead)
    }

    @Test func hostLookups() {
        let local = HostResolver.system(host: "localhost", dualStack: false, timeoutSeconds: 1)
        #expect(local?.contains("127.0.0.1") == true)
        let unresolved = HostResolver.system(host: "cwru-test.invalid", dualStack: true, timeoutSeconds: 1)
        #expect(unresolved?.isEmpty != false)
        #expect(HostResolver.bootstrap(host: "localhost", server: "bad server", timeoutSeconds: 1).isEmpty)
    }

    @Test func unavailableDirectoryFinishes() async {
        var changes = SystemEvents.directoryChanges(-1, queue: .global()).makeAsyncIterator()
        #expect(await changes.next() == nil)
    }
}
