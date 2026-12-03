import Darwin
import Foundation
import Model
import Networking
import Security
import SystemAccess
import TestSupport
import Testing
@testable import Installation

private struct Jobs: JobLaunching {
    var removed: @Sendable () throws -> Void = {}
    func submit(_ job: LaunchdJob, arguments: [String], holding lock: LifecycleLock, until deadline: ContinuousClock.Instant) throws {
        Issue.record("Setup submitted a job")
    }
    func removeAll(holding lock: LifecycleLock, until deadline: ContinuousClock.Instant) throws { try removed() }
}

private struct SetupFixture: Sendable {
    let base: URL, owner: Account, root: StateRoot, system: FakeSystemNetwork
    var home: URL { root.home(of: owner) }
    var user: URL { root.userState(of: owner) }
    var source: URL { base.appending(path: "source.app", directoryHint: .isDirectory) }
    var files: [URL] {
        [user.appending(path: StateRoot.profileName), root.approvedProfileDigest, root.application.appending(path: "Contents/Info.plist"),
         root.application.appending(path: "Contents/_CodeSignature/CodeResources"), root.executable, user.appending(path: StateRoot.shellHelperName), root.sudoersFile]
    }

    static func run(_ body: (Self) async throws -> Void) async throws {
        let fm = FileManager.default
        guard let physical = realpath(fm.temporaryDirectory.path(percentEncoded: false), nil) else { throw SystemFailure() }
        defer { free(physical) }
        let base = URL(filePath: String(cString: physical), directoryHint: .isDirectory).appending(path: UUID().uuidString, directoryHint: .isDirectory)
        try fm.createDirectory(at: base, withIntermediateDirectories: false)
        let result: Result<Void, any Error>
        do {
            let home = base.appending(path: "home", directoryHint: .isDirectory)
            for dir in ["home", "Library", "etc/sudoers.d"] { try fm.createDirectory(at: base.appending(path: dir), withIntermediateDirectories: true) }
            let account = try Invoker.account(uid: getuid())
            let owner = Account(uid: account.uid, gid: account.gid, name: account.name, home: home, shell: "/bin/bash")
            let root = StateRoot(stateDirectory: base.appending(path: "state", directoryHint: .isDirectory), lockFile: base.appending(path: "lock"),
                                 helperDirectory: base.appending(path: "Library/PrivilegedHelperTools/helper", directoryHint: .isDirectory),
                                 sudoersFile: base.appending(path: "etc/sudoers.d/cwru-ovpn"), resolverDirectory: base.appending(path: "etc/resolver", directoryHint: .isDirectory),
                                 systemOwner: FileOwner(uid: owner.uid, gid: owner.gid), homeOverride: home)
            try await body(Self(base: base, owner: owner, root: root, system: FakeSystemNetwork(root: root)))
            result = .success(())
        } catch { result = .failure(error) }
        try fm.removeItem(at: base)
        try result.get()
    }

    func holding(_ operation: String = "setup", jobs: Jobs = Jobs()) async throws -> InstallationGuard {
        try await InstallationGuard(operation: operation, root: root, system: system, jobs: jobs, clock: SystemClock())
    }

    func signedBundle() throws {
        let contents = source.appending(path: "Contents"), bin = contents.appending(path: "MacOS")
        try FileManager.default.createDirectory(at: bin, withIntermediateDirectories: true)
        try PropertyListSerialization.data(fromPropertyList: TrustTests.info, format: .xml, options: 0).write(to: contents.appending(path: "Info.plist"))
        let c = base.appending(path: "fixture.c"), executable = bin.appending(path: AppIdentity.executableName)
        try Data("int main(void) { return 0; }\n".utf8).write(to: c)
        let runner = CommandRunner()
        try runner.run("/usr/bin/env", ["TMPDIR=" + base.path(percentEncoded: false), "/usr/bin/clang", c.path(percentEncoded: false), "-o", executable.path(percentEncoded: false)], until: .now + .seconds(30))
        try runner.run("/usr/bin/codesign", ["--force", "--sign", "-", "--options", "runtime", "--timestamp=none", source.path(percentEncoded: false)], until: .now + .seconds(30))
    }

    @discardableResult
    func install(_ guardValue: InstallationGuard, profile: URL? = nil,
                 validated: @escaping @Sendable (URL) throws -> Void = { _ in }) throws -> [Message] {
        try Setup.install(from: source, profile: profile?.path(percentEncoded: false), owner: owner, holding: guardValue, root: root,
                          runner: CommandRunner { path, args, _, _ in
            #expect(path == "/usr/sbin/visudo" && args.prefix(2) == ["-c", "-f"])
            try validated(URL(filePath: args[2], directoryHint: .notDirectory))
            return CommandResult(termination: .exited(0), stdout: "")
        }, clock: SystemClock())
    }

    func uninstall(_ guardValue: InstallationGuard, purge: Bool = false) throws -> [String] {
        try Setup.uninstall(purge: purge, owner: owner, holding: guardValue, root: root, system: system).map(\.text)
    }

    func stage(for url: URL) throws -> URL {
        let stageDir = files[2...4].contains(url) ? root.helperDirectory : url.deletingLastPathComponent()
        let list = try FileManager.default.contentsOfDirectory(at: stageDir, includingPropertiesForKeys: nil)
        return try #require(list.first { $0.lastPathComponent.hasPrefix("." + url.lastPathComponent + ".") && $0.lastPathComponent.hasSuffix(".tmp") })
    }

    func stages() throws -> [String] {
        try FileManager.default.subpathsOfDirectory(atPath: base.path(percentEncoded: false)).filter { $0.hasSuffix(".tmp") }
    }

    func write(_ bytes: Data, at url: URL, mode: Int = 0o644) throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try bytes.write(to: url)
        try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: url.path(percentEncoded: false))
    }

    func inode(_ url: URL) throws -> ino_t {
        var info = stat()
        guard lstat(url.path(percentEncoded: false), &info) == 0 else { throw SystemFailure() }
        return info.st_ino
    }
}

struct SetupTests {
    @Test func noProfileAndRetirement() async throws {
        try await SetupFixture.run { f in
            try f.signedBundle()
            let guardValue = try await f.holding()
            for previous in [false, false, true] {
                if previous { try f.write(Data("old approval\n".utf8), at: f.root.approvedProfileDigest) }
                let lines = try f.install(guardValue) { _ in
                    let count = try f.stages().count
                    #expect(count == 5)
                }
                #expect(lines.count == 2 && lines[1].text.hasPrefix("No OpenVPN profile is approved yet."))
                for file in f.files.dropFirst(2) { #expect(try !Fixtures.entryIsAbsent(at: file.path(percentEncoded: false))) }
                for file in f.files.prefix(2) { #expect(try Fixtures.entryIsAbsent(at: file.path(percentEncoded: false))) }
                #expect(try f.stages().isEmpty)
            }
            try f.write(Data("old approval".utf8), at: f.root.approvedProfileDigest, mode: 0o600)
            let before = try f.files.dropFirst().map(f.inode)
            #expect(throws: SystemFailure.self) { try f.install(guardValue) { _ in Issue.record("Staged despite unsafe manifest") } }
            #expect(try f.files.dropFirst().map(f.inode) == before)
            #expect(try f.stages().isEmpty)
        }
    }

    @Test func retirementAndShellRollback() async throws {
        try await SetupFixture.run { f in
            try f.signedBundle()
            let held = try await f.holding(), prior = Data("previous approval\n".utf8)
            try f.write(prior, at: f.root.approvedProfileDigest)
            let rc = f.home.appending(path: ".profile"), bytes = Data("# >>> cwru-ovpn >>>\ncustom\n# <<< cwru-ovpn <<<\n".utf8)
            try f.write(bytes, at: rc)
            let rcInode = try f.inode(rc)
            for fault in ["missing", "changed", "replaced", "sudoers"] {
                let replacement = f.base.appending(path: "replacement"), replaced = Data("replacement".utf8)
                try f.write(replaced, at: replacement)
                let expectedInode = try f.inode(fault == "replaced" ? replacement : f.root.approvedProfileDigest)
                let expectedData = try fault == "replaced" ? replaced : Data(contentsOf: f.root.approvedProfileDigest)
                let failure = #expect(throws: InstallFailure.self) {
                    try f.install(held) { sudoers in
                        if fault == "replaced" {
                            #expect(rename(replacement.path(percentEncoded: false), f.root.approvedProfileDigest.path(percentEncoded: false)) == 0)
                        }
                        let broken = try fault == "sudoers" ? sudoers : f.stage(for: f.root.executable)
                        if fault == "changed" {
                            try FileManager.default.removeItem(at: broken)
                            try f.write(Data("invalid executable".utf8), at: broken, mode: 0o555)
                        } else {
                            try FileManager.default.removeItem(at: broken)
                        }
                    }
                }
                if fault == "changed" {
                    #expect(failure?.message == "Setup failed: The application signature is invalid. The previous installation was restored.")
                }
                #expect(try f.inode(f.root.approvedProfileDigest) == expectedInode)
                #expect(try Data(contentsOf: f.root.approvedProfileDigest) == expectedData)
                for url in [f.root.sudoersFile, f.root.executable, f.home.appending(path: ".bashrc")] {
                    #expect(try Fixtures.entryIsAbsent(at: url.path(percentEncoded: false)))
                }
                #expect(try f.inode(rc) == rcInode && Data(contentsOf: rc) == bytes)
                #expect(try f.stages().isEmpty)
            }
        }
    }

    @Test func profileReadFailuresPrecedeStaging() async throws {
        try await CoreScope.shared.run {
            try await SetupFixture.run { f in
                let held = try await f.holding()
                let missing = f.base.appending(path: "missing.ovpn")
                #expect(throws: InstallFailure.self) { try f.install(held, profile: missing) }
                let path = f.files[0].path(percentEncoded: false)
                #expect(symlink(missing.path(percentEncoded: false), path) == 0)
                #expect(throws: SystemFailure.self) { try f.install(held) }
                #expect(unlink(path) == 0)
                try f.write(Data("dev bogus".utf8), at: f.files[0], mode: 0o600)
                do { try f.install(held); Issue.record("Prepared an invalid profile") }
                catch { #expect(Message(error).text.contains("profile")) }
                #expect(try Fixtures.entryIsAbsent(at: f.root.helperDirectory.path(percentEncoded: false)))
                #expect(try f.stages().isEmpty)
            }
        }
    }

    @Test func signedBundlesMustMeetTheSigningPolicy() async throws {
        try await SetupFixture.run { f in
            try f.signedBundle()
            var signed = try BundleVerifier.signingInformation(of: f.source)
            try BundleVerifier.validateSigning(signed)
            let flags = try #require(signed[kSecCodeInfoFlags as String] as? UInt32)
            signed[kSecCodeInfoFlags as String] = flags & ~SecCodeSignatureFlags.adhoc.rawValue
            #expect(throws: InstallFailure.self) { try BundleVerifier.validateSigning(signed) }
            let entitlements = f.base.appending(path: "entitlements.plist")
            try PropertyListSerialization.data(fromPropertyList: ["com.apple.security.get-task-allow": true], format: .xml, options: 0).write(to: entitlements)
            try CommandRunner().run("/usr/bin/codesign", ["--force", "--sign", "-", "--options", "runtime", "--timestamp=none",
                                                           "--entitlements", entitlements.path(percentEncoded: false), f.source.path(percentEncoded: false)],
                                    until: .now + .seconds(30))
            do { try BundleVerifier.verify(f.source); Issue.record("Accepted an entitled application") }
            catch let error as InstallFailure {
                #expect(error.message == "The application signing identifier, runtime flags or entitlements are unexpected.")
            }
        }
    }

    @Test func everyCommitRestoresInstalledFiles() async throws {
        try await CoreScope.shared.run {
            try await SetupFixture.run { f in
                try f.signedBundle()
                let held = try await f.holding()
                let external = f.base.appending(path: "input.ovpn")
                try f.write(Data(Fixtures.profile.utf8), at: external)
                try f.install(held, profile: external) { _ in
                    let count = try f.stages().count
                    #expect(count == 7)
                }
                let previous = try f.files.map(f.inode), bytes = try f.files.map { try Data(contentsOf: $0) }
                for file in f.files {
                    #expect(throws: InstallFailure.self) {
                        try f.install(held) { _ in try FileManager.default.removeItem(at: f.stage(for: file)) }
                    }
                    #expect(try f.files.map(f.inode) == previous)
                    #expect(try f.files.map { try Data(contentsOf: $0) } == bytes)
                    #expect(try f.stages().isEmpty)
                }
                #expect(try ProfileApproval.approvedProfile(for: f.owner, in: f.root) == Data(Fixtures.profile.utf8))
            }
        }
    }

    @Test func busyAndRecoveryOrder() async throws {
        try await SetupFixture.run { f in
            do {
                let held = try LifecycleLock(in: f.root)
                defer { withExtendedLifetime(held) {} }
                for operation in ["setup", "uninstall"] {
                    await #expect(throws: InstallFailure.self) { try await f.holding(operation, jobs: Jobs { Issue.record("Removed jobs while locked") }) }
                }
            }
            #expect(try Fixtures.entryIsAbsent(at: f.user.path(percentEncoded: false)))
            let journal = f.root.stateDirectory.appending(path: StateRoot.journalName)
            func save(_ bytes: Data) throws {
                try f.root.withStateDirectory(create: true) {
                    try AnchoredFileIO.writeOwnedRegularFileAtomically(bytes, in: $0, name: StateRoot.journalName, owner: f.root.systemOwner)
                }
            }
            try save(Data("invalid".utf8))
            await #expect(throws: InstallFailure.self) { try await f.holding(jobs: Jobs { Issue.record("Removed jobs after failed recovery") }) }
            let record: [String: Any] = ["session": UUID().uuidString, "owner": f.owner.uid, "resolverDomains": [], "serviceChanges": [], "ipv6Rejects": [], "transportRoutes": []]
            try save(JSONSerialization.data(withJSONObject: record))
            _ = try await f.holding(jobs: Jobs {
                let absent = try Fixtures.entryIsAbsent(at: journal.path(percentEncoded: false))
                #expect(absent)
            })
        }
    }

    @Test func literalInstallAndRemovalParents() async throws {
        try await SetupFixture.run { f in
            try f.signedBundle()
            let held = try await f.holding()
            try f.install(held)
            let paths = ["Library", "Library/PrivilegedHelperTools", "Library/PrivilegedHelperTools/helper",
                         "Library/PrivilegedHelperTools/helper/cwru-ovpn.app", "Library/PrivilegedHelperTools/helper/cwru-ovpn.app/Contents",
                         "Library/PrivilegedHelperTools/helper/cwru-ovpn.app/Contents/MacOS", "Library/PrivilegedHelperTools/helper/cwru-ovpn.app/Contents/_CodeSignature",
                         "etc", "etc/sudoers.d"]
            let saved = f.base.appending(path: "saved")
            for path in paths {
                let url = f.base.appending(path: path)
                try FileManager.default.moveItem(at: url, to: saved)
                #expect(symlink(saved.path(percentEncoded: false), url.path(percentEncoded: false)) == 0)
                #expect(throws: SystemFailure.self) { try f.install(held) }
                #expect(throws: SystemFailure.self) { try f.uninstall(held) }
                #expect(unlink(url.path(percentEncoded: false)) == 0)
                try FileManager.default.moveItem(at: saved, to: url)
                #expect(try !Fixtures.entryIsAbsent(at: f.root.sudoersFile.path(percentEncoded: false)))
            }
            let bin = f.root.executable.deletingLastPathComponent()
            try FileManager.default.moveItem(at: bin, to: saved)
            try Data().write(to: bin.deletingLastPathComponent().appending(path: "MacOS", directoryHint: .notDirectory))
            #expect(throws: SystemFailure.self) { try f.uninstall(held) }
            #expect(try !Fixtures.entryIsAbsent(at: f.root.sudoersFile.path(percentEncoded: false)))
            try FileManager.default.removeItem(at: bin.deletingLastPathComponent().appending(path: "MacOS", directoryHint: .notDirectory))
            try FileManager.default.moveItem(at: saved, to: bin)
            let sudo = f.root.sudoersFile.deletingLastPathComponent()
            #expect(chmod(sudo.path(percentEncoded: false), 0o775) == 0)
            #expect(throws: SystemFailure.self) { try f.install(held) }
        }
    }

    @Test func uninstallOrderAndDirectories() async throws {
        try await SetupFixture.run { f in
            try f.signedBundle()
            let held = try await f.holding()
            try f.install(held)
            _ = try ResolverDirectory(root: f.root).install(["case.edu"], nameServers: ["192.0.2.1"])
            f.system.record { point in
                if point.operation == .flush {
                    let absent = try Fixtures.entryIsAbsent(at: f.root.sudoersFile.path(percentEncoded: false))
                    #expect(absent)
                }
            }
            defer { f.system.record() }
            try f.write(Data(), at: f.root.helperDirectory.appending(path: "private-name"))
            for n in 1...2 {
                let lines = try f.uninstall(held)
                #expect(lines.contains { $0.hasPrefix("Left privileged helper directory at ") && $0.hasSuffix(" because it is not empty.") })
                #expect(!lines.joined().contains("private-name"))
                if n == 2 { #expect(!lines.joined().contains("application directory")) }
            }
            #expect(f.system.log.contains { $0.operation == .flush })
            #expect(try !Fixtures.entryIsAbsent(at: f.root.lockFile.path(percentEncoded: false)))
        }
    }

    @Test func purgeByName() async throws {
        try await SetupFixture.run { f in
            let held = try await f.holding("uninstall")
            let names = [StateRoot.configName, StateRoot.profileName, StateRoot.statusName, StateRoot.eventLogName, StateRoot.shellHelperName]
            let uuid = UUID().uuidString
            func populate() throws {
                try f.root.withUserState(of: f.owner, create: true) { _ in
                    for name in names {
                        for entry in [name, ".\(name).\(uuid).tmp"] { try f.write(Data(), at: f.user.appending(path: entry)) }
                    }
                }
            }
            try populate()
            #expect(try f.uninstall(held, purge: true).contains { $0.hasPrefix("Removed state directory at ") })
            #expect(try Fixtures.entryIsAbsent(at: f.user.path(percentEncoded: false)))
            #expect(try !f.uninstall(held, purge: true).joined().contains("Removed state directory at "))
            try populate()
            let other = ["note.txt", ".config.json.tmp", ".note.txt.\(uuid).tmp", ".config.json.\(uuid).remove", ".config.json.\(uuid.dropLast()).tmp"]
            let kept = Data("keep".utf8)
            for entry in other + ["folder/note"] { try f.write(kept, at: f.user.appending(path: entry)) }
            let link = f.user.appending(path: "outside")
            #expect(symlink("/etc", link.path(percentEncoded: false)) == 0)
            let config = f.user.appending(path: StateRoot.configName), fifo = f.user.appending(path: StateRoot.statusName)
            let outside = f.base.appending(path: "target")
            try f.write(kept, at: outside)
            try FileManager.default.removeItem(at: config)
            try FileManager.default.removeItem(at: fifo)
            #expect(symlink(outside.path(percentEncoded: false), config.path(percentEncoded: false)) == 0)
            #expect(mkfifo(fifo.path(percentEncoded: false), 0o600) == 0)
            let lines = try f.uninstall(held, purge: true)
            #expect(lines.contains { $0.hasSuffix("because it is not empty. Uninstall removes only the files cwru-ovpn created there.") })
            for entry in other + ["folder/note"] { #expect(try Data(contentsOf: f.user.appending(path: entry)) == kept) }
            #expect(try Data(contentsOf: outside) == kept)
            #expect(try FileManager.default.destinationOfSymbolicLink(atPath: link.path(percentEncoded: false)) == "/etc")
            for name in names { #expect(try Fixtures.entryIsAbsent(at: f.user.appending(path: name).path(percentEncoded: false))) }
            let child = f.user.appending(path: "profile.ovpn/note")
            try f.write(kept, at: child)
            do { _ = try f.uninstall(held, purge: true); Issue.record("Purge accepted a failed unlink") }
            catch let error as InstallFailure {
                #expect(error.message.text.contains("profile.ovpn"))
                #expect(error.message.text.contains("because it is not empty"))
            }
            #expect(try Data(contentsOf: child) == kept)
        }
    }
}
