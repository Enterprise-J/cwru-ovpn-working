import Darwin
import Foundation
import Model
import Networking
import Security
import SystemAccess
import TestSupport
import Testing
@testable import Installation

private func sign(phase: String, arguments: [String]) throws {
    let result = try CommandRunner().run(
        "/bin/sh",
        ["-c", #"exec /usr/bin/codesign "$@" 2>&1"#, "codesign"] + arguments,
        allowNonZero: true, until: .now + .seconds(30)
    )
    try #require(result.termination == .exited(0),
                 "\(phase) /usr/bin/codesign \(result.termination)\n\(result.stdout)")
}

private struct Jobs: JobLaunching {
    var removed: @Sendable () throws -> Void = {}
    func submit(_ job: LaunchdJob, arguments: [String], holding lock: LifecycleLock, until deadline: ContinuousClock.Instant) throws {
        Issue.record("Setup submitted a job")
    }
    func submitInterface(for uid: uid_t, arguments: [String], holding lock: LifecycleLock, until deadline: ContinuousClock.Instant) throws {
        Issue.record("Setup submitted an interface job")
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
        guard let physical = realpath(directoryPath(fm.temporaryDirectory), nil) else { throw SystemFailure() }
        defer { free(physical) }
        let base = URL(filePath: String(cString: physical), directoryHint: .isDirectory).appending(path: UUID().uuidString, directoryHint: .isDirectory)
        try Fixtures.makeDirectory(base)
        let result: Result<Void, any Error>
        do {
            let home = base.appending(path: "home", directoryHint: .isDirectory)
            for dir in ["home", "Library", "etc/sudoers.d"] { try Fixtures.makeDirectory(base.appending(path: dir)) }
            let account = try Invoker.account(uid: getuid())
            let owner = Account(uid: account.uid, gid: account.gid, name: account.name, home: home, shell: "/bin/bash")
            let root = StateRoot(stateDirectory: base.appending(path: "state///", directoryHint: .isDirectory), lockFile: base.appending(path: "lock"),
                                 helperDirectory: base.appending(path: "Library/PrivilegedHelperTools/helper"),
                                 sudoersFile: base.appending(path: "etc/sudoers.d/cwru-ovpn"), resolverDirectory: base.appending(path: "etc/resolver", directoryHint: .isDirectory),
                                 systemOwner: FileOwner(uid: owner.uid, gid: owner.gid), homeOverride: home)
            try await body(Self(base: base, owner: owner, root: root, system: FakeSystemNetwork(root: root)))
            result = .success(())
        } catch { result = .failure(error) }
        try FileIO.withCleanup({ try result.get() }, cleanup: { try fm.removeItem(at: base) })
    }

    func holding(_ operation: String = "setup", jobs: Jobs = Jobs()) async throws -> InstallationGuard {
        try await InstallationGuard(operation: operation, root: root, system: system, jobs: jobs, clock: SystemClock())
    }

    func signedBundle() throws {
        let contents = source.appending(path: "Contents"), bin = contents.appending(path: "MacOS")
        try Fixtures.makeDirectory(bin)
        let info = try PropertyListSerialization.data(fromPropertyList: TrustTests.info, format: .xml, options: 0)
        try write(info, at: contents.appending(path: "Info.plist"), mode: 0o644)
        let c = base.appending(path: "fixture.c"), executable = bin.appending(path: AppIdentity.executableName)
        try Fixtures.write(Data("int main(void) { return 0; }\n".utf8), to: c)
        let runner = CommandRunner()
        try runner.run("/usr/bin/env", ["TMPDIR=" + directoryPath(base), "/usr/bin/clang", c.path(percentEncoded: false), "-o", executable.path(percentEncoded: false)], until: .now + .seconds(30))
        try sign(phase: "ad hoc", arguments: ["--force", "--sign", "-", "--options", "runtime", "--timestamp=none", directoryPath(source)])
        let signature = contents.appending(path: "_CodeSignature", directoryHint: .isDirectory)
        try #require(chmod(executable.path(percentEncoded: false), 0o755) == 0)
        try #require(chmod(directoryPath(signature), 0o755) == 0)
        try #require(chmod(signature.appending(path: "CodeResources").path(percentEncoded: false), 0o644) == 0)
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
        try FileManager.default.subpathsOfDirectory(atPath: directoryPath(base)).filter { $0.hasSuffix(".tmp") }
    }

    func write(_ bytes: Data, at url: URL, mode: Int = 0o644) throws {
        try Fixtures.makeDirectory(url.deletingLastPathComponent())
        try Fixtures.write(bytes, to: url)
        try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: url.path(percentEncoded: false))
    }

    func writableRC(_ name: String) throws -> String {
        let file = home.appending(path: name, directoryHint: .notDirectory)
        try write(Data("owner text".utf8), at: file, mode: 0o660)
        let path = file.path(percentEncoded: false)
        return "\(path): Other users can write to the shell configuration file at \(path). Run chmod go-w on the file and retry."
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
            try f.write(Data("# >>> cwru-ovpn >>>\nold block\n# <<< cwru-ovpn <<<\n".utf8), at: f.home.appending(path: ".profile"))
            for previous in [false, false, true] {
                if previous { try f.write(Data("old approval\n".utf8), at: f.root.approvedProfileDigest) }
                let lines = try f.install(guardValue) { _ in
                    let count = try f.stages().count
                    #expect(count == 5)
                }
                let selected = [".profile", ".bashrc"]
                let shortcutLines = selected.map { name in
                    "Installed cwru-ovpn shell shortcuts in \(f.home.appending(path: name, directoryHint: .notDirectory).path(percentEncoded: false))."
                }
                #expect(lines.count == 4 && lines[1].text.hasPrefix("No OpenVPN profile is approved yet."))
                #expect(lines.dropFirst(2).map(\.text) == shortcutLines)
                let helper = f.user.appending(path: StateRoot.shellHelperName).path(percentEncoded: false)
                let block = Data("# >>> cwru-ovpn >>>\n. '\(helper)'\n# <<< cwru-ovpn <<<\n".utf8)
                for rc in selected { #expect(try Data(contentsOf: f.home.appending(path: rc)) == block) }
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
                #expect(try Fixtures.entryIsAbsent(at: directoryPath(f.root.helperDirectory)))
                #expect(try f.stages().isEmpty)
            }
        }
    }

    @Test func signedBundlesMustMeetTheSigningPolicy() async throws {
        try await SetupFixture.run { f in
            try f.signedBundle()
            try BundleVerifier.verify(f.source)
            let entitlements = f.base.appending(path: "entitlements.plist")
            try Fixtures.write(PropertyListSerialization.data(fromPropertyList: ["com.apple.security.get-task-allow": true], format: .xml, options: 0), to: entitlements)
            try CommandRunner().run("/usr/bin/codesign", ["--force", "--sign", "-", "--options", "runtime", "--timestamp=none",
                                                           "--entitlements", entitlements.path(percentEncoded: false), directoryPath(f.source)],
                                    until: .now + .seconds(30))
            do { try BundleVerifier.verify(f.source); Issue.record("Accepted an entitled application") }
            catch let error as InstallFailure {
                #expect(error.message == "The application signing identifier, runtime flags or entitlements are unexpected.")
            }
        }
    }

    @Test func certificateSignedCode() throws {
        let file = URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appending(path: "SignedCode/certificate-signed", directoryHint: .notDirectory)
        let digest = "d4087369d5e655287d8e066210836cc7d3eb1dff7092b5039d1dbe88eb021190"
        try #require(ProfileApproval.digest(of: try Data(contentsOf: file)) == digest)

        var code: SecStaticCode?
        let creation = SecStaticCodeCreateWithPath(file as CFURL, [], &code)
        try #require(creation == errSecSuccess)
        let strict = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSStrictValidate | kSecCSCheckNestedCode)
        let validity = SecStaticCodeCheckValidity(code!, strict, nil)
        try #require(validity == errSecSuccess, "Certificate-signed fixture validity OSStatus \(validity)")

        var signing = try BundleVerifier.signingInformation(of: file)
        let raw = try #require(signing[kSecCodeInfoFlags as String] as? UInt32)
        let flags = SecCodeSignatureFlags(rawValue: raw)
        #expect(flags.contains(.runtime) && !flags.contains(.adhoc))
        #expect(signing[kSecCodeInfoIdentifier as String] as? String == AppIdentity.bundleIdentifier)
        #expect(signing[kSecCodeInfoEntitlements as String] == nil && signing[kSecCodeInfoEntitlementsDict as String] == nil)
        let certificates = try #require(signing[kSecCodeInfoCertificates as String] as? [SecCertificate])
        #expect(!certificates.isEmpty)

        let expected: Message = "The application signing identifier, runtime flags or entitlements are unexpected."
        let policy = #expect(throws: InstallFailure.self) { try BundleVerifier.validateSigning(signing) }
        #expect(policy?.message == expected)
        let verification = #expect(throws: InstallFailure.self) { try BundleVerifier.verify(file) }
        #expect(verification?.message == expected)
        signing[kSecCodeInfoFlags as String] = flags.union(.adhoc).rawValue
        try BundleVerifier.validateSigning(signing)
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
        func saveJournal(_ bytes: Data, in root: StateRoot) throws {
            try root.withStateDirectory(create: true) {
                try AnchoredFileIO.writeOwnedRegularFileAtomically(bytes, in: $0, name: StateRoot.journalName, owner: root.systemOwner)
            }
        }
        try await SetupFixture.run { f in
            let held = try LifecycleLock(in: f.root)
            defer { withExtendedLifetime(held) {} }
            for operation in ["setup", "uninstall"] {
                let refusal = await #expect(throws: InstallFailure.self) {
                    try await f.holding(operation, jobs: Jobs { Issue.record("Removed jobs while locked") })
                }
                #expect(refusal?.message.text == "Disconnect the active VPN session before running \(operation).")
            }
            #expect(try Fixtures.entryIsAbsent(at: directoryPath(f.user)))
        }
        try await SetupFixture.run { f in
            try saveJournal(Data("invalid".utf8), in: f.root)
            let refusal = await #expect(throws: InstallFailure.self) {
                try await f.holding(jobs: Jobs { Issue.record("Removed jobs after failed recovery") })
            }
            #expect(refusal?.message == JSONFault.invalid.message)
        }
        try await SetupFixture.run { f in
            let journal = f.root.stateDirectory.appending(path: StateRoot.journalName)
            let record: [String: Any] = ["session": UUID().uuidString, "owner": f.owner.uid, "resolverDomains": [], "serviceChanges": [], "ipv6Rejects": [], "transportRoutes": []]
            try saveJournal(JSONSerialization.data(withJSONObject: record), in: f.root)
            try await confirmation("Removed jobs after recovery") { removed in
                _ = try await f.holding(jobs: Jobs {
                    let absent = try Fixtures.entryIsAbsent(at: journal.path(percentEncoded: false))
                    #expect(absent)
                    removed.confirm()
                })
            }
        }
    }

    private struct MarkMetadata: Equatable {
        let device: dev_t, inode: ino_t, mode: mode_t, uid: uid_t, gid: gid_t

        init(_ path: String) throws {
            var info = stat()
            guard lstat(path, &info) == 0 else { throw SystemFailure() }
            (device, inode, mode, uid, gid) = (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid)
        }
    }

    @Test(arguments: [["controller.lock"], ["session.json"], ["controller.lock", "session.json"]], ["setup", "uninstall"])
    func installedMarks(_ names: [String], operation: String) async throws {
        try await SetupFixture.run { f in
            let dir = f.root.stateDirectory
            try Fixtures.makeDirectory(dir)
            try #require(chmod(directoryPath(dir), 0o700) == 0)
            let journal = dir.appending(path: StateRoot.journalName)
            let record = try JSONSerialization.data(withJSONObject: ["session": UUID().uuidString, "owner": f.owner.uid, "resolverDomains": [], "serviceChanges": [], "ipv6Rejects": [], "transportRoutes": []] as [String: Any])
            try f.write(record, at: journal, mode: 0o600)
            let contents = Data("kept".utf8)
            let files = names.map { dir.appending(path: $0, directoryHint: .notDirectory) }
            for file in files { try Fixtures.write(contents, to: file) }
            let paths = (files + [journal]).map { $0.path(percentEncoded: false) }
            let metadata = try paths.map(MarkMetadata.init)
            try await Self.expectMark(names, operation: operation, in: f)
            #expect(try paths.map(MarkMetadata.init) == metadata)
            #expect(try Data(contentsOf: journal) == record)
            for file in files { #expect(try Data(contentsOf: file) == contents) }
            #expect(try Set(FileManager.default.contentsOfDirectory(atPath: directoryPath(dir))) == Set(names + [StateRoot.journalName]))
            let released = try await Fixtures.releasedLock(in: f.root)
            withExtendedLifetime(released) {}
        }
    }

    private static func expectMark(_ names: [String], operation: String, in f: SetupFixture) async throws {
        let refusal = await #expect(throws: InstallFailure.self) {
            try await f.holding(operation, jobs: Jobs { Issue.record("Removed jobs before the 1.x guard") })
        }
        let paths = names.map { directoryPath(f.root.stateDirectory) + "/" + $0 }.joined(separator: " and ")
        let installed = f.root.executable.path(percentEncoded: false)
        #expect(refusal?.message.text == "cwru-ovpn 1.x is still set up on this Mac. Run sudo \"\(installed)\" uninstall with the installed 1.x version, then retry. The profile and config are kept. If 1.x is no longer installed, check the DNS and IPv6 settings of the network service in System Settings, then remove \(paths).")
        #expect(f.system.log.isEmpty)
    }

    @Test func markTypesAndLockOrder() async throws {
        try await SetupFixture.run { f in
            let dir = f.root.stateDirectory
            try Fixtures.makeDirectory(dir)
            try #require(chmod(directoryPath(dir), 0o700) == 0)
            let link = dir.appending(path: "controller.lock", directoryHint: .notDirectory)
            try FileManager.default.createSymbolicLink(atPath: link.path(percentEncoded: false), withDestinationPath: "absent")
            let directory = dir.appending(path: "session.json", directoryHint: .isDirectory)
            try Fixtures.makeDirectory(directory)
            let names = ["controller.lock", "session.json"]
            let paths = names.map { directoryPath(dir) + "/" + $0 }
            let metadata = try paths.map(MarkMetadata.init)
            try await Self.expectMark(names, operation: "setup", in: f)
            #expect(try paths.map(MarkMetadata.init) == metadata)
            #expect(try FileManager.default.destinationOfSymbolicLink(atPath: link.path(percentEncoded: false)) == "absent")
            #expect(try FileManager.default.contentsOfDirectory(atPath: directoryPath(directory)).isEmpty)
            let lock = try await Fixtures.releasedLock(in: f.root)
            defer { withExtendedLifetime(lock) {} }
            let refusal = await #expect(throws: InstallFailure.self) { try await f.holding("uninstall") }
            #expect(refusal?.message == "Disconnect the active VPN session before running uninstall.")
        }
    }

    @Test(arguments: [false, true], ["setup", "uninstall"])
    func noInstallMark(unrelated: Bool, operation: String) async throws {
        try await SetupFixture.run { f in
            if unrelated {
                try Fixtures.makeDirectory(f.root.stateDirectory)
                try #require(chmod(directoryPath(f.root.stateDirectory), 0o700) == 0)
                for name in ["session-state.lock", "controller.plist"] {
                    try Fixtures.write(Data(), to: f.root.stateDirectory.appending(path: name))
                }
            }
            try await confirmation("Guard proceeded to job removal") { removed in
                _ = try await f.holding(operation, jobs: Jobs { removed.confirm() })
            }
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
                #expect(symlink(directoryPath(saved), directoryPath(url)) == 0)
                #expect(throws: SystemFailure.self) { try f.install(held) }
                #expect(throws: SystemFailure.self) { try f.uninstall(held) }
                #expect(unlink(directoryPath(url)) == 0)
                try FileManager.default.moveItem(at: saved, to: url)
                #expect(try !Fixtures.entryIsAbsent(at: f.root.sudoersFile.path(percentEncoded: false)))
            }
            let bin = f.root.executable.deletingLastPathComponent()
            try FileManager.default.moveItem(at: bin, to: saved)
            try Fixtures.write(Data(), to: bin.deletingLastPathComponent().appending(path: "MacOS", directoryHint: .notDirectory))
            #expect(throws: SystemFailure.self) { try f.uninstall(held) }
            #expect(try !Fixtures.entryIsAbsent(at: f.root.sudoersFile.path(percentEncoded: false)))
            try FileManager.default.removeItem(at: bin.deletingLastPathComponent().appending(path: "MacOS", directoryHint: .notDirectory))
            try FileManager.default.moveItem(at: saved, to: bin)
            let sudo = f.root.sudoersFile.deletingLastPathComponent()
            #expect(chmod(directoryPath(sudo), 0o775) == 0)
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

    @Test func initialConfigAdmission() async throws {
        try await SetupFixture.run { f in
            try f.signedBundle()
            let held = try await f.holding(), config = f.user.appending(path: StateRoot.configName)
            try f.install(held)
            #expect(try Data(contentsOf: config) == AppConfig.initialFileContents)
            let custom = Data("owner configuration".utf8)
            try f.write(custom, at: config, mode: 0o600)
            let original = try f.inode(config)
            try f.install(held)
            #expect(try f.inode(config) == original && Data(contentsOf: config) == custom)
            try f.root.withUserState(of: f.owner, create: false) { fd in
                let file = try InstallDirectory(fd, at: f.user).file(StateRoot.configName)
                try Setup.publishInitialConfig(file, owner: f.root.systemOwner)
                #expect(try f.inode(config) == original && Data(contentsOf: config) == custom)
                try #require(chmod(file.path, 0o644) == 0)
                #expect(throws: SystemFailure.self) { try Setup.publishInitialConfig(file, owner: f.root.systemOwner) }
                #expect(try f.inode(config) == original && Data(contentsOf: config) == custom)
                #expect(try f.stages().isEmpty)
            }
            let target = f.base.appending(path: "private-config")
            try FileManager.default.moveItem(at: config, to: target)
            try #require(symlink(target.path(percentEncoded: false), config.path(percentEncoded: false)) == 0)
            #expect(throws: SystemFailure.self) { try f.install(held) }
            #expect(try Data(contentsOf: target) == custom && f.inode(target) == original)
        }
    }

    @Test func guardBindsRoot() async throws {
        try await SetupFixture.run { a in
            let held = try await a.holding()
            try await SetupFixture.run { b in
                let saved = Data("sentinel".utf8)
                try b.write(saved, at: b.root.sudoersFile)
                let before = try b.inode(b.root.sudoersFile)
                let attempted = #expect(throws: SystemFailure.self) { try b.install(held) }
                #expect(attempted == SystemFailure(EPERM))
                #expect(try Fixtures.entryIsAbsent(at: directoryPath(b.user)))
                let removal = #expect(throws: SystemFailure.self) { try b.uninstall(held, purge: true) }
                #expect(removal == SystemFailure(EPERM))
                #expect(try b.inode(b.root.sudoersFile) == before && Data(contentsOf: b.root.sudoersFile) == saved)
            }
        }
    }

    @Test func directoryEntrySpelling() throws {
        try Fixtures.withRoot { root, owner in
            let url = root.home(of: owner).appending(path: "dangling", directoryHint: .isDirectory)
            let entry = directoryPath(url)
            #expect(try Fixtures.entryIsAbsent(at: entry))
            try #require(symlink("missing", entry) == 0)
            #expect(try !Fixtures.entryIsAbsent(at: entry))
        }
    }

    @Test func emptyBundleChainAndOptionalParents() async throws {
        try await SetupFixture.run { f in
            let held = try await f.holding()
            try f.signedBundle()
            try f.install(held)
            let helperPath = directoryPath(f.root.helperDirectory)
            #expect(!f.root.helperDirectory.hasDirectoryPath)
            try f.root.withStateDirectory(create: true) { _ in }
            let statePath = directoryPath(f.root.stateDirectory)
            let sudoers = try Data(contentsOf: f.root.sudoersFile)
            try #require(chmod(statePath, 0o755) == 0)
            let refusal = #expect(throws: SystemFailure.self) { try f.uninstall(held) }
            #expect(refusal == SystemFailure(EPERM))
            #expect(try Data(contentsOf: f.root.sudoersFile) == sudoers)
            try #require(chmod(statePath, 0o700) == 0)
            let lines = try f.uninstall(held)
            #expect(lines.contains("Removed privileged state directory at \(directoryPath(f.base))/state."))
            #expect(lines.contains("Removed privileged helper directory at \(helperPath)."))
            for url in [f.root.application, f.root.helperDirectory] { #expect(try Fixtures.entryIsAbsent(at: directoryPath(url))) }
            try FileManager.default.removeItem(at: f.user)
            try FileManager.default.removeItem(at: f.root.sudoersFile.deletingLastPathComponent())
            let absent = try f.uninstall(held, purge: true)
            #expect(absent == ["No sudoers rule found at \(f.root.sudoersFile.path(percentEncoded: false))."])
        }
    }

    @Test func missingAndUnsafeHome() async throws {
        try await SetupFixture.run { f in
            let held = try await f.holding(), saved = Data("rule".utf8)
            try f.write(saved, at: f.root.sudoersFile)
            let name = directoryPath(f.home)
            try #require(chmod(name, 0o775) == 0)
            #expect(throws: SystemFailure.self) { try f.uninstall(held) }
            #expect(try Data(contentsOf: f.root.sudoersFile) == saved)
            try FileManager.default.removeItem(at: f.home)
            let missing = #expect(throws: UninstallFailure.self) { try f.uninstall(held, purge: true) }
            #expect(missing?.message == SystemFailure(ENOENT).message)
            #expect(try Fixtures.entryIsAbsent(at: f.root.sudoersFile.path(percentEncoded: false)))
        }
    }

    @Test(arguments: ["remove", "tmp"]) func uninstallRecoversResolverStages(_ suffix: String) async throws {
        try await SetupFixture.run { f in
            let held = try await f.holding(), domain = "case.edu", dir = f.root.resolverDirectory
            let live = dir.appending(path: domain), stage = dir.appending(path: ".\(domain).\(UUID().uuidString).\(suffix)")
            _ = try ResolverDirectory(root: f.root).install([domain], nameServers: ["192.0.2.1"])
            let independent = Data("nameserver 192.0.2.2\n".utf8)
            if suffix == "remove" { try FileManager.default.moveItem(at: live, to: stage) }
            else { try f.write(independent, at: stage) }
            let lines = try f.uninstall(held)
            #expect(try Fixtures.entryIsAbsent(at: stage.path(percentEncoded: false)))
            #expect(lines.contains("Removed resolver file at \(live.path(percentEncoded: false))."))
            let notice = "Left unmanaged resolver file at \(live.path(percentEncoded: false))."
            if suffix == "remove" {
                #expect(try Fixtures.entryIsAbsent(at: live.path(percentEncoded: false)))
                #expect(!lines.contains(notice))
            } else {
                #expect(try Data(contentsOf: live) == independent)
                #expect(lines.contains(notice))
            }
            #expect(f.system.log.filter { $0.operation == .flush && !$0.after }.count == 1)
        }
    }

    @Test func rcFailureWithCompletedPurge() async throws {
        try await SetupFixture.run { f in
            let held = try await f.holding("uninstall")
            let rcFailure = try f.writableRC(".zshrc")
            try f.root.withUserState(of: f.owner, create: true) {
                try AnchoredFileIO.writeOwnedRegularFileAtomically(AppConfig.initialFileContents, in: $0, name: StateRoot.configName, owner: f.root.systemOwner)
            }
            let failure = #expect(throws: UninstallFailure.self) { try f.uninstall(held, purge: true) }
            #expect(failure?.completed.last?.text == "Removed state directory at \(directoryPath(f.user)).")
            #expect(failure?.message.text == rcFailure)
            #expect(try Fixtures.entryIsAbsent(at: directoryPath(f.user)))
        }
    }

    @Test func executableRemovalStopsBeforePurge() async throws {
        try await SetupFixture.run { f in
            try f.signedBundle()
            let held = try await f.holding()
            try f.install(held)
            let config = f.user.appending(path: StateRoot.configName), saved = try Data(contentsOf: config)
            let rcFailure = try f.writableRC(".zshrc")
            try FileManager.default.removeItem(at: f.root.executable)
            try f.write(Data("one".utf8), at: f.root.executable.appending(path: "one", directoryHint: .notDirectory))
            let failure = #expect(throws: UninstallFailure.self) { try f.uninstall(held, purge: true) }
            let rcLines = [".bashrc", ".profile"].map {
                "Removed shell shortcuts from \(f.home.appending(path: $0, directoryHint: .notDirectory).path(percentEncoded: false))."
            }
            #expect(failure?.completed.map(\.text) == ["Removed sudoers rule at \(f.root.sudoersFile.path(percentEncoded: false))."] + rcLines)
            #expect(failure?.message.text == "\(rcFailure); \(SystemFailure(EPERM).message.text)")
            #expect(try Fixtures.entryIsAbsent(at: f.files[5].path(percentEncoded: false)))
            #expect(try !Fixtures.entryIsAbsent(at: directoryPath(f.user)))
            #expect(try Data(contentsOf: config) == saved)
        }
    }

    @Test func partialShellRemoval() async throws {
        try await SetupFixture.run { f in
            let held = try await f.holding("uninstall")
            let zsh = f.home.appending(path: ".zshrc", directoryHint: .notDirectory)
            try f.write(Data("# >>> cwru-ovpn >>>\nold\n# <<< cwru-ovpn <<<\n".utf8), at: zsh)
            let rcFailure = try f.writableRC(".bashrc")
            let failure = #expect(throws: UninstallFailure.self) { try f.uninstall(held) }
            #expect(failure?.completed.map(\.text) == ["No sudoers rule found at \(f.root.sudoersFile.path(percentEncoded: false)).",
                                                       "Removed shell shortcuts from \(zsh.path(percentEncoded: false)).",
                                                       "Left \(directoryPath(f.user)) in place. Delete it to remove profiles, configs, and logs."])
            #expect(failure?.message.text == rcFailure)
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
            #expect(try Fixtures.entryIsAbsent(at: directoryPath(f.user)))
            #expect(try !f.uninstall(held, purge: true).joined().contains("Removed state directory at "))
            try populate()
            let canonical = ".config.json.AAAAAAAA-1111-4222-8333-123456789ABC.tmp"
            try f.write(Data(), at: f.user.appending(path: canonical))
            let other = ["note.txt", ".config.json.bbbbbbbb-1111-4222-8333-123456789abc.tmp", ".config.json.tmp", ".note.txt.\(uuid).tmp", ".config.json.\(uuid).remove", ".config.json.\(uuid.dropLast()).tmp"]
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
            #expect(try Fixtures.entryIsAbsent(at: f.user.appending(path: canonical).path(percentEncoded: false)))
            for entry in other + ["folder/note"] { #expect(try Data(contentsOf: f.user.appending(path: entry)) == kept) }
            #expect(try Data(contentsOf: outside) == kept)
            #expect(try FileManager.default.destinationOfSymbolicLink(atPath: link.path(percentEncoded: false)) == "/etc")
            for name in names { #expect(try Fixtures.entryIsAbsent(at: f.user.appending(path: name).path(percentEncoded: false))) }
            let child = f.user.appending(path: "profile.ovpn/note")
            try f.write(kept, at: child)
            let failure = #expect(throws: UninstallFailure.self) { try f.uninstall(held, purge: true) }
            let profile = f.files[0].path(percentEncoded: false)
            #expect(failure?.message.text == "Failed to remove \(profile): \(SystemFailure(EPERM).message.text)")
            #expect(failure?.completed.last?.text == "Left \(directoryPath(f.user)) in place because it is not empty. Uninstall removes only the files cwru-ovpn created there.")
            #expect(try Data(contentsOf: child) == kept)
        }
    }
}

extension SetupTests {
    @Test func uninstallPreflightsSeparateLockParent() async throws {
        try await SetupFixture.run { f in
            let parent = f.base.appending(path: "lock-parent", directoryHint: .isDirectory)
            try Fixtures.makeDirectory(parent)
            let root = StateRoot(stateDirectory: f.root.stateDirectory, lockFile: parent.appending(path: "lock"),
                                 helperDirectory: f.root.helperDirectory, sudoersFile: f.root.sudoersFile,
                                 resolverDirectory: f.root.resolverDirectory, systemOwner: f.root.systemOwner, homeOverride: f.home)
            let held = try await InstallationGuard(operation: "uninstall", root: root, system: f.system, jobs: Jobs(), clock: SystemClock())
            let bytes = Data("installed".utf8)
            for file in f.files {
                try Fixtures.makeDirectory(file.deletingLastPathComponent())
                try Fixtures.write(bytes, to: file)
            }
            try #require(chmod(directoryPath(parent), 0o777) == 0)
            #expect(throws: (any Error).self) { try Setup.uninstall(purge: false, owner: f.owner, holding: held, root: root, system: f.system) }
            for file in f.files { #expect(try Data(contentsOf: file) == bytes) }
        }
    }

    @Test func uninstallInterfaceFiles() async throws {
        try await Fixtures.withSessionRoot { root, owner in
            let system = try FakeSystemNetwork(root: root)
            let held = try await InstallationGuard(operation: "uninstall", root: root, system: system, jobs: Jobs(), clock: SystemClock())
            let listener = try LocalSocket.listenForInterface(of: owner, in: root, holding: held.lock)
            defer { close(listener) }
            try root.withStateDirectory(create: true) { dir in
                try AnchoredFileIO.writeOwnedRegularFileAtomically(Data("stale".utf8), in: dir, name: LaunchdJob.interfaceFileName, owner: root.systemOwner)
            }
            _ = try Setup.uninstall(purge: false, owner: owner, holding: held, root: root, system: system)
            #expect(try Fixtures.entryIsAbsent(at: root.interfaceSocket.path(percentEncoded: false)))
            #expect(try Fixtures.entryIsAbsent(at: directoryPath(root.stateDirectory)))
        }
    }
}
