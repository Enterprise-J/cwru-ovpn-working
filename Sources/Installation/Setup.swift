import Darwin
import Foundation
import Model
import Networking
import SystemAccess
import Tunnel

package struct InstallationGuard {
    private let root: StateRoot
    package let lock: LifecycleLock
    package init(operation: String, root: StateRoot, system: any SystemNetwork, jobs: any JobLaunching, clock: any SessionClock) async throws {
        self.root = root
        do { lock = try LifecycleLock(in: root) }
        catch LifecycleLockError.busy {
            let command: StaticString = operation == "uninstall" ? "uninstall" : "setup"
            throw InstallFailure("Disconnect the active VPN session before running \(command).")
        }
        let marks = try ifPresent {
            try root.withStateDirectory(create: false) { directory in
                try ["controller.lock", "session.json"].filter { try AnchoredFileIO.containsEntry(in: directory, name: $0) }
            }
        } ?? []
        if let first = marks.first {
            func path(_ name: String) -> Message {
                "\(path: directoryPath(root.stateDirectory) + "/" + name)"
            }
            let paths = marks.dropFirst().reduce(path(first)) { "\($0) and \(path($1))" }
            throw InstallFailure("cwru-ovpn 1.x is still set up on this Mac. Run sudo \"\(path: root.executable.path(percentEncoded: false))\" uninstall with the installed 1.x version, then retry. The profile and config are kept. If 1.x is no longer installed, check the DNS and IPv6 settings of the network service in System Settings, then remove \(paths).")
        }
        switch await Recovery.run(holding: lock, renewDHCP: false, in: root, system: system, policy: .fixed, clock: clock) {
        case .nothing, .restored: break
        case .recoveryRequired(_, let detail), .unreadable(let detail): throw InstallFailure(detail)
        }
        try jobs.removeAll(holding: lock, until: clock.now + .seconds(10))
    }

    func require(_ target: StateRoot) throws {
        guard target == root else { throw SystemFailure(EPERM) }
    }
}

package struct UninstallFailure: MessageError {
    package let completed: [Message]
    package let message: Message
}

private struct BundleLayout {
    let helper: URL, app: URL, contents: URL, signature: URL, bin: URL
    init(_ root: StateRoot) {
        helper = root.helperDirectory
        app = root.application
        contents = app.appending(path: "Contents", directoryHint: .isDirectory)
        signature = contents.appending(path: "_CodeSignature", directoryHint: .isDirectory)
        bin = root.executable.deletingLastPathComponent()
    }
}

package enum Setup {
    package static func permittedInvocations(executable: String) -> [[String]] {
        [["connect"], ["connect", "--mode", "full"], ["connect", "--mode", "split"], ["disconnect"], ["disconnect", "--force"]].map { [executable] + $0 }
    }

    private static func safeExecutable(_ path: String) -> Bool {
        let bytes = path.utf8
        return bytes.first == 47 && bytes.count <= 1024 && !zip(bytes, bytes.dropFirst()).contains(where: { $0 == 46 && $1 == 46 }) && bytes.allSatisfy {
            (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || [45, 46, 47, 95].contains($0)
        }
    }

    package static func renderSudoers(uid: uid_t, executable: String, digest: String) -> String {
        guard safeExecutable(executable), digest.utf8.count == 64,
              digest.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else { return "" }
        return permittedInvocations(executable: executable).map { "#\(uid) ALL=(root) NOPASSWD: sha256:\(digest) " + $0.joined(separator: " ") }
            .joined(separator: "\n")
    }

    private static func ancestor(_ url: URL, root: StateRoot) throws -> InstallDirectory {
        try AnchoredFileIO.withAncestor(at: url, systemOwner: root.systemOwner, requireSystemOwner: true) { try InstallDirectory($0, at: url) }
    }

    private static func child(_ url: URL, of parent: InstallDirectory, root: StateRoot) throws -> InstallDirectory {
        try AnchoredFileIO.withDirectory(in: parent.fd, name: url.lastPathComponent, owner: root.systemOwner, mode: 0o755, create: true) {
            try InstallDirectory($0, at: url)
        }
    }

    private static func inspectConfig(_ file: InstallName, owner: FileOwner) throws {
        let fd = openat(file.directory.fd, file.name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw SystemFailure() }
        defer { close(fd) }
        try SecureFile.regularFileInfo(fd, owner: owner, mode: 0o600)
    }

    static func publishInitialConfig(_ file: InstallName, owner: FileOwner) throws {
        let directory = file.directory
        let stage = directory.file(try AnchoredFileIO.stageFile(AppConfig.initialFileContents, in: directory.fd, for: file.name, owner: owner, mode: 0o600))
        do { try stage.move(to: file, exchange: false) }
        catch let e as SystemFailure where e.code == EEXIST {
            try stage.discard()
            try inspectConfig(file, owner: owner)
        } catch {
            do { try stage.discard() } catch let cleanup { throw InstallFailure("\(Message(error)); \(Message(cleanup))") }
            throw error
        }
    }

    package static func install(profile: String?, owner: Account, holding guardValue: InstallationGuard, root: StateRoot,
                                runner: CommandRunner, clock: any SessionClock) throws -> [Message] {
        let binary = URL(filePath: try Invoker.executablePath(), directoryHint: .notDirectory)
        return try install(from: binary.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent(),
                           profile: profile, owner: owner, holding: guardValue, root: root, runner: runner, clock: clock)
    }

    static func install(from source: URL, profile: String?, owner: Account, holding guardValue: InstallationGuard, root: StateRoot,
                        runner: CommandRunner, clock: any SessionClock) throws -> [Message] {
        defer { withExtendedLifetime(guardValue) {} }
        try guardValue.require(root)
        let identity = FileOwner(uid: owner.uid, gid: owner.gid)
        let state = try root.withUserState(of: owner, create: true) { try InstallDirectory($0, at: root.userState(of: owner)) }
        let config = state.file(StateRoot.configName)
        if try ifPresent({ try inspectConfig(config, owner: identity) }) == nil {
            try publishInitialConfig(config, owner: identity)
        }
        let approved: Data?
        if let profile {
            let source = URL(filePath: Invoker.expand(profile, home: root.home(of: owner)), directoryHint: .notDirectory)
            approved = try ProfileApproval.externalProfile(at: source, owner: owner)
        } else {
            approved = try ifPresent { try ProfileApproval.installed(in: state.fd, owner: owner) }
        }
        if let approved { _ = try OpenVPNProfile.prepare(approved) }

        let layout = BundleLayout(root), parentURL = layout.helper.deletingLastPathComponent()
        let parent = try ifPresent { try ancestor(parentURL, root: root) } ?? child(parentURL, of: ancestor(parentURL.deletingLastPathComponent(), root: root), root: root)
        let helper = try child(layout.helper, of: parent, root: root)
        let app = try child(layout.app, of: helper, root: root)
        let contents = try child(layout.contents, of: app, root: root)
        let signature = try child(layout.signature, of: contents, root: root)
        let bin = try child(layout.bin, of: contents, root: root)
        let sudoers = try ancestor(root.sudoersFile.deletingLastPathComponent(), root: root).file(root.sudoersFile.lastPathComponent)
        try BundleVerifier.verify(source)
        let metaLimit = AppIdentity.maximumBundleMetadataBytes
        func read(_ relative: String, _ limit: Int) throws -> Data {
            try SecureFile.readRegularFile(at: source.appending(path: relative, directoryHint: .notDirectory), maximumBytes: limit)
        }
        let binary = try read("Contents/MacOS/" + AppIdentity.executableName, AppIdentity.maximumExecutableBytes)
        let executable = bin.file(AppIdentity.executableName)
        let rules = renderSudoers(uid: owner.uid, executable: executable.path, digest: ProfileApproval.digest(of: binary))
        guard !rules.isEmpty else { throw InstallFailure("Executable path is not allowed in sudoers rules: \(path: executable.path)") }
        func entry(_ artifact: InstallArtifact, _ file: InstallName, _ bytes: Data?, _ owner: FileOwner, _ dir: InstallDirectory) -> InstallEntry {
            InstallEntry(destination: file, staging: dir, content: bytes, owner: owner, artifact: artifact)
        }
        let system = root.systemOwner
        let shell = state.file(StateRoot.shellHelperName)
        let entries = [
            entry(.profile, state.file(StateRoot.profileName), approved, identity, state),
            entry(.digest, helper.file(root.approvedProfileDigest.lastPathComponent), approved.map { Data((ProfileApproval.digest(of: $0) + "\n").utf8) }, system, helper),
            try entry(.info, contents.file("Info.plist"), read("Contents/Info.plist", metaLimit), system, helper),
            try entry(.resources, signature.file("CodeResources"), read("Contents/_CodeSignature/CodeResources", metaLimit), system, helper),
            entry(.executable, executable, binary, system, helper),
            entry(.helper, shell, Data(ShellIntegration.helperScript(executable: executable.path).utf8), identity, state),
            entry(.sudoers, sudoers, Data((rules + "\n").utf8), system, sudoers.directory)
        ]
        var shortcuts = [Message]()
        try InstallTransaction.run(entries: entries) { path in
            let result = try runner.run("/usr/sbin/visudo", ["-c", "-f", path], allowNonZero: true, until: clock.now + .seconds(30))
            guard result.termination == .exited(0) else { throw InstallFailure("Generated sudoers rules failed validation.") }
        } verifyBundle: {
            try BundleVerifier.verify(root.application)
        } editShell: { changes in
            let home = try ShellIntegration.home(for: owner, in: root)
            for name in try ShellIntegration.startupFiles(for: owner, homeDirectory: home.fd, homeURL: home.url) {
                let file = home.file(name)
                let change = try ShellIntegration.edit(file, original: ShellIntegration.snapshot(file, owner: identity), helper: shell.path, owner: identity)
                changes.append(change)
                shortcuts.append("Installed cwru-ovpn shell shortcuts in \(path: file.path).")
            }
        }
        let approval: Message = approved == nil
            ? "No OpenVPN profile is approved yet. Run sudo \"\(path: executable.path)\" setup --profile /path/to/profile.ovpn before connecting."
            : "Approved OpenVPN profile at \(path: entries[0].destination.path)."
        return ["Installed \(AppIdentity.displayName) at \(path: directoryPath(root.application)).", approval] + shortcuts
    }

    private static func removeDirectory(_ url: URL, in parent: InstallDirectory?, label: StaticString, purge: Bool = false) throws -> Message? {
        guard let parent else { return nil }
        let location = directoryPath(url)
        do { try AnchoredFileIO.removeEmptyDirectory(in: parent.fd, name: url.lastPathComponent) }
        catch let e as SystemFailure where e.code == ENOENT { return nil }
        catch let e as SystemFailure where e.code == ENOTEMPTY {
            return purge ? "Left \(path: location) in place because it is not empty. Uninstall removes only the files cwru-ovpn created there."
                : "Left \(label) at \(path: location) because it is not empty."
        } catch { throw InstallFailure("Failed to remove \(label) \(path: location): \(Message(error))") }
        return "Removed \(label) at \(path: location)."
    }

    private static let purgeNames = [StateRoot.statusName, StateRoot.eventLogName, StateRoot.configName, StateRoot.profileName]

    static func isPurgeStage(_ name: String) -> Bool {
        let bytes = name.utf8
        guard bytes.suffix(4).elementsEqual(".tmp".utf8) else { return false }
        let stem = bytes.dropLast(4)
        guard let delimiter = stem.lastIndex(of: 46) else { return false }
        let identifier = stem[stem.index(after: delimiter)...]
        guard identifier.count == 36, let uuid = UUID(uuidString: String(decoding: identifier, as: UTF8.self)),
              identifier.elementsEqual(uuid.uuidString.utf8) else { return false }
        return (purgeNames + [StateRoot.shellHelperName]).contains { stem[..<delimiter].elementsEqual(("." + $0).utf8) }
    }

    package static func uninstall(purge: Bool, owner: Account, holding guardValue: InstallationGuard, root: StateRoot,
                                  system: any SystemNetwork) throws -> [Message] {
        defer { withExtendedLifetime(guardValue) {} }
        try guardValue.require(root)
        let layout = BundleLayout(root)
        func existing(_ url: URL, in parent: InstallDirectory?) throws -> InstallDirectory? {
            guard let parent else { return nil }
            return try ifPresent {
                try AnchoredFileIO.withExistingDirectory(in: parent.fd, name: url.lastPathComponent, owner: root.systemOwner) {
                    try InstallDirectory($0, at: url)
                }
            }
        }
        let sudoDir = try ifPresent { try ancestor(root.sudoersFile.deletingLastPathComponent(), root: root) }
        let helperParent = try ifPresent { try ancestor(layout.helper.deletingLastPathComponent(), root: root) }
        let helper = try existing(layout.helper, in: helperParent)
        let app = try existing(layout.app, in: helper)
        let contents = try existing(layout.contents, in: app)
        let signature = try existing(layout.signature, in: contents)
        let bin = try existing(layout.bin, in: contents)
        let lockParent = try root.withLockDirectory { try InstallDirectory($0, at: root.lockFile.deletingLastPathComponent()) }
        let stateParent = try ifPresent { try ancestor(root.stateDirectory.deletingLastPathComponent(), root: root) }
        let state = try stateParent.flatMap { parent in
            try ifPresent {
                try AnchoredFileIO.withDirectory(in: parent.fd, name: root.stateDirectory.lastPathComponent, owner: root.systemOwner, mode: 0o700, create: false) {
                    try InstallDirectory($0, at: root.stateDirectory)
                }
            }
        }
        let resolvers = ResolverDirectory(root: root)
        if let failure = resolvers.scan().failure { throw InstallFailure(failure) }
        let homeCheck = Result { try ShellIntegration.home(for: owner, in: root) }
        let home = try ifPresent { try homeCheck.get() }
        let identity = FileOwner(uid: owner.uid, gid: owner.gid)
        let userURL = root.userState(of: owner)
        let user = Result {
            try home.flatMap { directory in
                try ifPresent {
                    try AnchoredFileIO.withDirectory(in: directory.fd, name: AppIdentity.stateDirectoryName, owner: identity, mode: 0o700, create: false) {
                        try InstallDirectory($0, at: userURL)
                    }
                }
            }
        }

        var lines = [Message](), errors = [Message]()
        func collect(_ body: () throws -> Void) {
            do { try body() } catch { errors.append(Message(error)) }
        }
        func remove(_ name: String, in dir: InstallDirectory?) throws -> Bool {
            guard let dir else { return false }
            return try AnchoredFileIO.removeFileIfPresent(in: dir.fd, name: name)
        }
        do {
            let sudoPath = root.sudoersFile.path(percentEncoded: false)
            lines.append(try remove(root.sudoersFile.lastPathComponent, in: sudoDir)
                         ? "Removed sudoers rule at \(path: sudoPath)." : "No sudoers rule found at \(path: sudoPath).")
            func removeResolvers(_ names: [String]) throws -> Bool {
                let removed = try resolvers.remove(names)
                for name in removed {
                    let file = root.resolverDirectory.appending(path: name, directoryHint: .notDirectory)
                    lines.append("Removed resolver file at \(path: file.path(percentEncoded: false)).")
                }
                return !removed.isEmpty
            }
            let recovered = try removeResolvers([])
            let scan = resolvers.scan()
            if let failure = scan.failure { throw InstallFailure(failure) }
            let removed = try removeResolvers(scan.managed.keys.sorted())
            let known = Set(CampusNetworkPolicy.fixedResolverDomains + CampusNetworkPolicy.bootstrapDomains)
            for name in scan.independent.keys.sorted() where known.contains(name) {
                lines.append("Left unmanaged resolver file at \(path: root.resolverDirectory.appending(path: name).path(percentEncoded: false)).")
            }
            if recovered || removed { try system.flushDNS() }
            collect {
                let rc = ShellIntegration.remove(in: try homeCheck.get(), owner: identity)
                for file in rc.changed { lines.append("Removed shell shortcuts from \(path: file.path(percentEncoded: false)).") }
                errors.append(contentsOf: rc.failures)
            }
            collect { _ = try remove(StateRoot.shellHelperName, in: user.get()) }
            if try remove(root.approvedProfileDigest.lastPathComponent, in: helper) {
                lines.append("Removed approved-profile manifest at \(path: root.approvedProfileDigest.path(percentEncoded: false)).")
            }
            if try remove(AppIdentity.executableName, in: bin) { lines.append("Removed privileged binary at \(path: root.executable.path(percentEncoded: false)).") }
            _ = try remove("Info.plist", in: contents)
            _ = try remove("CodeResources", in: signature)
            for (url, parent) in [(layout.bin, contents), (layout.signature, contents), (layout.contents, app), (layout.app, helper)] {
                if let line = try removeDirectory(url, in: parent, label: "application directory") { lines.append(line) }
            }
            if let line = try removeDirectory(layout.helper, in: helperParent, label: "privileged helper directory") { lines.append(line) }
            if let state {
                let names = [StateRoot.journalName, StateRoot.launchSocketName, StateRoot.controlSocketName, LaunchdJob.interfaceFileName] + LaunchdJob.allCases.map { $0.rawValue + ".plist" }
                for name in names { _ = try remove(name, in: state) }
                if let line = try removeDirectory(root.stateDirectory, in: stateParent, label: "privileged state directory") { lines.append(line) }
            }
            _ = try remove(StateRoot.interfaceSocketName, in: lockParent)
            if purge {
                if case .success(let dir?) = user {
                    func unlinkName(_ name: String) {
                        let file = dir.file(name)
                        do { try file.remove() } catch { errors.append("Failed to remove \(path: file.path): \(Message(error))") }
                    }
                    collect {
                        for name in try AnchoredFileIO.names(in: dir.fd, maximumEntries: 1024) where isPurgeStage(name) { unlinkName(name) }
                    }
                    for name in purgeNames { unlinkName(name) }
                    collect {
                        if let line = try removeDirectory(userURL, in: home, label: "state directory", purge: true) { lines.append(line) }
                    }
                }
            } else {
                lines.append("Left \(path: directoryPath(userURL)) in place. Delete it to remove profiles, configs, and logs.")
            }
        } catch { errors.append(Message(error)) }
        if let first = errors.first { throw UninstallFailure(completed: lines, message: combined(first, errors.dropFirst())) }
        return lines
    }
}
