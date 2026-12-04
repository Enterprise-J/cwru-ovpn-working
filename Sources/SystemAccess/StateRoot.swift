import Darwin
import Foundation
import Model

package struct FileOwner: Equatable, Sendable {
    package let uid: uid_t, gid: gid_t
    package init(uid: uid_t, gid: gid_t) { self.uid = uid; self.gid = gid }
    package static let root = Self(uid: 0, gid: 0)
}

package struct StateRoot: Equatable, Sendable {
    package let stateDirectory: URL, lockFile: URL, helperDirectory: URL, sudoersFile: URL, resolverDirectory: URL
    package let systemOwner: FileOwner
    private let homeOverride: URL?

    package init(stateDirectory: URL, lockFile: URL, helperDirectory: URL, sudoersFile: URL, resolverDirectory: URL,
                 systemOwner: FileOwner, homeOverride: URL?) {
        self.stateDirectory = stateDirectory
        self.lockFile = lockFile
        self.helperDirectory = helperDirectory
        self.sudoersFile = sudoersFile
        self.resolverDirectory = resolverDirectory
        self.systemOwner = systemOwner
        self.homeOverride = homeOverride
    }

    package static let system = Self(stateDirectory: URL(filePath: "/private/var/db/cwru-ovpn", directoryHint: .isDirectory),
                                     lockFile: URL(filePath: "/private/var/db/cwru-ovpn.lock", directoryHint: .notDirectory),
                                     helperDirectory: URL(filePath: "/Library/PrivilegedHelperTools/cwru-ovpn", directoryHint: .isDirectory),
                                     sudoersFile: URL(filePath: "/private/etc/sudoers.d/cwru-ovpn", directoryHint: .notDirectory),
                                     resolverDirectory: URL(filePath: "/private/etc/resolver", directoryHint: .isDirectory), systemOwner: .root, homeOverride: nil)
    package static let journalName = "journal.json", statusName = "status.json", eventLogName = "events.ndjson"
    package static let configName = "config.json", profileName = "profile.ovpn", shellHelperName = "cwru-ovpn.zsh"
    package static let launchSocketName = "launch.sock", controlSocketName = "control.sock"

    package static let interfaceSocketName = "cwru-ovpn.ui.sock"
    package var interfaceSocket: URL { lockFile.deletingLastPathComponent().appending(path: Self.interfaceSocketName, directoryHint: .notDirectory) }

    package func withLockDirectory<T>(_ body: (Int32) throws -> T) throws -> T {
        try AnchoredFileIO.withAncestor(at: lockFile.deletingLastPathComponent(), systemOwner: systemOwner, requireSystemOwner: true, body)
    }

    package var application: URL { helperDirectory.appending(path: "\(AppIdentity.executableName).app", directoryHint: .isDirectory) }
    package var executable: URL { application.appending(path: "Contents/MacOS/\(AppIdentity.executableName)", directoryHint: .notDirectory) }
    package var approvedProfileDigest: URL { helperDirectory.appending(path: "approved-profile.sha256", directoryHint: .notDirectory) }
    package func home(of account: Account) -> URL { homeOverride ?? account.home }
    package func userState(of account: Account) -> URL { home(of: account).appending(path: AppIdentity.stateDirectoryName, directoryHint: .isDirectory) }

    package func withStateDirectory<T>(create: Bool, _ body: (Int32) throws -> T) throws -> T {
        try AnchoredFileIO.withAncestor(at: stateDirectory.deletingLastPathComponent(), systemOwner: systemOwner, requireSystemOwner: true) {
            try AnchoredFileIO.withDirectory(in: $0, name: stateDirectory.lastPathComponent, owner: systemOwner,
                                             mode: 0o700, create: create, body)
        }
    }

    package func withUserState<T>(of account: Account, create: Bool, _ body: (Int32) throws -> T) throws -> T {
        let home = home(of: account)
        let owner = FileOwner(uid: account.uid, gid: account.gid)
        return try AnchoredFileIO.withAncestor(at: home.deletingLastPathComponent(), systemOwner: systemOwner) { parent in
            try AnchoredFileIO.withExistingDirectory(in: parent, name: home.lastPathComponent, owner: owner) {
                try AnchoredFileIO.withDirectory(in: $0, name: AppIdentity.stateDirectoryName, owner: owner, mode: 0o700,
                                                 create: create, body)
            }
        }
    }
}
