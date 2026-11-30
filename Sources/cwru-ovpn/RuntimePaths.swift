import Foundation
import Darwin

enum RuntimePaths {
    static var homeStateDirectory: URL {
        get throws { homeStateDirectory(of: try ExecutionIdentity.invokingUser()) }
    }

    static var homeConfigFile: URL {
        get throws { try homeStateDirectory.appendingPathComponent("config.json") }
    }

    static let profileFileName = "profile.ovpn"

    static var homeProfileFile: URL {
        get throws { try homeStateDirectory.appendingPathComponent(profileFileName) }
    }

    static var eventLogFile: URL {
        get throws { try homeStateDirectory.appendingPathComponent(EventLog.fileName) }
    }

    static func homeStateDirectory(of owner: ResolvedUserIdentity) -> URL {
        owner.homeDirectory.appendingPathComponent(AppIdentity.stateDirectoryName, isDirectory: true)
    }

    static let sudoersFile = URL(fileURLWithPath: "/private/etc/sudoers.d/\(AppIdentity.executableName)")

    static let privilegedExecutableDirectory = URL(fileURLWithPath: "/Library/PrivilegedHelperTools", isDirectory: true)
        .appendingPathComponent(AppIdentity.executableName, isDirectory: true)

    static let privilegedApplication = privilegedExecutableDirectory
        .appendingPathComponent("\(AppIdentity.executableName).app", isDirectory: true)

    static let privilegedExecutable = privilegedApplication
        .appendingPathComponent("Contents/MacOS/\(AppIdentity.executableName)")

    static let privilegedApplicationInfo = privilegedApplication.appendingPathComponent("Contents/Info.plist")

    static let privilegedApplicationResources = privilegedApplication.appendingPathComponent("Contents/_CodeSignature/CodeResources")

    static let approvedProfileManifest = privilegedExecutableDirectory.appendingPathComponent("approved-profile.sha256")

    static let privilegedStateDirectory = URL(fileURLWithPath: "/private/var/db", isDirectory: true)
        .appendingPathComponent(AppIdentity.executableName, isDirectory: true)

    static func ensureHomeStateDirectory() throws {
        try withHomeStateDirectoryAnchor { _, _, _ in }
    }

    static func withHomeStateDirectoryAnchor<T>(createIfMissing: Bool = true,
                                                body: (Int32, uid_t, gid_t) throws -> T) throws -> T {
        let owner = try ExecutionIdentity.invokingUser()
        return try AnchoredFileIO.withDirectory(at: homeStateDirectory(of: owner),
                                                parentUserID: owner.userID,
                                                parentGroupID: owner.groupID,
                                                userID: owner.userID,
                                                groupID: owner.groupID,
                                                createIfMissing: createIfMissing) { directoryFD in
            try body(directoryFD, owner.userID, owner.groupID)
        }
    }

    static func withPrivilegedStateDirectoryAnchor<T>(createIfMissing: Bool = true,
                                                   body: (Int32, uid_t, gid_t) throws -> T) throws -> T {
        guard ExecutionIdentity.isPrivileged else {
            throw POSIXError(.EPERM)
        }
        return try AnchoredFileIO.withDirectory(at: privilegedStateDirectory,
                                                parentUserID: 0,
                                                parentGroupID: 0,
                                                userID: 0,
                                                groupID: 0,
                                                createIfMissing: createIfMissing) { directoryFD in
            try body(directoryFD, 0, 0)
        }
    }

    static func writeHomeStateFileAtomically(_ data: Data,
                                             name: String) throws {
        try withHomeStateDirectoryAnchor { directoryFD, userID, groupID in
            try AnchoredFileIO.writeOwnedRegularFileAtomically(data,
                                                               in: directoryFD,
                                                               name: name,
                                                               userID: userID,
                                                               groupID: groupID)
        }
    }

    static func readHomeStateFile(name: String,
                                  maximumBytes: Int) throws -> Data? {
        try withHomeStateDirectoryAnchor(createIfMissing: false) { directoryFD, userID, groupID in
            try AnchoredFileIO.readOwnedRegularFile(in: directoryFD,
                                                    name: name,
                                                    userID: userID,
                                                    groupID: groupID,
                                                    maximumBytes: maximumBytes)
        }
    }

    static func removeHomeStateFile(name: String) throws {
        try withHomeStateDirectoryAnchor { directoryFD, _, _ in
            try AnchoredFileIO.removeFileAndSync(in: directoryFD, name: name)
        }
    }

    static func removeHomeStateDirectory() throws -> Bool {
        let owner = try ExecutionIdentity.invokingUser()
        return try AnchoredFileIO.removeDirectoryTree(at: homeStateDirectory(of: owner),
                                                      parentUserID: owner.userID,
                                                      parentGroupID: owner.groupID)
    }
}
