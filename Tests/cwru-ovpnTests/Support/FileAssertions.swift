import Darwin
import Foundation

@testable import cwru_ovpn

func controllerLock(at file: URL) throws -> ControllerLock {
    try ControllerLock(in: StateDirectory(directory: file.deletingPathExtension()))
}

func whenLockReleased<T>(_ attempt: () throws -> T) throws -> T {
    let deadline = ContinuousClock.now + .seconds(5)
    while true {
        do {
            return try attempt()
        } catch ControllerLockError.busy where ContinuousClock.now < deadline {
            usleep(10_000)
        } catch SetupError.sessionActive where ContinuousClock.now < deadline {
            usleep(10_000)
        }
    }
}

func assertInstallSource(path: String) throws {
    let fileDescriptor = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)
    guard fileDescriptor >= 0 else {
        throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
    }
    defer { close(fileDescriptor) }
    try SecureFile.assertRegularFile(
        fileDescriptor: fileDescriptor,
        context: "install source \(path)")
}

func assertInstalledFile(
    path: String,
    userID: uid_t,
    groupID: gid_t,
    mode: mode_t
) throws {
    let fileDescriptor = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)
    guard fileDescriptor >= 0 else {
        throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
    }
    defer { close(fileDescriptor) }
    try SecureFile.assertRegularFile(
        fileDescriptor: fileDescriptor,
        context: "installed file \(path)",
        expectedUserID: userID,
        expectedGroupID: groupID,
        expectedMode: mode)
}

func writeOwnedFixture(_ data: Data, in directory: URL, name: String) throws {
    try AnchoredFileIO.withDirectory(
        at: directory,
        parentUserID: getuid(),
        parentGroupID: getgid(),
        userID: getuid(),
        groupID: getgid()
    ) { directoryFD in
        try AnchoredFileIO.writeOwnedRegularFileAtomically(
            data,
            in: directoryFD,
            name: name,
            userID: getuid(),
            groupID: getgid())
    }
}

func launchChannelPair() throws -> (LaunchChannel, LaunchChannel) {
    var descriptors: [Int32] = [-1, -1]
    guard socketpair(AF_UNIX, SOCK_STREAM, 0, &descriptors) == 0 else {
        throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
    }
    return (try LaunchChannel(fileDescriptor: descriptors[0]), try LaunchChannel(fileDescriptor: descriptors[1]))
}
