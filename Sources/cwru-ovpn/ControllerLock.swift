import Darwin
import Foundation

enum ControllerLockError: LocalizedError {
    case busy

    var errorDescription: String? {
        "Another VPN controller or recovery operation is running. Wait a moment and retry."
    }
}

final class ControllerLock {
    let fileDescriptor: Int32

    init(in store: StateDirectory = StateDirectory()) throws {
        fileDescriptor = try store.withLifecycleLockDirectory { directoryFD, name, userID, groupID in
            let descriptor = try AnchoredFileIO.openOwnedRegularFileForLock(in: directoryFD,
                                                                            name: name,
                                                                            userID: userID,
                                                                            groupID: groupID)
            do {
                try AnchoredFileIO.lock(descriptor, in: directoryFD, name: name, nonblocking: true)
                return descriptor
            } catch {
                close(descriptor)
                throw error
            }
        }
    }

    init(adopting descriptor: Int32) throws {
        guard flock(descriptor, LOCK_EX | LOCK_NB) == 0 else {
            close(descriptor)
            throw ControllerLockError.busy
        }
        fileDescriptor = descriptor
    }

    deinit {
        close(fileDescriptor)
    }
}
