import Darwin
import Model

package enum LifecycleLockError: MessageError, Equatable {
    case busy
    package var message: Message { "Another VPN controller or recovery operation is running. Wait a moment and retry." }
}

package final class LifecycleLock: @unchecked Sendable {
    package let descriptor: Int32
    let root: StateRoot

    private static func acquire(_ fd: Int32, parent: Int32, name: String) throws {
        if flock(fd, LOCK_EX | LOCK_NB) == -1 {
            if errno == EWOULDBLOCK { throw LifecycleLockError.busy }
            throw SystemFailure()
        }
        try AnchoredFileIO.verifyLinked(fd, in: parent, name: name)
    }

    package init(in root: StateRoot) throws {
        self.root = root
        let path = root.lockFile
        descriptor = try AnchoredFileIO.withAncestor(at: path.deletingLastPathComponent(), systemOwner: root.systemOwner) { parent in
            let name = path.lastPathComponent
            let fd = try AnchoredFileIO.openOwnedFile(in: parent, name: name, owner: root.systemOwner, flags: O_RDWR)
            do {
                try Self.acquire(fd, parent: parent, name: name)
                return fd
            } catch {
                close(fd)
                throw error
            }
        }
    }

    package init(adopting descriptor: Int32, in root: StateRoot) throws {
        self.root = root
        do {
            try SecureFile.regularFileInfo(descriptor, owner: root.systemOwner, mode: 0o600)
            let path = root.lockFile
            try AnchoredFileIO.withAncestor(at: path.deletingLastPathComponent(), systemOwner: root.systemOwner) { parent in
                let name = path.lastPathComponent
                try AnchoredFileIO.validateComponent(name)
                let witness = try FileIO.checked(openat(parent, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC))
                defer { close(witness) }
                guard flock(witness, LOCK_EX | LOCK_NB) == -1 else { throw SystemFailure(ENOLCK) }
                guard errno == EWOULDBLOCK else { throw SystemFailure() }
                try Self.acquire(descriptor, parent: parent, name: name)
            }
        } catch {
            close(descriptor)
            throw error
        }
        self.descriptor = descriptor
    }

    deinit { close(descriptor) }
}
