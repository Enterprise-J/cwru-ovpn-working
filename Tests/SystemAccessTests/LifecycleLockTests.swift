import Darwin
import Foundation
@testable import SystemAccess
import TestSupport
import Testing

@Suite(.serialized)
struct ProcessTests {
    struct LifecycleLockTests {
        @Test func exclusivityAndTransfer() throws {
            try Fixtures.withRoot { root, _ in
                var sender: LifecycleLock? = try LifecycleLock(in: root)
                #expect(throws: LifecycleLockError.busy) { try LifecycleLock(in: root) }
                let copy = try FileIO.checked(fcntl(sender!.descriptor, F_DUPFD_CLOEXEC, 0))
                var receiver: LifecycleLock? = try LifecycleLock(adopting: copy, in: root)
                sender = nil
                _ = withExtendedLifetime(receiver) {
                    #expect(throws: LifecycleLockError.busy) { try LifecycleLock(in: root) }
                }
                receiver = nil
                _ = try LifecycleLock(in: root)
            }
        }

        @Test func unlockedOrReplaced() throws {
            try Fixtures.withRoot { root, _ in
                let sender = try LifecycleLock(in: root)
                try FileManager.default.moveItem(at: root.lockFile, to: root.lockFile.appendingPathExtension("old"))
                let replacement = try LifecycleLock(in: root)
                try withExtendedLifetime((sender, replacement)) {
                    let displaced = try FileIO.checked(fcntl(sender.descriptor, F_DUPFD_CLOEXEC, 180))
                    #expect(throws: SystemFailure.self) { try LifecycleLock(adopting: displaced, in: root) }
                    #expect(fcntl(displaced, F_GETFD) == -1 && errno == EBADF)
                }
            }
            try Fixtures.withRoot { root, _ in
                _ = try LifecycleLock(in: root)
                let unlocked: Int32
                do {
                    let original = try FileIO.checked(open(root.lockFile.path(percentEncoded: false), O_RDWR | O_CLOEXEC))
                    defer { close(original) }
                    unlocked = try FileIO.checked(fcntl(original, F_DUPFD_CLOEXEC, 181))
                }
                #expect(throws: SystemFailure.self) { try LifecycleLock(adopting: unlocked, in: root) }
                #expect(fcntl(unlocked, F_GETFD) == -1 && errno == EBADF)
            }
        }

        @Test func hardlinkedLock() throws {
            try Fixtures.withRoot { root, _ in
                _ = try LifecycleLock(in: root)
                try FileIO.checked(link(root.lockFile.path(percentEncoded: false), root.lockFile.appendingPathExtension("alias").path(percentEncoded: false)))
                #expect(throws: SystemFailure(EMLINK)) { try LifecycleLock(in: root) }
            }
        }
    }
}
