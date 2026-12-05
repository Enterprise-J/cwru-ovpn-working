import Darwin
import Foundation
@testable import SystemAccess
import TestSupport
import Testing

@Suite(.serialized)
struct ProcessTests {
    struct LifecycleLockTests {
        @Test func exclusivityAndTransfer() async throws {
            try await Fixtures.withSessionRoot { root, _ in
                var sender: LifecycleLock? = try LifecycleLock(in: root)
                #expect(throws: LifecycleLockError.busy) { try LifecycleLock(in: root) }
                let copy = try FileIO.checked(fcntl(sender!.descriptor, F_DUPFD_CLOEXEC, 0))
                var receiver: LifecycleLock? = try LifecycleLock(adopting: copy, in: root)
                sender = nil
                _ = withExtendedLifetime(receiver) {
                    #expect(throws: LifecycleLockError.busy) { try LifecycleLock(in: root) }
                }
                receiver = nil
                let released = try await Fixtures.releasedLock(in: root)
                withExtendedLifetime(released) {}
            }
        }

        @Test func unlockedOrReplaced() throws {
            let test = "LifecycleLockTests/unlockedOrReplaced", name = "unlockedOrReplaced"
            guard ChildCheck.selected(test: test, modes: [name]) != nil else {
                try ChildCheck.run(name, test: test)
                return
            }

            func premise(_ fd: Int32, minimum: Int32) throws {
                let low = try FileIO.checked(fcntl(fd, F_DUPFD_CLOEXEC, 0))
                try FileIO.checked(close(low))
                try #require(low < minimum)
            }
            try Fixtures.withRoot { root, _ in
                let sender = try LifecycleLock(in: root)
                try FileManager.default.moveItem(at: root.lockFile, to: root.lockFile.appendingPathExtension("old"))
                let replacement = try LifecycleLock(in: root)
                try withExtendedLifetime((sender, replacement)) {
                    try premise(sender.descriptor, minimum: 180)
                    let displaced = try FileIO.checked(fcntl(sender.descriptor, F_DUPFD_CLOEXEC, 180))
                    #expect(throws: SystemFailure.self) { try LifecycleLock(adopting: displaced, in: root) }
                    let result = fcntl(displaced, F_GETFD)
                    let error = errno
                    try #require(result == -1 && error == EBADF)
                }
            }
            try Fixtures.withRoot { root, _ in
                _ = try LifecycleLock(in: root)
                let unlocked: Int32
                do {
                    let original = try FileIO.checked(open(root.lockFile.path(percentEncoded: false), O_RDWR | O_CLOEXEC))
                    defer { close(original) }
                    try premise(original, minimum: 181)
                    unlocked = try FileIO.checked(fcntl(original, F_DUPFD_CLOEXEC, 181))
                }
                #expect(throws: SystemFailure.self) { try LifecycleLock(adopting: unlocked, in: root) }
                let result = fcntl(unlocked, F_GETFD)
                let error = errno
                try #require(result == -1 && error == EBADF)
            }
            try ChildCheck.completed(name)
        }

        @Test func hardlinkedLock() async throws {
            try await Fixtures.withSessionRoot { root, _ in
                _ = try LifecycleLock(in: root)
                try FileIO.checked(link(root.lockFile.path(percentEncoded: false), root.lockFile.appendingPathExtension("alias").path(percentEncoded: false)))
                await #expect(throws: SystemFailure(EMLINK)) { try await Fixtures.releasedLock(in: root) }
            }
        }
    }
}
