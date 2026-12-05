import Darwin
import Foundation
import Model
import Synchronization
@testable import SystemAccess
import TestSupport
import Testing

private let timeout: DispatchTimeInterval = .seconds(4)

private func pipePair() throws -> (Int32, Int32) {
    var pair: [Int32] = [-1, -1]
    try FileIO.checked(pipe(&pair))
    return (pair[0], pair[1])
}

private func expectEOF(_ fd: Int32) throws {
    var watch = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
    try #require(poll(&watch, 1, 2000) == 1)
    var byte: UInt8 = 0
    #expect(read(fd, &byte, 1) == 0)
}

private func nextFrame<I, O>(_ stream: inout AsyncStream<MessageChannel<I, O>.Frame>.Iterator,
                             from channel: MessageChannel<I, O>) async -> MessageChannel<I, O>.Frame? {
    let expiry = DispatchWorkItem {
        Issue.record("Timed out waiting for the next frame or EOF")
        channel.close()
    }
    DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: expiry)
    defer { expiry.cancel() }
    return await stream.next()
}

struct MessageChannelTests {
    @Test func fragmentedAndCoalesced() throws {
        let (fd, peer) = try Fixtures.socketPair()
        defer { close(peer) }
        let queue = DispatchQueue(label: "test.fragment")
        let channel = try MessageChannel<String, String>(owning: fd, maximumFrameBytes: 64, queue: queue)
        let first = try packet("fragment")
        try Fixtures.sendPacket(first.prefix(2), to: peer)
        let values = Mutex([String]())
        let done = DispatchSemaphore(value: 0)
        channel.activate(onFrame: { frame in values.withLock { $0.append(frame.message) } }, onClose: { done.signal() })
        queue.sync { channel.readReady() }
        try Fixtures.sendPacket(first.dropFirst(2).prefix(4), to: peer)
        queue.sync { channel.readReady() }
        try Fixtures.sendPacket(first.dropFirst(6) + packet("second") + Data(repeating: 0xff, count: 4), to: peer)
        #expect(done.wait(timeout: .now() + timeout) == .success)
        #expect(values.withLock { $0 } == ["fragment", "second"])
    }

    @Test func malformedAndIncomplete() async throws {
        let complete = [Data([0, 0, 0, 0]), Data([0, 0, 0, 17]), Data(repeating: 0xff, count: 4),
                        Data([0, 0, 0, 1, 0x7b]), try packet(27)]
        let partial = [Data([0, 0]), Data([0, 0, 0, 8, 0x22])]
        for bytes in complete + partial {
            let (fd, peer) = try Fixtures.socketPair()
            let channel = try MessageChannel<String, String>(owning: fd, maximumFrameBytes: 16, queue: DispatchQueue(label: "test.bad"))
            defer { close(peer) }
            try Fixtures.sendPacket(bytes, to: peer)
            if partial.contains(bytes) { try FileIO.checked(shutdown(peer, SHUT_WR)) }
            var stream = channel.frames().makeAsyncIterator()
            #expect(await nextFrame(&stream, from: channel) == nil)
            #expect(await nextFrame(&stream, from: channel) == nil)
        }
    }

    @Test func onDemandThenActivate() async throws {
        let (fd, peer) = try Fixtures.socketPair()
        defer { close(peer) }
        let channel = try MessageChannel<Int, Int>(owning: fd, maximumFrameBytes: 8, queue: DispatchQueue(label: "test.demand"))
        try Fixtures.sendPacket(packet(1) + packet(2) + packet(3), to: peer)
        var stream = channel.frames().makeAsyncIterator()
        #expect(await nextFrame(&stream, from: channel)?.message == 1)
        var remaining = [UInt8](repeating: 0, count: 32)
        let n = recv(fd, &remaining, remaining.count, MSG_PEEK)
        #expect(n == 10)
        let values = Mutex([Int]())
        await withCheckedContinuation { (done: CheckedContinuation<Void, Never>) in
            channel.activate(onFrame: { frame in values.withLock { $0.append(frame.message) } }, onClose: { done.resume() })
            #expect(shutdown(peer, SHUT_WR) == 0)
        }
        #expect(values.withLock { $0 } == [2, 3])
    }

    @Test func burstStaysInSocket() throws {
        let (fd, peer) = try Fixtures.socketPair()
        defer { close(peer) }
        let channel = try MessageChannel<Int, Int>(owning: fd, maximumFrameBytes: 8, queue: DispatchQueue(label: "test.burst"))
        let frame = try packet(1)
        var burst = Data()
        for _ in 0..<1000 { burst.append(frame) }
        try Fixtures.sendPacket(burst, to: peer)
        let done = DispatchSemaphore(value: 0)
        channel.activate(onFrame: { _ in
            var bytes = [UInt8](repeating: 0, count: 8192)
            #expect(recv(fd, &bytes, bytes.count, MSG_PEEK) == 999 * frame.count)
            channel.close()
        }, onClose: { done.signal() })
        #expect(done.wait(timeout: .now() + timeout) == .success)
    }

    @Test func firstRightIsCloseOnExec() async throws {
        let (fd, peer) = try Fixtures.socketPair(), (reader, writer) = try pipePair()
        defer { close(reader) }
        let receiver = try MessageChannel<Int, Int>(owning: fd, maximumFrameBytes: 16, queue: DispatchQueue(label: "test.right"))
        let sender = try MessageChannel<Int, Int>(owning: peer, maximumFrameBytes: 16, queue: DispatchQueue(label: "test.send-right"))
        defer { sender.close() }
        sender.send(1, descriptor: writer)
        close(writer)
        var stream = receiver.frames().makeAsyncIterator()
        let frame = try #require(await nextFrame(&stream, from: receiver))
        let right = try #require(frame.descriptor)
        do {
            defer { close(right) }
            let flags = try FileIO.checked(fcntl(right, F_GETFD))
            #expect(frame.message == 1 && flags & FD_CLOEXEC != 0)
            try FileIO.writeAll(Data([42]), to: right)
            var byte: UInt8 = 0
            #expect(read(reader, &byte, 1) == 1 && byte == 42)
        }
        try expectEOF(reader)
    }

    @Test func rejectedRightsAreReleased() async throws {
        for count in [1, 2, 4] {
            let (fd, peer) = try Fixtures.socketPair(), (reader, writer) = try pipePair()
            defer { close(peer); close(reader) }
            let receiver = try MessageChannel<Int, Int>(owning: fd, maximumFrameBytes: 8, queue: DispatchQueue(label: "test.rights"))
            let bytes = try packet(1)
            if count == 1 {
                try Fixtures.sendPacket(bytes.prefix(4), to: peer)
                try Fixtures.sendPacket(bytes.dropFirst(4), to: peer, rights: [writer])
            } else {
                try Fixtures.sendPacket(bytes, to: peer, rights: [writer] + Array(repeating: reader, count: count - 1))
            }
            close(writer)
            var stream = receiver.frames().makeAsyncIterator()
            #expect(await nextFrame(&stream, from: receiver) == nil)
            try expectEOF(reader)
        }
    }

    @Test func cancelCannotCarryLock() throws {
        let (fd, peer) = try Fixtures.socketPair(), (reader, writer) = try pipePair()
        defer { close(peer); close(reader) }
        let channel = try MessageChannel<LaunchRequest, LaunchReply>(owning: fd, maximumFrameBytes: 1024, queue: DispatchQueue(label: "test.cancel"))
        let done = DispatchSemaphore(value: 0)
        channel.activate(onFrame: { frame in
            if case .cancel = frame.message, let unwanted = frame.descriptor {
                close(unwanted)
                channel.close()
            } else { Issue.record("Expected cancel carrying one right") }
        }, onClose: { done.signal() })
        try Fixtures.sendPacket(packet(LaunchRequest.cancel), to: peer, rights: [writer])
        close(writer)
        #expect(done.wait(timeout: .now() + timeout) == .success)
        try expectEOF(reader)
    }

    @Test func boundsAndCloseTurn() throws {
        for (count, activateFirst) in [(64, false), (65, false), (65, true)] {
            let (fd, peer) = try Fixtures.socketPair()
            defer { close(peer) }
            let queue = DispatchQueue(label: "test.overflow")
            let channel = try MessageChannel<Int, Int>(owning: fd, maximumFrameBytes: 1024, queue: queue)
            let closed = DispatchSemaphore(value: 0)
            queue.sync {
                let activate = { channel.activate(onFrame: { _ in }, onClose: { closed.signal() }) }
                if activateFirst { activate() }
                for _ in 0..<count { channel.send(1) }
                if !activateFirst { activate() }
                #expect(closed.wait(timeout: .now()) == .timedOut)
            }
            if count == 64 {
                var watch = pollfd(fd: peer, events: Int16(POLLIN), revents: 0)
                try #require(poll(&watch, 1, 2000) == 1)
                var byte: UInt8 = 0
                #expect(read(peer, &byte, 1) == 1)
                channel.close()
            }
            #expect(closed.wait(timeout: .now() + timeout) == .success)
            channel.close()
            queue.sync { #expect(closed.wait(timeout: .now()) == .timedOut) }
        }
    }

    @Test func outboundFailuresClose() throws {
        for oversized in [false, true] {
            let (fd, peer) = try Fixtures.socketPair()
            defer { close(peer) }
            let queue = DispatchQueue(label: "test.byte-bound")
            let channel = try MessageChannel<String, String>(owning: fd, maximumFrameBytes: 32, queue: queue)
            queue.sync {
                for _ in 0..<(oversized ? 1 : 4) { channel.send(String(repeating: "a", count: oversized ? 32 : 28)) }
            }
            try expectEOF(peer)
        }
        let (fd, peer) = try Fixtures.socketPair()
        let channel = try MessageChannel<Int, Int>(owning: fd, maximumFrameBytes: 32, queue: DispatchQueue(label: "test.write-error"))
        defer { close(peer) }
        try FileIO.checked(shutdown(fd, SHUT_WR))
        let closed = DispatchSemaphore(value: 0)
        channel.activate(onFrame: { _ in }, onClose: { closed.signal() })
        channel.send(7)
        #expect(closed.wait(timeout: .now() + timeout) == .success)
        let (bad, sink) = try Fixtures.socketPair()
        defer { close(sink) }
        let badJSON = try MessageChannel<Int, Double>(owning: bad, maximumFrameBytes: 32, queue: DispatchQueue(label: "test.encode-error"))
        badJSON.send(.nan)
        try expectEOF(sink)
    }

    @Test func replaceOnlyUnsentTail() async throws {
        let (fd, peer) = try Fixtures.socketPair()
        let queue = DispatchQueue(label: "test.tail")
        var small: Int32 = 2048
        try FileIO.checked(setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &small, socklen_t(MemoryLayout<Int32>.size)))
        let sender = try MessageChannel<String, String>(owning: fd, maximumFrameBytes: 65536, queue: queue)
        let receiver = try MessageChannel<String, String>(owning: peer, maximumFrameBytes: 65536, queue: DispatchQueue(label: "test.drain"))
        let large = String(repeating: "a", count: 48000)
        sender.send(large, replaceable: true)
        var watch = pollfd(fd: peer, events: Int16(POLLIN), revents: 0)
        try #require(poll(&watch, 1, 2000) == 1)
        queue.sync {
            sender.send("old", replaceable: true)
            sender.send("new", replaceable: true)
            sender.finish(until: .now + .seconds(3)) {}
        }
        var stream = receiver.frames().makeAsyncIterator()
        #expect(await nextFrame(&stream, from: receiver)?.message == large)
        #expect(await nextFrame(&stream, from: receiver)?.message == "new")
        #expect(await nextFrame(&stream, from: receiver) == nil)
    }

    @Test func stalledPeerDoesNotHoldQueue() throws {
        let (fd, peer) = try Fixtures.socketPair()
        defer { close(peer) }
        var small: Int32 = 2048
        try FileIO.checked(setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &small, socklen_t(MemoryLayout<Int32>.size)))
        let queue = DispatchQueue(label: "test.stall")
        let sender = try MessageChannel<String, String>(owning: fd, maximumFrameBytes: 65536, queue: queue)
        let done = DispatchSemaphore(value: 0)
        sender.send(String(repeating: "x", count: 60000))
        sender.finish(until: .now + .milliseconds(50)) { done.signal() }
        #expect(done.wait(timeout: .now() + timeout) == .success)
    }

    @Test func socketNames() throws {
        try Fixtures.withRoot { root, _ in
            let lock = try LifecycleLock(in: root), name = StateRoot.launchSocketName
            #expect(throws: SystemFailure(ENOENT)) { try LocalSocket.connect(name: name, in: root) }
            try LocalSocket.unlink(name: name, in: root)
            try root.withStateDirectory(create: true) { dir in
                #expect(throws: SystemFailure(ENOENT)) { try LocalSocket.connect(name: name, in: root) }
                try LocalSocket.unlink(name: name, in: root)
                try FileIO.checked(mkdirat(dir, name, 0o700))
                #expect(throws: SystemFailure(EPERM)) { try LocalSocket.unlink(name: name, in: root) }
                #expect(throws: SystemFailure(EPERM)) { try LocalSocket.listen(name: name, in: root, holding: lock) }
            }
        }
    }

    @Test func peerIdentity() throws {
        let (fd, other) = try Fixtures.socketPair()
        defer { close(other) }
        let channel = try MessageChannel<Int, Int>(owning: fd, maximumFrameBytes: 16, queue: DispatchQueue(label: "test.peer"))
        let selfPeer = try channel.peer()
        #expect(selfPeer.uid == geteuid() && selfPeer.pid == getpid())
        let path = try #require(selfPeer.executablePath)
        #expect(try path.utf8.elementsEqual(Invoker.executablePath().utf8))
    }

    @Test func listenerAndPeer() throws {
        try Fixtures.withRoot { root, owner in
            let lock = try LifecycleLock(in: root), name = "peer %20.sock"
            let expected = directoryPath(root.home(of: owner)) + "/state/" + name
            try root.withStateDirectory(create: true) { _ in
                var bound = sockaddr_un()
                bound.sun_family = sa_family_t(AF_UNIX)
                bound.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
                let path = expected.utf8CString
                try #require(path.count <= MemoryLayout.size(ofValue: bound.sun_path))
                withUnsafeMutableBytes(of: &bound.sun_path) { $0.copyBytes(from: path.map(UInt8.init(bitPattern:))) }
                let fd = try FileIO.checked(socket(AF_UNIX, SOCK_STREAM, 0))
                try FileIO.withCleanup {
                    try withUnsafePointer(to: &bound) { pointer in
                        try pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                            _ = try FileIO.checked(bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)))
                        }
                    }
                } cleanup: {
                    try FileIO.checked(close(fd))
                }
            }
            #expect(throws: SystemFailure(ECONNREFUSED)) { try LocalSocket.connect(name: name, in: root) }
            let listener = try LocalSocket.listen(name: name, in: root, holding: lock)
            defer { close(listener) }
            var address = sockaddr_un()
            var length = socklen_t(MemoryLayout.size(ofValue: address))
            try withUnsafeMutablePointer(to: &address) { pointer in
                try pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    _ = try FileIO.checked(getsockname(listener, $0, &length))
                }
            }
            withUnsafeBytes(of: &address.sun_path) { bytes in
                #expect(bytes.prefix(while: { $0 != 0 }).elementsEqual(expected.utf8))
            }
            #expect(try LocalSocket.accept(listener, in: root) == nil)
            let first = try LocalSocket.connect(name: name, in: root)
            defer { close(first) }
            let foreign = StateRoot(stateDirectory: root.stateDirectory, lockFile: root.lockFile, helperDirectory: root.helperDirectory,
                                    sudoersFile: root.sudoersFile, resolverDirectory: root.resolverDirectory, systemOwner: .root, homeOverride: nil)
            #expect(try LocalSocket.accept(listener, in: foreign) == nil)
            try expectEOF(first)
            let second = try LocalSocket.connect(name: name, in: root)
            defer { close(second) }
            let accepted = try #require(try LocalSocket.accept(listener, in: root))
            close(accepted)
            try LocalSocket.unlink(name: name, in: root)
        }
    }
}

extension MessageChannelTests {
    @Test func interfaceSocketOwnershipAndPeers() throws {
        try Fixtures.withRoot { root, owner in
            let lock = try LifecycleLock(in: root)
            try Fixtures.write(Data("stale".utf8), to: root.interfaceSocket)
            let listener = try LocalSocket.listenForInterface(of: owner, in: root, holding: lock)
            defer { close(listener) }
            let path = root.interfaceSocket.path(percentEncoded: false)
            var info = stat()
            try #require(lstat(path, &info) == 0)
            #expect(info.st_mode & S_IFMT == S_IFSOCK && info.st_mode & 0o7777 == 0o600 && info.st_uid == owner.uid && info.st_gid == owner.gid)
            let client = try LocalSocket.connectInterface(in: root)
            defer { close(client) }
            let other = Account(uid: owner.uid + 1, gid: owner.gid, name: "other", home: owner.home, shell: owner.shell)
            #expect(try LocalSocket.acceptInterface(listener, of: other) == nil)
            var byte: UInt8 = 0
            #expect(read(client, &byte, 1) == 0)
            let otherRoot = StateRoot(stateDirectory: root.stateDirectory, lockFile: root.lockFile, helperDirectory: root.helperDirectory,
                                      sudoersFile: root.sudoersFile, resolverDirectory: root.resolverDirectory,
                                      systemOwner: .init(uid: other.uid, gid: other.gid), homeOverride: nil)
            #expect(throws: SystemFailure(EPERM)) { try LocalSocket.connectInterface(in: otherRoot) }
            let rejected = try #require(try LocalSocket.acceptInterface(listener, of: owner))
            defer { close(rejected) }
            #expect(read(rejected, &byte, 1) == 0)
            try LocalSocket.unlinkInterface(in: root)
            try LocalSocket.unlinkInterface(in: root)
            #expect(throws: SystemFailure(EPERM)) { try LocalSocket.listenForInterface(of: other, in: root, holding: lock) }
            #expect(try Fixtures.entryIsAbsent(at: path))
        }
    }
}

extension MessageChannelTests {
    @Test func peerClosedBeforeConstruction() async throws {
        var action = sigaction()
        try #require(sigaction(SIGPIPE, nil, &action) == 0)
        try #require(action.__sigaction_u.__sa_handler == nil)
        let queue = DispatchQueue(label: "test.closed-peer")
        typealias Channel = MessageChannel<Int, Int>
        func closedPeer(_ frames: [Int], right: Int32? = nil) throws -> Channel {
            let (fd, peer) = try Fixtures.socketPair()
            do {
                try FileIO.withCleanup {
                    for value in frames {
                        try Fixtures.sendPacket(packet(value), to: peer, rights: right.map { [$0] } ?? [])
                    }
                } cleanup: { try FileIO.checked(close(peer)) }
            } catch {
                close(fd)
                throw error
            }
            return try Channel(owning: fd, maximumFrameBytes: 64, queue: queue)
        }
        let (reader, writer) = try pipePair()
        defer { close(reader) }
        let transfer = try { defer { close(writer) }; return try closedPeer([7], right: writer) }()
        let frame = try #require(try await readFrame(transfer))
        let right = try #require(frame.descriptor)
        defer { close(right) }
        #expect(frame.message == 7)
        let flags = try FileIO.checked(fcntl(right, F_GETFD))
        #expect(flags & FD_CLOEXEC != 0)
        try FileIO.writeAll(Data([73]), to: right)
        var byte: UInt8 = 0
        #expect(read(reader, &byte, 1) == 1 && byte == 73)
        #expect(try await readFrame(transfer) == nil)

        func observeClose(_ channel: Channel, _ frame: @escaping @Sendable (Int) -> Void,
                          _ closed: @escaping @Sendable () -> Void) async throws {
            let (events, end) = AsyncStream<Void>.makeStream()
            channel.activate(onFrame: { frame($0.message) }, onClose: { closed(); end.yield(()); end.finish() })
            let expiry = Task { try await Task.sleep(for: .seconds(4)); end.finish() }
            defer { expiry.cancel() }
            var iterator = events.makeAsyncIterator()
            guard await iterator.next() != nil else { throw SystemFailure(ETIMEDOUT) }
        }
        func requireWriteClosure(_ channel: Channel) throws {
            let (reader, writer) = try pipePair()
            defer { close(reader) }
            channel.send(2, descriptor: writer)
            close(writer)
            try expectEOF(reader)
            #expect(throws: SystemFailure(EBADF)) { try channel.peer() }
        }
        final class Transcript: Sendable { let values = Mutex([Int]()) }
        let first = Transcript(), both = Transcript()
        do {
            let single = try closedPeer([1])
            #expect(try await readFrame(single)?.message == 1)
            try requireWriteClosure(single)
            try await observeClose(single, { value in first.values.withLock { $0.append(value) } }, { first.values.withLock { $0.append(0) } })
        }
        queue.sync {}
        #expect(first.values.withLock { $0 } == [0])

        let empty = try closedPeer([])
        try requireWriteClosure(empty)
        #expect(try await readFrame(empty) == nil)
        do {
            let two = try closedPeer([1, 2])
            try await observeClose(two, { value in both.values.withLock { $0.append(value) } }, { both.values.withLock { $0.append(0) } })
        }
        queue.sync {}
        #expect(both.values.withLock { $0 } == [1, 2, 0])
    }
}
