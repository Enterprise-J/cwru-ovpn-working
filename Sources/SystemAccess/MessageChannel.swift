import Darwin
import Foundation
import Model

package struct SocketPeer: Sendable {
    package let uid: uid_t, pid: pid_t, executablePath: String?
}

package enum LocalSocket {
    private static func addressed<T>(_ path: String, _ body: (UnsafePointer<sockaddr>, socklen_t) throws -> T) throws -> T {
        var address = sockaddr_un()
        let bytes = path.utf8CString
        guard bytes.count <= MemoryLayout.size(ofValue: address.sun_path) else { throw SystemFailure(ENAMETOOLONG) }
        address.sun_family = sa_family_t(AF_UNIX)
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes.map(UInt8.init(bitPattern:))) }
        return try withUnsafePointer(to: &address) { pointer in
            try pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                try body($0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
    }

    fileprivate static func markCloseOnExec(_ descriptor: Int32) throws {
        try FileIO.checked(fcntl(descriptor, F_SETFD, FD_CLOEXEC))
    }

    fileprivate static func peerUID(_ descriptor: Int32) throws -> uid_t {
        var uid: uid_t = 0, gid: gid_t = 0
        try FileIO.checked(getpeereid(descriptor, &uid, &gid))
        return uid
    }

    private static func makeSocket(_ body: (Int32) throws -> Void) throws -> Int32 {
        let fd = try FileIO.checked(socket(AF_UNIX, SOCK_STREAM, 0))
        do {
            try markCloseOnExec(fd)
            try FileIO.checked(fcntl(fd, F_SETFL, O_NONBLOCK))
            try body(fd)
            return fd
        } catch {
            close(fd)
            throw error
        }
    }

    package static func listen(name: String, in root: StateRoot, holding lock: LifecycleLock) throws -> Int32 {
        guard lock.root == root else { throw SystemFailure(EPERM) }
        return try root.withStateDirectory(create: true) { directory in
            let url = root.stateDirectory.appending(path: name, directoryHint: .notDirectory)
            return try listen(at: url, in: directory, name: name) {}
        }
    }

    package static func listenForInterface(of owner: Account, in root: StateRoot, holding lock: LifecycleLock) throws -> Int32 {
        guard lock.root == root, owner.uid != 0 else { throw SystemFailure(EPERM) }
        return try root.withLockDirectory { directory in
            let name = StateRoot.interfaceSocketName
            return try listen(at: root.interfaceSocket, in: directory, name: name) {
                try FileIO.checked(fchmodat(directory, name, 0o600, AT_SYMLINK_NOFOLLOW))
                try FileIO.checked(fchownat(directory, name, owner.uid, owner.gid, AT_SYMLINK_NOFOLLOW))
            }
        }
    }

    private static func listen(at url: URL, in directory: Int32, name: String, configure: () throws -> Void) throws -> Int32 {
        try AnchoredFileIO.removeFileIfPresent(in: directory, name: name)
        return try addressed(url.path(percentEncoded: false)) { address, length in
            try makeSocket { fd in
                try FileIO.checked(bind(fd, address, length))
                do {
                    try configure()
                    try FileIO.checked(Darwin.listen(fd, SOMAXCONN))
                } catch {
                    try AnchoredFileIO.removeFileIfPresent(in: directory, name: name)
                    throw error
                }
            }
        }
    }

    package static func accept(_ listener: Int32, in root: StateRoot) throws -> Int32? {
        try accept(listener, uid: root.systemOwner.uid)
    }

    package static func acceptInterface(_ listener: Int32, of owner: Account) throws -> Int32? {
        try accept(listener, uid: owner.uid)
    }

    private static func accept(_ listener: Int32, uid: uid_t) throws -> Int32? {
        var fd: Int32
        repeat { fd = Darwin.accept(listener, nil, nil) } while fd < 0 && errno == EINTR
        if fd < 0 {
            if errno == EAGAIN { return nil }
            throw SystemFailure()
        }
        do {
            guard try peerUID(fd) == uid else { close(fd); return nil }
            try markCloseOnExec(fd)
            return fd
        } catch {
            close(fd)
            throw error
        }
    }

    package static func connect(name: String, in root: StateRoot) throws -> Int32 {
        try AnchoredFileIO.validateComponent(name)
        return try root.withStateDirectory(create: false) { _ in
            try connect(at: root.stateDirectory.appending(path: name, directoryHint: .notDirectory)) { _ in }
        }
    }

    package static func connectInterface(in root: StateRoot) throws -> Int32 {
        try connect(at: root.interfaceSocket) { fd in
            guard try peerUID(fd) == root.systemOwner.uid else { throw SystemFailure(EPERM) }
        }
    }

    private static func connect(at url: URL, check: (Int32) throws -> Void) throws -> Int32 {
        try addressed(url.path(percentEncoded: false)) { address, length in
            try makeSocket { fd in
                try FileIO.checked(Darwin.connect(fd, address, length))
                try check(fd)
            }
        }
    }

    package static func unlinkInterface(in root: StateRoot) throws {
        _ = try root.withLockDirectory { try AnchoredFileIO.removeFileIfPresent(in: $0, name: StateRoot.interfaceSocketName) }
    }

    package static func unlink(name: String, in root: StateRoot) throws {
        do {
            _ = try root.withStateDirectory(create: false) { try AnchoredFileIO.removeFileIfPresent(in: $0, name: name) }
        } catch let failure as SystemFailure where failure.code == ENOENT {}
    }
}

private final class SocketHandle: Sendable {
    let fd: Int32
    init(_ fd: Int32) { self.fd = fd }
    deinit { Darwin.close(fd) }
}

private struct QueuedFrame {
    let bytes: Data, replaceable: Bool
    var offset = 0
    var right: SocketHandle?
}

private func withMessage<T>(base: UnsafeMutableRawPointer, count: Int, control: UnsafeMutableRawBufferPointer,
                            _ body: (inout msghdr) -> T) -> T {
    var vector = iovec(iov_base: base, iov_len: count)
    return withUnsafeMutablePointer(to: &vector) { io in
        var message = msghdr()
        message.msg_iov = io
        message.msg_iovlen = 1
        message.msg_control = control.isEmpty ? nil : control.baseAddress
        message.msg_controllen = socklen_t(control.count)
        return body(&message)
    }
}

package final class MessageChannel<Incoming: Decodable & Sendable, Outgoing: Encodable & Sendable>: @unchecked Sendable {
    package struct Frame: Sendable { package let message: Incoming, descriptor: Int32? }
    private let queue: DispatchQueue, cap: Int
    private let key = DispatchSpecificKey<Bool>()
    private var socket: SocketHandle?
    private var reader: DispatchSourceRead?, writer: DispatchSourceWrite?
    private var onFrame: (@Sendable (Frame) -> Void)?, onClose: (@Sendable () -> Void)?
    private var next: CheckedContinuation<Frame?, Never>?
    private var input = Data(count: 4), filled = 0
    private var readingBody = false, firstRead = true
    private var received: Int32?
    private var pending = [QueuedFrame]()
    private var timer: Task<Void, Never>?
    private var finishDeadline: ContinuousClock.Instant?
    private var completions = [@Sendable () -> Void]()

    package init(owning descriptor: Int32, maximumFrameBytes: Int, queue: DispatchQueue) throws {
        self.queue = queue
        cap = maximumFrameBytes
        socket = SocketHandle(descriptor)
        let descriptorFlags = try FileIO.checked(fcntl(descriptor, F_GETFD))
        if descriptorFlags & FD_CLOEXEC == 0 {
            try FileIO.checked(fcntl(descriptor, F_SETFD, descriptorFlags | FD_CLOEXEC))
        }
        let flags = try FileIO.checked(fcntl(descriptor, F_GETFL))
        if flags & O_NONBLOCK == 0 { try FileIO.checked(fcntl(descriptor, F_SETFL, flags | O_NONBLOCK)) }
        var enabled: Int32 = 1
        try FileIO.checked(setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout.size(ofValue: enabled))))
        queue.setSpecific(key: key, value: true)
    }

    deinit {
        queue.setSpecific(key: key, value: nil)
        reader?.cancel()
        writer?.cancel()
        if let received { Darwin.close(received) }
        if let onClose { queue.async(execute: onClose) }
    }

    private func onQueue<T>(_ body: () throws -> T) rethrows -> T {
        if DispatchQueue.getSpecific(key: key) != nil { return try body() }
        return try queue.sync(execute: body)
    }

    package func peer() throws -> SocketPeer {
        try onQueue {
            guard let socket else { throw SystemFailure(EBADF) }
            let uid = try LocalSocket.peerUID(socket.fd)
            var pid: pid_t = 0
            var size = socklen_t(MemoryLayout<pid_t>.size)
            try FileIO.checked(getsockopt(socket.fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &size))
            var path = [CChar](repeating: 0, count: Int(4 * MAXPATHLEN))
            let length = proc_pidpath(pid, &path, UInt32(path.count))
            let executable = length > 0 ? path.withUnsafeBufferPointer { String(validatingCString: $0.baseAddress!) } : nil
            return SocketPeer(uid: uid, pid: pid, executablePath: executable)
        }
    }

    package func activate(onFrame: @escaping @Sendable (Frame) -> Void, onClose: @escaping @Sendable () -> Void) {
        onQueue {
            guard let socket else { queue.async(execute: onClose); return }
            self.onFrame = onFrame
            self.onClose = onClose
            requestRead(socket)
        }
    }

    package func frames() -> AsyncStream<Frame> {
        AsyncStream(unfolding: {
            await withCheckedContinuation { continuation in
                self.queue.async {
                    guard let socket = self.socket else { continuation.resume(returning: nil); return }
                    self.next = continuation
                    self.requestRead(socket)
                }
            }
        })
    }

    private func requestRead(_ socket: SocketHandle) {
        let source = DispatchSource.makeReadSource(fileDescriptor: socket.fd, queue: queue)
        source.setEventHandler { [weak self] in self?.readReady() }
        source.setCancelHandler { withExtendedLifetime(socket) {} }
        reader = source
        source.activate()
    }

    func readReady() {
        guard let socket else { return }
        var control = [UInt32](repeating: 0, count: 4)
        let (count, controlLength, flags) = input.withUnsafeMutableBytes { (buffer: UnsafeMutableRawBufferPointer) in
            control.withUnsafeMutableBytes { metadata in
                withMessage(base: buffer.baseAddress! + filled, count: buffer.count - filled, control: metadata) { message in
                    let count = recvmsg(socket.fd, &message, 0)
                    return (count, message.msg_controllen, message.msg_flags)
                }
            }
        }
        guard count >= 0 else {
            if errno == EAGAIN || errno == EINTR { return }
            end()
            return
        }
        if controlLength != 0 || flags & MSG_CTRUNC != 0 {
            let header = control.withUnsafeBytes { $0.load(as: cmsghdr.self) }
            guard controlLength == 16, header.cmsg_level == SOL_SOCKET, header.cmsg_type == SCM_RIGHTS else { end(); return }
            let right = Int32(bitPattern: control[3])
            let marked = fcntl(right, F_SETFD, FD_CLOEXEC)
            guard marked == 0, firstRead, flags & MSG_CTRUNC == 0, header.cmsg_len == 16 else {
                Darwin.close(right)
                end()
                return
            }
            received = right
        }
        guard count > 0 else { end(); return }
        firstRead = false
        filled += count
        guard filled == input.count else { return }
        filled = 0
        if !readingBody {
            let length = input.withUnsafeBytes { Int(UInt32(bigEndian: $0.loadUnaligned(as: UInt32.self))) }
            guard length > 0, length <= cap else { end(); return }
            input = Data(count: length)
            readingBody = true
            return
        }
        let decoded: Incoming
        do { decoded = try StrictJSON.decode(Incoming.self, from: input) }
        catch { end(); return }
        let frame = Frame(message: decoded, descriptor: received)
        received = nil
        readingBody = false
        input = Data(count: 4)
        if let next {
            self.next = nil
            reader?.cancel()
            reader = nil
            next.resume(returning: frame)
        } else {
            onFrame?(frame)
        }
    }

    package func send(_ message: Outgoing, descriptor: Int32? = nil, replaceable: Bool = false) {
        onQueue {
            guard let socket, finishDeadline == nil else { return }
            let body: Data
            do { body = try StrictJSON.encode(message) }
            catch { end(); return }
            guard body.count <= cap else { end(); return }
            var length = UInt32(body.count).bigEndian
            var bytes = withUnsafeBytes(of: &length) { Data($0) }
            bytes.append(body)
            if replaceable, let tail = pending.last, tail.replaceable, tail.offset == 0 { pending.removeLast() }
            guard pending.count < 64, bytes.count + pending.reduce(0, { $0 + $1.bytes.count }) <= 4 * cap else { end(); return }
            var right: SocketHandle?
            if let descriptor {
                let copy = fcntl(descriptor, F_DUPFD_CLOEXEC, 0)
                guard copy >= 0 else { end(); return }
                right = SocketHandle(copy)
            }
            pending.append(QueuedFrame(bytes: bytes, replaceable: replaceable, right: right))
            requestWrite(socket)
        }
    }

    private func requestWrite(_ socket: SocketHandle) {
        guard writer == nil else { return }
        let source = DispatchSource.makeWriteSource(fileDescriptor: socket.fd, queue: queue)
        source.setEventHandler { [weak self] in self?.writeReady() }
        source.setCancelHandler { withExtendedLifetime(socket) {} }
        writer = source
        source.activate()
    }

    private func writeReady() {
        guard let socket, let frame = pending.first else { return }
        if let finishDeadline, ContinuousClock.now >= finishDeadline { end(); return }
        let count = frame.bytes.withUnsafeBytes { bytes in
            let base = UnsafeMutableRawPointer(mutating: bytes.baseAddress! + frame.offset)
            return withUnsafeTemporaryAllocation(byteCount: frame.right == nil ? 0 : 16, alignment: MemoryLayout<cmsghdr>.alignment) { control in
                if let right = frame.right {
                    control.storeBytes(of: cmsghdr(cmsg_len: 16, cmsg_level: SOL_SOCKET, cmsg_type: SCM_RIGHTS), as: cmsghdr.self)
                    control.storeBytes(of: right.fd, toByteOffset: MemoryLayout<cmsghdr>.size, as: Int32.self)
                }
                return withMessage(base: base, count: bytes.count - frame.offset, control: control) { sendmsg(socket.fd, &$0, 0) }
            }
        }
        guard count > 0 else {
            if count < 0 && (errno == EAGAIN || errno == EINTR) { return }
            end()
            return
        }
        pending[0].right = nil
        pending[0].offset += count
        if pending[0].offset == frame.bytes.count { pending.removeFirst() }
        if pending.isEmpty {
            writer?.cancel()
            writer = nil
            if finishDeadline != nil { end() }
        }
    }

    package func finish(until deadline: ContinuousClock.Instant, completion: @escaping @Sendable () -> Void) {
        onQueue {
            guard socket != nil else { queue.async(execute: completion); return }
            completions.append(completion)
            if let finishDeadline, finishDeadline <= deadline { return }
            finishDeadline = deadline
            guard !pending.isEmpty, ContinuousClock.now < deadline else { end(); return }
            timer?.cancel()
            timer = Task {
                do { try await ContinuousClock().sleep(until: deadline) }
                catch { return }
                self.queue.async { self.end() }
            }
        }
    }

    package func close() { onQueue { end() } }

    private func end() {
        timer?.cancel()
        timer = nil
        reader?.cancel()
        writer?.cancel()
        reader = nil
        writer = nil
        socket = nil
        if let received { Darwin.close(received); self.received = nil }
        pending.removeAll()
        input = Data()
        next?.resume(returning: nil)
        next = nil
        onFrame = nil
        if let onClose { queue.async(execute: onClose); self.onClose = nil }
        for completion in completions { queue.async(execute: completion) }
        completions.removeAll()
    }
}
