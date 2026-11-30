import Darwin
import Foundation

enum LaunchMessage: Codable, Equatable {
    case intent(PrivilegedConnectIntent)
    case ready
    case authenticationPending
    case connected
    case failed(String)
    case cancel
}

enum LaunchChannelError: LocalizedError {
    case timedOut
    case closed
    case malformedMessage
    case unexpectedPeer

    var errorDescription: String? {
        switch self {
        case .timedOut: "The VPN controller did not respond in time."
        case .closed: "The VPN launch channel closed unexpectedly."
        case .malformedMessage: "The VPN launch channel received an invalid message."
        case .unexpectedPeer: "The VPN launch channel was opened by an unexpected process."
        }
    }
}

final class LaunchChannel {
    static let controllerSocketName = "controller-launch.sock"
    static let watchdogSocketName = "watchdog-launch.sock"
    static let handOffTimeout: Duration = .seconds(30)

    static func socketPath(named name: String, in store: StateDirectory) -> String {
        store.url.appendingPathComponent(name).path
    }

    private static let maximumMessageBytes = 64 * 1024
    private static let controlMessageLength = MemoryLayout<cmsghdr>.size + MemoryLayout<Int32>.size

    let fileDescriptor: Int32
    private var received = Data()

    init(fileDescriptor: Int32) throws {
        var enabled: Int32 = 1
        guard setsockopt(fileDescriptor, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
            let code = errno
            close(fileDescriptor)
            throw FileIO.failure("Could not configure the VPN launch channel", code)
        }
        self.fileDescriptor = fileDescriptor
    }

    deinit {
        close(fileDescriptor)
    }

    static func connect(to path: String) throws -> LaunchChannel {
        let channel = try LaunchChannel(fileDescriptor: try makeSocket())
        try withSocketAddress(path) { address, length in
            guard Darwin.connect(channel.fileDescriptor, address, length) == 0 else {
                throw FileIO.failure("Could not connect to the VPN launch channel", errno)
            }
        }
        return channel
    }

    var peerUserID: uid_t {
        get throws {
            var userID: uid_t = 0
            var groupID: gid_t = 0
            guard getpeereid(fileDescriptor, &userID, &groupID) == 0 else {
                throw FileIO.failure("Could not identify the VPN launch channel peer", errno)
            }
            return userID
        }
    }

    var peerProcessIdentifier: pid_t {
        get throws {
            var processIdentifier: pid_t = 0
            var length = socklen_t(MemoryLayout<pid_t>.size)
            guard getsockopt(fileDescriptor, SOL_LOCAL, LOCAL_PEERPID, &processIdentifier, &length) == 0 else {
                throw FileIO.failure("Could not identify the VPN launch channel peer", errno)
            }
            return processIdentifier
        }
    }

    func send(_ message: LaunchMessage, until deadline: ContinuousClock.Instant? = nil) throws {
        let payload = try JSONEncoder().encode(message)
        guard payload.count <= Self.maximumMessageBytes else {
            throw LaunchChannelError.malformedMessage
        }
        var length = UInt32(payload.count).bigEndian
        var frame = Data(bytes: &length, count: MemoryLayout<UInt32>.size)
        frame.append(payload)
        try frame.withUnsafeBytes { bytes in
            var written = 0
            while written < bytes.count {
                try Self.waitFor(POLLOUT, on: fileDescriptor, until: deadline)
                let result = Darwin.send(fileDescriptor, bytes.baseAddress!.advanced(by: written), bytes.count - written, MSG_DONTWAIT)
                if result > 0 {
                    written += result
                } else if result < 0, errno != EINTR, errno != EAGAIN {
                    throw FileIO.failure("Could not write the VPN launch channel", errno)
                }
            }
        }
    }

    func receive(until deadline: ContinuousClock.Instant?) throws -> LaunchMessage? {
        while true {
            if let message = try nextBufferedMessage() {
                return message
            }
            try Self.waitFor(POLLIN, on: fileDescriptor, until: deadline)
            guard try readAvailableBytes() else {
                return nil
            }
        }
    }

    func receiveAvailable() throws -> [LaunchMessage]? {
        guard try readAvailableBytes() else {
            return nil
        }
        var messages: [LaunchMessage] = []
        while let message = try nextBufferedMessage() {
            messages.append(message)
        }
        return messages
    }

    func send(descriptor: Int32) throws {
        var control = [UInt8](repeating: 0, count: Self.controlMessageLength)
        control.withUnsafeMutableBytes { buffer in
            buffer.storeBytes(of: cmsghdr(cmsg_len: socklen_t(Self.controlMessageLength), cmsg_level: SOL_SOCKET, cmsg_type: SCM_RIGHTS),
                              as: cmsghdr.self)
            buffer.storeBytes(of: descriptor, toByteOffset: MemoryLayout<cmsghdr>.size, as: Int32.self)
        }
        while Self.withMessage(control: &control, { sendmsg(fileDescriptor, &$0, 0) }) != 1 {
            guard errno == EINTR else {
                throw FileIO.failure("Could not hand over the controller lock", errno)
            }
        }
    }

    func receiveDescriptor(until deadline: ContinuousClock.Instant) throws -> Int32 {
        var control = [UInt8](repeating: 0, count: Self.controlMessageLength)
        var flags: Int32 = 0
        var count: Int
        repeat {
            try Self.waitFor(POLLIN, on: fileDescriptor, until: deadline)
            count = Self.withMessage(control: &control) { message in
                let result = recvmsg(fileDescriptor, &message, 0)
                flags = message.msg_flags
                return result
            }
        } while count < 0 && errno == EINTR
        guard count >= 0 else {
            throw FileIO.failure("Could not receive the controller lock", errno)
        }
        let (header, carried) = control.withUnsafeBytes { buffer in
            (buffer.loadUnaligned(as: cmsghdr.self),
             buffer.loadUnaligned(fromByteOffset: MemoryLayout<cmsghdr>.size, as: Int32.self))
        }
        let descriptor = header.cmsg_level == SOL_SOCKET && header.cmsg_type == SCM_RIGHTS
            && header.cmsg_len >= socklen_t(Self.controlMessageLength) ? carried : nil
        guard let descriptor, count == 1, flags & MSG_CTRUNC == 0,
              header.cmsg_len == socklen_t(Self.controlMessageLength) else {
            if let descriptor {
                close(descriptor)
            }
            throw count == 0 ? LaunchChannelError.closed : LaunchChannelError.malformedMessage
        }
        guard fcntl(descriptor, F_SETFD, FD_CLOEXEC) == 0 else {
            let code = errno
            close(descriptor)
            throw FileIO.failure("Could not protect the controller lock", code)
        }
        return descriptor
    }

    private static func withMessage(control: inout [UInt8], _ body: (inout msghdr) -> Int) -> Int {
        var marker: UInt8 = 0
        return withUnsafeMutablePointer(to: &marker) { markerPointer in
            control.withUnsafeMutableBytes { controlBuffer in
                var vector = iovec(iov_base: markerPointer, iov_len: 1)
                return withUnsafeMutablePointer(to: &vector) { vectorPointer in
                    var message = msghdr(msg_name: nil, msg_namelen: 0, msg_iov: vectorPointer, msg_iovlen: 1,
                                         msg_control: controlBuffer.baseAddress,
                                         msg_controllen: socklen_t(controlBuffer.count), msg_flags: 0)
                    return body(&message)
                }
            }
        }
    }

    fileprivate static func makeSocket() throws -> Int32 {
        let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        guard descriptor >= 0 else {
            throw FileIO.failure("Could not create the VPN launch channel", errno)
        }
        guard fcntl(descriptor, F_SETFD, FD_CLOEXEC) == 0 else {
            let code = errno
            close(descriptor)
            throw FileIO.failure("Could not create the VPN launch channel", code)
        }
        return descriptor
    }

    fileprivate static func waitFor(_ events: Int32, on descriptor: Int32, until deadline: ContinuousClock.Instant?) throws {
        while true {
            let timeout = deadline.map { deadline -> Int32 in
                let remaining = ContinuousClock.now.duration(to: deadline).components
                return Int32(clamping: max(0, remaining.seconds * 1000 + remaining.attoseconds / 1_000_000_000_000_000))
            } ?? -1
            var request = pollfd(fd: descriptor, events: Int16(events), revents: 0)
            let ready = poll(&request, 1, timeout)
            if ready > 0 {
                return
            }
            if ready == 0 {
                throw LaunchChannelError.timedOut
            }
            guard errno == EINTR else {
                throw FileIO.failure("Could not wait for the VPN launch channel", errno)
            }
        }
    }

    fileprivate static func withSocketAddress<T>(_ path: String,
                                                 _ body: (UnsafePointer<sockaddr>, socklen_t) throws -> T) throws -> T {
        var address = sockaddr_un()
        let pathBytes = Array(path.utf8)
        guard pathBytes.count < MemoryLayout.size(ofValue: address.sun_path) else {
            throw FileIO.posixError(ENAMETOOLONG, "The VPN launch channel path is too long: \(path)")
        }
        address.sun_family = sa_family_t(AF_UNIX)
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: pathBytes) }
        return try withUnsafePointer(to: &address) { pointer in
            try pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                try body($0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
    }

    private func readAvailableBytes() throws -> Bool {
        var buffer = [UInt8](repeating: 0, count: 4096)
        while true {
            let count = read(fileDescriptor, &buffer, buffer.count)
            if count > 0 {
                received.append(contentsOf: buffer.prefix(count))
                return true
            }
            if count == 0 {
                return false
            }
            guard errno == EINTR else {
                throw FileIO.failure("Could not read the VPN launch channel", errno)
            }
        }
    }

    private func nextBufferedMessage() throws -> LaunchMessage? {
        let headerLength = MemoryLayout<UInt32>.size
        guard received.count >= headerLength else {
            return nil
        }
        let length = Int(received.prefix(headerLength).reduce(UInt32(0)) { $0 << 8 | UInt32($1) })
        guard length <= Self.maximumMessageBytes else {
            throw LaunchChannelError.malformedMessage
        }
        guard received.count >= headerLength + length else {
            return nil
        }
        let payload = received.dropFirst(headerLength).prefix(length)
        received = Data(received.dropFirst(headerLength + length))
        do {
            return try JSONDecoder().decode(LaunchMessage.self, from: Data(payload))
        } catch {
            throw LaunchChannelError.malformedMessage
        }
    }
}

final class LaunchListener {
    private let fileDescriptor: Int32
    private let store: StateDirectory
    private let socketName: String
    private var isBound = false

    init(socketName: String, in store: StateDirectory) throws {
        try store.withAnchor { directoryFD, _, _ in
            _ = try AnchoredFileIO.removeFileIfPresent(in: directoryFD, name: socketName)
        }
        let descriptor = try LaunchChannel.makeSocket()
        fileDescriptor = descriptor
        self.store = store
        self.socketName = socketName
        try LaunchChannel.withSocketAddress(LaunchChannel.socketPath(named: socketName, in: store)) { address, length in
            guard bind(descriptor, address, length) == 0 else {
                throw FileIO.failure("Could not open the VPN launch channel", errno)
            }
        }
        isBound = true
        guard listen(descriptor, 1) == 0 else {
            throw FileIO.failure("Could not open the VPN launch channel", errno)
        }
    }

    deinit {
        close(fileDescriptor)
        if isBound {
            _ = try? retireSocketPath()
        }
    }

    private func retireSocketPath() throws {
        isBound = false
        try store.withAnchor(createIfMissing: false) { directoryFD, _, _ in
            _ = try AnchoredFileIO.removeFileIfPresent(in: directoryFD, name: socketName)
        }
    }

    func accept(until deadline: ContinuousClock.Instant, expectedExecutablePath: String) throws -> LaunchChannel {
        var descriptor: Int32
        repeat {
            try LaunchChannel.waitFor(POLLIN, on: fileDescriptor, until: deadline)
            descriptor = Darwin.accept(fileDescriptor, nil, nil)
        } while descriptor < 0 && errno == EINTR
        guard descriptor >= 0 else {
            throw FileIO.failure("Could not accept the VPN launch channel", errno)
        }
        guard fcntl(descriptor, F_SETFD, FD_CLOEXEC) == 0 else {
            let code = errno
            close(descriptor)
            throw FileIO.failure("Could not accept the VPN launch channel", code)
        }
        let channel = try LaunchChannel(fileDescriptor: descriptor)
        try retireSocketPath()
        let peer = try channel.peerProcessIdentifier
        guard try channel.peerUserID == geteuid(), let peerStartTime = processStartTime(peer),
              processMatchesExecutable(peer, expectedExecutablePath: expectedExecutablePath, expectedStartTime: peerStartTime) else {
            throw LaunchChannelError.unexpectedPeer
        }
        return channel
    }
}
