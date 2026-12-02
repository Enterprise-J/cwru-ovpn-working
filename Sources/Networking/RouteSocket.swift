import Darwin
import Foundation
import Model
import Synchronization
import SystemAccess

enum RouteSocket {
    static let malformed = NetworkFailure("The system routing message could not be parsed.")
    private static let sequence = Mutex<Int32>(0)
    private static let headerSize = MemoryLayout<rt_msghdr>.size

    static func dump(_ family: Int32) throws -> Data {
        var mib = [CTL_NET, PF_ROUTE, 0, family, NET_RT_DUMP2, 0]
        var attempts = 0
        while true {
            attempts += 1
            var size = 0
            guard sysctl(&mib, 6, nil, &size, nil, 0) == 0 else { throw SystemFailure() }
            guard size <= 8 * 1024 * 1024 else { throw SystemFailure(EFBIG) }
            var bytes = Data(count: max(size, 1))
            let code = bytes.withUnsafeMutableBytes {
                sysctl(&mib, 6, $0.baseAddress, &size, nil, 0) == 0 ? 0 : errno
            }
            if code == 0 { return bytes.prefix(size) }
            if code != ENOMEM || attempts == 5 { throw SystemFailure(code) }
        }
    }

    private static func name(_ index: UInt32) throws -> String {
        var buffer = [CChar](repeating: 0, count: Int(IF_NAMESIZE))
        guard if_indextoname(index, &buffer) != nil else { throw SystemFailure() }
        guard let name = buffer.withUnsafeBufferPointer({ String(validatingCString: $0.baseAddress!) }) else { throw malformed }
        return name
    }

    static func index(_ name: String) throws -> UInt32 {
        let value = if_nametoindex(name)
        guard value != 0 else { throw SystemFailure() }
        return value
    }

    static func forEachInterface(_ body: (ifaddrs) throws -> Void) throws {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0 else { throw SystemFailure() }
        defer { freeifaddrs(head) }
        var node = head
        while let current = node {
            try body(current.pointee)
            node = current.pointee.ifa_next
        }
    }

    private static func rounded(_ length: Int) -> Int { max(4, (length + 3) & ~3) }

    static func linkHeader(_ bytes: UnsafeRawBufferPointer) throws -> sockaddr_dl {
        let start = MemoryLayout<sockaddr_dl>.offset(of: \.sdl_data)!
        guard bytes.count >= start else { throw malformed }
        var link = sockaddr_dl()
        withUnsafeMutableBytes(of: &link) { $0.copyMemory(from: UnsafeRawBufferPointer(rebasing: bytes.prefix(start))) }
        guard start + Int(link.sdl_nlen) + Int(link.sdl_alen) + Int(link.sdl_slen) <= bytes.count else { throw malformed }
        return link
    }

    private struct Addresses {
        var destination: Data?, gateway: Data?, mask: Data?

        init(_ payload: Data, flags: Int32) throws {
            var cursor = payload.startIndex
            for slot in 0..<UInt32.bitWidth where UInt32(bitPattern: flags) & (1 << slot) != 0 {
                guard cursor < payload.endIndex else { throw malformed }
                let length = Int(payload[cursor]), stride = rounded(length)
                guard stride <= payload.endIndex - cursor else { throw malformed }
                let range = cursor..<cursor + length
                switch Int32(slot) {
                case RTAX_DST: destination = Data(payload[range])
                case RTAX_GATEWAY: gateway = Data(payload[range])
                case RTAX_NETMASK: mask = Data(payload[range])
                default: break
                }
                cursor += stride
            }
        }

        func route(family: Int32, flags: RouteFlags) throws -> (destination: RouteDestination, gateway: RouteGateway) {
            guard let destination, destination.count >= 2, destination[1] == family,
                  let gateway, gateway.count >= 2 else { throw malformed }
            let address = try ip(destination, clearZone: true)
            let next: RouteGateway
            if gateway[1] == AF_LINK {
                let link = try gateway.withUnsafeBytes(linkHeader)
                next = link.sdl_alen == 0 ? .interface(UInt32(link.sdl_index)) : .linkLayer
            } else {
                next = .address(try ip(gateway, clearZone: false))
            }
            let prefix: Int?
            if flags.contains(.host) {
                prefix = family == AF_INET ? 32 : 128
            } else {
                let start = family == AF_INET ? MemoryLayout<sockaddr_in>.offset(of: \.sin_addr)! : MemoryLayout<sockaddr_in6>.offset(of: \.sin6_addr)!
                let count = family == AF_INET ? 4 : 16
                guard (mask?.count ?? 0) <= destination.count else { throw malformed }
                prefix = RouteSocket.prefix((mask ?? Data()).dropFirst(start).prefix(count))
            }
            let network: RouteDestination
            if let prefix {
                let cidr = "\(address)/\(prefix)"
                network = family == AF_INET ? .ipv4(IPRoute.canonicalIPv4(cidr)!) : .ipv6(IPRoute.canonicalIPv6(cidr)!)
            } else {
                network = .unrepresentable
            }
            return (network, next)
        }

        private func ip(_ data: Data, clearZone: Bool) throws -> String {
            let family = Int32(data[1])
            var bytes: [UInt8]
            switch family {
            case AF_INET:
                guard data.count >= MemoryLayout<sockaddr_in>.size else { throw malformed }
                let address = data.withUnsafeBytes { $0.loadUnaligned(as: sockaddr_in.self).sin_addr }
                bytes = withUnsafeBytes(of: address, Array.init)
            case AF_INET6:
                guard data.count >= MemoryLayout<sockaddr_in6>.size else { throw malformed }
                let address = data.withUnsafeBytes { $0.loadUnaligned(as: sockaddr_in6.self).sin6_addr }
                bytes = withUnsafeBytes(of: address, Array.init)
                if clearZone && bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80 { bytes[2] = 0; bytes[3] = 0 }
            default: throw malformed
            }
            var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            inet_ntop(family, bytes, &buffer, socklen_t(buffer.count))
            return buffer.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }
        }
    }

    static func prefix(_ bytes: some Collection<UInt8>) -> Int? {
        var ones = 0, ended = false
        for byte in bytes {
            let bits = (~byte).leadingZeroBitCount
            guard (!ended || byte == 0) && byte.nonzeroBitCount == bits else { return nil }
            ones += bits
            if bits < 8 { ended = true }
        }
        return ones
    }

    static func decode(_ data: Data, family: Int32, interfaceName: (UInt32) throws -> String = name) throws -> [RouteEntry] {
        var entries = [RouteEntry](), cursor = data.startIndex
        let headerSize = MemoryLayout<rt_msghdr2>.size
        while cursor < data.endIndex {
            let record = data[cursor...]
            guard record.count >= headerSize else { throw malformed }
            let header = record.withUnsafeBytes { $0.loadUnaligned(as: rt_msghdr2.self) }
            let length = Int(header.rtm_msglen)
            guard header.rtm_version == RTM_VERSION, length >= headerSize, length <= record.count else { throw malformed }
            let addresses = try Addresses(record.prefix(length).dropFirst(headerSize), flags: header.rtm_addrs)
            let flags = RouteFlags(rawValue: header.rtm_flags)
            let route = try addresses.route(family: family, flags: flags)
            if !flags.contains(.wasCloned) || header.rtm_parentflags & RTF_PRCLONING == 0 {
                entries.append(try RouteEntry(destination: route.destination, gateway: route.gateway, flags: flags,
                                              interface: interfaceName(UInt32(header.rtm_index))))
            }
            cursor += length
        }
        return entries
    }

    private static func address(_ text: String, family: Int32, scope: UInt32 = 0) throws -> Data {
        if family == AF_INET {
            var value = sockaddr_in()
            value.sin_len = UInt8(MemoryLayout.size(ofValue: value))
            value.sin_family = UInt8(AF_INET)
            guard inet_pton(family, text, &value.sin_addr) == 1 else { throw malformed }
            return withUnsafeBytes(of: value) { Data($0) }
        }
        var value = sockaddr_in6()
        value.sin6_len = UInt8(MemoryLayout.size(ofValue: value))
        value.sin6_family = UInt8(AF_INET6)
        value.sin6_scope_id = scope
        guard inet_pton(family, text, &value.sin6_addr) == 1 else { throw malformed }
        return withUnsafeBytes(of: value) { Data($0) }
    }

    private static func request(type: Int32, flags: Int32 = 0, scope: UInt16 = 0, destination: Data,
                                gateway: Data? = nil, mask: Data? = nil, sequence: Int32 = 0) -> Data {
        var payload = Data()
        for part in [destination, gateway, mask].compactMap({ $0 }) {
            payload.append(part)
            payload.append(Data(count: rounded(part.count) - part.count))
        }
        var header = rt_msghdr()
        header.rtm_type = UInt8(type)
        header.rtm_version = UInt8(RTM_VERSION)
        header.rtm_msglen = UInt16(headerSize + payload.count)
        header.rtm_flags = flags
        header.rtm_index = scope
        header.rtm_pid = getpid()
        header.rtm_seq = sequence
        header.rtm_addrs = RTA_DST | (gateway == nil ? 0 : RTA_GATEWAY) | (mask == nil ? 0 : RTA_NETMASK)
        return withUnsafeBytes(of: header) { Data($0) } + payload
    }

    static func openSocket() throws -> Int32 {
        let fd = socket(PF_ROUTE, SOCK_RAW, AF_UNSPEC)
        guard fd >= 0 else { throw SystemFailure() }
        guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 else {
            let code = errno
            close(fd)
            throw SystemFailure(code)
        }
        return fd
    }

    private static func writeError(_ data: Data, on fd: Int32) throws -> Int32? {
        try data.withUnsafeBytes { bytes in
            let n = Darwin.write(fd, bytes.baseAddress, bytes.count)
            if n < 0 { return errno }
            guard n == bytes.count else { throw SystemFailure(EIO) }
            return nil
        }
    }

    static func lookup(_ text: String) throws -> RouteLookup? {
        let family = text.utf8.contains(58) ? AF_INET6 : AF_INET
        let seq = sequence.withLock { $0 &+= 1; return $0 }
        let isDefault = text.utf8.elementsEqual("default".utf8)
        let destination = try address(isDefault ? "0.0.0.0" : text, family: family)
        let packet = request(type: RTM_GET, destination: destination, mask: isDefault ? destination : nil, sequence: seq)
        let fd = try openSocket()
        defer { close(fd) }
        guard fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else { throw SystemFailure() }
        let deadline = ContinuousClock.now + .seconds(2)
        if let code = try writeError(packet, on: fd) {
            if code == ESRCH { return nil }
            throw SystemFailure(code)
        }
        var pollFD = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        var buffer = Data(count: Int(UInt16.max))
        while ContinuousClock.now < deadline {
            let ms = ContinuousClock.now.duration(to: deadline) / .milliseconds(1)
            let ready = poll(&pollFD, 1, Int32(max(0, ms.rounded(.up))))
            if ready < 0 && errno == EINTR { continue }
            guard ready >= 0 else { throw SystemFailure() }
            guard ready > 0, ContinuousClock.now < deadline else { break }
            let n = buffer.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, $0.count) }
            if n < 0 && (errno == EINTR || errno == EAGAIN) { continue }
            guard n >= 0 else { throw SystemFailure() }
            guard n >= headerSize else { continue }
            let h = buffer.withUnsafeBytes { $0.loadUnaligned(as: rt_msghdr.self) }
            guard h.rtm_pid == getpid(), h.rtm_seq == seq, h.rtm_type == RTM_GET else { continue }
            let length = Int(h.rtm_msglen)
            guard h.rtm_version == RTM_VERSION, length >= headerSize, length <= n else { throw malformed }
            guard h.rtm_errno == 0 else { throw SystemFailure(h.rtm_errno) }
            let flags = RouteFlags(rawValue: h.rtm_flags)
            let route = try Addresses(buffer[headerSize..<length], flags: h.rtm_addrs).route(family: family, flags: flags)
            let gateway: String? = if case .address(let ip) = route.gateway { ip } else { nil }
            return try .init(gateway: gateway, interface: name(UInt32(h.rtm_index)), isRejected: flags.blocksTraffic)
        }
        throw SystemFailure(ETIMEDOUT)
    }

    struct Mutation {
        private let spec: RouteSpec
        let family: Int32, text: String, prefix: Int
        let flags: Int32
        private let interfaceName: String?, gatewayAddress: String?

        init(_ spec: RouteSpec) throws {
            self.spec = spec
            switch spec.destination {
            case .ipv4(let v4): (family, text, prefix) = (AF_INET, v4.addressString, v4.prefixLength)
            case .ipv6(let v6): (family, text, prefix) = (AF_INET6, v6.addressString, v6.prefixLength)
            case .unrepresentable: throw malformed
            }
            let host = prefix == (family == AF_INET ? 32 : 128)
            let base = RTF_UP | RTF_STATIC | (host ? RTF_HOST : 0) | (spec.scopedTo == nil ? 0 : RTF_IFSCOPE)
            switch spec.target {
            case .interface(let name): (flags, interfaceName, gatewayAddress) = (base, name, nil)
            case .gateway(let ip): (flags, interfaceName, gatewayAddress) = (base | RTF_GATEWAY, spec.scopedTo, ip)
            case .rejectLoopback: (flags, interfaceName, gatewayAddress) = (base | RTF_GATEWAY | RTF_REJECT, "lo0", "::1")
            }
        }

        private func occupiesKey(_ entry: RouteEntry) -> Bool {
            entry.occupies(spec) && (interfaceName.map { entry.interface.utf8.elementsEqual($0.utf8) } ?? true)
        }

        func matchesDelete(_ entry: RouteEntry) -> Bool {
            guard let gatewayAddress else { return occupiesKey(entry) }
            return matchesAdd(entry, gateway: .address(gatewayAddress))
        }

        fileprivate func matchesAdd(_ entry: RouteEntry, gateway: RouteGateway) -> Bool {
            let relevant = RTF_UP | RTF_STATIC | RTF_GATEWAY | RTF_HOST | RTF_REJECT | RTF_BLACKHOLE | RTF_WASCLONED
            return occupiesKey(entry) && entry.gateway == gateway && (entry.flags.rawValue & relevant) == (flags & relevant)
        }
    }

    static func mutate(_ spec: RouteSpec, deleting: Bool) throws {
        let mutation = try Mutation(spec)
        let family = mutation.family
        func table() throws -> [RouteEntry] { try decode(dump(family), family: family) }
        if deleting, try !table().contains(where: mutation.matchesDelete) { return }
        let scope = try spec.scopedTo.map(index) ?? 0
        let gateway: Data, expected: RouteGateway
        switch spec.target {
        case .interface(let interface):
            var target: (bytes: Data, index: UInt16)?
            try forEachInterface { item in
                guard let sa = item.ifa_addr, sa.pointee.sa_family == AF_LINK,
                      strcmp(item.ifa_name, interface) == 0 else { return }
                let bytes = UnsafeRawBufferPointer(start: sa, count: Int(sa.pointee.sa_len))
                let link = try linkHeader(bytes)
                target = (Data(bytes), link.sdl_index)
            }
            guard let target else { throw SystemFailure(ENXIO) }
            expected = .interface(UInt32(target.index))
            gateway = target.bytes
        case .gateway(let ip):
            expected = .address(ip)
            gateway = try address(ip, family: AF_INET)
        case .rejectLoopback:
            expected = .address("::1")
            gateway = try address("::1", family: AF_INET6, scope: index("lo0"))
        }
        let destination = try address(mutation.text, family: family)
        var mask: Data?
        if mutation.flags & RTF_HOST == 0 {
            var value = try address(family == AF_INET ? "0.0.0.0" : "::", family: family)
            let start = family == AF_INET ? MemoryLayout<sockaddr_in>.offset(of: \.sin_addr)! : MemoryLayout<sockaddr_in6>.offset(of: \.sin6_addr)!
            for bit in 0..<mutation.prefix { value[start + bit / 8] |= 0x80 >> (bit % 8) }
            mask = value
        }
        let packet = request(type: deleting ? RTM_DELETE : RTM_ADD, flags: mutation.flags, scope: UInt16(scope),
                             destination: destination, gateway: gateway, mask: mask)
        let fd = try openSocket()
        defer { close(fd) }
        if let code = try writeError(packet, on: fd) {
            guard code == (deleting ? ESRCH : EEXIST) else { throw SystemFailure(code) }
            let present = try table().contains { deleting ? mutation.matchesDelete($0) : mutation.matchesAdd($0, gateway: expected) }
            if present == deleting { throw SystemFailure(code) }
        }
    }

    static func observe(on queue: DispatchQueue, changes: AsyncStream<NetworkChange>.Continuation) throws -> any DispatchSourceRead {
        let fd = try openSocket()
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setCancelHandler { close(fd) }
        source.setEventHandler {
            drain(changes: changes) { recv(fd, $0.baseAddress, $0.count, MSG_DONTWAIT) }
        }
        source.activate()
        return source
    }

    static func drain(changes: AsyncStream<NetworkChange>.Continuation, receive: (UnsafeMutableRawBufferPointer) -> Int) {
        var storage = [UInt8](repeating: 0, count: 2048)
        storage.withUnsafeMutableBytes { buffer in
            for _ in 0..<64 {
                let n = receive(buffer)
                if n < 0 && errno == EINTR { continue }
                guard n > 0 else { return }
                guard n >= 4 else { continue }
                let length = Int(buffer.loadUnaligned(as: UInt16.self))
                if length >= headerSize, length <= n, buffer[2] == RTM_VERSION,
                   [RTM_ADD, RTM_CHANGE, RTM_DELETE].contains(Int32(buffer[3])) { changes.yield(.routes) }
            }
        }
    }
}
