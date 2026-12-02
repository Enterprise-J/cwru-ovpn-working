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
            let result = bytes.withUnsafeMutableBytes { sysctl(&mib, 6, $0.baseAddress, &size, nil, 0) }
            if result == 0 { return bytes.prefix(size) }
            let error = SystemFailure()
            if error.code != ENOMEM || attempts == 5 { throw error }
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

        func entry(family: Int32, flags: RouteFlags, interface: String) throws -> RouteEntry {
            guard let destination, destination.count >= 2, destination[1] == family,
                  let gateway, gateway.count >= 2 else { throw malformed }
            let address = try ip(destination, clearZone: true)
            let next: RouteGateway
            if gateway[1] == AF_LINK {
                let start = MemoryLayout<sockaddr_dl>.offset(of: \.sdl_data)!
                guard gateway.count >= start else { throw malformed }
                var link = sockaddr_dl()
                _ = withUnsafeMutableBytes(of: &link) { gateway.prefix(start).copyBytes(to: $0) }
                guard start + Int(link.sdl_nlen) + Int(link.sdl_alen) + Int(link.sdl_slen) <= gateway.count else { throw malformed }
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
            return RouteEntry(destination: network, gateway: next, flags: flags, interface: interface)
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
            guard inet_ntop(family, bytes, &buffer, socklen_t(buffer.count)) != nil else { throw SystemFailure() }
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
            let entry = try addresses.entry(family: family, flags: .init(rawValue: header.rtm_flags),
                                            interface: interfaceName(UInt32(header.rtm_index)))
            if header.rtm_flags & RTF_WASCLONED == 0 || header.rtm_parentflags & RTF_PRCLONING == 0 { entries.append(entry) }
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

    private static func openSocket() throws -> Int32 {
        let fd = socket(PF_ROUTE, SOCK_RAW, AF_UNSPEC)
        guard fd >= 0 else { throw SystemFailure() }
        return fd
    }

    private static func send(_ data: Data, on fd: Int32) throws {
        let n = data.withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) }
        guard n >= 0 else { throw SystemFailure() }
        guard n == data.count else { throw SystemFailure(EIO) }
    }

    static func lookup(_ text: String) throws -> RouteLookup? {
        let family = text.utf8.contains(58) ? AF_INET6 : AF_INET
        let seq = sequence.withLock { $0 &+= 1; return $0 }
        let packet = try request(type: RTM_GET, destination: address(text, family: family), sequence: seq)
        let fd = try openSocket()
        defer { close(fd) }
        guard fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else { throw SystemFailure() }
        let deadline = ContinuousClock.now + .seconds(2)
        do { try send(packet, on: fd) }
        catch let error as SystemFailure where error.code == ESRCH { return nil }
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
            let entry = try Addresses(buffer[headerSize..<length], flags: h.rtm_addrs)
                .entry(family: family, flags: .init(rawValue: h.rtm_flags), interface: name(UInt32(h.rtm_index)))
            let gateway: String? = if case .address(let ip) = entry.gateway { ip } else { nil }
            return .init(gateway: gateway, interface: entry.interface, isRejected: entry.flags.blocksTraffic)
        }
        throw SystemFailure(ETIMEDOUT)
    }

    static func mutate(_ spec: RouteSpec, deleting: Bool) throws {
        let family: Int32, text: String, prefix: Int
        switch spec.destination {
        case .ipv4(let v4): (family, text, prefix) = (AF_INET, v4.addressString, v4.prefixLength)
        case .ipv6(let v6): (family, text, prefix) = (AF_INET6, v6.addressString, v6.prefixLength)
        case .unrepresentable: throw malformed
        }
        let host = prefix == (family == AF_INET ? 32 : 128)
        var flags = RTF_UP | RTF_STATIC | (host ? RTF_HOST : 0)
        let scope = try spec.scopedTo.map(index) ?? 0
        if scope != 0 { flags |= RTF_IFSCOPE }
        let gateway: Data, expected: RouteGateway, interfaceName: String?
        switch spec.target {
        case .interface(let interface):
            var link: Data?
            try forEachInterface { item in
                guard let sa = item.ifa_addr, sa.pointee.sa_family == AF_LINK,
                      strcmp(item.ifa_name, interface) == 0 else { return }
                link = Data(bytes: sa, count: Int(sa.pointee.sa_len))
            }
            guard let link else { throw SystemFailure(ENXIO) }
            gateway = link
            expected = .interface(try index(interface))
            interfaceName = interface
        case .gateway(let ip):
            flags |= RTF_GATEWAY
            gateway = try address(ip, family: AF_INET)
            expected = .address(ip)
            interfaceName = spec.scopedTo
        case .rejectLoopback:
            flags |= RTF_GATEWAY | RTF_REJECT
            gateway = try address("::1", family: AF_INET6, scope: index("lo0"))
            expected = .address("::1")
            interfaceName = "lo0"
        }
        func installed() throws -> Bool {
            let table = try decode(dump(family), family: family)
            let relevant = RouteFlags(rawValue: RTF_UP | RTF_STATIC | RTF_GATEWAY | RTF_HOST | RTF_REJECT | RTF_BLACKHOLE | RTF_WASCLONED)
            let expectedFlags = RouteFlags(rawValue: flags).intersection(relevant)
            return table.contains { entry in
                entry.occupies(spec) && entry.gateway == expected &&
                entry.flags.intersection(relevant) == expectedFlags &&
                (interfaceName.map { entry.interface.utf8.elementsEqual($0.utf8) } ?? true)
            }
        }
        if deleting, try !installed() { return }
        let destination = try address(text, family: family)
        var mask: Data?
        if !host {
            var value = try address(family == AF_INET ? "0.0.0.0" : "::", family: family)
            let start = family == AF_INET ? MemoryLayout<sockaddr_in>.offset(of: \.sin_addr)! : MemoryLayout<sockaddr_in6>.offset(of: \.sin6_addr)!
            for bit in 0..<prefix { value[start + bit / 8] |= 0x80 >> (bit % 8) }
            mask = value
        }
        guard let index = UInt16(exactly: scope) else { throw SystemFailure(EOVERFLOW) }
        let packet = request(type: deleting ? RTM_DELETE : RTM_ADD, flags: flags, scope: index,
                             destination: destination, gateway: gateway, mask: mask)
        let fd = try openSocket()
        defer { close(fd) }
        do { try send(packet, on: fd) }
        catch let error as SystemFailure where error.code == (deleting ? ESRCH : EEXIST) {
            if try installed() == deleting { throw error }
        }
    }

    static func observe(on queue: DispatchQueue, changes: AsyncStream<NetworkChange>.Continuation) throws -> any DispatchSourceRead {
        let fd = try openSocket()
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setCancelHandler { close(fd) }
        source.setEventHandler {
            var buffer = [UInt8](repeating: 0, count: 2048)
            for _ in 0..<64 {
                let n = recv(fd, &buffer, buffer.count, MSG_DONTWAIT)
                if n < 0 && errno == EINTR { continue }
                if n < 0 && errno == EAGAIN { break }
                guard n > 0 else { changes.finish(); break }
                guard n >= 4 else { continue }
                let length = Int(buffer.withUnsafeBytes { $0.loadUnaligned(as: UInt16.self) })
                if length >= headerSize, length <= n, buffer[2] == RTM_VERSION,
                   [RTM_ADD, RTM_CHANGE, RTM_DELETE].contains(Int32(buffer[3])) { changes.yield(.routes) }
            }
        }
        source.activate()
        return source
    }
}
