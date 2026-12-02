import Darwin
import Foundation
import Model
import SystemAccess
import Testing
@testable import Networking

@Suite(.serialized) struct DarwinBackendTests {
    private let network = DarwinNetwork(root: .system, runner: CommandRunner())

    @Test func malformedRoutingRecords() throws {
        var ip = sockaddr_in()
        ip.sin_len = UInt8(MemoryLayout.size(ofValue: ip))
        ip.sin_family = UInt8(AF_INET)
        let address = withUnsafeBytes(of: ip) { Data($0) }
        func decode(destination: Data, mask: Data) throws -> [RouteEntry] {
            let parts = destination + address + mask
            var header = rt_msghdr2()
            header.rtm_version = UInt8(RTM_VERSION)
            header.rtm_msglen = UInt16(MemoryLayout.size(ofValue: header) + parts.count)
            header.rtm_addrs = RTA_DST | RTA_GATEWAY | RTA_NETMASK
            let bytes = withUnsafeBytes(of: header) { Data($0) } + parts
            return try RouteSocket.decode(bytes, family: AF_INET) { _ in "lo0" }
        }
        let zeroMask = Data(repeating: 0, count: 4)
        #expect(try decode(destination: address, mask: zeroMask).first?.destination == .ipv4(IPRoute.canonicalIPv4("0/0")!))
        for length: UInt8 in [0, 1, 255] {
            var bad = address
            bad[0] = length
            #expect(throws: NetworkFailure.self) { try decode(destination: bad, mask: zeroMask) }
        }
        var longMask = address + zeroMask
        longMask[0] = UInt8(longMask.count)
        #expect(throws: NetworkFailure.self) { try decode(destination: address, mask: longMask) }
    }

    @Test func malformedDHCPOptions() {
        let suffix: [UInt8] = [3, 76, 97, 98, 0]
        #expect(ServiceStore.searchList(Data(suffix + [1, 65, 192, 0])) == ["Lab", "A.Lab"])
        var chain = suffix
        var target = 0
        for _ in 0..<9 {
            let start = chain.count
            chain += [192, UInt8(target)]
            target = start
        }
        let label: [UInt8] = [63] + Array(repeating: 97, count: 63) + [0]
        let oversized: [UInt8] = Array(repeating: label, count: 15).flatMap { $0 } + [48] + Array(repeating: 98, count: 48) + [0]
        for bad in [[192, 0], [192, 2, 0], chain, [64] + Array(repeating: 65, count: 64) + [0],
                    Array(repeating: [1, 97, 0], count: 33).flatMap { $0 }, oversized] as [[UInt8]] {
            #expect(ServiceStore.searchList(Data(bad)).isEmpty)
        }
        #expect(ServiceStore.servers(Data([192, 0, 2, 1, 0])).isEmpty)
        #expect(ServiceStore.domain(Data([65, 0, 66])) == ["A"])
    }

    @Test func malformedDNSPublication() {
        let section = "DNS configuration\nresolver #1\n"
        for text in [section + "nameserver[0", section + "port : x",
                     "DNS configuration\n" + String(repeating: "resolver #1\n", count: 257)] {
            let backend = DarwinNetwork(root: .system, runner: CommandRunner { _, _, _, _ in .init(termination: .exited(0), stdout: text) })
            #expect { try backend.resolvers() } throws: { Message($0).text == "The system DNS configuration could not be parsed." }
        }
    }

    private func checked<T>(_ operation: () async throws -> T, cleanup: () throws -> Void) async throws -> T {
        let result: Result<T, any Error>
        do { result = .success(try await operation()) }
        catch { result = .failure(error) }
        try cleanup()
        return try result.get()
    }

    private func observed(_ change: NetworkChange, on stream: AsyncStream<NetworkChange>, until deadline: ContinuousClock.Instant) async throws {
        let seen = try await withThrowingTaskGroup(of: Bool.self) { tasks in
            tasks.addTask {
                for await event in stream where event == change { return true }
                return false
            }
            tasks.addTask { try await ContinuousClock().sleep(until: deadline); return false }
            defer { tasks.cancelAll() }
            return try await tasks.next() == true
        }
        try #require(seen)
    }

    private func withTunnel<T>(_ body: (String) async throws -> T) async throws -> T {
        let process = Process(), input = Pipe(), output = Pipe()
        let probe = ProcessInfo.processInfo.environment["CWRU_OVPN_ROUTE_PROBE"]
        let path = try #require(probe)
        process.executableURL = URL(filePath: path)
        process.arguments = ["hold"]
        process.standardInput = input
        process.standardOutput = output
        try process.run()
        return try await checked {
            let line = output.fileHandleForReading.availableData
            guard line.last == 10, let name = String(validating: line.dropLast(), as: UTF8.self),
                  NetworkValidation.isSafeInterfaceName(name) && name.hasPrefix("utun") else { throw FixtureFailure.tunnelName }
            return try await body(name)
        } cleanup: {
            try input.fileHandleForWriting.close()
            process.waitUntilExit()
            try #require(process.terminationStatus == 0)
        }
    }

    private func flow(to ip: String, on interface: String) throws {
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { throw SystemFailure() }
        defer { close(fd) }
        var index = if_nametoindex(interface)
        guard setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &index, socklen_t(MemoryLayout.size(ofValue: index))) == 0 else { throw SystemFailure() }
        var dst = sockaddr_in()
        dst.sin_len = UInt8(MemoryLayout.size(ofValue: dst))
        dst.sin_family = UInt8(AF_INET)
        dst.sin_port = UInt16(9).bigEndian
        try #require(inet_pton(AF_INET, ip, &dst.sin_addr) == 1)
        let result = withUnsafePointer(to: &dst) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        guard result == 0 else { throw SystemFailure() }
    }

    private func requireLive(_ condition: Bool, sourceLocation: SourceLocation = #_sourceLocation) throws {
        try #require(condition, sourceLocation: sourceLocation)
    }

    private func routeCheck(_ spec: RouteSpec, family: Int32, address: String, interface: String) throws {
        try network.add(spec)
        try FileIO.withCleanup {
            let entries = try network.routes(family).filter { $0.occupies(spec) }
            try requireLive(entries.count == 1)
            let entry = entries[0]
            let lookup = try #require(try network.lookup(address))
            try requireLive(lookup.interface == interface && entry.interface == interface)
            try requireLive(entry.flags.contains(.init(rawValue: RTF_UP | RTF_STATIC)))
            if spec.target == .rejectLoopback {
                try requireLive(entry.flags.contains([.gateway, .reject]) && entry.gateway == .address("::1"))
                try requireLive(lookup.isRejected)
            } else {
                try requireLive(entry.gateway == .interface(if_nametoindex(interface)))
                try requireLive(entry.flags.intersection([.gateway, .host, .interfaceScope, .reject, .blackhole]).isEmpty && !lookup.isRejected)
            }
        } cleanup: { try network.delete(spec) }
        try requireLive(try !network.routes(family).contains { $0.occupies(spec) })
    }

    private func liveDump() async throws -> Data {
        let v4 = RouteDestination.ipv4(IPRoute.canonicalIPv4("198.51.100.0/24")!)
        let v6 = RouteDestination.ipv6(IPRoute.canonicalIPv6("2001:db8:1::/48")!)
        let reject = RouteSpec.reject("2001:db8:ffff::/48")
        try requireLive(try !network.routes(AF_INET6).contains { $0.occupies(reject) })
        try routeCheck(reject, family: AF_INET6, address: "2001:db8:ffff::1", interface: "lo0")
        let (interface, dump) = try await withTunnel { name in
            let v4Spec = RouteSpec(destination: v4, target: .interface(name), scopedTo: nil)
            let v6Spec = RouteSpec(destination: v6, target: .interface(name), scopedTo: nil)
            try requireLive(try !network.routes(AF_INET).contains { $0.occupies(v4Spec) })
            try requireLive(try !network.routes(AF_INET6).contains { $0.occupies(v6Spec) })
            let changes = network.changes()
            try routeCheck(v4Spec, family: AF_INET, address: "198.51.100.42", interface: name)
            try await observed(.routes, on: changes, until: .now + .seconds(2))
            try routeCheck(v6Spec, family: AF_INET6, address: "2001:db8:1::1", interface: name)
            try network.add(v6Spec)
            try requireLive(try network.routes(AF_INET6).contains { $0.matches(v6Spec) })
            try network.delete(v6Spec)
            let replacement = RouteSpec(destination: v6, target: .rejectLoopback, scopedTo: nil)
            try network.add(replacement)
            try FileIO.withCleanup {
                try network.delete(v6Spec)
                let live = try network.routes(AF_INET6).filter { $0.occupies(v6Spec) }
                try requireLive(live.count == 1 && live[0].matches(replacement))
            } cleanup: { try network.delete(replacement) }
            try network.add(v4Spec)
            try network.add(v6Spec)
            let flowAddress = "198.51.100.123"
            try flow(to: flowAddress, on: name)
            let dump = try RouteSocket.dump(AF_INET)
            return (name, dump)
        }
        try requireLive(try !network.interfaces().contains { $0.name == interface })
        try requireLive(try !network.routes(AF_INET).contains { $0.interface == interface || $0.destination == v4 })
        try requireLive(try !network.routes(AF_INET6).contains { $0.interface == interface || $0.destination == v6 })
        return dump
    }

    @Test func scrubbedRoutingRecords() throws {
        func ip(_ a: UInt8, _ b: UInt8, _ c: UInt8, _ d: UInt8) -> Data {
            Data([16, UInt8(AF_INET), 17, 19, a, b, c, d, 21, 22, 23, 24, 25, 26, 27, 28])
        }
        func link(_ mac: [UInt8]) -> Data {
            let length = 13 + mac.count
            let header = [UInt8(length), UInt8(AF_LINK), 42, 0, 6, 3, UInt8(mac.count), 2]
            let padding = Array(repeating: UInt8(0xa5), count: (4 - length % 4) % 4)
            return Data(header + [101, 110, 55] + mac + [0xab, 0xcd] + padding)
        }
        func record(_ slots: [Data?], clone: Bool = false) -> Data {
            var h = rt_msghdr2(), payload = Data()
            h.rtm_version = UInt8(RTM_VERSION)
            h.rtm_type = UInt8(RTM_GET2)
            h.rtm_index = 42
            h.rtm_flags = clone ? RTF_HOST | RTF_WASCLONED : RTF_STATIC
            h.rtm_parentflags = clone ? RTF_PRCLONING : 0
            h.rtm_use = 17
            for (slot, address) in slots.enumerated() {
                if let address {
                    h.rtm_addrs |= 1 << slot
                    payload += address
                }
            }
            h.rtm_msglen = UInt16(MemoryLayout.size(ofValue: h) + payload.count)
            return withUnsafeBytes(of: h) { Data($0) } + payload
        }

        let subnet = ip(198, 51, 100, 0), peer = ip(198, 51, 100, 123), broadcast = ip(255, 255, 255, 255)
        let loopback = ip(127, 0, 0, 1), local = ip(169, 254, 0, 0), multicast = ip(224, 0, 0, 251)
        let mask = Data([7, 0, 0, 0, 255, 255, 255, 0xcf]), emptyMask = Data([0, 0xab, 0xcd, 0xef])
        let a = ip(10, 1, 2, 3), b = ip(172, 31, 4, 5), c = ip(192, 168, 6, 7)
        let x = ip(8, 8, 4, 4), y = ip(1, 1, 1, 1)
        let mac = link([0x10, 11, 12, 13, 14, 15]), group = link([0x11, 21, 22, 23, 24, 25])
        let usedMAC = link([2, 0, 0, 0, 0, 1]), usedGroup = link([3, 0, 0, 0, 0, 1])
        let kept = record([ip(0, 0, 0, 0), link([]), emptyMask])
        let raw = record([subnet, mac, mask, emptyMask, mac, a, x, broadcast])
            + record([peer, a, nil, nil, group, b, y, x], clone: true)
            + record([b, y, nil, nil, usedMAC, ip(192, 0, 2, 1), ip(203, 0, 113, 1), group])
            + record([x, group, nil, nil, usedGroup, loopback, local, multicast])
            + record([c, x]) + kept

        let mac2 = link([2, 0, 0, 0, 0, 2]), group2 = link([3, 0, 0, 0, 0, 2])
        let a2 = ip(192, 0, 2, 2), b3 = ip(192, 0, 2, 3), x2 = ip(203, 0, 113, 2), y3 = ip(203, 0, 113, 3)
        let expected = record([subnet, mac2, mask, emptyMask, mac2, a2, x2, broadcast])
            + record([peer, a2, nil, nil, group2, b3, y3, x2], clone: true)
            + record([b3, y3, nil, nil, link([2, 0, 0, 0, 0, 3]), ip(203, 0, 113, 4), ip(203, 0, 113, 5), group2])
            + record([x2, group2, nil, nil, link([3, 0, 0, 0, 0, 3]), loopback, local, multicast])
            + record([ip(192, 0, 2, 4), x2]) + kept
        let original = try FixtureDump(raw), scrubbed = try FixtureDump(original.scrubbedBytes())
        let exact = scrubbed.bytes == expected && original.bytes == raw && scrubbed.ends == original.ends
        try #require(exact)
        try original.checkCuts()
        try scrubbed.checkOutputAddresses()
        try scrubbed.checkCuts()

        let unsupported = Data([4, UInt8(AF_INET6), 0, 0])
        for slot in [unsupported, Data([16, UInt8(AF_INET), 0, 0]), link([1, 2, 3, 4, 5])] {
            #expect(throws: FixtureFailure.self) { _ = try FixtureDump(record([peer, mac2, nil, nil, slot], clone: true)).scrubbedBytes() }
        }
        for slot in [a, mac, ip(203, 0, 113, 255), link([3, 0, 0, 0, 0, 0])] {
            #expect(throws: FixtureFailure.self) { try FixtureDump(record([peer, mac2, nil, nil, slot], clone: true)).checkOutputAddresses() }
        }
        let unclassified = record([peer, link([]), nil, nil, ip(169, 254, 17, 19)], clone: true)
        let keptEndpoint = try FixtureDump(unclassified).scrubbedBytes()
        let keptVerbatim = keptEndpoint == unclassified
        try #require(keptVerbatim)
        let ineligible = try FixtureDump(keptEndpoint)
        try ineligible.checkOutputAddresses()
        #expect(throws: FixtureFailure.self) { try ineligible.checkKeptEndpointsForPublication() }

        var exhausted = Data()
        for n in 0...254 { exhausted += record([ip(10, 0, 0, UInt8(n)), link([])]) }
        #expect(throws: FixtureFailure.self) { _ = try FixtureDump(exhausted).scrubbedBytes() }
    }

    @Test func capturedDump() async throws {
        let fixture = URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appending(path: "Gates/route-dump-v4.bin")
        if geteuid() == 0 {
            let original = try FixtureDump(await liveDump())
            try original.checkCuts()
            let scrubbed = try FixtureDump(original.scrubbedBytes())
            guard scrubbed.ends == original.ends else { throw FixtureFailure.recordBoundaries }
            try scrubbed.checkOutputAddresses()
            try scrubbed.checkCuts()
            if !FileManager.default.fileExists(atPath: fixture.path) {
                try scrubbed.checkKeptEndpointsForPublication()
                print("CWRU_T3_DUMP_V4 " + scrubbed.bytes.base64EncodedString())
            }
        } else {
            let saved = try FixtureDump(Data(contentsOf: fixture))
            try saved.checkOutputAddresses()
            try saved.checkCuts()
        }
    }

    @Test func resolverPublication() async throws {
        try #require(geteuid() == 0)
        _ = try network.resolvers()
        let domain = "cwru-ovpn-test.invalid", servers = ["192.0.2.53"]
        let files = ResolverDirectory(root: .system)
        try #require(try files.status(of: domain, expecting: files.contents(domain: domain, nameServers: servers)) == .missing)
        func published(_ expected: Bool, until deadline: ContinuousClock.Instant) async throws -> Bool {
            try await converge(until: deadline, clock: SystemClock(), wakeOn: network.changes(), resample: .milliseconds(200)) {
                let resolvers = try network.resolvers().filter { $0.domain == domain }
                return expected ? resolvers.contains { $0.nameServers == servers } : resolvers.isEmpty
            }
        }
        let changes = network.changes()
        let deadline = ContinuousClock.now + .seconds(2)
        try await checked {
            try #require(try files.install([domain], nameServers: servers))
            try #require(try await published(true, until: deadline))
            try await observed(.configuration, on: changes, until: deadline)
        } cleanup: { _ = try files.remove([domain]) }
        try #require(try await published(false, until: .now + .seconds(2)))
        #expect(try files.status(of: domain, expecting: files.contents(domain: domain, nameServers: servers)) == .missing)
    }

    @Test func scopedTransport() throws {
        try #require(geteuid() == 0)
        let ip = "203.0.113.10", dst = RouteDestination.ipv4(IPRoute.canonicalIPv4(ip)!)
        let lookup = try #require(try network.lookup(ip))
        let reportedGateway = lookup.gateway
        let gateway = try #require(reportedGateway)
        let scoped = RouteSpec(destination: dst, target: .gateway(gateway), scopedTo: lookup.interface)
        let unscoped = RouteSpec(destination: dst, target: .gateway(gateway), scopedTo: nil)
        let defaultRoute = RouteDestination.ipv4(IPRoute.canonicalIPv4("0/0")!)
        func defaults() throws -> Set<RouteEntry> { try Set(network.routes(AF_INET).filter { $0.destination == defaultRoute }) }
        func pair() throws -> [RouteEntry] { try network.routes(AF_INET).filter { $0.destination == dst } }
        let before = try defaults()
        try requireLive(try pair().isEmpty)
        try network.add(scoped)
        try FileIO.withCleanup {
            let first = try pair()
            try requireLive(first.count == 1 && first[0].matches(scoped))
            try network.add(unscoped)
            try FileIO.withCleanup {
                try network.delete(scoped)
                let single = try pair()
                try requireLive(single.count == 1 && single[0].occupies(unscoped) && single[0].gateway == .address(gateway))
                try network.add(scoped)
                try network.delete(unscoped)
                let reverse = try pair()
                try requireLive(reverse.count == 1 && reverse[0].matches(scoped))
            } cleanup: { try network.delete(unscoped) }
        } cleanup: { try network.delete(scoped) }
        try requireLive(try pair().isEmpty)
        try requireLive(try defaults() == before)
    }
}

private enum FixtureFailure: Error {
    case tunnelName, malformedRecord, unsupportedAddress, exhaustedAliases, unsafeAddress, unclassifiedKeptEndpoint
    case recordBoundaries, testRoute, cut(Int)
}

private struct FixtureDump {
    private struct Address: Hashable {
        let family: Int32
        let octets: [UInt8]

        var aliasPrefix: [UInt8]? {
            if family == AF_LINK { return [2 | (octets[0] & 1), 0, 0, 0, 0] }
            if octets == [0, 0, 0, 0] || octets == [255, 255, 255, 255] || octets[0] == 127 ||
                octets.starts(with: [169, 254]) || (224...239).contains(octets[0]) || octets.starts(with: [198, 51, 100]) { return nil }
            if octets[0] == 10 || (octets[0] == 172 && (16...31).contains(octets[1])) || octets.starts(with: [192, 168]) {
                return [192, 0, 2]
            }
            return [203, 0, 113]
        }

        var permittedOutput: Bool {
            if family == AF_LINK {
                return (octets[0] == 2 || octets[0] == 3) && octets[1..<5].allSatisfy { $0 == 0 } && octets[5] != 0
            }
            return aliasPrefix == nil || ((octets.starts(with: [192, 0, 2]) || octets.starts(with: [203, 0, 113])) &&
                                          (1...254).contains(octets[3]))
        }
    }

    let bytes: Data
    private(set) var ends = [0: 0]
    private var fields: [(range: Range<Int>, address: Address)] = []
    private var hasFlowClone = false

    init(_ bytes: Data) throws {
        self.bytes = bytes
        let size = MemoryLayout<rt_msghdr2>.size
        var start = bytes.startIndex, surviving = 0
        while start < bytes.endIndex {
            let record = bytes[start...]
            guard record.count >= size else { throw FixtureFailure.malformedRecord }
            let h = record.withUnsafeBytes { $0.loadUnaligned(as: rt_msghdr2.self) }
            let length = Int(h.rtm_msglen)
            guard h.rtm_version == RTM_VERSION, (size...record.count).contains(length) else { throw FixtureFailure.malformedRecord }
            let end = start + length
            let clone = h.rtm_flags & RTF_WASCLONED != 0 && h.rtm_parentflags & RTF_PRCLONING != 0
            var pos = start + size
            for slot in 0..<UInt32.bitWidth where UInt32(bitPattern: h.rtm_addrs) & (1 << slot) != 0 {
                guard pos < end else { throw FixtureFailure.malformedRecord }
                let length = Int(bytes[pos]), stride = max(4, (length + 3) & ~3)
                guard stride <= end - pos else { throw FixtureFailure.malformedRecord }
                if slot == RTAX_NETMASK || slot == RTAX_GENMASK {
                    guard length <= MemoryLayout<sockaddr_in>.size else { throw FixtureFailure.unsupportedAddress }
                } else if let range = try Self.addressRange(in: bytes[pos..<pos + length]) {
                    let family = Int32(bytes[pos + 1])
                    let address = Address(family: family, octets: Array(bytes[range]))
                    fields.append((range, address))
                    if clone && slot == RTAX_DST && h.rtm_flags & RTF_HOST != 0 && family == AF_INET && address.octets == [198, 51, 100, 123] {
                        hasFlowClone = true
                    }
                }
                pos += stride
            }
            guard pos == end else { throw FixtureFailure.malformedRecord }
            if !clone { surviving += 1 }
            ends[end - bytes.startIndex] = surviving
            start = end
        }
    }

    private static func addressRange(in sa: Data) throws -> Range<Int>? {
        let pos = sa.startIndex
        guard sa.count >= 2 else { throw FixtureFailure.unsupportedAddress }
        switch Int32(sa[pos + 1]) {
        case AF_INET:
            guard sa.count == MemoryLayout<sockaddr_in>.size else { throw FixtureFailure.unsupportedAddress }
            let ip = pos + MemoryLayout<sockaddr_in>.offset(of: \.sin_addr)!
            return ip..<ip + MemoryLayout<in_addr>.size
        case AF_LINK:
            let offset = MemoryLayout<sockaddr_dl>.offset(of: \.sdl_data)!
            guard sa.count >= offset else { throw FixtureFailure.malformedRecord }
            let name = Int(sa[pos + MemoryLayout<sockaddr_dl>.offset(of: \.sdl_nlen)!])
            let mac = Int(sa[pos + MemoryLayout<sockaddr_dl>.offset(of: \.sdl_alen)!])
            let selector = Int(sa[pos + MemoryLayout<sockaddr_dl>.offset(of: \.sdl_slen)!])
            guard offset + name + mac + selector <= sa.count else { throw FixtureFailure.malformedRecord }
            if mac == 0 { return nil }
            guard mac == 6 else { throw FixtureFailure.unsupportedAddress }
            let first = pos + offset + name
            return first..<first + mac
        default: throw FixtureFailure.unsupportedAddress
        }
    }

    func scrubbedBytes() throws -> Data {
        var copy = bytes, used = Set(fields.map(\.address))
        var aliases = [Address: Address]()
        for (range, address) in fields {
            guard let prefix = address.aliasPrefix else { continue }
            if aliases[address] == nil {
                let last = address.family == AF_INET ? 254 : 255
                for n in 1...last {
                    let candidate = Address(family: address.family, octets: prefix + [UInt8(n)])
                    if used.insert(candidate).inserted {
                        aliases[address] = candidate
                        break
                    }
                }
            }
            guard let alias = aliases[address] else { throw FixtureFailure.exhaustedAliases }
            copy.replaceSubrange(range, with: alias.octets)
        }
        return copy
    }

    func checkOutputAddresses() throws {
        guard fields.allSatisfy({ $0.address.permittedOutput }) else { throw FixtureFailure.unsafeAddress }
    }

    func checkKeptEndpointsForPublication() throws {
        for (_, address) in fields where address.aliasPrefix == nil {
            guard Self.knownKeptEndpoints.contains(address.octets) else { throw FixtureFailure.unclassifiedKeptEndpoint }
        }
    }

    private static let knownKeptEndpoints: Set<[UInt8]> = [
        [0, 0, 0, 0], [255, 255, 255, 255], [127, 0, 0, 0], [127, 0, 0, 1], [127, 255, 255, 255],
        [169, 254, 0, 0], [169, 254, 255, 255],
        [224, 0, 0, 0], [224, 0, 0, 1], [224, 0, 0, 2], [224, 0, 0, 22], [224, 0, 0, 251], [224, 0, 0, 252],
        [239, 255, 255, 250], [198, 51, 100, 0], [198, 51, 100, 1], [198, 51, 100, 2], [198, 51, 100, 42],
        [198, 51, 100, 123], [198, 51, 100, 255]
    ]

    func checkCuts() throws {
        func decode(_ data: Data) throws -> [RouteEntry] {
            try RouteSocket.decode(data, family: AF_INET) { String($0) }
        }
        guard let full = try? decode(bytes) else { throw FixtureFailure.cut(bytes.count) }
        let peer = RouteDestination.ipv4(IPRoute.canonicalIPv4("198.51.100.123/32")!)
        let subnet = RouteDestination.ipv4(IPRoute.canonicalIPv4("198.51.100.0/24")!)
        guard hasFlowClone, full.count == ends[bytes.count], !full.contains(where: { $0.destination == peer }),
              full.contains(where: { $0.destination == subnet }) else { throw FixtureFailure.testRoute }
        for cut in 0...bytes.count {
            if let n = ends[cut] {
                guard let prefix = try? decode(bytes.prefix(cut)), prefix.elementsEqual(full.prefix(n)) else {
                    throw FixtureFailure.cut(cut)
                }
            } else {
                do { _ = try decode(bytes.prefix(cut)) }
                catch is NetworkFailure { continue }
                catch { throw FixtureFailure.cut(cut) }
                throw FixtureFailure.cut(cut)
            }
        }
    }
}
