import Darwin
import Foundation
import Model
import Session
import TestSupport
@testable import SystemAccess
import SystemConfiguration
import Testing
@testable import Networking

@Suite(.serialized) struct DarwinBackendTests {
    private let network = DarwinNetwork(root: .system, runner: CommandRunner())

    @Test func malformedRoutingRecords() throws {
        var ip = sockaddr_in()
        ip.sin_len = UInt8(MemoryLayout.size(ofValue: ip))
        ip.sin_family = UInt8(AF_INET)
        let address = withUnsafeBytes(of: ip) { Data($0) }
        func record(destination: Data, mask: Data, clone: Bool = false) -> Data {
            let parts = destination + address + mask
            var header = rt_msghdr2()
            header.rtm_version = UInt8(RTM_VERSION)
            header.rtm_msglen = UInt16(MemoryLayout.size(ofValue: header) + parts.count)
            header.rtm_addrs = RTA_DST | RTA_GATEWAY | RTA_NETMASK
            header.rtm_flags = clone ? RTF_WASCLONED : 0
            header.rtm_parentflags = clone ? RTF_PRCLONING : 0
            return withUnsafeBytes(of: header) { Data($0) } + parts
        }
        func decode(destination: Data, mask: Data) throws -> [RouteEntry] {
            try RouteSocket.decode(record(destination: destination, mask: mask), family: AF_INET) { _ in "lo0" }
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
        func missingName(_ bytes: Data) throws -> [RouteEntry] {
            try RouteSocket.decode(bytes, family: AF_INET) { _ in throw SystemFailure(ENXIO) }
        }
        #expect(try missingName(record(destination: address, mask: zeroMask, clone: true)).isEmpty)
        #expect(throws: NetworkFailure.self) { try missingName(record(destination: address, mask: longMask, clone: true)) }
        #expect(throws: SystemFailure(ENXIO)) { try missingName(record(destination: address, mask: zeroMask)) }
    }

    @Test func interfaceSockaddrs() throws {
        var ip = sockaddr_in()
        ip.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        ip.sin_family = UInt8(AF_INET)
        ip.sin_addr.s_addr = UInt32(0xc0000201).bigEndian
        func parse(_ mask: [UInt8]) throws -> (UInt32, Int) {
            try withUnsafePointer(to: &ip) { address in
                try mask.withUnsafeBytes { bytes in
                    try DarwinNetwork.ipv4Address(UnsafeRawPointer(address), mask: bytes.baseAddress!)
                }
            }
        }
        let compact: [UInt8] = [7, 0, 0, 0, 255, 255, 254, 255]
        let parsed = try parse(compact)
        #expect(parsed == (0xc0000201, 23))
        #expect(throws: NetworkFailure.self) { try parse([7, 0, 0, 0, 255, 253, 0]) }
        #expect(throws: NetworkFailure.self) { try parse([17] + Array(repeating: 0, count: 16)) }
        ip.sin_len -= 1
        #expect(throws: NetworkFailure.self) { try parse(compact) }

        for link: [UInt8] in [[4, UInt8(AF_LINK), 1, 0], [8, UInt8(AF_LINK), 1, 0, 0, 0, 0, 1]] {
            #expect(throws: NetworkFailure.self) { try link.withUnsafeBytes(RouteSocket.linkHeader) }
        }
    }

    @Test func absentRouteInterfaces() throws {
        let name = "utun4294967295"
        try requireLive(try !network.interfaces().contains { $0.name == name })
        let host = RouteDestination.ipv4(IPRoute.canonicalIPv4("203.0.113.10/32")!)
        try network.delete(RouteSpec(destination: host, target: .interface(name), scopedTo: nil))
        try network.delete(RouteSpec(destination: host, target: .gateway("192.0.2.1"), scopedTo: name))
    }

    @Test func routeDrainPreservesChanges() async {
        let (stream, changes) = AsyncStream<NetworkChange>.makeStream()
        var failedReads = 0
        RouteSocket.drain(changes: changes) { _ in
            failedReads += 1
            errno = ENOBUFS
            return -1
        }
        #expect(failedReads == 1)
        var header = rt_msghdr()
        header.rtm_msglen = UInt16(MemoryLayout<rt_msghdr>.size)
        header.rtm_version = UInt8(RTM_VERSION)
        header.rtm_type = UInt8(RTM_CHANGE)
        var reads = 0
        RouteSocket.drain(changes: changes) { buffer in
            reads += 1
            switch reads {
            case 1: errno = EINTR; return -1
            case 2:
                withUnsafeBytes(of: header) { buffer.copyMemory(from: $0) }
                return Int(header.rtm_msglen)
            default: return 0
            }
        }
        changes.yield(.configuration)
        changes.finish()
        var events = [NetworkChange]()
        for await event in stream { events.append(event) }
        #expect(events == [.routes, .configuration])
    }

    @Test func serviceSnapshot() throws {
        let store = ServiceStore(clientName: "S4 test")
        let prefs = try #require(SCPreferencesCreate(nil, "S4 test" as CFString, "cwru-ovpn-s4-test.plist" as CFString))
        let settings: [String: [String: Any]] = [
            "valid": ["Interface": ["Type": "Ethernet", "DeviceName": "en0"], "DNS": [String: Any]()],
            "linkless": ["Interface": [String: Any]()]
        ]
        try #require(SCPreferencesSetValue(prefs, kSCPrefNetworkServices, settings as CFDictionary))
        let valid = try #require(SCNetworkServiceCopy(prefs, "valid" as CFString))
        let linkless = try #require(SCNetworkServiceCopy(prefs, "linkless" as CFString))
        try #require(SCNetworkServiceGetInterface(linkless) == nil)
        let proto = try #require(SCNetworkServiceCopyProtocol(valid, kSCEntNetDNS))
        try #require(SCNetworkProtocolSetConfiguration(proto, nil))
        let enabled = SCNetworkProtocolGetEnabled(proto)
        try #require(!SCPreferencesUnlock(prefs))
        try #require(SCError() != kSCStatusOK && SCError() != kSCStatusNoKey)
        let empty = try store.read(valid, .dns)
        #expect(empty.enabled == enabled && empty.propertyList == nil)

        let active: [String: Any] = ["InterfaceName": "en0", "Addresses": ["192.0.2.1"]]
        let state: [String: Any] = ["State:/Network/Global/IPv4": ["PrimaryService": "linkless"],
                                    "State:/Network/Service/linkless/IPv4": active, "State:/Network/Service/valid/IPv4": active]
        let selected = try store.activeService(on: "en0", services: [linkless, valid], snapshot: state as CFDictionary)
        #expect(selected?.serviceID == "valid")
        #expect(throws: SystemFailure(EINVAL)) {
            try store.activeService(on: "en0", services: [valid], snapshot: ["State:/Network/Global/IPv4": 1] as CFDictionary)
        }
    }

    @Test func latePreferencesLock() {
        var instant = ContinuousClock.now, releases = 0, mutations = 0
        #expect(throws: SystemFailure(ETIMEDOUT)) {
            try ServiceStore(clientName: "S4 test").withPreferencesLock(now: { instant }, acquire: {
                instant += .seconds(2)
                return true
            }, release: { releases += 1 }) { mutations += 1 }
        }
        #expect(releases == 1 && mutations == 0)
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
            if let error = #expect(throws: (any Error).self, performing: { try backend.resolvers() }) {
                #expect(Message(error).text == "The system DNS configuration could not be parsed.")
            }
        }
    }

    private func checked<T>(_ operation: () async throws -> T, cleanup: () throws -> Void) async throws -> T {
        let result: Result<T, any Error>
        do { result = .success(try await operation()) }
        catch { result = .failure(error) }
        return try FileIO.withCleanup({ try result.get() }, cleanup: cleanup)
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
        var index = try RouteSocket.index(interface)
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
                let index = try RouteSocket.index(interface)
                try requireLive(entry.gateway == .interface(index))
                try requireLive(entry.flags.intersection([.gateway, .host, .interfaceScope, .reject, .blackhole]).isEmpty && !lookup.isRejected)
            }
        } cleanup: { try network.delete(spec) }
        try requireLive(try !network.routes(family).contains { $0.occupies(spec) })
    }

    private func liveDump() async throws -> (Data, UInt32) {
        let v4 = RouteDestination.ipv4(IPRoute.canonicalIPv4("198.51.100.0/24")!)
        let v6 = RouteDestination.ipv6(IPRoute.canonicalIPv6("2001:db8:1::/48")!)
        let reject = RouteSpec.reject("2001:db8:ffff::/48")
        try requireLive(try !network.routes(AF_INET6).contains { $0.occupies(reject) })
        try routeCheck(reject, family: AF_INET6, address: "2001:db8:ffff::1", interface: "lo0")
        let (interface, dump, index) = try await withTunnel { name in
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
            return (name, dump, try RouteSocket.index(name))
        }
        try requireLive(try !network.interfaces().contains { $0.name == interface })
        try requireLive(try !network.routes(AF_INET).contains { $0.interface == interface || $0.destination == v4 })
        try requireLive(try !network.routes(AF_INET6).contains { $0.interface == interface || $0.destination == v6 })
        return (dump, index)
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
        func record(_ slots: [Data?], clone: Bool = false, index: UInt16 = 42, flags: Int32 = RTF_STATIC) -> Data {
            var h = rt_msghdr2(), payload = Data()
            h.rtm_version = UInt8(RTM_VERSION)
            h.rtm_type = UInt8(RTM_GET2)
            h.rtm_index = index
            h.rtm_flags = RTF_UP | (clone ? RTF_HOST | RTF_WASCLONED : flags)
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
        let localEndpoint = ip(198, 51, 100, 2)
        let subnetSlots: [Data?] = [subnet, link([]), mask, nil, nil, localEndpoint]
        let peerRoute = record([ip(198, 51, 100, 1), localEndpoint, nil, nil, nil, localEndpoint], flags: RTF_HOST)
        let flowClone = record([peer, link([]), nil, nil, nil, localEndpoint], clone: true)
        let knownRoutes = try FixtureDump(record(subnetSlots) + peerRoute + flowClone)
        try knownRoutes.checkKeptEndpointsForPublication(tunnelIndex: 42)
        #expect(throws: FixtureFailure.self) { try knownRoutes.checkKeptEndpointsForPublication(tunnelIndex: 43) }
        for unrelated in [record([ip(192, 0, 2, 1), link([]), nil, nil, nil, ip(198, 51, 100, 255)], index: 43),
                          record(subnetSlots + [localEndpoint])] {
            #expect(throws: FixtureFailure.self) { try FixtureDump(unrelated).checkKeptEndpointsForPublication(tunnelIndex: 42) }
        }
        let unclassified = record([ip(169, 254, 17, 19), link([])])
        let keptEndpoint = try FixtureDump(unclassified).scrubbedBytes()
        let keptVerbatim = keptEndpoint == unclassified
        try #require(keptVerbatim)
        let ineligible = try FixtureDump(keptEndpoint)
        try ineligible.checkOutputAddresses()
        #expect(throws: FixtureFailure.self) { try ineligible.checkKeptEndpointsForPublication(tunnelIndex: 42) }

        var exhausted = Data()
        for n in 0...254 { exhausted += record([ip(10, 0, 0, UInt8(n)), link([])]) }
        #expect(throws: FixtureFailure.self) { _ = try FixtureDump(exhausted).scrubbedBytes() }
    }

    private var fixture: URL {
        URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent().appending(path: "Gates/route-dump-v4.bin")
    }

    private func checkTunnelDeleteCondition() throws {
        let entries = try RouteSocket.decode(Data(contentsOf: fixture), family: AF_INET) { String($0) }
        let destination = RouteDestination.ipv4(IPRoute.canonicalIPv4("198.51.100.1/32")!)
        let peer = try #require(entries.first { $0.destination == destination && $0.gateway == .address("198.51.100.2") })
        func mutation(on name: String, scopedTo scope: String? = nil) throws -> RouteSocket.Mutation {
            try .init(RouteSpec(destination: destination, target: .interface(name), scopedTo: scope))
        }
        let remove = try mutation(on: peer.interface)
        #expect(remove.matchesDelete(peer))
        #expect(try !mutation(on: "lo0").matchesDelete(peer))
        #expect(try !mutation(on: peer.interface, scopedTo: peer.interface).matchesDelete(peer))
        let blocked = RouteEntry(destination: destination, gateway: peer.gateway, flags: peer.flags.union(.reject), interface: peer.interface)
        let index = try #require(UInt32(peer.interface))
        let added = RouteEntry(destination: destination, gateway: .interface(index), flags: peer.flags.union(.isStatic), interface: peer.interface)
        #expect(remove.matchesDelete(blocked))
        #expect(remove.matchesDelete(added))
    }

    @Test func capturedDump() async throws {
        let exists = FileManager.default.fileExists(atPath: fixture.path(percentEncoded: false))
        if exists || geteuid() != 0 {
            let saved = try FixtureDump(Data(contentsOf: fixture))
            try saved.checkOutputAddresses()
            try saved.checkCuts()
        }
        if geteuid() == 0 {
            let (bytes, index) = try await liveDump()
            let original = try FixtureDump(bytes)
            try original.checkCuts()
            let scrubbed = try FixtureDump(original.scrubbedBytes())
            guard scrubbed.ends == original.ends else { throw FixtureFailure.recordBoundaries }
            try scrubbed.checkOutputAddresses()
            try scrubbed.checkCuts()
            if !exists {
                try scrubbed.checkKeptEndpointsForPublication(tunnelIndex: index)
                print("CWRU_T3_DUMP_V4 " + scrubbed.bytes.base64EncodedString())
            }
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

    private func defaults() throws -> Set<RouteEntry> {
        let destination = RouteDestination.ipv4(IPRoute.canonicalIPv4("0/0")!)
        return try Set(network.routes(AF_INET).filter { $0.destination == destination })
    }

    @Test func physicalDefaultWithHalfDefaults() async throws {
        try #require(geteuid() == 0)
        let fd = try RouteSocket.openSocket()
        defer { close(fd) }
        let flags = fcntl(fd, F_GETFD)
        try #require(flags >= 0 && flags & FD_CLOEXEC != 0)
        let before = try defaults()
        let physical = before.filter { !$0.flags.contains(.interfaceScope) && !$0.flags.blocksTraffic &&
            $0.flags.contains(.gateway) && Journal.physicalInterface($0.interface) }
        try requireLive(physical.count == 1)
        guard let entry = physical.first, case .address(let ip) = entry.gateway else { throw FixtureFailure.testRoute }
        let expected = RouteLookup(gateway: ip, interface: entry.interface, isRejected: false)
        try requireLive(try network.lookup("default") == expected)
        try await checked {
            try await withTunnel { name in
                let index = try RouteSocket.index(name)
                func half(_ prefix: String) -> RouteSpec {
                    .init(destination: .ipv4(IPRoute.canonicalIPv4(prefix)!), target: .interface(name), scopedTo: nil)
                }
                let low = half("0.0.0.0/1"), high = half("128.0.0.0/1")
                let halves = [low, high]
                let table = try network.routes(AF_INET)
                try requireLive(halves.allSatisfy { spec in !table.contains { $0.occupies(spec) } })
                try network.add(low)
                try FileIO.withCleanup {
                    try network.add(high)
                    try FileIO.withCleanup {
                        let live = try network.routes(AF_INET)
                        try requireLive(halves.allSatisfy { spec in
                            live.contains { $0.matches(spec) && $0.flags.contains(.isStatic) && $0.gateway == .interface(index) }
                        })
                        try requireLive(try network.lookup("default") == expected)
                    } cleanup: { try network.delete(high) }
                } cleanup: { try network.delete(low) }
                let after = try network.routes(AF_INET)
                try requireLive(halves.allSatisfy { spec in !after.contains { $0.occupies(spec) } })
            }
        } cleanup: {
            try requireLive(try defaults() == before)
            try requireLive(try network.lookup("default") == expected)
        }
    }

    @Test func tunnelRouteDelete() async throws {
        let root = geteuid() == 0
        if !root || FileManager.default.fileExists(atPath: fixture.path(percentEncoded: false)) { try checkTunnelDeleteCondition() }
        guard root else { return }
        try await withTunnel { name in
            let peer = RouteDestination.ipv4(IPRoute.canonicalIPv4("198.51.100.1/32")!)
            func peers() throws -> [RouteEntry] { try network.routes(AF_INET).filter { $0.destination == peer } }
            let initial = try peers()
            try requireLive(initial.count == 1)
            let entry = initial[0]
            try requireLive(entry.interface.utf8.elementsEqual(name.utf8) && entry.flags.contains(.host) &&
                            entry.flags.intersection([.interfaceScope, .isStatic, .gateway]).isEmpty &&
                            entry.gateway == .address("198.51.100.2"))

            let block = IPRoute.canonicalIPv6("2001:db8::/32")!
            let ipv6 = try network.routes(AF_INET6).filter { route in
                guard route.interface.utf8.elementsEqual(name.utf8), case .ipv6(let prefix) = route.destination else { return false }
                return IPRoute.ipv6Route(block, contains: prefix)
            }
            try requireLive(!ipv6.isEmpty && ipv6.allSatisfy { !$0.flags.contains(.isStatic) })
            try network.delete(RouteSpec(destination: peer, target: .interface("lo0"), scopedTo: nil))
            try requireLive(try peers() == initial)
            func removeTwice(_ spec: RouteSpec, family: Int32, occupied: (RouteEntry) -> Bool) throws {
                try network.delete(spec)
                try requireLive(try !network.routes(family).contains(where: occupied))
                try network.delete(spec)
            }
            try removeTwice(RouteSpec(destination: peer, target: .interface(name), scopedTo: nil), family: AF_INET) { $0.destination == peer }
            for route in ipv6 {
                let scope = route.flags.contains(.interfaceScope) ? name : nil
                let spec = RouteSpec(destination: route.destination, target: .interface(name), scopedTo: scope)
                try removeTwice(spec, family: AF_INET6) { $0.occupies(spec) }
            }
            let address = IPRoute.canonicalIPv4Address("198.51.100.2")!
            try requireLive(try network.interfaces().contains { $0.name.utf8.elementsEqual(name.utf8) && $0.ipv4.contains { $0.address == address } })
        }
    }

    @Test func scopedTransport() throws {
        try #require(geteuid() == 0)
        let ip = "203.0.113.10", dst = RouteDestination.ipv4(IPRoute.canonicalIPv4(ip)!)
        let lookup = try #require(try network.lookup(ip))
        let reportedGateway = lookup.gateway
        let gateway = try #require(reportedGateway)
        let scopedRoute = RouteSpec(destination: dst, target: .gateway(gateway), scopedTo: lookup.interface)
        let unscoped = RouteSpec(destination: dst, target: .gateway(gateway), scopedTo: nil)
        func pair() throws -> [RouteEntry] { try network.routes(AF_INET).filter { $0.destination == dst } }
        let before = try defaults()
        try requireLive(!before.isEmpty)
        func exact(_ entry: RouteEntry, scoped: Bool) -> Bool {
            let flags = RouteFlags(rawValue: RTF_UP | RTF_STATIC | RTF_HOST | RTF_GATEWAY)
            return entry.occupies(scoped ? scopedRoute : unscoped) && entry.interface == lookup.interface &&
                entry.gateway == .address(gateway) && entry.flags.contains(flags) &&
                entry.flags.intersection([.reject, .blackhole, .wasCloned]).isEmpty
        }
        func requireBoth() throws {
            let entries = try pair()
            try requireLive(entries.count == 2 && entries.contains { exact($0, scoped: true) } && entries.contains { exact($0, scoped: false) })
        }
        try requireLive(try pair().isEmpty)
        try network.add(scopedRoute)
        try FileIO.withCleanup {
            let first = try pair()
            try requireLive(first.count == 1 && exact(first[0], scoped: true))
            try network.add(unscoped)
            try FileIO.withCleanup {
                try requireBoth()
                try network.delete(scopedRoute)
                let single = try pair()
                try requireLive(single.count == 1 && exact(single[0], scoped: false))
                try network.add(scopedRoute)
                try requireBoth()
                try network.delete(unscoped)
                let reverse = try pair()
                try requireLive(reverse.count == 1 && exact(reverse[0], scoped: true))
            } cleanup: { try network.delete(unscoped) }
        } cleanup: { try network.delete(scopedRoute) }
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

    private struct TestBlockRecord {
        let index: UInt16
        let flags: Int32
        let clone: Bool
        var endpoints = [Int32: UInt8]()
        var linkGateway: UInt16?
        var prefix: Int?

        func belongs(to tunnelIndex: UInt32) -> Bool {
            guard index == tunnelIndex, flags & (RTF_UP | RTF_GATEWAY | RTF_REJECT | RTF_BLACKHOLE) == RTF_UP,
                  let destination = endpoints[RTAX_DST] else { return false }
            switch destination {
            case 0:
                guard flags & (RTF_STATIC | RTF_HOST | RTF_WASCLONED | RTF_IFSCOPE) == RTF_STATIC,
                      prefix == 24, linkGateway == index else { return false }
            case 1:
                guard flags & (RTF_STATIC | RTF_HOST | RTF_WASCLONED | RTF_IFSCOPE) == RTF_HOST,
                      endpoints[RTAX_GATEWAY] == 2 else { return false }
            case 123:
                guard clone, flags & (RTF_STATIC | RTF_HOST) == RTF_HOST, linkGateway == index else { return false }
            default: return false
            }
            return endpoints.allSatisfy { slot, host in
                slot == RTAX_DST || (host == 2 && (slot == RTAX_IFA || (slot == RTAX_GATEWAY && destination == 1)))
            }
        }
    }
    private var testBlockRecords = [TestBlockRecord]()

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
            var testBlock = TestBlockRecord(index: h.rtm_index, flags: h.rtm_flags, clone: clone)
            var pos = start + size
            for slot in 0..<UInt32.bitWidth where UInt32(bitPattern: h.rtm_addrs) & (1 << slot) != 0 {
                guard pos < end else { throw FixtureFailure.malformedRecord }
                let length = Int(bytes[pos]), stride = max(4, (length + 3) & ~3)
                guard stride <= end - pos else { throw FixtureFailure.malformedRecord }
                let sa = bytes[pos..<pos + length]
                if slot == RTAX_NETMASK || slot == RTAX_GENMASK {
                    guard length <= MemoryLayout<sockaddr_in>.size else { throw FixtureFailure.unsupportedAddress }
                    if slot == RTAX_NETMASK {
                        let start = MemoryLayout<sockaddr_in>.offset(of: \.sin_addr)!
                        testBlock.prefix = RouteSocket.prefix(sa.dropFirst(start).prefix(MemoryLayout<in_addr>.size))
                    }
                } else if let range = try Self.addressRange(in: sa) {
                    let family = Int32(bytes[pos + 1])
                    let address = Address(family: family, octets: Array(bytes[range]))
                    fields.append((range, address))
                    if family == AF_INET, address.octets.starts(with: [198, 51, 100]) {
                        testBlock.endpoints[Int32(slot)] = address.octets[3]
                    }
                    if clone && slot == RTAX_DST && h.rtm_flags & RTF_HOST != 0 && family == AF_INET && address.octets == [198, 51, 100, 123] {
                        hasFlowClone = true
                    }
                } else if slot == RTAX_GATEWAY {
                    testBlock.linkGateway = sa.withUnsafeBytes {
                        $0.loadUnaligned(fromByteOffset: MemoryLayout<sockaddr_dl>.offset(of: \.sdl_index)!, as: UInt16.self)
                    }
                }
                pos += stride
            }
            guard pos == end else { throw FixtureFailure.malformedRecord }
            if !testBlock.endpoints.isEmpty { testBlockRecords.append(testBlock) }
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

    func checkKeptEndpointsForPublication(tunnelIndex: UInt32) throws {
        guard testBlockRecords.allSatisfy({ $0.belongs(to: tunnelIndex) }) else { throw FixtureFailure.unclassifiedKeptEndpoint }
        for (_, address) in fields where address.aliasPrefix == nil {
            guard address.octets.starts(with: [198, 51, 100]) || Self.knownKeptEndpoints.contains(address.octets) else { throw FixtureFailure.unclassifiedKeptEndpoint }
        }
    }

    private static let knownKeptEndpoints: Set<[UInt8]> = [
        [0, 0, 0, 0], [255, 255, 255, 255], [127, 0, 0, 0], [127, 0, 0, 1], [127, 255, 255, 255],
        [169, 254, 0, 0], [169, 254, 255, 255],
        [224, 0, 0, 0], [224, 0, 0, 1], [224, 0, 0, 2], [224, 0, 0, 22], [224, 0, 0, 251], [224, 0, 0, 252],
        [239, 255, 255, 250]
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

private final class HarnessBundle: NSObject {}

private struct JobRemovalFailure: Error, CustomStringConvertible {
    let root: URL, operation: (any Error)?, failures: [(target: String, error: any Error)]

    var description: String {
        let body = operation.map { ["Job fixture failed: \($0)"] } ?? []
        let removals = failures.map { "Could not remove \($0.target): \($0.error)" }
        return (body + removals + ["Retained job executable and fixture at \(directoryPath(root))"]).joined(separator: "\n")
    }
}

private final class JobRemovals {
    var entries: [(target: String, remove: () throws -> Void)] = []
}

extension DarwinBackendTests {
    private func withJobFiles(at base: URL, _ body: (JobRemovals) async throws -> Void) async throws {
        try Fixtures.makeDirectory(base)
        let removals = JobRemovals()
        var operation: (any Error)?
        do { try await body(removals) } catch { operation = error }
        var failures: [(target: String, error: any Error)] = []
        for entry in removals.entries.reversed() {
            do { try entry.remove() } catch { failures.append((entry.target, error)) }
        }
        if !failures.isEmpty { throw JobRemovalFailure(root: base, operation: operation, failures: failures) }
        try FileIO.withCleanup({ if let operation { throw operation } }, cleanup: { try FileManager.default.removeItem(at: base) })
    }

    private func withJobRoot(_ body: (StateRoot, URL, JobRemovals) async throws -> Void) async throws {
        try #require(geteuid() == 0)
        let reservation: LifecycleLock
        do { reservation = try LifecycleLock(in: .system) }
        catch LifecycleLockError.busy { throw NetworkFailure("The production lifecycle lock is busy.") }
        defer { withExtendedLifetime(reservation) {} }
        switch JournalStore.read(in: .system) {
        case .absent: break
        case .loaded: throw NetworkFailure("The production journal is present.")
        case .unreadable(let cause): throw NetworkFailure("The production journal is unreadable: \(cause)")
        }
        let jobs = SystemJobLauncher(root: .system, runner: CommandRunner())
        let base = URL(filePath: "/private/var/db/cwru-s8-" + UUID().uuidString, directoryHint: .isDirectory)
        try await withJobFiles(at: base) { removals in
            let root = try Fixtures.harnessRoot(at: base)
            let original = Bundle(for: HarnessBundle.self).bundleURL.deletingLastPathComponent().appending(path: "SessionHarness", directoryHint: .notDirectory)
            let exe = base.appending(path: "SessionHarness", directoryHint: .notDirectory)
            try Fixtures.write(Data(contentsOf: original), to: exe)
            guard chmod(exe.path(percentEncoded: false), 0o755) == 0 else { throw SystemFailure() }
            try jobs.removeAll(holding: reservation, until: .now + .seconds(10))
            for job in LaunchdJob.allCases {
                let target = "system/" + job.label
                removals.entries.append((target, { try jobs.remove(target, until: .now + .seconds(10)) }))
            }
            try await body(root, exe, removals)
        }
    }

    private func ready(_ fd: Int32) throws {
        var item = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        let deadline = ContinuousClock.now + .seconds(10)
        while ContinuousClock.now < deadline {
            let left = ContinuousClock.now.duration(to: deadline).components
            let ms = max(0, left.seconds * 1000 + (left.attoseconds + 999_999_999_999_999) / 1_000_000_000_000_000)
            let count = poll(&item, 1, Int32(ms))
            if count == 1 { return }
            if count == 0 { break }
            if errno != EINTR { throw SystemFailure() }
        }
        throw SystemFailure(ETIMEDOUT)
    }

    @Test func launchdDescriptorHandoff() async throws {
        try await withJobRoot { root, exe, _ in
            let lock = try LifecycleLock(in: root), runner = CommandRunner(), launcher = SystemJobLauncher(root: root, runner: runner)
            let base = root.lockFile.deletingLastPathComponent(), path = exe.path(percentEncoded: false)
            for attempt in 0..<2 {
                let listener = try LocalSocket.listen(name: StateRoot.launchSocketName, in: root, holding: lock)
                defer { close(listener) }
                try await checked {
                    try launcher.submit(.controller, arguments: [path, "controller", "--root", directoryPath(base), "--scenario", "adopt-only"],
                                        holding: lock, until: .now + .seconds(30))
                    try ready(listener)
                    let fd = try #require(try LocalSocket.accept(listener, in: root))
                    let ch = try MessageChannel<LaunchReply, LaunchRequest>(owning: fd, maximumFrameBytes: 65536, queue: DispatchQueue(label: "test.launchd.handoff"))
                    defer { ch.close() }
                    let peer = try ch.peer()
                    try #require(peer.uid == 0 && peer.executablePath?.utf8.elementsEqual(path.utf8) == true)
                    try LocalSocket.unlink(name: StateRoot.launchSocketName, in: root)
                    let token = UUID()
                    ch.send(.handoff(ConnectIntent(owner: 0, profilePath: "/profile", configFilePath: nil, configuration: .defaults,
                                                  verbosity: .daily, tunnelMode: .split), token: token), descriptor: lock.descriptor)
                    #expect(try await readReply(ch, timeout: .seconds(10)) == .adopted(token: token))
                } cleanup: {
                    try LocalSocket.unlink(name: StateRoot.launchSocketName, in: root)
                }
                if attempt == 0 { try launcher.removeAll(holding: lock, until: .now + .seconds(10)) }
            }
        }
    }

    private func withInterfaceJob(_ removals: JobRemovals, target: String, submit: @escaping (UUID) throws -> Void,
                                  remove: @escaping () throws -> Void, _ operation: (_ submit: (UUID) throws -> Void) async throws -> Void) async throws {
        var armed = false
        try await operation { session in
            if !armed {
                removals.entries.append((target, remove))
                armed = true
            }
            try submit(session)
        }
    }

    @Test(arguments: [false, true]) func cleanupAfterPartialInterfaceSubmission(removalFails: Bool) async throws {
        try await Fixtures.withSessionRoot { root, owner in
            let base = root.helperDirectory, exe = base.appending(path: "SessionHarness", directoryHint: .notDirectory)
            let target = "gui/\(owner.uid)/" + LaunchdJob.interfaceLabel
            var loaded = false, attempts = 0
            do {
                try await withJobFiles(at: base) { removals in
                    try Fixtures.write(Data([1]), to: exe)
                    try await withInterfaceJob(removals, target: target, submit: { _ in loaded = true; throw SystemFailure(EIO) }, remove: {
                        attempts += 1
                        if removalFails { throw SystemFailure(ETIMEDOUT) }
                        loaded = false
                    }) { try $0(UUID()) }
                }
                Issue.record("Submission error was lost")
            } catch let failure as JobRemovalFailure {
                #expect(removalFails && failure.root == base && failure.operation as? SystemFailure == SystemFailure(EIO))
                try #require(failure.failures.count == 1)
                #expect(failure.failures[0].target == target && failure.failures[0].error as? SystemFailure == SystemFailure(ETIMEDOUT))
                #expect(failure.description == ["Job fixture failed: \(SystemFailure(EIO))", "Could not remove \(target): \(SystemFailure(ETIMEDOUT))",
                                                "Retained job executable and fixture at \(directoryPath(base))"].joined(separator: "\n"))
            } catch {
                #expect(!removalFails && error as? SystemFailure == SystemFailure(EIO))
            }
            #expect(attempts == 1 && loaded == removalFails)
            #expect(try Fixtures.entryIsAbsent(at: exe.path(percentEncoded: false)) == !removalFails)
            #expect(try Fixtures.entryIsAbsent(at: directoryPath(base)) == !removalFails)
        }
    }

    private static func hasGUIDomain() throws -> Bool {
        let uid = try Invoker.current().uid
        return try CommandRunner().run("/bin/launchctl", ["print", "gui/\(uid)"], allowNonZero: true, until: .now + .seconds(10)).termination == .exited(0)
    }

    @Test(.enabled(if: try hasGUIDomain(), "The invoking account has no GUI launchd domain.")) func guiJobReplacement() async throws {
        let owner = try Invoker.current(), runner = CommandRunner(), domain = "gui/\(owner.uid)"
        try await withJobRoot { root, exe, removals in
            let lock = try LifecycleLock(in: root), jobs = SystemJobLauncher(root: root, runner: runner)
            let args = [exe.path(percentEncoded: false), "ui", "--root", directoryPath(root.lockFile.deletingLastPathComponent()), "--session"]
            let target = domain + "/" + LaunchdJob.interfaceLabel
            typealias Channel = MessageChannel<UIRequest, UIUpdate>
            var previous: Channel?
            try await checked {
                try await withInterfaceJob(removals, target: target, submit: { session in
                    try jobs.submitInterface(for: owner.uid, arguments: args + [session.uuidString], holding: lock, until: .now + .seconds(10))
                }, remove: {
                    try jobs.remove(target, until: .now + .seconds(10))
                    let unloaded = try runner.run("/bin/launchctl", ["print", target], allowNonZero: true, until: .now + .seconds(10))
                    try #require(unloaded.termination != .exited(0))
                    #expect(try Fixtures.entryIsAbsent(at: root.interfaceSocket.path(percentEncoded: false)))
                    #expect(try Fixtures.entryIsAbsent(at: root.stateDirectory.appending(path: LaunchdJob.interfaceFileName, directoryHint: .notDirectory).path(percentEncoded: false)))
                }) { submit in
                    for _ in 0..<2 {
                        let listener = try LocalSocket.listenForInterface(of: owner, in: root, holding: lock)
                        defer { close(listener) }
                        var info = stat()
                        try #require(lstat(root.interfaceSocket.path(percentEncoded: false), &info) == 0)
                        #expect(info.st_uid == owner.uid && info.st_gid == owner.gid && info.st_mode & 0o7777 == 0o600)
                        let session = UUID()
                        try submit(session)
                        if let previous { try #require(try await readFrame(previous, timeout: .seconds(10)) == nil) }
                        try ready(listener)
                        let fd = try #require(try LocalSocket.acceptInterface(listener, of: owner))
                        let channel = try Channel(owning: fd, maximumFrameBytes: 16384, queue: DispatchQueue(label: "test.launchd.interface"))
                        try #require(try channel.peer().uid == owner.uid)
                        let greeting = try #require(try await readFrame(channel, timeout: .seconds(10)))
                        if let right = greeting.descriptor { close(right) }
                        try #require(greeting.message == .hello(session: session) && greeting.descriptor == nil)
                        if previous != nil { print("T3 GUI replacement: second authenticated hello and first-channel EOF") }
                        previous = channel
                        try LocalSocket.unlinkInterface(in: root)
                    }
                }
            } cleanup: {
                previous?.close()
                try LocalSocket.unlinkInterface(in: root)
            }
        }
    }
}
