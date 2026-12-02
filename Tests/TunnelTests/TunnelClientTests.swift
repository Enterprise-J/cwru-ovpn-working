import COpenVPNBridge
import Darwin
import Dispatch
import Foundation
import Model
import Networking
import SystemAccess
import Testing
import TestSupport
@testable import Tunnel

@MainActor
private final class EventLog {
    var events: [(UInt64, TunnelEvent)] = []
    let stream: AsyncStream<(UInt64, TunnelEvent)>
    private let continuation: AsyncStream<(UInt64, TunnelEvent)>.Continuation

    init() {
        (stream, continuation) = AsyncStream.makeStream()
    }

    func record(_ instance: UInt64, _ event: TunnelEvent) {
        events.append((instance, event))
        continuation.yield((instance, event))
    }

    func receiver(debug: Bool = false) -> TunnelEventReceiver {
        TunnelEventReceiver(coreLogToStandardError: debug, stopped: { $0.append(.stopped) }) { [self] in record(1, $0) }
    }

    func untilStopped() async {
        for await (_, event) in stream where event == .stopped { return }
    }
}

private final class Listener {
    let fd: Int32, port: UInt16
    init() throws {
        let socket = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard socket >= 0 else { throw SystemFailure() }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        inet_pton(AF_INET, "127.0.0.1", &address.sin_addr)
        var length = socklen_t(address.sin_len)
        do {
            try withUnsafeMutablePointer(to: &address) { pointer in
                try pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    guard bind(socket, $0, length) == 0, listen(socket, 4) == 0,
                          getsockname(socket, $0, &length) == 0 else { throw SystemFailure() }
                }
            }
        } catch {
            close(socket)
            throw error
        }
        fd = socket
        port = UInt16(bigEndian: address.sin_port)
    }

    var profile: String {
        Fixtures.profile.replacingOccurrences(of: "192.0.2.1 1194 udp", with: "127.0.0.1 \(port) tcp")
            + "\nconnect-retry 1\nserver-poll-timeout 2"
    }

    func takePeer(timeout: Int32 = 0) -> Bool {
        var watched = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        let result = poll(&watched, 1, timeout)
        #expect(result >= 0)
        guard result == 1 else { return false }
        #expect(watched.revents & Int16(POLLIN) != 0)
        guard watched.revents & Int16(POLLIN) != 0 else { return false }
        let peer = accept(fd, nil, nil)
        #expect(peer >= 0)
        guard peer >= 0 else { return false }
        close(peer)
        return true
    }

    deinit { close(fd) }
}

private final class NativeWorker: @unchecked Sendable {
    private final class Context: Sendable {
        let receiver: TunnelEventReceiver, holdEndpoints: Bool
        let release = DispatchSemaphore(value: 0)

        init(receiver: TunnelEventReceiver, holdEndpoints: Bool) {
            self.receiver = receiver
            self.holdEndpoints = holdEndpoints
        }
    }
    private let context: Context
    let handle: OpaquePointer

    init(receiver: TunnelEventReceiver, holdEndpoints: Bool = false) throws {
        context = Context(receiver: receiver, holdEndpoints: holdEndpoints)
        let created = cwru_tunnel_create({ opaque, event in
            let context = Unmanaged<Context>.fromOpaque(opaque!).takeUnretainedValue()
            let raw = event!.pointee
            context.receiver.receive(raw)
            if raw.kind == CWRU_TUNNEL_ENDPOINT && context.holdEndpoints { context.release.wait() }
        }, Unmanaged.passUnretained(context).toOpaque())
        handle = try #require(created)
    }

    func releaseEndpoint() { context.release.signal() }
    func destroy() { withExtendedLifetime(context) { cwru_tunnel_destroy(handle) } }
}

@MainActor
struct TunnelClientTests {
    private func profile() throws -> String {
        try OpenVPNProfile.prepare(Data(Fixtures.profile.utf8)).connectContent
    }

    @Test(CoreTest()) func failedStart() async throws {
        let log = EventLog()
        let tunnel = TunnelClient(coreLogToStandardError: false, deliver: log.record)
        do {
            try tunnel.start(instance: 1, profile: "<ca>\n", serverOverride: nil)
            Issue.record("Invalid profile started a worker.")
        } catch {
            #expect(Message(error) == "The OpenVPN client could not start.")
        }
        try tunnel.start(instance: 2, profile: profile(), serverOverride: nil)
        tunnel.stop(instance: 2)
        await log.untilStopped()
        #expect(log.events.allSatisfy { $0.0 == 2 })
        #expect(log.events.filter { $0.1 == .stopped }.count == 1)
    }

    private func race(_ operation: @escaping @Sendable (Int) -> Void) {
        let ready = DispatchGroup(), finished = DispatchGroup(), start = DispatchSemaphore(value: 0)
        for i in 0..<2 {
            ready.enter()
            finished.enter()
            Thread.detachNewThread {
                ready.leave()
                start.wait()
                operation(i)
                finished.leave()
            }
        }
        ready.wait()
        start.signal()
        start.signal()
        finished.wait()
    }

    @Test(CoreTest()) func immediateAndConcurrentStop() async throws {
        let log = EventLog()
        let tunnel = TunnelClient(coreLogToStandardError: false, deliver: log.record)
        let content = try profile()
        for instance in 1...2 as ClosedRange<UInt64> {
            try tunnel.start(instance: instance, profile: content, serverOverride: nil)
            race { _ in tunnel.stop(instance: instance) }
            tunnel.stop(instance: instance)
            await log.untilStopped()
        }
        #expect(log.events.filter { $0.1 == .stopped }.map(\.0) == [1, 2])
        let tags = log.events.map(\.0)
        #expect(tags == tags.sorted())
    }

    @Test(CoreTest()) func endpointDecisions() async throws {
        let listener = try Listener(), loopback = if_nametoindex("lo0")
        try #require(loopback != 0)
        let log = EventLog()
        let tunnel = TunnelClient(coreLogToStandardError: false, deliver: log.record)
        tunnel.setPhysicalInterface(index: loopback)
        let instance: UInt64 = 7
        let content = try OpenVPNProfile.prepare(Data(listener.profile.utf8)).connectContent
        try tunnel.start(instance: instance, profile: content, serverOverride: nil)
        var number: UInt64 = 0
        for await (tag, event) in log.stream {
            #expect(tag == instance)
            if event == .stopped { break }
            guard case let .endpoint(request, address) = event else {
                if number == 0 { checkBeforeResolution(event) }
                continue
            }
            number += 1
            #expect(request == number && address == "127.0.0.1")
            if number <= 2 {
                let before = log.events.count
                tunnel.resolveEndpoint(instance: instance, request: 0, allowed: true)
                tunnel.resolveEndpoint(instance: instance, request: request + 1, allowed: true)
                tunnel.resolveEndpoint(instance: instance - 1, request: request, allowed: true)
                if request > 1 { tunnel.resolveEndpoint(instance: instance, request: request - 1, allowed: true) }
                try await Task.sleep(for: .milliseconds(100))
                #expect(log.events.count == before)
                if number == 1 { for (_, pending) in log.events { checkBeforeResolution(pending) } }
                #expect(!listener.takePeer())
                if number == 2 { tunnel.setPhysicalInterface(index: 0) }
                tunnel.resolveEndpoint(instance: instance, request: request, allowed: number == 2)
            } else {
                #expect(!listener.takePeer())
                tunnel.stop(instance: instance)
                tunnel.resolveEndpoint(instance: instance, request: request, allowed: true)
            }
        }
        #expect(number == 3 && log.events.filter { $0.1 == .stopped }.count == 1)
    }

    private func checkBeforeResolution(_ event: TunnelEvent) {
        #expect(event != .localTransportFailure)
        if case let .state(state, _, _, error, fatal) = event { #expect(state != .reconnecting && !error && !fatal) }
    }

    @Test(CoreTest()) func nativeEndpointDecisions() async throws {
        let listener = try Listener(), loopback = if_nametoindex("lo0")
        try #require(loopback != 0)
        let log = EventLog()
        let content = try OpenVPNProfile.prepare(Data(listener.profile.utf8)).connectContent
        let receiver = log.receiver()
        let worker = try NativeWorker(receiver: receiver, holdEndpoints: true)
        defer { worker.destroy() }
        cwru_tunnel_set_physical_index(worker.handle, loopback)
        try #require(cwru_tunnel_start(worker.handle, content, "test", nil))
        var number: UInt64 = 0
        for await (_, event) in log.stream {
            if event == .stopped { break }
            guard case let .endpoint(request, address) = event else {
                if number == 0 { checkBeforeResolution(event) }
                continue
            }
            number += 1
            #expect(request == number && address == "127.0.0.1")
            let peerFromPreviousRequest = listener.takePeer()
            if number != 5 { #expect(!peerFromPreviousRequest) }
            switch number {
            case 1:
                cwru_tunnel_resolve_endpoint(worker.handle, request, false)
                cwru_tunnel_resolve_endpoint(worker.handle, request, true)
            case 2:
                cwru_tunnel_set_physical_index(worker.handle, 0)
                cwru_tunnel_resolve_endpoint(worker.handle, request, true)
            case 3:
                cwru_tunnel_set_physical_index(worker.handle, loopback)
                cwru_tunnel_resolve_endpoint(worker.handle, request, true)
                cwru_tunnel_resolve_endpoint(worker.handle, request, false)
            case 4:
                race { i in cwru_tunnel_resolve_endpoint(worker.handle, request, i == 0) }
            default:
                race { i in
                    if i == 0 { cwru_tunnel_stop(worker.handle) }
                    else { cwru_tunnel_resolve_endpoint(worker.handle, request, false) }
                }
                cwru_tunnel_resolve_endpoint(worker.handle, request, true)
            }
            worker.releaseEndpoint()
            if number == 3 { #expect(listener.takePeer(timeout: 5000)) }
        }
        cwru_tunnel_resolve_endpoint(worker.handle, number, true)
        #expect(number == 5 && log.events.filter { $0.1 == .stopped }.count == 1)
    }

    @Test(CoreTest()) func failedWorkerIsSingleUse() async throws {
        let log = EventLog()
        let content = try profile()
        let worker = try NativeWorker(receiver: log.receiver())
        defer { worker.destroy() }
        try #require(cwru_tunnel_start(worker.handle, content + "\nfragment 1200", "test", nil))
        await log.untilStopped()
        let terminal = TunnelEvent.state(.other, name: "CORE_STATUS", info: "", isError: true, isFatal: true)
        #expect(log.events.map(\.1) == [terminal, .stopped])
        #expect(!cwru_tunnel_start(worker.handle, content, "test", nil))
    }

    @Test(CoreTest()) func unreachableRemote() async throws {
        let log = EventLog()
        let tunnel = TunnelClient(coreLogToStandardError: false, deliver: log.record)
        let loopback = if_nametoindex("lo0")
        try #require(loopback != 0)
        tunnel.setPhysicalInterface(index: loopback)
        let local = Fixtures.profile.replacingOccurrences(of: "192.0.2.1 1194 udp", with: "127.0.0.1 9 tcp")
        try tunnel.start(instance: 3, profile: OpenVPNProfile.prepare(Data((local + "\nserver-poll-timeout 1").utf8)).connectContent,
                         serverOverride: nil)
        var attempted = false, retried = false
        for await (_, event) in log.stream {
            switch event {
            case .endpoint(let request, let address):
                #expect(address == "127.0.0.1")
                attempted = true
                tunnel.resolveEndpoint(instance: 3, request: request, allowed: true)
            case .state(.reconnecting, _, _, _, _):
                retried = true
                tunnel.stop(instance: 3)
            case .stopped:
                #expect(attempted && retried)
                #expect(log.events.filter { $0.1 == .stopped }.count == 1)
                return
            default: break
            }
        }
    }

    private static func emit(_ kind: cwru_tunnel_event_kind_t, name: String = "", info: String = "", to receiver: TunnelEventReceiver) {
        name.withCString { n in
            info.withCString { i in
                var raw = cwru_tunnel_event_t()
                raw.kind = kind
                raw.name = n
                raw.info = i
                receiver.receive(raw)
            }
        }
    }

    @Test(CoreTest()) func mainQueueOrder() async {
        let log = EventLog()
        let receiver = log.receiver()
        Self.emit(CWRU_TUNNEL_INFO, info: "first", to: receiver)
        DispatchQueue.main.async {
            log.record(1, .info("marker"))
            Self.emit(CWRU_TUNNEL_STOPPED, to: receiver)
        }
        await log.untilStopped()
        #expect(log.events.map(\.1) == [.info("first"), .info("marker"), .stopped])
    }

    @Test(CoreTest()) func retainedOperation() async throws {
        let log = EventLog()
        let client = TunnelClient(coreLogToStandardError: false, deliver: log.record)
        try client.start(instance: 1, profile: profile(), serverOverride: nil)
        let release = DispatchSemaphore(value: 0)
        await withCheckedContinuation { entered in
            DispatchQueue.global().async {
                client.withHandle(1) { pointer in
                    cwru_tunnel_stop(pointer)
                    entered.resume()
                    release.wait()
                    cwru_tunnel_resolve_endpoint(pointer, 1, true)
                }
            }
        }
        try await Task.sleep(for: .milliseconds(100))
        #expect(!log.events.contains { $0.1 == .stopped })
        release.signal()
        await log.untilStopped()
    }

    @Test(CoreTest()) func successiveWorkers() async throws {
        @MainActor final class Owner {
            let content: String
            let log = EventLog()
            var current: UInt64 = 1
            lazy var client: TunnelClient = TunnelClient(coreLogToStandardError: false) { [unowned self] instance, event in
                #expect(instance == current)
                log.record(instance, event)
                if case .endpoint = event { client.stop(instance: instance) }
                if event == .stopped && instance < 10 {
                    current += 1
                    do { try start() }
                    catch { Issue.record(error); log.record(10, .stopped) }
                }
            }
            init(_ content: String) { self.content = content }
            func start() throws { try client.start(instance: current, profile: content, serverOverride: nil) }
        }
        let owner = try Owner(profile())
        try owner.start()
        do {
            try owner.client.start(instance: 2, profile: owner.content, serverOverride: nil)
            Issue.record("Second start occupied an active slot.")
        } catch { #expect(Message(error) == "The OpenVPN client could not start.") }
        for await (instance, event) in owner.log.stream where instance == 10 && event == .stopped { break }
        let expected = Array(UInt64(1)...10)
        #expect(owner.log.events.filter { $0.1 == .stopped }.map(\.0) == expected)
        #expect(owner.log.events.filter { if case .endpoint = $0.1 { true } else { false } }.map(\.0) == expected)
    }

    @Test(CoreTest()) func exitAfterRetirement() async throws {
        guard ChildCheck.selected == "retired" else {
            try ChildCheck.run("retired", test: "TunnelClientTests/exitAfterRetirement")
            return
        }
        let log = EventLog()
        let client = TunnelClient(coreLogToStandardError: false) { tag, event in
            if event == .stopped {
                do { try ChildCheck.completed("retired") } catch { exit(1) }
                exit(0)
            }
            log.record(tag, event)
        }
        try client.start(instance: 1, profile: profile(), serverOverride: nil)
        client.stop(instance: 1)
        await log.untilStopped()
    }

    @Test(CoreTest()) func boundedFields() async {
        for (kind, name, info) in [(CWRU_TUNNEL_STATE, String(repeating: "X", count: 33), ""),
                                   (CWRU_TUNNEL_INFO, "", String(repeating: "a", count: 2 * 1024 * 1024)),
                                   (CWRU_TUNNEL_OVERFLOW, "", "")] {
            let log = EventLog()
            let receiver = log.receiver()
            Self.emit(CWRU_TUNNEL_STATE, name: "not-an-event", to: receiver)
            Self.emit(kind, name: name, info: info, to: receiver)
            Self.emit(CWRU_TUNNEL_INFO, info: "late", to: receiver)
            Self.emit(CWRU_TUNNEL_STOPPED, to: receiver)
            await log.untilStopped()
            #expect(log.events.first?.1 == .state(.other, name: "?", info: "", isError: false, isFatal: false))
            #expect(log.events.dropFirst().map(\.1) == [Self.overflow, .stopped])
        }
    }

    private static let overflow = TunnelEvent.state(.other, name: "EVENT_OVERFLOW",
                                                   info: "OpenVPN event limits exceeded. Disconnecting to restore network configuration.",
                                                   isError: true, isFatal: true)

    @Test(CoreTest()) func pendingBounds() async {
        for (count, size, accepted) in [(300, 1, 256), (9, 1024 * 1024, 8)] {
            let log = EventLog()
            let receiver = log.receiver()
            let value = String(repeating: "a", count: size)
            for _ in 0..<count { Self.emit(CWRU_TUNNEL_INFO, info: value, to: receiver) }
            Self.emit(CWRU_TUNNEL_STOPPED, to: receiver)
            await log.untilStopped()
            #expect(log.events.count == accepted + 2)
            #expect(log.events.suffix(2).map(\.1) == [Self.overflow, .stopped])
        }
    }

    private func connection(_ receiver: TunnelEventReceiver, addresses: Int = 1, search: Int = 1,
                            serverDomains: Int = 0, domain: String = " CASE.Edu. ", device: String = "utun3",
                            address: String = "192.0.2.44", sni: String = "", secondServer: Bool = false) {
        var raw = cwru_tunnel_connection_t()
        var server = cwru_tunnel_dns_server_t()
        raw.device_index = 9
        func strings(_ values: [String], _ body: ([UnsafePointer<CChar>]) -> Void) {
            func next(_ pointers: [UnsafePointer<CChar>]) {
                if pointers.count == values.count { body(pointers); return }
                values[pointers.count].withCString { next(pointers + [$0]) }
            }
            next([])
        }
        strings([device, "129.22.1.9", "VPN.CASE.EDU.", "192.0.2.1", domain, address, "Unset", sni]) { p in
            raw.device = p[0]
            raw.ipv4 = p[1]
            raw.server_host = p[2]
            raw.server_ip = p[3]
            server.security = p[6]
            server.transport = p[6]
            server.sni = p[7]
            let domains = Array(repeating: Optional(p[4]), count: max(search, serverDomains))
            let endpoints = Array(repeating: cwru_tunnel_dns_address_t(address: p[5], port: 53), count: addresses)
            domains.withUnsafeBufferPointer { domains in
                endpoints.withUnsafeBufferPointer { endpoints in
                    raw.search_domains = domains.baseAddress
                    raw.search_domain_count = search
                    server.domains = domains.baseAddress
                    server.domain_count = serverDomains
                    server.addresses = endpoints.baseAddress
                    server.address_count = endpoints.count
                    let servers = secondServer ? [server, server] : [server]
                    servers.withUnsafeBufferPointer { s in
                        raw.servers = s.baseAddress
                        raw.server_count = s.count
                        withUnsafePointer(to: &raw) { c in
                            var event = cwru_tunnel_event_t()
                            event.kind = CWRU_TUNNEL_CONNECTED
                            event.connection = c
                            receiver.receive(event)
                        }
                    }
                }
            }
        }
    }

    @Test(CoreTest()) func snapshotAdmission() async throws {
        let log = EventLog()
        let receiver = log.receiver()
        connection(receiver, addresses: 16, search: 31, serverDomains: 1)
        connection(receiver, addresses: 17)
        connection(receiver, search: 32, serverDomains: 1)
        let long = String(repeating: "a", count: 1025)
        connection(receiver, addresses: 9, sni: long, secondServer: true)
        connection(receiver, search: 1, serverDomains: 16, sni: long, secondServer: true)
        connection(receiver, device: "utunK")
        connection(receiver, device: String(repeating: "a", count: 1025))
        Self.emit(CWRU_TUNNEL_STOPPED, to: receiver)
        await log.untilStopped()
        let events = log.events.map(\.1)
        guard case .connected(let snapshot) = try #require(events.first) else { Issue.record("Missing snapshot."); return }
        #expect(snapshot.serverHost == "vpn.case.edu" && snapshot.dns.searchDomains == Array(repeating: "case.edu", count: 31))
        #expect(snapshot.dns.addresses == ["192.0.2.44"] && snapshot.name == "utun3")
        #expect(snapshot.dns.servers.first?.addresses.count == 16 && snapshot.dns.servers.first?.domains == ["case.edu"])
        let excess = TunnelEvent.rejected("The VPN server pushed more DNS settings than this client accepts.")
        #expect(Array(events.dropFirst()) == [excess, excess, excess, excess,
                .rejected("The VPN connection snapshot contains an invalid field."), Self.overflow, .stopped])
    }

    @Test(CoreTest()) func pushedDNSPolicy() async throws {
        let log = EventLog()
        let receiver = log.receiver()
        connection(receiver, domain: "case.edu..")
        connection(receiver, address: "fe80::1%utunK")
        connection(receiver, search: 0, serverDomains: 1, domain: ".")
        connection(receiver, sni: ".")
        Self.emit(CWRU_TUNNEL_STOPPED, to: receiver)
        await log.untilStopped()
        let reasons: [Message] = [
            "Could not inspect the physical DNS configuration: The pushed search domain is invalid.",
            "Could not inspect the physical DNS configuration: The pushed DNS endpoint requires an unsupported address or port.",
            "Could not inspect the physical DNS configuration: A domain-specific upstream cannot serve as a default resolver.",
            "Could not inspect the physical DNS configuration: The pushed DNS transport or security requirement is unsupported."
        ]
        try #require(log.events.count == reasons.count + 1)
        for (i, reason) in reasons.enumerated() {
            guard case .connected(let tunnel) = log.events[i].1 else { Issue.record("DNS evidence lost at entry."); continue }
            if i == 0 { #expect(tunnel.dns.searchDomains == ["case.edu.."]) }
            try await Fixtures.withNetwork { @Sendable root, owner, lock, system in
                let engine = NetworkEngine(system: system, root: root, policy: .fixed, clock: SystemClock(), holding: lock)
                _ = try await engine.open(session: UUID(), owner: owner.uid, mode: .split)
                func checkSplit() async {
                    let result = await engine.enforce(.split, tunnel: tunnel, signInPending: false)
                    if i == 1 { #expect(result == .failed("Split-tunnel DNS isolation could not be enforced.")) }
                    else if case .ok = result {} else { Issue.record("Split failed: \(result)") }
                }
                await checkSplit()
                #expect(await engine.enforce(.full, tunnel: tunnel, signInPending: false) == .failed(reason))
                if i == 0 { await checkSplit() }
            }
        }
    }

    @Test(CoreTest()) func classifier() {
        for prefix in ["UDP send exception: send", "Transport Error: UDP connect error on peer",
                       "Transport Error: TCPv4 connect error on peer", "Transport Error: TCPv6 connect error on peer"] {
            for suffix in ["Can't assign requested address", "No buffer space available", "Network is down",
                           "Network is unreachable", "No route to host"] {
                #expect(TransportLog.isLocalFailure(" \(prefix): \(suffix)\n"))
            }
        }
        #expect(TransportLog.isLocalFailure("error=ROUTE_GATEWAY_ERROR\u{301}"))
        for text in ["network is down", "UDP send exception: connection refused", "prefix UDP send exception: Network is down",
                     "Transport Error: TCPv4 connect error on peer: Network is down later"] {
            #expect(!TransportLog.isLocalFailure(text))
        }
    }

    @Test(CoreTest()) func logOutput() async throws {
        if ChildCheck.selected == "stderr" {
            try await Self.checkLogOutput()
            try ChildCheck.completed("stderr")
        } else {
            try ChildCheck.run("stderr", test: "TunnelClientTests/logOutput")
        }
    }

    private static func checkLogOutput() async throws {
        for enabled in [false, true] {
            let log = EventLog()
            let receiver = log.receiver(debug: enabled)
            let pipe = Pipe()
            let saved = dup(STDERR_FILENO)
            try #require(saved >= 0)
            let lines: [[UInt8]] = [[0x61, 0xff], Array("UDP send exception: send: Network is down".utf8)]
            do {
                defer { _ = dup2(saved, STDERR_FILENO); close(saved) }
                try #require(dup2(pipe.fileHandleForWriting.fileDescriptor, STDERR_FILENO) >= 0)
                for line in lines {
                    (line + [0]).withUnsafeBytes { bytes in
                        var raw = cwru_tunnel_event_t()
                        raw.kind = CWRU_TUNNEL_LOG
                        raw.info = bytes.baseAddress!.assumingMemoryBound(to: CChar.self)
                        receiver.receive(raw)
                    }
                }
            }
            try pipe.fileHandleForWriting.close()
            let output = try pipe.fileHandleForReading.readToEnd() ?? Data()
            #expect(output == (enabled ? Data(lines.flatMap { $0 + [10] }) : Data()))
            Self.emit(CWRU_TUNNEL_STOPPED, to: receiver)
            await log.untilStopped()
            #expect(log.events.map(\.1) == [.localTransportFailure, .stopped])
        }
    }
}
