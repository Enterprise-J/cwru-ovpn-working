import COpenVPNBridge
import Darwin
import Dispatch
import Foundation
import Model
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

    func untilStopped() async {
        for await (_, event) in stream where event == .stopped { return }
    }
}

@MainActor
struct TunnelClientTests {
    private func profile() throws -> String {
        try OpenVPNProfile.prepare(Data(Fixtures.profile.utf8)).connectContent
    }

    @Test func failedStart() async throws {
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

    @Test func immediateAndConcurrentStop() async throws {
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

    @Test func endpointDecisions() async throws {
        let log = EventLog()
        let tunnel = TunnelClient(coreLogToStandardError: false, deliver: log.record)
        let instance: UInt64 = 7
        try tunnel.start(instance: instance, profile: profile(), serverOverride: nil)
        defer { tunnel.stop(instance: instance) }
        var requests: [UInt64] = []
        for await (tag, event) in log.stream {
            #expect(tag == instance)
            if event == .stopped { break }
            guard case let .endpoint(request, address) = event else {
                if requests.isEmpty, case let .state(state, _, _, error, fatal) = event {
                    #expect(state != .reconnecting && !error && !fatal)
                }
                continue
            }
            #expect(address == "192.0.2.1")
            #expect(request > (requests.last ?? 0))
            requests.append(request)
            switch requests.count {
            case 1:
                tunnel.resolveEndpoint(instance: instance, request: 0, allowed: true)
                tunnel.resolveEndpoint(instance: instance, request: request + 1, allowed: true)
                tunnel.resolveEndpoint(instance: instance - 1, request: request, allowed: true)
                let count = log.events.count
                try await Task.sleep(for: .milliseconds(100))
                #expect(log.events.count == count)
                tunnel.resolveEndpoint(instance: instance, request: request, allowed: false)
                tunnel.resolveEndpoint(instance: instance, request: request, allowed: true)
            case 2:
                tunnel.setPhysicalInterface(index: 0)
                tunnel.resolveEndpoint(instance: instance, request: request, allowed: true)
            case 3:
                race { i in
                    tunnel.resolveEndpoint(instance: instance, request: request, allowed: i == 0)
                }
            default:
                tunnel.stop(instance: instance)
                tunnel.resolveEndpoint(instance: instance, request: request, allowed: true)
            }
        }
        #expect(requests.count == 4)
        #expect(log.events.filter { $0.1 == .stopped }.count == 1)
        tunnel.resolveEndpoint(instance: instance, request: try #require(requests.last), allowed: true)
    }

    @Test func unreachableRemote() async throws {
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

    @Test func boundedFields() async {
        for (kind, name, info) in [(CWRU_TUNNEL_STATE, String(repeating: "X", count: 33), ""),
                                   (CWRU_TUNNEL_INFO, "", String(repeating: "a", count: 2 * 1024 * 1024))] {
            let log = EventLog()
            let receiver = TunnelEventReceiver(coreLogToStandardError: false) { log.record(1, $0) }
            Self.emit(CWRU_TUNNEL_STATE, name: "not-an-event", to: receiver)
            Self.emit(kind, name: name, info: info, to: receiver)
            Self.emit(CWRU_TUNNEL_STOPPED, to: receiver)
            await log.untilStopped()
            #expect(log.events.first?.1 == .state(.other, name: "?", info: "", isError: false, isFatal: false))
            #expect(log.events.dropFirst().map(\.1) == [Self.overflow, .stopped])
        }
    }

    private static let overflow = TunnelEvent.state(.other, name: "EVENT_OVERFLOW",
                                                   info: "OpenVPN event limits exceeded. Disconnecting to restore network configuration.",
                                                   isError: true, isFatal: true)

    @Test func pendingBounds() async {
        for (count, size, accepted) in [(300, 1, 256), (9, 1024 * 1024, 8)] {
            let log = EventLog()
            let receiver = TunnelEventReceiver(coreLogToStandardError: false) { log.record(1, $0) }
            let value = String(repeating: "a", count: size)
            for _ in 0..<count { Self.emit(CWRU_TUNNEL_INFO, info: value, to: receiver) }
            Self.emit(CWRU_TUNNEL_STOPPED, to: receiver)
            await log.untilStopped()
            #expect(log.events.count == accepted + 2)
            #expect(log.events.suffix(2).map(\.1) == [Self.overflow, .stopped])
        }
    }

    private func connection(_ receiver: TunnelEventReceiver, addresses: Int = 1, search: Int = 1,
                            serverDomains: Int = 0, domain: String = " CASE.Edu. ", device: String = "utun2", address: String = "192.0.2.44") {
        var raw = cwru_tunnel_connection_t()
        var server = cwru_tunnel_dns_server_t()
        raw.device_index = 12
        func strings(_ values: [String], _ body: ([UnsafePointer<CChar>]) -> Void) {
            func next(_ pointers: [UnsafePointer<CChar>]) {
                if pointers.count == values.count { body(pointers); return }
                values[pointers.count].withCString { next(pointers + [$0]) }
            }
            next([])
        }
        strings([device, "192.0.2.2", "VPN.CASE.EDU.", "192.0.2.1", domain, address, "Unset"]) { p in
            raw.device = p[0]
            raw.ipv4 = p[1]
            raw.server_host = p[2]
            raw.server_ip = p[3]
            server.security = p[6]
            server.transport = p[6]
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
                    withUnsafePointer(to: &server) { s in
                        raw.servers = s
                        raw.server_count = 1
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

    @Test func snapshotAdmission() async throws {
        let log = EventLog()
        let receiver = TunnelEventReceiver(coreLogToStandardError: false) { log.record(1, $0) }
        connection(receiver)
        connection(receiver, addresses: 17)
        connection(receiver, search: 32, serverDomains: 1)
        connection(receiver, domain: "case.edu..")
        connection(receiver, address: "fe80::1%utunK")
        connection(receiver, device: String(repeating: "a", count: 1025))
        Self.emit(CWRU_TUNNEL_STOPPED, to: receiver)
        await log.untilStopped()
        let events = log.events.map(\.1)
        guard case .connected(let snapshot) = try #require(events.first) else { Issue.record("Missing snapshot."); return }
        #expect(snapshot.serverHost == "vpn.case.edu" && snapshot.dns.searchDomains == ["case.edu"])
        #expect(snapshot.dns.addresses == ["192.0.2.44"] && snapshot.name == "utun2")
        let excess = TunnelEvent.rejected("The VPN server pushed more DNS settings than this client accepts.")
        #expect(Array(events.dropFirst()) == [excess, excess, .rejected("The pushed search domain is invalid."),
                                             .rejected("The pushed DNS endpoint requires an unsupported address or port."), Self.overflow, .stopped])
    }

    @Test func classifier() {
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

    @Test func logOutput() async {
        await #expect(processExitsWith: .success) { try await Self.checkLogOutput() }
    }

    private static func checkLogOutput() async throws {
        for enabled in [false, true] {
            let log = EventLog()
            let receiver = TunnelEventReceiver(coreLogToStandardError: enabled) { log.record(1, $0) }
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
