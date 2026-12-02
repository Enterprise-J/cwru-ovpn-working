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
    private var stopWaiter: (instance: UInt64, notification: CheckedContinuation<Void, Never>)?

    init() {
        (stream, continuation) = AsyncStream.makeStream()
    }

    func record(_ instance: UInt64, _ event: TunnelEvent) {
        events.append((instance, event))
        continuation.yield((instance, event))
        if event == .stopped, let waiter = stopWaiter, waiter.instance == instance {
            stopWaiter = nil
            waiter.notification.resume()
        }
    }

    func receiver(debug: Bool = false) -> TunnelEventReceiver {
        TunnelEventReceiver(coreLogToStandardError: debug, stopped: { $0.append(.stopped) }) { [self] in record(1, $0) }
    }

    func untilStopped(_ instance: UInt64 = 1, requestingStop: () -> Void = {}) async {
        if events.contains(where: { $0 == (instance, .stopped) }) { return }
        requestingStop()
        await withCheckedContinuation { stopWaiter = (instance, $0) }
    }

    func whileRunning(_ instance: UInt64 = 1, stop: () -> Void, body: () async throws -> Void) async throws {
        let result: Result<Void, Error>
        do { result = .success(try await body()) }
        catch { result = .failure(error) }
        await untilStopped(instance, requestingStop: stop)
        try result.get()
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
        guard watched.revents & Int16(POLLIN) != 0 else {
            Issue.record("Listener poll returned events \(watched.revents) without POLLIN.")
            return false
        }
        let peer = accept(fd, nil, nil)
        guard peer >= 0 else {
            Issue.record(SystemFailure())
            return false
        }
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

    private init(receiver: TunnelEventReceiver, holdEndpoints: Bool) throws {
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
    @MainActor static func run(profile: String, log: EventLog, index: UInt32 = 0, holdEndpoints: Bool = false,
                               body: (NativeWorker) async throws -> Void) async throws {
        let worker = try NativeWorker(receiver: log.receiver(), holdEndpoints: holdEndpoints)
        defer { withExtendedLifetime(worker.context) { cwru_tunnel_destroy(worker.handle) } }
        cwru_tunnel_set_physical_index(worker.handle, index)
        try #require(cwru_tunnel_start(worker.handle, profile, "test", nil))
        try await log.whileRunning(stop: {
            cwru_tunnel_stop(worker.handle)
            if holdEndpoints { worker.releaseEndpoint() }
        }) { try await body(worker) }
    }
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
            tunnel.stop(instance: 1)
            await log.untilStopped(1)
            Issue.record("Invalid profile started a worker.")
        } catch {
            #expect(Message(error) == "The OpenVPN client could not start.")
        }
        try tunnel.start(instance: 2, profile: profile(), serverOverride: nil)
        tunnel.stop(instance: 2)
        await log.untilStopped(2)
        #expect(log.events.allSatisfy { $0.0 == 2 })
        #expect(log.events.filter { $0.1 == .stopped }.count == 1)
    }

    private func race(_ first: () throws -> Void, _ second: @escaping @Sendable () -> Void) rethrows {
        let ready = DispatchSemaphore(value: 0), start = DispatchSemaphore(value: 0), finished = DispatchSemaphore(value: 0)
        Thread.detachNewThread {
            ready.signal()
            start.wait()
            second()
            finished.signal()
        }
        ready.wait()
        start.signal()
        defer { finished.wait() }
        try first()
    }

    @Test(CoreTest()) func immediateAndConcurrentStop() async throws {
        let log = EventLog()
        let tunnel = TunnelClient(coreLogToStandardError: false, deliver: log.record)
        let content = try profile()
        for instance in 1...2 as ClosedRange<UInt64> {
            try tunnel.start(instance: instance, profile: content, serverOverride: nil)
            let stop: @Sendable () -> Void = { tunnel.stop(instance: instance) }
            race(stop, stop)
            tunnel.stop(instance: instance)
            await log.untilStopped(instance)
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
        try await log.whileRunning(instance, stop: { tunnel.stop(instance: instance) }) {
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
    }

    @Test(CoreTest()) func startupIndex() async throws {
        enum Scenario { case cleared, bound, concurrentClear }
        let loopback = if_nametoindex("lo0")
        try #require(loopback != 0)
        for scenario: Scenario in [.cleared, .bound, .concurrentClear] {
            let listener = try Listener(), log = EventLog()
            let client = TunnelClient(coreLogToStandardError: false, deliver: log.record)
            let content = try OpenVPNProfile.prepare(Data(listener.profile.utf8)).connectContent
            func start() throws { try client.start(instance: 1, profile: content, serverOverride: nil) }
            client.setPhysicalInterface(index: scenario == .bound ? 0 : loopback)
            switch scenario {
            case .concurrentClear:
                try race(start, { client.setPhysicalInterface(index: 0) })
            case .cleared, .bound:
                client.setPhysicalInterface(index: scenario == .bound ? loopback : 0)
                try start()
            }
            try await log.whileRunning(stop: { client.stop(instance: 1) }) {
                var firstRequest: UInt64?
                for await (_, event) in log.stream {
                    if event == .stopped { break }
                    guard case let .endpoint(request, _) = event else { continue }
                    if let firstRequest {
                        #expect(request > firstRequest)
                        #expect(!listener.takePeer())
                        return
                    }
                    #expect(request == 1)
                    firstRequest = request
                    client.resolveEndpoint(instance: 1, request: request, allowed: true)
                    if scenario == .bound {
                        #expect(listener.takePeer(timeout: 5000))
                        return
                    }
                }
                Issue.record("Missing endpoint request.")
            }
        }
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
        try await NativeWorker.run(profile: content, log: log, index: loopback, holdEndpoints: true) { worker in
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
                    race({ cwru_tunnel_resolve_endpoint(worker.handle, request, true) },
                         { cwru_tunnel_resolve_endpoint(worker.handle, request, false) })
                default:
                    race({ cwru_tunnel_stop(worker.handle) }, { cwru_tunnel_resolve_endpoint(worker.handle, request, false) })
                    cwru_tunnel_resolve_endpoint(worker.handle, request, true)
                }
                worker.releaseEndpoint()
                if number == 3 { #expect(listener.takePeer(timeout: 5000)) }
            }
            cwru_tunnel_resolve_endpoint(worker.handle, number, true)
            #expect(number == 5 && log.events.filter { $0.1 == .stopped }.count == 1)
        }
    }

    @Test(CoreTest()) func failedWorkerIsSingleUse() async throws {
        let log = EventLog()
        let content = try profile()
        try await NativeWorker.run(profile: content + "\nfragment 1200", log: log) { worker in
            await log.untilStopped()
            let terminal = TunnelEvent.state(.other, name: "CORE_STATUS", info: "", isError: true, isFatal: true)
            #expect(log.events.map(\.1) == [terminal, .stopped])
            #expect(!cwru_tunnel_start(worker.handle, content, "test", nil))
        }
    }

    @Test(CoreTest()) func unreachableRemote() async throws {
        let local = Fixtures.profile.replacingOccurrences(of: "192.0.2.1 1194 udp", with: "127.0.0.1 9 tcp")
        let content = try OpenVPNProfile.prepare(Data((local + "\nserver-poll-timeout 1").utf8)).connectContent
        let loopback = if_nametoindex("lo0")
        try #require(loopback != 0)
        for cancel in [false, true] {
            let log = EventLog(), tunnel = TunnelClient(coreLogToStandardError: false, deliver: log.record)
            tunnel.setPhysicalInterface(index: loopback)
            try tunnel.start(instance: 3, profile: content, serverOverride: nil)
            if cancel {
                let observation = Task { @MainActor in try await observeUnreachable(tunnel, log: log) }
                observation.cancel()
                await #expect(throws: CancellationError.self) { try await observation.value }
                #expect(log.events.last.map { $0 == (3, .stopped) } == true)
            } else {
                try await observeUnreachable(tunnel, log: log)
            }
        }
    }

    private func observeUnreachable(_ tunnel: TunnelClient, log: EventLog) async throws {
        try await log.whileRunning(3, stop: { tunnel.stop(instance: 3) }) {
            var attempted = false, retried = false
            events: for await (_, event) in log.stream {
                switch event {
                case .endpoint(let request, let address):
                    #expect(address == "127.0.0.1")
                    attempted = true
                    tunnel.resolveEndpoint(instance: 3, request: request, allowed: true)
                case .state(.reconnecting, _, _, _, _):
                    retried = true
                    tunnel.stop(instance: 3)
                case .stopped:
                    break events
                default: break
                }
            }
            try Task.checkCancellation()
            #expect(attempted && retried)
            #expect(log.events.filter { $0 == (3, .stopped) }.count == 1)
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

    private struct BorrowRetired: Error {}

    private func withParkedBorrower(_ client: TunnelClient, log: EventLog,
                                    body: () async throws -> Void) async throws {
        let release = DispatchSemaphore(value: 0)
        try await log.whileRunning(stop: { client.stop(instance: 1) }) {
            let borrowed = await withCheckedContinuation { entered in
                DispatchQueue.global().async {
                    var borrowed = false
                    client.withHandle(1) { pointer in
                        cwru_tunnel_stop(pointer)
                        borrowed = true
                        entered.resume(returning: true)
                        release.wait()
                        cwru_tunnel_resolve_endpoint(pointer, 1, true)
                    }
                    if !borrowed { entered.resume(returning: false) }
                }
            }
            guard borrowed else { throw BorrowRetired() }
            defer { release.signal() }
            try await body()
        }
    }

    @Test(CoreTest()) func retainedOperation() async throws {
        let log = EventLog()
        let client = TunnelClient(coreLogToStandardError: false, deliver: log.record)
        try client.start(instance: 1, profile: profile(), serverOverride: nil)
        try await withParkedBorrower(client, log: log) {
            try await Task.sleep(for: .milliseconds(100))
            #expect(!log.events.contains { $0.1 == .stopped })
        }
    }

    @Test(CoreTest()) func borrowAfterRetirement() async throws {
        let content = try profile(), log = EventLog()
        let client = TunnelClient(coreLogToStandardError: false, deliver: log.record)
        try client.start(instance: 1, profile: content + "\nfragment 1200", serverOverride: nil)
        await log.untilStopped()
        var calls = 0
        await #expect(throws: BorrowRetired.self) {
            try await withParkedBorrower(client, log: log) { calls += 1 }
        }
        #expect(calls == 0)
        try client.start(instance: 2, profile: content, serverOverride: nil)
        client.stop(instance: 2)
        await log.untilStopped(2)
    }

    @Test(CoreTest()) func cancellationRetiresWorkers() async throws {
        let content = try profile(), log = EventLog()
        let client = TunnelClient(coreLogToStandardError: false, deliver: log.record)
        func cancel() throws {
            withUnsafeCurrentTask { $0?.cancel() }
            try Task.checkCancellation()
        }
        try client.start(instance: 1, profile: content, serverOverride: nil)
        let borrower = Task {
            try await withParkedBorrower(client, log: log) { try cancel() }
        }
        await #expect(throws: CancellationError.self) { try await borrower.value }
        #expect(log.events.last?.1 == .stopped)

        let rawLog = EventLog()
        let endpoint = Task {
            try await NativeWorker.run(profile: content, log: rawLog, holdEndpoints: true) { _ in
                for await (_, event) in rawLog.stream {
                    if case .endpoint = event { try cancel() }
                    if event == .stopped { break }
                }
            }
        }
        await #expect(throws: CancellationError.self) { try await endpoint.value }
        #expect(rawLog.events.last?.1 == .stopped)
        try client.start(instance: 2, profile: content, serverOverride: nil)
        client.stop(instance: 2)
        await log.untilStopped(2)
    }

    @Test(CoreTest()) func successiveWorkers() async throws {
        @MainActor final class Owner {
            let content: String
            let log = EventLog()
            var current: UInt64 = 1
            var continuing = true
            lazy var client: TunnelClient = TunnelClient(coreLogToStandardError: false) { [unowned self] instance, event in
                #expect(instance == current)
                log.record(instance, event)
                if case .endpoint = event { client.stop(instance: instance) }
                if event == .stopped && continuing && instance < 10 {
                    do { try start(instance + 1) }
                    catch { continuing = false; Issue.record(error) }
                }
            }
            init(_ content: String) { self.content = content }
            func start(_ instance: UInt64) throws {
                try client.start(instance: instance, profile: content, serverOverride: nil)
                current = instance
            }
        }
        let owner = try Owner(profile())
        try owner.start(1)
        do {
            try owner.client.start(instance: 2, profile: owner.content, serverOverride: nil)
            Issue.record("Second start occupied an active slot.")
        } catch { #expect(Message(error) == "The OpenVPN client could not start.") }
        for await (instance, event) in owner.log.stream where event == .stopped && (instance == 10 || !owner.continuing) { break }
        owner.continuing = false
        await owner.log.untilStopped(owner.current) { owner.client.stop(instance: owner.current) }
        let expected = Array(UInt64(1)...10)
        #expect(owner.log.events.filter { $0.1 == .stopped }.map(\.0) == expected)
        #expect(owner.log.events.filter { if case .endpoint = $0.1 { true } else { false } }.map(\.0) == expected)
    }

    @Test(CoreTest()) func exitAfterRetirement() async throws {
        let test = "TunnelClientTests/exitAfterRetirement"
        guard ChildCheck.selected(test: test, modes: ["retired"]) != nil else {
            try ChildCheck.run("retired", test: test)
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

    private struct SnapshotText {
        var device = "utun3", ipv4 = "129.22.1.9", ipv6 = "2001:db8::2", host = "VPN.CASE.EDU.", ip = "192.0.2.1"
        var search = " CASE.Edu. ", address = "192.0.2.44", domain = " CASE.Edu. ", security = "Unset", transport = "Unset", sni = ""
    }

    private func connection(_ receiver: TunnelEventReceiver, _ fields: SnapshotText = .init(),
                            addresses: Int = 1, search: Int = 1, serverDomains: Int = 0, lastServer: Bool = false, ipv4Only: Bool = false) {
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
        strings([fields.device, fields.ipv4, fields.ipv6, fields.host, fields.ip, fields.search, fields.address,
                 fields.domain, fields.security, fields.transport, fields.sni]) { p in
            raw.device = p[0]
            raw.ipv4 = p[1]
            raw.ipv6 = ipv4Only ? nil : p[2]
            raw.server_host = p[3]
            raw.server_ip = p[4]
            server.security = p[8]
            server.transport = p[9]
            server.sni = p[10]
            let domains = Array(repeating: Optional(p[5]), count: search) + Array(repeating: Optional(p[7]), count: serverDomains)
            let endpoints = Array(repeating: cwru_tunnel_dns_address_t(address: p[6], port: 53), count: addresses)
            domains.withUnsafeBufferPointer { domains in
                endpoints.withUnsafeBufferPointer { endpoints in
                    raw.search_domains = domains.baseAddress
                    raw.search_domain_count = search
                    server.domains = domains.baseAddress?.advanced(by: search)
                    server.domain_count = serverDomains
                    server.addresses = endpoints.baseAddress
                    server.address_count = endpoints.count
                    var servers = [server]
                    if lastServer {
                        server.address_count = 1
                        servers.append(server)
                    }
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

    @Test(CoreTest()) func snapshotAdmission() async {
        typealias Field = WritableKeyPath<SnapshotText, String>
        let identities: [(Field, String)] = [(\.device, "utunK"), (\.ipv4, "10.8.0"), (\.ipv6, "fe80::zz"),
                                             (\.host, "vpn..example"), (\.ip, "2001:db8::1")]
        let fields: [Field] = identities.map(\.0) + [\.search, \.address, \.domain, \.security, \.transport, \.sni]
        let long = String(repeating: "!", count: 1025)
        let after = TunnelEvent.info("after")
        let excess = TunnelEvent.rejected("The VPN server pushed more DNS settings than this client accepts.")
        let invalid = TunnelEvent.rejected("The VPN connection snapshot contains an invalid field.")

        func events(_ text: SnapshotText, addresses: Int = 1, search: Int = 1, lastServer: Bool = false, ipv4Only: Bool = false) async -> [TunnelEvent] {
            let log = EventLog(), receiver = log.receiver()
            connection(receiver, text, addresses: addresses, search: search, serverDomains: 1, lastServer: lastServer, ipv4Only: ipv4Only)
            Self.emit(CWRU_TUNNEL_INFO, info: "after", to: receiver)
            Self.emit(CWRU_TUNNEL_STOPPED, to: receiver)
            await log.untilStopped()
            return log.events.map(\.1)
        }

        let accepted = await events(.init(), addresses: 16, search: 31)
        guard case .connected(let snapshot)? = accepted.first else { Issue.record("Missing snapshot."); return }
        #expect(accepted.dropFirst().elementsEqual([after, .stopped]))
        #expect(snapshot.serverHost == "vpn.case.edu" && snapshot.dns.searchDomains == Array(repeating: "case.edu", count: 31))
        #expect(snapshot.dns.addresses == ["192.0.2.44"] && snapshot.name == "utun3")
        #expect(snapshot.dns.servers.first?.addresses.count == 16 && snapshot.dns.servers.first?.domains == ["case.edu"])

        let ipv4Only = await events(.init(), ipv4Only: true)
        guard case .connected(let v4)? = ipv4Only.first else { Issue.record("Missing IPv4 snapshot."); return }
        #expect(v4.vpnIPv4 == "129.22.1.9" && v4.vpnIPv6 == nil)
        #expect(ipv4Only.dropFirst().elementsEqual([after, .stopped]))

        var bounded: [(Field?, SnapshotText)] = [(nil, SnapshotText())]
        for (field, value) in identities {
            var text = SnapshotText()
            text[keyPath: field] = value
            #expect(await events(text) == [invalid, after, .stopped])
            bounded.append((field, text))
        }
        for (invalidField, text) in bounded {
            for (addresses, search) in [(16, 1), (1, 31)] {
                #expect(await events(text, addresses: addresses, search: search, lastServer: true) == [excess, after, .stopped])
                for field: Field in [\.device, \.sni] where field != invalidField {
                    var mixed = text
                    mixed[keyPath: field] = long
                    #expect(await events(mixed, addresses: addresses, search: search, lastServer: true) == [excess, after, .stopped])
                }
            }
            for field in fields where field != invalidField {
                var mixed = text
                mixed[keyPath: field] = long
                #expect(await events(mixed) == [Self.overflow, .stopped])
            }
        }
    }

    private func budgetEvents(free: Int? = nil, send: (TunnelEventReceiver) -> Void) async -> [TunnelEvent] {
        let log = EventLog(), receiver = log.receiver()
        if let free {
            let limit = Int(CWRU_TUNNEL_INFO_BYTES)
            let full = String(repeating: "f", count: limit)
            for _ in 0..<7 { Self.emit(CWRU_TUNNEL_INFO, info: full, to: receiver) }
            Self.emit(CWRU_TUNNEL_INFO, info: String(repeating: "f", count: limit - free), to: receiver)
        }
        send(receiver)
        Self.emit(CWRU_TUNNEL_STOPPED, to: receiver)
        await log.untilStopped()
        return log.events.dropFirst(free == nil ? 0 : 8).map(\.1)
    }

    @Test(CoreTest()) func discardedSnapshotBudget() async {
        let invalid = TunnelEvent.rejected("The VPN connection snapshot contains an invalid field.")
        let excess = TunnelEvent.rejected("The VPN server pushed more DNS settings than this client accepts.")
        let long = String(repeating: "a", count: 1024)
        func check(_ free: Int, _ expected: TunnelEvent, _ send: (TunnelEventReceiver) -> Void) async {
            let events = await budgetEvents(free: free) { receiver in
                send(receiver)
                Self.emit(CWRU_TUNNEL_INFO, info: "after", to: receiver)
            }
            #expect(events == [expected, free == 0 ? Self.overflow : .info("after"), .stopped])
        }
        for free in [128, 0] {
            for size in free == 0 ? [512] : [0, 512, 1024] {
                await check(free, invalid) { connection($0, .init(device: "utunK", sni: String(repeating: "a", count: size))) }
            }
            await check(free, excess) { connection($0, .init(address: long), addresses: 17) }
        }
        await check(128, invalid) { connection($0, .init(device: "utunK", search: long), search: 32) }
        await check(0, .localTransportFailure) { Self.emit(CWRU_TUNNEL_LOG, info: "ROUTE_GATEWAY_ERROR", to: $0) }
    }

    @Test(CoreTest()) func retainedSnapshotBudget() async {
        func send(_ receiver: TunnelEventReceiver) {
            connection(receiver, .init(search: "CASE.EDU.", sni: "dns.case.edu"), serverDomains: 1)
        }
        let clean = await budgetEvents(send: send)
        guard case .connected(let snapshot)? = clean.first else { Issue.record("Missing budget snapshot."); return }
        let identity = [snapshot.name, snapshot.serverHost, snapshot.serverIP] + [snapshot.vpnIPv4, snapshot.vpnIPv6].compactMap { $0 }
        let dns = snapshot.dns.servers.flatMap { $0.addresses + $0.domains + [$0.security, $0.transport, $0.sni] }
        let size = (identity + snapshot.dns.searchDomains + dns).reduce(0) { $0 + $1.utf8.count }
        #expect(await budgetEvents(free: size, send: send) == [.connected(snapshot), .stopped])
        #expect(await budgetEvents(free: size - 1, send: send) == [Self.overflow, .stopped])
    }

    @Test(CoreTest()) func retainedTextBudget() async {
        for free in [64, 1] {
            for size in [free, free + 1] {
                let text = String(repeating: "a", count: size)
                let kinds: [(cwru_tunnel_event_kind_t, TunnelEvent)] = [
                    (CWRU_TUNNEL_INFO, .info(text)), (CWRU_TUNNEL_APP_CONTROL, .appControl(text)),
                    (CWRU_TUNNEL_ENDPOINT, .endpoint(request: 0, address: text))
                ]
                for (kind, event) in kinds {
                    let events = await budgetEvents(free: free) { Self.emit(kind, info: text, to: $0) }
                    #expect(events == [size == free ? event : Self.overflow, .stopped])
                }
            }
        }
        let name = String(repeating: "A", count: 32), text = String(repeating: "i", count: 64)
        let events = await budgetEvents(free: 64) { Self.emit(CWRU_TUNNEL_STATE, name: name, info: text, to: $0) }
        #expect(events == [.state(.other, name: "\(event: name)", info: text, isError: false, isFatal: false), .stopped])
    }

    @Test(CoreTest()) func pushedDNSPolicy() async throws {
        let log = EventLog()
        let receiver = log.receiver()
        connection(receiver, .init(search: "case.edu.."))
        connection(receiver, .init(address: "fe80::1%utunK"))
        connection(receiver, .init(domain: "."), search: 0, serverDomains: 1)
        connection(receiver, .init(sni: "."))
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
        let test = "TunnelClientTests/logOutput"
        if ChildCheck.selected(test: test, modes: ["stderr"]) != nil {
            try await Self.checkLogOutput()
            try ChildCheck.completed("stderr")
        } else {
            try ChildCheck.run("stderr", test: test)
        }
    }

    private static func checkLogOutput() async throws {
        for enabled in [false, true] {
            let log = EventLog()
            let receiver = log.receiver(debug: enabled)
            let pipe = Pipe()
            let saved = dup(STDERR_FILENO)
            try #require(saved >= 0)
            defer { close(saved) }
            let lines: [[UInt8]] = [[0x61, 0xff], Array("UDP send exception: send: Network is down".utf8)]
            try #require(dup2(pipe.fileHandleForWriting.fileDescriptor, STDERR_FILENO) >= 0)
            for line in lines {
                (line + [0]).withUnsafeBytes { bytes in
                    var raw = cwru_tunnel_event_t()
                    raw.kind = CWRU_TUNNEL_LOG
                    raw.info = bytes.baseAddress!.assumingMemoryBound(to: CChar.self)
                    receiver.receive(raw)
                }
            }
            try #require(dup2(saved, STDERR_FILENO) >= 0)
            try pipe.fileHandleForWriting.close()
            let output = try pipe.fileHandleForReading.readToEnd() ?? Data()
            #expect(output == (enabled ? Data(lines.flatMap { $0 + [10] }) : Data()))
            Self.emit(CWRU_TUNNEL_STOPPED, to: receiver)
            await log.untilStopped()
            #expect(log.events.map(\.1) == [.localTransportFailure, .stopped])
        }
    }
}
