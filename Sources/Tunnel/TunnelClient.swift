import COpenVPNBridge
import Darwin
import Dispatch
import Model
import Synchronization

package final class TunnelClient: TunnelControlling, @unchecked Sendable {
    private final class Handle: @unchecked Sendable {
        let pointer: OpaquePointer, receiver: TunnelEventReceiver
        let calls = DispatchGroup()
        init?(receiver: TunnelEventReceiver) {
            guard let pointer = cwru_tunnel_create({ context, event in
                Unmanaged<TunnelEventReceiver>.fromOpaque(context!).takeUnretainedValue().receive(event!.pointee)
            }, Unmanaged.passUnretained(receiver).toOpaque()) else { return nil }
            self.pointer = pointer
            self.receiver = receiver
        }
    }

    private struct State {
        var instance: UInt64?, handle: Handle?
        var index: UInt32 = 0
        var stopRequested = false

        func borrow() -> Handle? {
            handle?.calls.enter()
            return handle
        }
    }
    private let state = Mutex(State())
    private let indexQueue = DispatchQueue(label: "cwru-ovpn.tunnel-index")
    private let coreLogToStandardError: Bool
    private let deliver: @MainActor @Sendable (UInt64, TunnelEvent) -> Void

    package init(coreLogToStandardError: Bool, deliver: @escaping @MainActor @Sendable (UInt64, TunnelEvent) -> Void) {
        self.coreLogToStandardError = coreLogToStandardError
        self.deliver = deliver
    }

    package func setPhysicalInterface(index: UInt32) {
        indexQueue.sync {
            let handle = state.withLock { value in
                value.index = index
                return value.borrow()
            }
            if let handle {
                cwru_tunnel_set_physical_index(handle.pointer, index)
                handle.calls.leave()
            }
        }
    }

    package func start(instance: UInt64, profile: String, serverOverride: String?) throws {
        let failure = TunnelFailure("The OpenVPN client could not start.")
        try state.withLock { value in
            guard value.instance == nil else { throw failure }
            value.instance = instance
            value.stopRequested = false
        }
        let receiver = TunnelEventReceiver(coreLogToStandardError: coreLogToStandardError, stopped: { [self] receiver in
            let handle = state.withLock { value in
                let handle = value.handle!
                value.handle = nil
                return handle
            }
            handle.calls.notify(queue: .global(qos: .utility)) {
                cwru_tunnel_destroy(handle.pointer)
                receiver.append(.stopped)
            }
        }) { [self] event in
            if event == .stopped { state.withLock { $0.instance = nil } }
            deliver(instance, event)
        }
        guard let handle = Handle(receiver: receiver) else {
            state.withLock { $0.instance = nil }
            throw failure
        }
        handle.calls.enter()
        let stop = indexQueue.sync {
            let (index, stop) = state.withLock { value in
                value.handle = handle
                return (value.index, value.stopRequested)
            }
            cwru_tunnel_set_physical_index(handle.pointer, index)
            return stop
        }
        if stop { cwru_tunnel_stop(handle.pointer) }
        let started = cwru_tunnel_start(handle.pointer, profile, AppIdentity.reportedClientVersion.text, serverOverride)
        handle.calls.leave()
        if !started {
            state.withLock { $0.handle = nil }
            handle.calls.wait()
            cwru_tunnel_destroy(handle.pointer)
            state.withLock { $0.instance = nil }
            throw failure
        }
    }

    func withHandle(_ instance: UInt64, _ body: (OpaquePointer) -> Void) {
        let handle = state.withLock { $0.instance == instance ? $0.borrow() : nil }
        if let handle {
            body(handle.pointer)
            handle.calls.leave()
        }
    }

    package func resolveEndpoint(instance: UInt64, request: UInt64, allowed: Bool) {
        withHandle(instance) { cwru_tunnel_resolve_endpoint($0, request, allowed) }
    }

    package func reconnect(instance: UInt64, afterSeconds: Int32) {
        withHandle(instance) { cwru_tunnel_reconnect($0, afterSeconds) }
    }

    package func stop(instance: UInt64) {
        let handle = state.withLock { value -> Handle? in
            guard value.instance == instance else { return nil }
            value.stopRequested = true
            return value.borrow()
        }
        if let handle {
            cwru_tunnel_stop(handle.pointer)
            handle.calls.leave()
        }
    }
}

final class TunnelEventReceiver: Sendable {
    private let buffer = Mutex(TunnelEventBuffer())
    private let coreLogToStandardError: Bool
    private let deliver: @MainActor @Sendable (TunnelEvent) -> Void

    private let stopped: @Sendable (TunnelEventReceiver) -> Void

    init(coreLogToStandardError: Bool, stopped: @escaping @Sendable (TunnelEventReceiver) -> Void,
         deliver: @escaping @MainActor @Sendable (TunnelEvent) -> Void) {
        self.coreLogToStandardError = coreLogToStandardError
        self.deliver = deliver
        self.stopped = stopped
    }

    func receive(_ raw: cwru_tunnel_event_t) {
        var reader = EventReader()
        let event: TunnelEvent?
        do {
            switch raw.kind {
            case CWRU_TUNNEL_LOG:
                let line = raw.info!
                let count = coreLogToStandardError ? strlen(line) : strnlen(line, EventReader.infoLimit + 1)
                if coreLogToStandardError {
                    _ = write(STDERR_FILENO, line, count)
                    _ = write(STDERR_FILENO, "\n", 1)
                }
                guard count <= EventReader.infoLimit else { throw EventReader.Overflow() }
                let bytes = UnsafeRawPointer(line).assumingMemoryBound(to: UInt8.self)
                guard TransportLog.isLocalFailure(UnsafeBufferPointer(start: bytes, count: count)) else { return }
                event = .localTransportFailure
            case CWRU_TUNNEL_CONNECTED:
                event = .connected(try reader.snapshot(raw.connection!.pointee))
            case CWRU_TUNNEL_STOPPED:
                stopped(self)
                return
            case CWRU_TUNNEL_OVERFLOW:
                event = nil
            default:
                let info = try reader.text(raw.info, limit: EventReader.infoLimit)
                switch raw.kind {
                case CWRU_TUNNEL_ENDPOINT: event = .endpoint(request: raw.request, address: info)
                case CWRU_TUNNEL_APP_CONTROL: event = .appControl(info)
                case CWRU_TUNNEL_INFO: event = .info(info)
                default:
                    let name = try reader.text(raw.name, limit: 32)
                    event = .state(Self.state(raw.state), name: "\(event: name)", info: info, isError: raw.is_error, isFatal: raw.is_fatal)
                }
            }
        } catch let failure as TunnelFailure {
            event = .rejected(failure.message)
        } catch {
            event = nil
        }
        append(event, bytes: reader.bytes)
    }

    func append(_ event: TunnelEvent?, bytes: Int = 0) {
        if buffer.withLock({ $0.append(event, bytes: bytes) }) {
            DispatchQueue.main.async { [self] in
                for pending in buffer.withLock({ $0.drain() }) { deliver(pending) }
            }
        }
    }

    private static func state(_ value: cwru_tunnel_state_t) -> TunnelState {
        switch value {
        case CWRU_TUNNEL_STATE_RECONNECTING: .reconnecting
        case CWRU_TUNNEL_STATE_AUTH_PENDING: .authPending
        case CWRU_TUNNEL_STATE_ASSIGN_IP: .assignIP
        case CWRU_TUNNEL_STATE_GET_CONFIG: .getConfig
        case CWRU_TUNNEL_STATE_ADD_ROUTES: .addRoutes
        case CWRU_TUNNEL_STATE_DISCONNECTED: .disconnected
        case CWRU_TUNNEL_STATE_AUTH_FAILED: .authFailed
        case CWRU_TUNNEL_STATE_SESSION_EXPIRED: .sessionExpired
        default: .other
        }
    }
}

private struct EventReader {
    struct Overflow: Error {}
    static let infoLimit = Int(CWRU_TUNNEL_INFO_BYTES)
    var bytes = 0

    mutating func text(_ pointer: UnsafePointer<CChar>?, limit: Int = 1024) throws -> String {
        guard let pointer else { return "" }
        let size = strnlen(pointer, limit + 1)
        guard size <= limit else { throw Overflow() }
        let value = String(decoding: UnsafeRawBufferPointer(start: pointer, count: size), as: UTF8.self)
        let count = value.utf8.count
        guard count <= limit else { throw Overflow() }
        bytes += count
        return value
    }

    mutating func domains(_ array: UnsafePointer<UnsafePointer<CChar>?>?, _ count: Int) throws -> [String] {
        try UnsafeBufferPointer(start: array, count: count).map { pointer in
            try NetworkValidation.normalizedDomain(text(pointer))
        }
    }

    mutating func snapshot(_ raw: cwru_tunnel_connection_t) throws -> TunnelSnapshot {
        let excess = TunnelFailure("The VPN server pushed more DNS settings than this client accepts.")
        var remainingAddresses = 16, remainingDomains = 32
        guard raw.search_domain_count <= remainingDomains else { throw excess }
        remainingDomains -= raw.search_domain_count
        let rawServers = UnsafeBufferPointer(start: raw.servers, count: raw.server_count)
        for server in rawServers {
            guard server.address_count <= remainingAddresses, server.domain_count <= remainingDomains else { throw excess }
            remainingAddresses -= server.address_count
            remainingDomains -= server.domain_count
        }
        let name = try text(raw.device), v4 = try text(raw.ipv4), v6 = try text(raw.ipv6)
        let serverHost = try text(raw.server_host), ip = try text(raw.server_ip)
        let invalid = TunnelFailure("The VPN connection snapshot contains an invalid field.")
        let host: String
        if NetworkValidation.isValidIPAddress(serverHost) { host = serverHost }
        else {
            host = NetworkValidation.normalizedDomain(serverHost)
            guard NetworkValidation.isValidDomainName(host) else { throw invalid }
        }
        guard NetworkValidation.isSafeInterfaceName(name), v4.isEmpty || NetworkValidation.isValidIPv4Address(v4),
              v6.isEmpty || NetworkValidation.isValidIPv6Address(v6), NetworkValidation.isValidIPv4Address(ip) else { throw invalid }
        let search = try domains(raw.search_domains, raw.search_domain_count)
        var servers: [TunnelDNS.Server] = []
        for server in rawServers {
            let endpoints = UnsafeBufferPointer(start: server.addresses, count: server.address_count)
            let addresses = try endpoints.map { try text($0.address) }
            let security = try text(server.security), transport = try text(server.transport), sni = try text(server.sni)
            servers.append(.init(priority: Int(server.priority), addresses: addresses, ports: endpoints.map(\.port),
                                 domains: try domains(server.domains, server.domain_count), security: security, transport: transport, sni: sni))
        }
        return TunnelSnapshot(name: name, index: raw.device_index, vpnIPv4: v4.isEmpty ? nil : v4, vpnIPv6: v6.isEmpty ? nil : v6,
                              serverHost: host, serverIP: ip, dns: TunnelDNS(servers: servers, searchDomains: search))
    }
}

extension OpenVPNProfile {
    static func options(_ content: String, connection: Bool) throws -> [Option] {
        var result = [Option]()
        let parsed = withUnsafeMutablePointer(to: &result) { output in
            cwru_profile_options(content, connection ? CWRU_PROFILE_SCOPE_CONNECTION_BLOCK : CWRU_PROFILE_SCOPE_PROFILE, {
                context, kind, arguments, count in
                let list = context!.assumingMemoryBound(to: [Option].self)
                let args = UnsafeBufferPointer(start: arguments, count: count)
                switch kind {
                case CWRU_PROFILE_ACCESS_SERVER_METADATA: list.pointee.append(.metadata(String(cString: args[0]!)))
                case CWRU_PROFILE_BLOCK:
                    let name = String(cString: args[0]!)
                    list.pointee.append(name == "connection" ? .connection(String(cString: args[1]!)) : .block(name))
                default: list.pointee.append(.directive(args.map { String(cString: $0!) }))
                }
            }, output)
        }
        guard parsed else { throw TunnelFailure("The profile could not be parsed.") }
        return result
    }

    static func checkEligibility(_ content: String) throws {
        let message: Message
        switch cwru_profile_eligible(content) {
        case CWRU_PROFILE_ELIGIBLE: return
        case CWRU_PROFILE_NOT_AUTOLOGIN: message = "OpenVPN 3 could not parse the profile: Only autologin certificate profiles are supported."
        case CWRU_PROFILE_EXTERNAL_KEY: message = "OpenVPN 3 could not parse the profile: Profiles that use an external certificate key are not supported."
        case CWRU_PROFILE_KEY_NEEDS_PASSWORD: message = "OpenVPN 3 could not parse the profile: Profiles with a password-protected private key are not supported."
        case CWRU_PROFILE_TLS_MATERIAL_INVALID: message = "The certificate, key or CA of the profile is not valid."
        default: message = "The profile could not be parsed."
        }
        throw TunnelFailure(message)
    }
}
