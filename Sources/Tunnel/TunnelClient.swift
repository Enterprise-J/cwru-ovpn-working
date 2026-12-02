import COpenVPNBridge
import Darwin
import Dispatch
import Model
import Synchronization

package final class TunnelClient: TunnelControlling, @unchecked Sendable {
    private final class Handle: @unchecked Sendable {
        let pointer: OpaquePointer, instance: UInt64, receiver: TunnelEventReceiver
        init?(instance: UInt64, receiver: TunnelEventReceiver) {
            guard let pointer = cwru_tunnel_create({ context, event in
                Unmanaged<TunnelEventReceiver>.fromOpaque(context!).takeUnretainedValue().receive(event!.pointee)
            }, Unmanaged.passUnretained(receiver).toOpaque()) else { return nil }
            self.pointer = pointer
            self.instance = instance
            self.receiver = receiver
        }
    }

    private struct State { var index: UInt32 = 0, handle: Handle? }
    private let state = Mutex(State())
    private let coreLogToStandardError: Bool
    private let deliver: @MainActor @Sendable (UInt64, TunnelEvent) -> Void

    package init(coreLogToStandardError: Bool, deliver: @escaping @MainActor @Sendable (UInt64, TunnelEvent) -> Void) {
        self.coreLogToStandardError = coreLogToStandardError
        self.deliver = deliver
    }

    package func setPhysicalInterface(index: UInt32) {
        state.withLock { value in
            value.index = index
            if let handle = value.handle { cwru_tunnel_set_physical_index(handle.pointer, index) }
        }
    }

    package func start(instance: UInt64, profile: String, serverOverride: String?) throws {
        let receiver = TunnelEventReceiver(coreLogToStandardError: coreLogToStandardError) { [self] event in
            if event == .stopped {
                let finished = state.withLock { value in
                    let handle = value.handle!
                    value.handle = nil
                    return handle
                }
                deliver(instance, event)
                DispatchQueue.global(qos: .utility).async { cwru_tunnel_destroy(finished.pointer) }
            } else {
                deliver(instance, event)
            }
        }
        try state.withLock { value in
            let failure = TunnelFailure("The OpenVPN client could not start.")
            guard value.handle == nil, let handle = Handle(instance: instance, receiver: receiver) else { throw failure }
            cwru_tunnel_set_physical_index(handle.pointer, value.index)
            guard cwru_tunnel_start(handle.pointer, profile, AppIdentity.reportedClientVersion.text, serverOverride) else {
                cwru_tunnel_destroy(handle.pointer)
                throw failure
            }
            value.handle = handle
        }
    }

    private func withHandle(_ instance: UInt64, _ body: (OpaquePointer) -> Void) {
        state.withLock { value in
            if let handle = value.handle, handle.instance == instance { body(handle.pointer) }
        }
    }

    package func resolveEndpoint(instance: UInt64, request: UInt64, allowed: Bool) {
        withHandle(instance) { cwru_tunnel_resolve_endpoint($0, request, allowed) }
    }

    package func reconnect(instance: UInt64, afterSeconds: Int32) {
        withHandle(instance) { cwru_tunnel_reconnect($0, afterSeconds) }
    }

    package func stop(instance: UInt64) { withHandle(instance, cwru_tunnel_stop) }
}

final class TunnelEventReceiver: Sendable {
    private let buffer = Mutex(TunnelEventBuffer())
    private let coreLogToStandardError: Bool
    private let deliver: @MainActor @Sendable (TunnelEvent) -> Void

    init(coreLogToStandardError: Bool, deliver: @escaping @MainActor @Sendable (TunnelEvent) -> Void) {
        self.coreLogToStandardError = coreLogToStandardError
        self.deliver = deliver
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
                event = .stopped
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
        if buffer.withLock({ $0.append(event, bytes: reader.bytes) }) {
            Task { @MainActor in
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
    static let infoLimit = 1024 * 1024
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
            let domain = try NetworkValidation.normalizedDomain(text(pointer))
            guard NetworkValidation.isValidDomainName(domain) else { throw TunnelFailure("The pushed search domain is invalid.") }
            return domain
        }
    }

    mutating func snapshot(_ raw: cwru_tunnel_connection_t) throws -> TunnelSnapshot {
        let name = try text(raw.device), v4 = try text(raw.ipv4), v6 = try text(raw.ipv6)
        let serverHost = try text(raw.server_host), ip = try text(raw.server_ip)
        let invalid = TunnelFailure("Invalid field in the connection snapshot")
        let host: String
        if NetworkValidation.isValidIPAddress(serverHost) { host = serverHost }
        else {
            host = NetworkValidation.normalizedDomain(serverHost)
            guard NetworkValidation.isValidDomainName(host) else { throw invalid }
        }
        guard NetworkValidation.isSafeInterfaceName(name), v4.isEmpty || NetworkValidation.isValidIPv4Address(v4),
              v6.isEmpty || NetworkValidation.isValidIPv6Address(v6), NetworkValidation.isValidIPv4Address(ip) else { throw invalid }
        let excess = TunnelFailure("The VPN server pushed more DNS settings than this client accepts.")
        var remainingAddresses = 16, remainingDomains = 32
        guard raw.search_domain_count <= remainingDomains else { throw excess }
        remainingDomains -= raw.search_domain_count
        let search = try domains(raw.search_domains, raw.search_domain_count)
        var servers: [TunnelDNS.Server] = []
        for server in UnsafeBufferPointer(start: raw.servers, count: raw.server_count) {
            guard server.address_count <= remainingAddresses, server.domain_count <= remainingDomains else { throw excess }
            remainingAddresses -= server.address_count
            remainingDomains -= server.domain_count
            let endpoints = UnsafeBufferPointer(start: server.addresses, count: server.address_count)
            let addresses = try endpoints.map {
                let address = try text($0.address)
                guard NetworkValidation.isValidIPAddress(address) else {
                    throw TunnelFailure("The pushed DNS endpoint requires an unsupported address or port.")
                }
                return address
            }
            let security = try text(server.security), transport = try text(server.transport)
            let rawSNI = try text(server.sni)
            let sni = NetworkValidation.normalizedDomain(rawSNI)
            guard ["Unset", "Optional", "Yes", "No"].contains(security), ["Unset", "Plain", "HTTPS", "TLS"].contains(transport),
                  rawSNI.isEmpty || NetworkValidation.isValidDomainName(sni) else {
                throw TunnelFailure("The pushed DNS transport or security requirement is unsupported.")
            }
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
                let name = String(cString: args[0]!)
                switch kind {
                case CWRU_PROFILE_ACCESS_SERVER_METADATA: list.pointee.append(.metadata(name))
                case CWRU_PROFILE_BLOCK:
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
        case CWRU_PROFILE_NOT_AUTOLOGIN: message = "Only autologin certificate profiles are supported."
        case CWRU_PROFILE_EXTERNAL_KEY: message = "Profiles that use an external certificate key are not supported."
        case CWRU_PROFILE_KEY_NEEDS_PASSWORD: message = "Profiles with a password-protected private key are not supported."
        case CWRU_PROFILE_TLS_MATERIAL_INVALID: message = "The certificate, key or CA of the profile is not valid."
        default: message = "The profile could not be parsed."
        }
        throw TunnelFailure(message)
    }
}
