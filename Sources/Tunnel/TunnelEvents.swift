import Model

package enum TunnelState: Sendable, Equatable {
    case reconnecting, authPending, assignIP, getConfig, addRoutes, disconnected, authFailed, sessionExpired, other
}

package enum TunnelEvent: Sendable, Equatable {
    case localTransportFailure
    case state(TunnelState, name: Message, info: String, isError: Bool, isFatal: Bool)
    case info(String), appControl(String)
    case endpoint(request: UInt64, address: String)
    case connected(TunnelSnapshot), rejected(Message), stopped

    var charge: Int {
        switch self {
        case .state(_, _, let text, _, _), .info(let text), .appControl(let text), .endpoint(_, let text):
            return text.utf8.count
        case .connected(let snapshot):
            var total = snapshot.name.utf8.count + snapshot.serverHost.utf8.count + snapshot.serverIP.utf8.count
            total += (snapshot.vpnIPv4?.utf8.count ?? 0) + (snapshot.vpnIPv6?.utf8.count ?? 0)
            for domain in snapshot.dns.searchDomains { total += domain.utf8.count }
            for server in snapshot.dns.servers {
                for address in server.addresses { total += address.utf8.count }
                for domain in server.domains { total += domain.utf8.count }
                total += server.security.utf8.count + server.transport.utf8.count + server.sni.utf8.count
            }
            return total
        case .rejected, .localTransportFailure, .stopped:
            return 0
        }
    }
}

package protocol TunnelControlling: Sendable {
    func setPhysicalInterface(index: UInt32)
    func start(instance: UInt64, profile: String, serverOverride: String?) throws
    func resolveEndpoint(instance: UInt64, request: UInt64, allowed: Bool)
    func reconnect(instance: UInt64, afterSeconds: Int32)
    func stop(instance: UInt64)
}

struct TunnelFailure: MessageError {
    let message: Message
    init(_ message: Message) { self.message = message }
}

struct TunnelEventBuffer {
    private var events = [TunnelEvent]()
    private var bytes = 0
    private var overflow = false

    mutating func append(_ event: TunnelEvent?) -> Bool {
        let schedule = events.isEmpty
        if !overflow {
            if let event, events.count < 256 {
                let charge = event.charge
                if charge <= 8 * 1024 * 1024 - bytes {
                    events.append(event)
                    bytes += charge
                    return schedule
                }
            }
            overflow = true
            events.append(.state(.other, name: "EVENT_OVERFLOW",
                                 info: "OpenVPN event limits exceeded. Disconnecting to restore network configuration.",
                                 isError: true, isFatal: true))
        }
        if event == .stopped { events.append(.stopped) }
        return schedule && !events.isEmpty
    }

    mutating func drain() -> [TunnelEvent] {
        let pending = events
        events = []
        bytes = 0
        return pending
    }
}

package enum TransportLog {
    package static func isLocalFailure(_ line: String) -> Bool {
        var line = line
        return line.withUTF8 { isLocalFailure($0) }
    }

    static func isLocalFailure(_ line: UnsafeBufferPointer<UInt8>) -> Bool {
        func space(_ byte: UInt8) -> Bool { byte == 32 || (9...13).contains(byte) }
        var bytes = line[...]
        while let first = bytes.first, space(first) { bytes = bytes.dropFirst() }
        while let last = bytes.last, space(last) { bytes = bytes.dropLast() }
        func equal(_ a: UInt8, _ b: UInt8) -> Bool { ((65...90).contains(a) ? a + 32 : a) == b }
        let route = "route_gateway_error".utf8
        if bytes.indices.contains(where: { bytes[$0...].starts(with: route, by: equal) }) { return true }
        let prefixes = ["udp send exception:", "transport error: udp connect error on ",
                        "transport error: tcpv4 connect error on ", "transport error: tcpv6 connect error on "]
        guard prefixes.contains(where: { bytes.starts(with: $0.utf8, by: equal) }) else { return false }
        return [": can't assign requested address", ": no buffer space available", ": network is down",
                ": network is unreachable", ": no route to host"].contains {
            bytes.suffix($0.utf8.count).elementsEqual($0.utf8, by: equal)
        }
    }
}
