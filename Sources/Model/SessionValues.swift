import Foundation

package enum SessionPhase: String, Codable, Sendable {
    case connecting, authPending = "auth-pending", connected, disconnecting, recoveryRequired = "recovery-required"
}

package enum TransportHealth: String, Codable, Sendable {
    case reconnecting, networkSettling, hostPathDegraded, stabilizing
    package var precedence: Int {
        switch self {
        case .stabilizing: 0
        case .hostPathDegraded: 1
        case .networkSettling: 2
        case .reconnecting: 3
        }
    }
}

package enum DisplayLiveness: Sendable { case alive, dead, unknown }

package struct ProcessStamp: Codable, Equatable, Sendable {
    package let pid: Int32, startSeconds: UInt64, startMicroseconds: UInt64
    package init(pid: Int32, startSeconds: UInt64, startMicroseconds: UInt64) {
        self.pid = pid
        self.startSeconds = startSeconds
        self.startMicroseconds = startMicroseconds
    }
}

package struct TunnelDNS: Codable, Equatable, Sendable {
    package struct Server: Codable, Equatable, Sendable {
        package let priority: Int, addresses: [String], ports: [UInt16], domains: [String], security: String, transport: String, sni: String
        package init(priority: Int, addresses: [String], ports: [UInt16], domains: [String], security: String, transport: String, sni: String) {
            self.priority = priority
            self.addresses = addresses
            self.ports = ports
            self.domains = domains
            self.security = security
            self.transport = transport
            self.sni = sni
        }
    }
    package let servers: [Server], searchDomains: [String]
    package init(servers: [Server], searchDomains: [String]) {
        self.servers = servers
        self.searchDomains = searchDomains
    }

    package var addresses: [String] { servers.sorted { $0.priority < $1.priority }.flatMap(\.addresses).uniqued() }

    private struct InvalidDNS: LocalizedError {
        let reason: String
        var errorDescription: String? { "Could not inspect the physical DNS configuration: \(reason)" }
    }

    package func validateForSystemDNS() throws {
        guard searchDomains.allSatisfy(NetworkValidation.isValidDomainName) else {
            throw InvalidDNS(reason: "The pushed search domain is invalid.")
        }
        for server in servers {
            guard server.domains.isEmpty else { throw InvalidDNS(reason: "A domain-specific upstream cannot serve as a default resolver.") }
            guard ["Plain", "Unset"].contains(server.transport), ["No", "Optional", "Unset"].contains(server.security), server.sni.isEmpty else {
                throw InvalidDNS(reason: "The pushed DNS transport or security requirement is unsupported.")
            }
            guard !server.addresses.isEmpty, server.addresses.count == server.ports.count,
                  server.addresses.allSatisfy(NetworkValidation.isValidIPAddress), server.ports.allSatisfy({ $0 == 0 || $0 == 53 }) else {
                throw InvalidDNS(reason: "The pushed DNS endpoint requires an unsupported address or port.")
            }
        }
    }
}

package struct TunnelSnapshot: Equatable, Sendable {
    package let name: String, index: UInt32, vpnIPv4: String?, vpnIPv6: String?, serverHost: String, serverIP: String, dns: TunnelDNS
    package init(name: String, index: UInt32, vpnIPv4: String?, vpnIPv6: String?, serverHost: String, serverIP: String, dns: TunnelDNS) {
        self.name = name
        self.index = index
        self.vpnIPv4 = vpnIPv4
        self.vpnIPv6 = vpnIPv6
        self.serverHost = serverHost
        self.serverIP = serverIP
        self.dns = dns
    }
}

package struct Alert: Codable, Equatable, Sendable {
    package enum Style: String, Codable, Sendable { case critical, warning, informational }
    package let style: Style, message: String
    package init(style: Style, message: String) {
        self.style = style
        self.message = message
    }
}

package struct HealthInputs: Codable, Equatable, Sendable {
    package let tunnelName: String, tunnelIndex: UInt32, vpnIPv4: String?, vpnIPv6: String?
    package let physicalInterface: String, physicalGateway: String, physicalServiceID: String
    package let baselineServers: [String], baselineSearchDomains: [String], baselineDefaultSearchDomains: [String]
    package let pushedServers: [String], pushedSearchDomains: [String], fullServers: [String]
    package var transportAddresses: [String]
    package init(tunnelName: String, tunnelIndex: UInt32, vpnIPv4: String?, vpnIPv6: String?,
                 physicalInterface: String, physicalGateway: String, physicalServiceID: String,
                 baselineServers: [String], baselineSearchDomains: [String], baselineDefaultSearchDomains: [String],
                 pushedServers: [String], pushedSearchDomains: [String], fullServers: [String], transportAddresses: [String]) {
        self.tunnelName = tunnelName
        self.tunnelIndex = tunnelIndex
        self.vpnIPv4 = vpnIPv4
        self.vpnIPv6 = vpnIPv6
        self.physicalInterface = physicalInterface
        self.physicalGateway = physicalGateway
        self.physicalServiceID = physicalServiceID
        self.baselineServers = baselineServers
        self.baselineSearchDomains = baselineSearchDomains
        self.baselineDefaultSearchDomains = baselineDefaultSearchDomains
        self.pushedServers = pushedServers
        self.pushedSearchDomains = pushedSearchDomains
        self.fullServers = fullServers
        self.transportAddresses = transportAddresses
    }
}

package struct StatusProjection: Codable, Equatable, Sendable {
    package let session: UUID, controller: ProcessStamp?, phase: SessionPhase, mode: AppTunnelMode?
    package let pendingMode: AppTunnelMode?, pendingDetail: String?, transportHealth: TransportHealth?
    package let startedAt: Date?, connectedAt: Date?, gatewayHost: String?, configFilePath: String?, profilePath: String?
    package let detail: String?, recoveryMessage: String?, health: HealthInputs?
    package init(session: UUID, controller: ProcessStamp? = nil, phase: SessionPhase, mode: AppTunnelMode? = nil,
                 pendingMode: AppTunnelMode? = nil, pendingDetail: String? = nil, transportHealth: TransportHealth? = nil,
                 startedAt: Date? = nil, connectedAt: Date? = nil, gatewayHost: String? = nil, configFilePath: String? = nil,
                 profilePath: String? = nil, detail: String? = nil, recoveryMessage: String? = nil, health: HealthInputs? = nil) {
        self.session = session
        self.controller = controller
        self.phase = phase
        self.mode = mode
        self.pendingMode = pendingMode
        self.pendingDetail = pendingDetail.map(Redaction.detail)
        self.transportHealth = transportHealth
        self.startedAt = startedAt
        self.connectedAt = connectedAt
        self.gatewayHost = gatewayHost
        self.configFilePath = configFilePath
        self.profilePath = profilePath
        self.detail = detail.map(Redaction.detail)
        self.recoveryMessage = recoveryMessage.map(Redaction.detail)
        self.health = health
    }

    package init(from decoder: any Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        func storedText(_ key: CodingKeys) throws -> String? {
            guard let value = try fields.decodeIfPresent(String.self, forKey: key) else { return nil }
            guard value.utf8.count <= Redaction.maximumDetailBytes,
                  value.unicodeScalars.allSatisfy({ $0.properties.generalCategory != .control }) else {
                throw DecodingError.dataCorruptedError(forKey: key, in: fields, debugDescription: "Invalid projection text.")
            }
            return value
        }
        session = try fields.decode(UUID.self, forKey: .session)
        controller = try fields.decodeIfPresent(ProcessStamp.self, forKey: .controller)
        phase = try fields.decode(SessionPhase.self, forKey: .phase)
        mode = try fields.decodeIfPresent(AppTunnelMode.self, forKey: .mode)
        pendingMode = try fields.decodeIfPresent(AppTunnelMode.self, forKey: .pendingMode)
        pendingDetail = try storedText(.pendingDetail)
        transportHealth = try fields.decodeIfPresent(TransportHealth.self, forKey: .transportHealth)
        startedAt = try fields.decodeIfPresent(Date.self, forKey: .startedAt)
        connectedAt = try fields.decodeIfPresent(Date.self, forKey: .connectedAt)
        gatewayHost = try fields.decodeIfPresent(String.self, forKey: .gatewayHost)
        configFilePath = try fields.decodeIfPresent(String.self, forKey: .configFilePath)
        profilePath = try fields.decodeIfPresent(String.self, forKey: .profilePath)
        detail = try storedText(.detail)
        recoveryMessage = try storedText(.recoveryMessage)
        health = try fields.decodeIfPresent(HealthInputs.self, forKey: .health)
    }
}

package struct StatusView: Codable, Equatable, Sendable {
    package let phase: SessionPhase, mode: AppTunnelMode, pendingMode: AppTunnelMode?, detail: String?, transportHealth: TransportHealth?
    package let connectedAt: Date?, gatewayHost: String?, canRetrySignIn: Bool
    package init(phase: SessionPhase, mode: AppTunnelMode, pendingMode: AppTunnelMode?, detail: String?, transportHealth: TransportHealth?,
                 connectedAt: Date?, gatewayHost: String?, canRetrySignIn: Bool) {
        self.phase = phase
        self.mode = mode
        self.pendingMode = pendingMode
        self.detail = detail
        self.transportHealth = transportHealth
        self.connectedAt = connectedAt
        self.gatewayHost = gatewayHost
        self.canRetrySignIn = canRetrySignIn
    }
}
