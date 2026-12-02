import Model

package struct HealthCheck: Sendable, Equatable {
    package enum Status: String, Sendable { case pass = "PASS", warn = "WARN", fail = "FAIL" }
    package let status: Status, name: Message, detail: Message
}

package struct NetworkObservation: Sendable {
    package let ipv4: [RouteEntry], ipv6: [RouteEntry], interfaces: [InterfaceInfo], resolvers: [ActiveDNSResolver]
    package let resolverFiles: ResolverScan, lookups: [String: RouteLookup?], physicalIPv6Mode: String?, dhcpSearchDomains: [String]

    func through(_ name: String, _ destination: String) -> Bool {
        Self.through(name, destination) { lookups[$0] ?? nil }
    }

    static func through(_ name: String, _ destination: String, lookup: (String) throws -> RouteLookup?) rethrows -> Bool {
        if let zone = destination.unicodeScalars.firstIndex(of: "%") {
            return String(destination.unicodeScalars.suffix(from: destination.unicodeScalars.index(after: zone))) == name
        }
        guard let lookup = try lookup(destination) else { return false }
        return !lookup.isRejected && lookup.interface == name
    }
}

package struct PolicyAssessment: Sendable {
    private static let public4 = ["1.1.1.1", "208.67.222.222"]
    static let public6 = ["2001:4860:4860::8888", "3000::1", "9000::1"]
    static let halves = ["0.0.0.0/1", "128.0.0.0/1"].compactMap(IPRoute.canonicalIPv4)
    private static let local4 = ["169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32"].compactMap(IPRoute.canonicalIPv4)
    private static let local6 = ["fe80::/10", "ff00::/8", "::1/128"].compactMap(IPRoute.canonicalIPv6)
    private static let nonPublic = ["0/8", "10/8", "100.64/10", "127/8", "169.254/16", "172.16/12", "192.0.0/24",
                                    "192.0.2/24", "192.88.99/24", "192.168/16", "198.18/15", "198.51.100/24",
                                    "203.0.113/24", "224/4", "240/4"].compactMap(IPRoute.canonicalIPv4)
    private static let special = ["192.0.0.9/32", "192.0.0.10/32"].compactMap(IPRoute.canonicalIPv4)
    private static let protected6 = ["2000::/3", "64:ff9b::/96", "64:ff9b:1::/48"].compactMap(IPRoute.canonicalIPv6)
    private static let documentation = IPRoute.canonicalIPv6("2001:db8::/32")!

    package let missingRoutes: [RouteSpec], unexpectedRoutes: [RouteEntry], overrides: [Message]
    package let resolverDrift: [String], staleResolvers: [String], dnsFault: Message?, ipv6Fault: Message?
    let preDNSFault: Message?, routingFault: Message?
    private let settlingDNS: Bool, checks: [HealthCheck]
    package var failure: Message? { routingFault ?? ipv6Fault ?? dnsFault }
    package var isClean: Bool { failure == nil }
    package var isSafeWhileSettling: Bool { isClean || (routingFault == nil && ipv6Fault == nil && settlingDNS) }

    static func domains(_ mode: AppTunnelMode, policy: CampusNetworkPolicy, ipv6: Bool) -> [String] {
        mode == .full ? policy.dnsDomains : policy.resolverDomains(forIPv4Routes: policy.ipv4Routes, ipv6Routes: ipv6 ? policy.ipv6Routes : [])
    }

    package static func lookupTargets(mode: AppTunnelMode, policy: CampusNetworkPolicy, inputs _: HealthInputs) -> [String] {
        mode == .full ? public6 : (DNSPublication.addresses(policy.dnsServers) + public4 + public6.prefix(2)).uniqued()
    }

    package init(mode: AppTunnelMode, policy: CampusNetworkPolicy, inputs: HealthInputs, observation o: NetworkObservation, settling: Bool) {
        let name = inputs.tunnelName
        let v4 = mode == .full ? Self.halves : policy.ipv4Routes.compactMap(IPRoute.canonicalIPv4)
        let v6 = mode == .split && inputs.vpnIPv6 != nil ? policy.ipv6Routes.compactMap(IPRoute.canonicalIPv6) : []
        let specs = (v4.map(RouteDestination.ipv4) + v6.map(RouteDestination.ipv6)).map {
            RouteSpec(destination: $0, target: .interface(name), scopedTo: nil)
        }
        let transport = inputs.transportAddresses.compactMap { address -> RouteSpec? in
            guard let ip = TransportRoute.usableAddress(address) else { return nil }
            return TransportRoute.spec(for: ip, gateway: inputs.physicalGateway, interface: inputs.physicalInterface)
        }
        let routes = o.ipv4 + o.ipv6
        missingRoutes = (specs + transport).filter { spec in !routes.contains { $0.matches(spec) } }
        let drift: [RouteEntry]
        var competing = [RouteEntry]()
        if mode == .full {
            drift = Self.fullIPv4Drift(inputs, o, transport)
            overrides = []
            ipv6Fault = Self.fullIPv6Safe(inputs, o) ? nil : "Failed to secure full-tunnel IPv6 traffic."
        } else {
            let ownIPv4 = inputs.vpnIPv4.flatMap(IPRoute.canonicalIPv4Address)
            drift = routes.filter { entry in
                let scoped = entry.flags.contains(.interfaceScope)
                let inside: Bool, moreSpecific: Bool, own: Bool, local: Bool
                switch entry.destination {
                case .ipv4(let r):
                    inside = v4.contains { IPRoute.ipv4Route($0, contains: r) }
                    moreSpecific = inside && !v4.contains(r)
                    own = r.prefixLength == 32 && r.networkAddress == ownIPv4
                    local = r.prefixLength == 0 || Self.local4.contains { IPRoute.ipv4Route($0, contains: r) }
                case .ipv6(let r):
                    inside = v6.contains { IPRoute.ipv6Route($0, contains: r) }
                    moreSpecific = inside && !v6.contains(r)
                    let address = inputs.vpnIPv6.flatMap(IPRoute.canonicalIPv6)
                    own = address == r
                    local = r.prefixLength == 0 || Self.local6.contains { IPRoute.ipv6Route($0, contains: r) }
                case .unrepresentable: return false
                }
                if entry.interface == name { return !inside && !(local && scoped) }
                if moreSpecific && !scoped {
                    let gatewayOK: Bool = switch (entry.gateway, entry.destination) {
                    case (.interface, _): true
                    case let (.address(address), .ipv4(route)): IPRoute.canonicalIPv4Address(address) == route.networkAddress
                    case let (.address(address), .ipv6(route)): address == route.addressString
                    default: false
                    }
                    if !(own && gatewayOK && entry.interface == "lo0" && entry.flags.contains(.host) && !entry.flags.blocksTraffic) {
                        competing.append(entry)
                    }
                }
                return false
            }
            overrides = competing.map { "physical routes override protected destinations: \(address: $0.destination.text)" }
            let leak = Self.public6.prefix(2).contains { ip in
                !v6.contains(where: { IPRoute.ipv6Address(ip, isIn: $0) }) && o.through(name, ip)
            }
            ipv6Fault = leak ? "Failed to secure split-tunnel IPv6 traffic." : nil
        }
        unexpectedRoutes = drift
        let scopedDefault = o.ipv4.contains { entry in
            guard case .ipv4(let r) = entry.destination else { return false }
            return r.prefixLength == 0 && entry.interface == name && entry.flags.contains(.interfaceScope)
        }
        let missing = missingRoutes
        let identityFault: Message? = o.interfaces.contains { $0.name == name && $0.index == inputs.tunnelIndex } ? nil : "tunnel interface is missing"
        let servers = DNSPublication.addresses(mode == .split ? policy.dnsServers : inputs.fullServers)
        let campusReachable = mode == .full || servers.allSatisfy { o.through(name, $0) }
        func member(_ destination: RouteDestination, ipv6: Bool) -> Bool {
            switch destination { case .ipv4: !ipv6; case .ipv6: ipv6; case .unrepresentable: false }
        }
        func requiredRoutes(_ v6Family: Bool) -> Message? {
            if let identityFault { return identityFault }
            if (v6Family ? o.ipv6 : o.ipv4).contains(where: { $0.destination == .unrepresentable }) {
                return v6Family ? "Could not inspect public IPv6 routing safely." : "Could not inspect public IPv4 routing safely."
            }
            if let entry = competing.first(where: { member($0.destination, ipv6: v6Family) }) { return "physical routes override protected destinations: \(address: entry.destination.text)" }
            if let spec = missing.first(where: { member($0.destination, ipv6: v6Family) }) {
                if case .gateway = spec.target { return spec.installFailure }
                if mode == .full { return "Failed to secure full-tunnel IPv4 traffic." }
                return "missing on \(interface: name): \(address: spec.destination.text)"
            }
            if !v6Family && !campusReachable { return "Failed to secure split-tunnel routing." }
            return nil
        }
        let required4 = requiredRoutes(false), required6 = requiredRoutes(true)
        func routeCheck(_ v6Family: Bool) -> HealthCheck {
            let title: Message = v6Family ? "ipv6-routes" : "routes"
            let family: Message = v6Family ? "IPv6" : "IPv4"
            let count = v6Family ? v6.count : v4.count
            var fault = v6Family ? required6 : required4
            if fault == nil, let entry = drift.first(where: { member($0.destination, ipv6: v6Family) }) {
                fault = mode == .full ? "Failed to secure full-tunnel IPv4 traffic." : "unexpected VPN routes: \(address: entry.destination.text)"
            }
            if fault == nil && mode == .split && !v6Family && scopedDefault {
                for ip in Self.public4 {
                    guard let route = o.lookups[ip] ?? nil else { fault = "Could not inspect public IPv4 routing safely."; break }
                    if route.interface == name && !route.isRejected { fault = "Failed to secure split-tunnel routing."; break }
                }
            }
            let suffix: Message = count == 1 ? "" : "s"
            return .init(status: fault == nil ? .pass : .fail, name: title,
                         detail: fault ?? "\(count) split \(family) route\(suffix) on \(interface: name)")
        }
        let ipv4Check = routeCheck(false), ipv6Routes = routeCheck(true)
        routingFault = [ipv4Check, ipv6Routes].first { $0.status == .fail }?.detail

        preDNSFault = mode == .full ? routingFault : required4 ?? required6

        let desired = Self.domains(mode, policy: policy, ipv6: inputs.vpnIPv6 != nil)
        resolverDrift = desired.filter { domain in
            o.resolverFiles.managed[domain] != ResolverDirectory.bytes(domain: domain, servers: servers)
        }
        let retained = Set(desired + CampusNetworkPolicy.bootstrapDomains)
        staleResolvers = o.resolverFiles.managed.keys.filter { !retained.contains($0) }.sorted()
        let fileFault: Message?
        if let error = o.resolverFiles.failure { fileFault = error }
        else if let domain = (resolverDrift + staleResolvers).first { fileFault = "scoped files differ: \(host: domain)" }
        else { fileFault = nil }
        if mode == .full {
            let publication = DNSPublication.full(o.resolvers, policyServers: policy.dnsServers, pushedServers: inputs.pushedServers,
                                                  servers: inputs.fullServers, domains: desired, throughTunnel: { o.through(name, $0) })
            let detail: Message? = switch publication {
            case .matches: nil
            case .mismatched: NetworkFailure.fullDNS.message
            case .missingDefaultResolver: "No default DNS resolver is published."
            }
            dnsFault = fileFault ?? detail
            settlingDNS = settling && publication == .missingDefaultResolver && fileFault == nil
            if let fault = routingFault ?? ipv6Fault ?? dnsFault {
                let warn = settlingDNS && routingFault == nil && ipv6Fault == nil
                checks = [.init(status: warn ? .warn : .fail, name: "policy", detail: warn
                    ? "No default DNS resolver is published while the connection recovers. Routes and campus DNS match the full-tunnel policy." : fault)]
            } else { checks = [.init(status: .pass, name: "policy", detail: "IPv4, IPv6 and published DNS match the full-tunnel policy")] }
        } else {
            let publication = DNSPublication.split(o.resolvers, files: o.resolverFiles, policy: policy, retained: desired, known: desired,
                                                  vpnServers: inputs.pushedServers, vpnDomains: inputs.pushedSearchDomains, baselineServers: inputs.baselineServers,
                                                  baselineDomains: inputs.baselineSearchDomains + inputs.baselineDefaultSearchDomains,
                                                  dhcpDomains: o.dhcpSearchDomains, pendingServers: [], pendingDomains: [])
            dnsFault = fileFault ?? (publication == .matches ? nil : publication.check.detail)
            settlingDNS = false
            let files = HealthCheck(status: o.resolverFiles.failure != nil ? .warn : fileFault == nil ? .pass : .fail, name: "resolvers",
                                    detail: fileFault ?? "\(desired.count) scoped resolver files match the fixed split policy")
            let ipv6: Message
            if ipv6Fault != nil { ipv6 = "public IPv6 uses the CWRU tunnel" }
            else if let mode = o.physicalIPv6Mode, mode.utf8.elementsEqual("off".utf8, by: { $0 == $1 || $0 == $1 - 32 }) {
                ipv6 = v6.isEmpty ? "physical IPv6 is off" : "physical IPv6 is off, and split IPv6 is limited to split routes"
            }
            else { ipv6 = "public IPv6 avoids the CWRU tunnel" }
            var result = [ipv4Check, ipv6Routes, publication.check, files, .init(status: ipv6Fault == nil ? .pass : .fail, name: "ipv6", detail: ipv6)]
            let gaps = CampusNetworkPolicy.fixedIPv4Routes.compactMap(IPRoute.canonicalIPv4).filter { r in !v4.contains { IPRoute.ipv4Route($0, contains: r) } }.map(\.routeString)
                + (inputs.vpnIPv6 == nil ? [] : CampusNetworkPolicy.fixedIPv6Routes.compactMap(IPRoute.canonicalIPv6).filter { r in !v6.contains { IPRoute.ipv6Route($0, contains: r) } }.map(\.routeString))
            if let first = gaps.first {
                let detail = gaps.dropFirst().reduce(("fixed CWRU routes missing: \(address: first)" as Message)) { (words: Message, route) -> Message in "\(words), \(address: route)" }
                result.append(.init(status: .warn, name: "cwru-routes", detail: detail))
            }
            checks = result
        }
    }

    private static func fullIPv4Drift(_ input: HealthInputs, _ o: NetworkObservation, _ transport: [RouteSpec]) -> [RouteEntry] {
        let physical = input.physicalInterface
        let gateway = IPRoute.canonicalIPv4Address(input.physicalGateway)
        let addresses = o.interfaces.first { $0.name == physical }?.ipv4 ?? []
        let connected = Set(addresses.compactMap { item -> CanonicalIPv4Route? in
            guard item.prefixLength >= 16, let gateway,
                  let r = IPRoute.canonicalIPv4("\(IPRoute.ipv4String(fromAddress: item.address))/\(item.prefixLength)"),
                  IPRoute.ipv4Address(gateway, isIn: r) else { return nil }
            return r
        })
        let subnet = connected.count == 1 ? connected.first : nil
        let ordinaryHosts = Set(o.ipv4.compactMap { entry -> RouteDestination? in
            guard entry.interface == physical, !entry.flags.contains(.interfaceScope), entry.flags.contains(.isStatic),
                  case .ipv4(let host) = entry.destination, host.prefixLength == 32,
                  case .interface = entry.gateway else { return nil }
            return entry.destination
        })
        return o.ipv4.filter { entry in
            guard entry.interface != input.tunnelName, case .ipv4(let r) = entry.destination, r.prefixLength != 0 else { return false }
            guard special.contains(where: { IPRoute.ipv4Route(r, contains: $0) }) || !nonPublic.contains(where: { IPRoute.ipv4Route($0, contains: r) }) else { return false }
            if transport.contains(where: { $0.destination == entry.destination }) { return !transport.contains(where: entry.matches) }
            let onPhysical = entry.interface == physical, scoped = entry.flags.contains(.interfaceScope)
            let link: Bool = if case .interface = entry.gateway { true } else { false }
            if r.prefixLength != 32 {
                return !(onPhysical && link && !scoped && r == subnet && entry.flags.contains([.cloning, .isStatic]) && !entry.flags.contains(.gateway))
            }
            let own = addresses.contains { $0.address == r.networkAddress }
            let onLink = own || subnet.map { IPRoute.ipv4Address(r.networkAddress, isIn: $0) } == true
            let witnessed = ordinaryHosts.contains(entry.destination)
            if entry.isLinkLayerNeighbor {
                return r.networkAddress == gateway ? !(onPhysical && witnessed) : !(onLink && (onPhysical || (own && entry.interface == "lo0")))
            }
            return !(onPhysical && entry.flags.contains(.isStatic) && link && (onLink || r.networkAddress == gateway) && (!scoped || witnessed))
        }
    }

    private static func fullIPv6Safe(_ input: HealthInputs, _ o: NetworkObservation) -> Bool {
        guard Journal.halves.allSatisfy({ half in o.ipv6.contains { $0.matches(.reject(half)) } }) else { return false }
        let unsafe = o.ipv6.contains { entry in
            guard entry.interface != input.tunnelName, entry.interface != "lo0", !entry.flags.blocksTraffic,
                  case .ipv6(let r) = entry.destination, r.prefixLength != 0, !IPRoute.ipv6Route(documentation, contains: r) else { return false }
            return protected6.contains { IPRoute.ipv6Route(r, contains: $0) || IPRoute.ipv6Route($0, contains: r) }
        }
        return !unsafe && public6.allSatisfy { ip in
            guard let route = o.lookups[ip] ?? nil else { return true }
            return route.interface == input.tunnelName || route.isRejected || (route.interface == "lo0" && route.gateway == "::1")
        }
    }

    package func healthChecks() -> [HealthCheck] { checks }
}
