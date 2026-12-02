package struct CampusNetworkPolicy: Sendable {
    package static let fixedIPv4Routes = ["129.22.0.0/16", "192.5.109.0/24", "192.5.110.0/24",
                                          "192.5.111.0/24", "192.5.112.0/24", "192.5.113.0/24"]
    package static let fixedIPv6Routes = ["2606:ea00::/32"]
    package static let fixedDNSDomains = ["case.edu", "cwru.edu"]
    package static let fixedDNSServers = ["129.22.4.32", "129.22.104.132", "129.22.4.31", "129.22.104.25"]
    package static let fixedHealthCheckHosts = Array(fixedDNSServers.prefix(2))
    package static let bootstrapDomains = ["openvpn.com", "openvpn.net"]
    package static let fixed = Self(ipv4Routes: fixedIPv4Routes, ipv6Routes: fixedIPv6Routes,
                                    dnsDomains: fixedDNSDomains, dnsServers: fixedDNSServers)
    package static let fixedResolverDomains = fixed.resolverDomains(forIPv4Routes: fixedIPv4Routes, ipv6Routes: fixedIPv6Routes)
    package let ipv4Routes: [String], ipv6Routes: [String], dnsDomains: [String], dnsServers: [String]

    package init(ipv4Routes: [String], ipv6Routes: [String] = [], dnsDomains: [String], dnsServers: [String]) {
        self.ipv4Routes = ipv4Routes
        self.ipv6Routes = ipv6Routes
        self.dnsDomains = dnsDomains
        self.dnsServers = dnsServers
    }

    package static func reverseResolverZones(forIPv4Routes routes: [String]) -> [String] {
        Set(routes.compactMap(IPRoute.canonicalIPv4).compactMap {
            IPRoute.reverseResolverZone(forIPv4Address: $0.networkAddress, prefixLength: $0.prefixLength)
        }).sorted()
    }

    package static func reverseResolverZones(forIPv6Routes routes: [String]) -> [String] {
        Set(routes.compactMap(IPRoute.canonicalIPv6).compactMap {
            IPRoute.reverseResolverZone(forIPv6AddressBytes: $0.networkBytes, prefixLength: $0.prefixLength)
        }).sorted()
    }

    package func resolverDomains(forIPv4Routes routes: [String], ipv6Routes: [String]) -> [String] {
        (dnsDomains + Self.reverseResolverZones(forIPv4Routes: routes) + Self.reverseResolverZones(forIPv6Routes: ipv6Routes)).uniqued()
    }

    package static func isCWRUDomain(_ value: String) -> Bool {
        let domain = NetworkValidation.normalizedDomain(value)
        return fixedDNSDomains.contains { NetworkValidation.isDomain(domain, under: $0) }
    }
}
