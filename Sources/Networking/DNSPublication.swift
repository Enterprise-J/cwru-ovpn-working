import Model
import SystemAccess

enum DNSPublication {
    static let parseFailure = NetworkFailure("The system DNS configuration could not be parsed.")

    static func parse(_ output: String) throws -> [ActiveDNSResolver] {
        var scoped: Bool?, current: Int?
        var list = [ActiveDNSResolver]()
        let trim: (ArraySlice<UInt8>) -> ArraySlice<UInt8> = { bytes in
            var s = bytes
            while s.first == 32 || s.first == 9 { s = s.dropFirst() }
            while s.last == 32 || s.last == 9 { s = s.dropLast() }
            return s
        }
        func decimal(_ bytes: some Collection<UInt8>) -> Bool { !bytes.isEmpty && bytes.allSatisfy { (48...57).contains($0) } }
        for raw in Array(output.utf8).split(separator: 10) {
            let line = trim(raw)
            if line.isEmpty { continue }
            switch String(decoding: line, as: UTF8.self) {
            case "DNS configuration": scoped = false; current = nil
            case "DNS configuration (for scoped queries)": scoped = true; current = nil
            case "No DNS configuration available": scoped = nil; current = nil
            default:
                if line.starts(with: "resolver #".utf8), decimal(line.dropFirst(10)) {
                    guard let scoped, list.count < 256 else { throw parseFailure }
                    current = list.count
                    list.append(.init(isScoped: scoped, port: 53, domain: nil, nameServers: [], searchDomains: []))
                    continue
                }
                guard let current, let colon = line.firstIndex(of: 58) else { throw parseFailure }
                let key = trim(line[..<colon]), value = trim(line.suffix(from: colon + 1))
                guard !key.isEmpty else { throw parseFailure }
                let string = String(decoding: value, as: UTF8.self)
                func indexed(_ prefix: String) -> Bool {
                    key.starts(with: prefix.utf8) && key.last == 93 && decimal(key.dropFirst(prefix.utf8.count).dropLast())
                }
                if indexed("nameserver[") {
                    guard list[current].nameServers.count < 32, let ip = address(string) else { throw parseFailure }
                    list[current].nameServers.append(ip)
                } else if indexed("search domain[") {
                    guard list[current].searchDomains.count < 64, (1...253).contains(value.count) else { throw parseFailure }
                    list[current].searchDomains.append(string)
                } else if key.elementsEqual("domain".utf8) {
                    guard (1...253).contains(value.count) else { throw parseFailure }
                    list[current].domain = string
                } else if key.elementsEqual("port".utf8) {
                    guard decimal(value), let port = UInt16(string), port > 0 else { throw parseFailure }
                    list[current].port = Int(port)
                }
            }
        }
        for index in list.indices { list[index].nameServers = list[index].nameServers.uniqued() }
        return list.filter { !$0.isDefault || !$0.nameServers.isEmpty || !$0.searchDomains.isEmpty }
    }

    private static func address(_ ip: String) -> String? {
        if let address = IPRoute.canonicalIPv4Address(ip) { return IPRoute.ipv4String(fromAddress: address) }
        guard NetworkValidation.isValidIPv6Address(ip) else { return nil }
        let address = IPRoute.canonicalIPv6(ip)!.addressString
        return ip.unicodeScalars.firstIndex(of: "%").map { address + ip[$0...] } ?? address
    }

    static func addresses(_ ips: [String]) -> [String] {
        ips.compactMap(address).uniqued()
    }

    static func checkedAddresses(_ ips: [String]) -> [String]? {
        let parsed = ips.compactMap(address)
        return parsed.count == ips.count ? parsed.uniqued() : nil
    }

    static func domains(_ strings: [String]) -> Set<String> { Set(strings.map(NetworkValidation.normalizedDomain)) }

    static func supplemental(_ resolvers: [ActiveDNSResolver], retained: Set<String>, servers: Set<String>) -> Bool {
        let present = domains(resolvers.filter { !$0.nameServers.isEmpty }.compactMap(\.domain))
        return retained.isSubset(of: present) && resolvers.allSatisfy { resolver in
            guard let domain = resolver.domain.map(NetworkValidation.normalizedDomain),
                  retained.contains(where: { $0 == domain || domain.hasSuffix("." + $0) }) else { return true }
            return resolver.port == 53 && !resolver.nameServers.isEmpty && Set(addresses(resolver.nameServers)).isSubset(of: servers)
        }
    }

    enum Full { case matches, missingDefaultResolver, mismatched }

    static func full(_ resolvers: [ActiveDNSResolver], servers: [String], domains forward: [String], throughTunnel: (String) -> Bool) -> Full {
        guard let parsed = checkedAddresses(servers) else { return .mismatched }
        let expected = Set(parsed)
        let ordinary = resolvers.filter { !$0.isScoped }, defaults = ordinary.filter(\.isDefault)
        guard !expected.isEmpty, defaults.allSatisfy({ $0.port == 53 && !$0.nameServers.isEmpty && Set(addresses($0.nameServers)).isSubset(of: expected) }),
              supplemental(ordinary, retained: domains(forward), servers: expected),
              resolvers.flatMap(\.nameServers).allSatisfy(throughTunnel) else { return .mismatched }
        return defaults.isEmpty ? .missingDefaultResolver : .matches
    }

    enum Split {
        case matches, serverLeak, domainLeak, mismatched
        var check: HealthCheck {
            switch self {
            case .matches: HealthCheck(status: .pass, name: "dns", detail: "default resolver is isolated from CWRU scoped DNS")
            case .serverLeak: HealthCheck(status: .fail, name: "dns", detail: "default resolver is using CWRU scoped DNS servers")
            case .domainLeak: HealthCheck(status: .warn, name: "dns", detail: "default resolver still has CWRU search domains")
            case .mismatched: HealthCheck(status: .fail, name: "dns", detail: "The published resolvers do not cover the campus domains with VPN DNS.")
            }
        }
    }

    static func split(_ resolvers: [ActiveDNSResolver], files: ResolverScan, policy: CampusNetworkPolicy, retained: [String],
                          known: [String], vpnServers: [String], vpnDomains: [String], baselineServers: [String],
                          baselineDomains: [String], dhcpDomains: [String], pendingServers: [String], pendingDomains: [String], checkDefault: Bool = true) -> Split {
        guard let policyServers = checkedAddresses(policy.dnsServers), let pushed = checkedAddresses(vpnServers),
              let withdrawal = checkedAddresses(pendingServers) else { return .mismatched }
        let servers = Set(policyServers), baseline = Set(addresses(baselineServers)), physicalDomains = domains(baselineDomains + dhcpDomains)
        let pending = Set(withdrawal).subtracting(baseline)
        let vpn = servers.union(CampusNetworkPolicy.fixedDNSServers).union(pushed).union(pending).subtracting(baseline)
        let search = domains(known + CampusNetworkPolicy.fixedDNSDomains + vpnDomains.filter(NetworkValidation.isValidDomainName) + pendingDomains)
        let withdrawn = domains(pendingDomains).subtracting(physicalDomains)
        let retained = domains(retained), names = domains(known + CampusNetworkPolicy.fixedResolverDomains + CampusNetworkPolicy.bootstrapDomains)
        let defaults = checkDefault ? resolvers.filter(\.isDefault) : []
        if defaults.contains(where: { !Set(addresses($0.nameServers)).isDisjoint(with: vpn) }) { return .serverLeak }
        if defaults.contains(where: { resolver in
            domains(resolver.searchDomains).subtracting(physicalDomains).contains { search.contains($0) || CampusNetworkPolicy.isCWRUDomain($0) }
        }) { return .domainLeak }
        guard supplemental(resolvers.filter { !$0.isScoped }, retained: retained, servers: servers) else { return .mismatched }
        for resolver in resolvers where !resolver.isDefault && !resolver.nameServers.isEmpty {
            let domain = NetworkValidation.normalizedDomain(resolver.domain!)
            let ips = Set(addresses(resolver.nameServers))
            let kept = retained.contains { domain == $0 || domain.hasSuffix("." + $0) } && resolver.port == 53 && ips.isSubset(of: servers)
            let bootstrap = CampusNetworkPolicy.bootstrapDomains.contains(domain) && resolver.port == 53 && !ips.isEmpty
                && files.managed[domain].flatMap(ResolverDirectory.nameServers).map { ips.isSubset(of: $0) } == true
            let stale = !domains(resolver.searchDomains).isDisjoint(with: withdrawn)
                || (!bootstrap && !kept && (names.contains(domain) || !ips.isDisjoint(with: pending)))
            if stale && !files.independent.contains(where: { name, servers in
                NetworkValidation.normalizedDomain(name) == domain && ips.isSubset(of: Set(addresses(servers)))
            }) { return .mismatched }
        }
        return .matches
    }
}

package func converge(until deadline: ContinuousClock.Instant, clock: any SessionClock, wakeOn changes: AsyncStream<NetworkChange>,
                                    resample: Duration, consecutive: Int = 1, _ evaluate: () throws -> Bool) async throws -> Bool {
    let (wakes, trigger) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
    let notifications = Task {
        for await _ in changes { trigger.yield(()) }
    }
    defer { notifications.cancel(); trigger.finish() }
    var iterator = wakes.makeAsyncIterator(), count = 0
    var lastCounted: ContinuousClock.Instant?
    while true {
        try Task.checkCancellation()
        guard clock.now < deadline else { return false }
        let sample = try evaluate()
        let instant = clock.now
        guard instant < deadline else { return false }
        if !sample { count = 0; lastCounted = nil }
        else if lastCounted.map({ $0 + resample <= instant }) ?? true {
            count += 1
            if count == consecutive { return true }
            lastCounted = instant
        }
        let next = min(deadline, instant + resample)
        let timer = Task {
            try await clock.sleep(until: next)
            trigger.yield(())
        }
        _ = await iterator.next()
        timer.cancel()
        _ = await timer.result
    }
}
