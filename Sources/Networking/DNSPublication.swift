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
                    guard list[current].nameServers.count < 32 else { throw parseFailure }
                    list[current].nameServers.append(string)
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
        for index in list.indices {
            guard let servers = checkedAddresses(list[index].nameServers) else { throw parseFailure }
            list[index].nameServers = servers
        }
        return list.filter { !$0.isDefault || !$0.nameServers.isEmpty || !$0.searchDomains.isEmpty }
    }

    enum Identity: Hashable {
        case ipv4(UInt32)
        case ipv6([UInt8], zone: String?)
    }

    private typealias Address = (identity: Identity, spelling: String)

    private static func address(_ ip: String) -> Address? {
        if let value = IPRoute.canonicalIPv4Address(ip) { return (.ipv4(value), IPRoute.ipv4String(fromAddress: value)) }
        guard NetworkValidation.isValidIPv6Address(ip) else { return nil }
        let route = IPRoute.canonicalIPv6(ip)!
        let zone = ip.unicodeScalars.firstIndex(of: "%").map { String(ip.unicodeScalars[$0...].dropFirst()) }
        let canonical = route.addressString + (zone.map { "%" + $0 } ?? "")
        return (.ipv6(route.networkBytes, zone: zone), canonical.utf8.count <= NetworkValidation.maxIPAddressLength ? canonical : ip)
    }

    private static func spellings(_ parsed: [Address]) -> [String] {
        var seen = Set<Identity>()
        return parsed.compactMap { seen.insert($0.identity).inserted ? $0.spelling : nil }
    }

    static func addresses(_ ips: [String]) -> [String] {
        spellings(ips.compactMap(address))
    }

    static func identities(_ ips: [String]) -> [Identity] {
        ips.compactMap { address($0)?.identity }
    }

    private static func checked(_ ips: [String]) -> [Address]? {
        let parsed = ips.compactMap(address)
        return parsed.count == ips.count ? parsed : nil
    }

    static func checkedAddresses(_ ips: [String]) -> [String]? {
        checked(ips).map(spellings)
    }

    private static func checkedIdentities(_ ips: [String]) -> Set<Identity>? {
        checked(ips).map { Set($0.map(\.identity)) }
    }

    private struct Publication {
        let isDefault: Bool, isScoped: Bool, port: Int
        let domain: String?, searchDomains: [String], servers: Set<Identity>
    }

    private static func publications(_ resolvers: [ActiveDNSResolver]) -> [Publication]? {
        var result = [Publication]()
        for resolver in resolvers {
            guard let servers = checkedIdentities(resolver.nameServers) else { return nil }
            result.append(Publication(isDefault: resolver.isDefault, isScoped: resolver.isScoped, port: resolver.port,
                                      domain: resolver.domain.map(NetworkValidation.normalizedDomain),
                                      searchDomains: resolver.searchDomains.map(NetworkValidation.normalizedDomain), servers: servers))
        }
        return result
    }

    static func admittedDomains(_ strings: [String]) -> [String] {
        strings.map(NetworkValidation.normalizedDomain).filter(NetworkValidation.isValidDomainName)
    }

    private static func domains(_ strings: [String]) -> Set<String> { Set(admittedDomains(strings)) }

    private static func supplemental(_ publications: [Publication], retained: Set<String>, servers: Set<Identity>) -> Bool {
        let present = Set(publications.filter { !$0.servers.isEmpty }.compactMap(\.domain))
        return retained.isSubset(of: present) && publications.allSatisfy { resolver in
            guard let domain = resolver.domain,
                  retained.contains(where: { NetworkValidation.isDomain(domain, under: $0) }) else { return true }
            return resolver.port == 53 && !resolver.servers.isEmpty && resolver.servers.isSubset(of: servers)
        }
    }

    enum Full { case matches, missingDefaultResolver, mismatched }

    static func full(_ resolvers: [ActiveDNSResolver], policyServers: [String], pushedServers: [String], servers: [String],
                     domains forward: [String], throughTunnel: (String) -> Bool) -> Full {
        guard checked(policyServers) != nil, checked(pushedServers) != nil, let expected = checkedIdentities(servers),
              let published = publications(resolvers) else { return .mismatched }
        let ordinary = published.filter { !$0.isScoped }, defaults = ordinary.filter(\.isDefault)
        guard !expected.isEmpty, defaults.allSatisfy({ $0.port == 53 && !$0.servers.isEmpty && $0.servers.isSubset(of: expected) }),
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
        guard let servers = checkedIdentities(policy.dnsServers), let pushed = checkedIdentities(vpnServers),
              let withdrawal = checkedIdentities(pendingServers), let published = publications(resolvers) else { return .mismatched }
        let baseline = Set(identities(baselineServers)), physicalDomains = domains(baselineDomains + dhcpDomains)
        let pending = withdrawal.subtracting(baseline)
        let vpn = servers.union(identities(CampusNetworkPolicy.fixedDNSServers)).union(pushed).union(pending).subtracting(baseline)
        let search = domains(known + CampusNetworkPolicy.fixedDNSDomains + vpnDomains + pendingDomains)
        let withdrawn = domains(pendingDomains).subtracting(physicalDomains)
        let bootstrapDomains = domains(CampusNetworkPolicy.bootstrapDomains)
        let retained = domains(retained), names = domains(known + CampusNetworkPolicy.fixedResolverDomains).union(bootstrapDomains)
        let defaults = checkDefault ? published.filter(\.isDefault) : []
        if defaults.contains(where: { !$0.servers.isDisjoint(with: vpn) }) { return .serverLeak }
        if defaults.contains(where: { resolver in
            resolver.searchDomains.contains { !physicalDomains.contains($0) && (search.contains($0) || CampusNetworkPolicy.isCWRUDomain($0)) }
        }) { return .domainLeak }
        guard supplemental(published.filter { !$0.isScoped }, retained: retained, servers: servers) else { return .mismatched }
        for resolver in published where !resolver.isDefault && !resolver.servers.isEmpty {
            let domain = resolver.domain!, ips = resolver.servers
            let kept = retained.contains { NetworkValidation.isDomain(domain, under: $0) } && resolver.port == 53 && ips.isSubset(of: servers)
            let bootstrap = bootstrapDomains.contains(domain) && resolver.port == 53
                && files.managed[domain].map { ips.isSubset(of: identities(ResolverDirectory.nameServers(in: $0))) } == true
            let stale = resolver.searchDomains.contains(where: withdrawn.contains)
                || (!bootstrap && !kept && (names.contains(domain) || !ips.isDisjoint(with: pending)))
            if stale && !files.independent.contains(where: { name, servers in
                NetworkValidation.normalizedDomain(name) == domain && ips.isSubset(of: identities(servers))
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
