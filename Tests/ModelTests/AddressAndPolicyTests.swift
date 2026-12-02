import Model
import Testing

struct AddressAndPolicyTests {
    @Test func ipv4Prefixes() throws {
        let campus = try #require(IPRoute.canonicalIPv4(" 129.22 "))
        #expect(campus.routeString == "129.22.0.0/16")
        let subnet = try #require(IPRoute.canonicalIPv4("129.22.4.99/24"))
        #expect(subnet.routeString == "129.22.4.0/24")
        #expect(IPRoute.ipv4Route(campus, contains: subnet))
        #expect(!IPRoute.ipv4Route(subnet, contains: campus))
        let adjacent = try #require(IPRoute.canonicalIPv4("129.23/16"))
        #expect(!IPRoute.ipv4Route(campus, contains: adjacent))
        #expect(IPRoute.canonicalIPv4("255.255.255.255/0")?.routeString == "0.0.0.0/0")
        #expect(IPRoute.reverseResolverZone(forIPv4Address: subnet.networkAddress, prefixLength: 24) == "4.22.129.in-addr.arpa")
        #expect(IPRoute.reverseResolverZone(forIPv4Address: subnet.networkAddress, prefixLength: 23) == nil)
        for value in ["", "/0", "1.02", "1.2.3.256", "a.b", "1.2.3.4/33", "1.2.3.4\0/8"] {
            #expect(IPRoute.canonicalIPv4(value) == nil)
        }
    }

    @Test func ipv6Prefixes() throws {
        let subnet = try #require(IPRoute.canonicalIPv6("2001:db8:ffff::abcd%utun3/33"))
        #expect(subnet.routeString == "2001:db8:8000::/33")
        #expect(IPRoute.ipv6Address("2001:db8:a000::15", isIn: subnet))
        #expect(!IPRoute.ipv6Address("2001:db8:7fff::", isIn: subnet))
        let parent = try #require(IPRoute.canonicalIPv6("default"))
        #expect(parent.routeString == "::/0")
        #expect(IPRoute.ipv6Route(parent, contains: subnet))
        #expect(!IPRoute.ipv6Route(subnet, contains: parent))
        #expect(IPRoute.reverseResolverZone(forIPv6AddressBytes: subnet.networkBytes, prefixLength: 33) == nil)
        let nibble = try #require(IPRoute.canonicalIPv6("2606:ea00:1234::/36"))
        #expect(IPRoute.reverseResolverZone(forIPv6AddressBytes: nibble.networkBytes, prefixLength: 36) == "1.0.0.a.e.6.0.6.2.ip6.arpa")
        #expect(IPRoute.reverseResolverZone(forIPv6AddressBytes: [UInt8](repeating: 0, count: 8), prefixLength: 36) == nil)
        for value in ["2001::/129", "2001:::1", "::1\0%en0", "::/"] { #expect(IPRoute.canonicalIPv6(value) == nil) }
    }

    @Test func validationBounds() {
        #expect(NetworkValidation.isValidIPv4CIDR("255.255.255.255/32"))
        #expect(NetworkValidation.isValidIPv6CIDR("ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255/128"))
        for value in ["127.1", "192.0.2.1\0", "192.0.2.1/32", " 192.0.2.1"] { #expect(!NetworkValidation.isValidIPAddress(value)) }
        #expect(NetworkValidation.isValidIPv6Address("fe80::1%en0"))
        let scoped = "2001:db8::1234%" + String(repeating: "e", count: 30)
        #expect(NetworkValidation.isValidIPv6Address(scoped))
        #expect(!NetworkValidation.isValidIPv6Address(scoped + "e"))
        for value in ["::1\0junk", "2001:::abcd", "::1%", "::1%\u{301}bad", "::1%en0\ntext", "::1%../en0", "::1%en0%en1"] {
            #expect(!NetworkValidation.isValidIPv6Address(value))
            #expect(!NetworkValidation.isValidIPAddress(value))
            #expect(!NetworkValidation.isValidIPv6CIDR(value + "/128"))
            #expect(IPRoute.canonicalIPv6(value + "/128") == nil)
        }
        #expect(NetworkValidation.isValidIPv6CIDR(scoped + "/128"))
        #expect(!NetworkValidation.isValidIPv6CIDR(scoped + "/0128"))
        #expect(!NetworkValidation.isValidIPv4CIDR("255.255.255.255/032"))
        #expect(!NetworkValidation.isValidIPv4CIDR("1.2.3.4\0/32"))
        #expect(!NetworkValidation.isValidIPv4CIDR("1.2/16"))
        #expect(!NetworkValidation.isValidIPv6CIDR("::/129"))
        let label = String(repeating: "a", count: 63)
        let longest = [label, label, label, String(label.dropLast(2))].joined(separator: ".")
        #expect(NetworkValidation.isValidDomainName(longest))
        for name in ["", ".a", "a.", "a..b", "-a", "a-", "a_b", "a\0b", "é", label + "x", longest + "x"] {
            #expect(!NetworkValidation.isValidDomainName(name))
        }
        #expect(!NetworkValidation.isPrintable("host\u{85}"))
    }

    @Test func interfaceNamesAndZones() {
        let longest = String(repeating: "e", count: 32), zone = "utun1\u{0D4E} "
        for name in ["en0", "en0.20", "utun12345", "a.b_c-d", longest] {
            #expect(NetworkValidation.isSafeInterfaceName(name))
        }
        for name in [zone, "utun\u{212A}", "en0\u{0301}", "en\u{0660}", longest + "e", "-en0", ""] {
            #expect(!NetworkValidation.isSafeInterfaceName(name))
        }
        #expect(!NetworkValidation.isValidIPAddress("2001:abcd:1234:5678:9abc:def0::1234%" + zone))
        #expect(NetworkValidation.isValidIPAddress("fe80::1%utunK"))
        #expect(!NetworkValidation.isValidIPAddress("fe80::1%utun\u{212A}"))
        #expect(NetworkValidation.isNonPhysicalUplinkInterface("utun3"))
        #expect(NetworkValidation.isNonPhysicalUplinkInterface("utun10"))
        #expect(!NetworkValidation.isNonPhysicalUplinkInterface("utun\u{0663}"))
        #expect(!NetworkValidation.isNonPhysicalUplinkInterface("utun"))
    }

    @Test func domainNormalizationAndBoundaries() {
        #expect(NetworkValidation.normalizedDomain(" EXAMPLE.COM.\n") == "example.com")
        let unchanged = "\u{212A}\u{00A0}"
        #expect(NetworkValidation.normalizedDomain(unchanged).utf8.elementsEqual(unchanged.utf8))
        for name in ["case.edu", "x.case.edu", "x\u{0D4E}.case.edu"] {
            #expect(NetworkValidation.isDomain(name, under: "case.edu"))
        }
        #expect(!NetworkValidation.isDomain("xcase.edu", under: "case.edu"))
    }

    @Test func domainFoldIsIdempotent() {
        for (text, expected, campus) in [
            ("case.edu..", "case.edu..", false), ("case.edu.", "case.edu", true), ("case.edu", "case.edu", true),
            ("Case.Edu.. ", "case.edu..", false), ("case.edu. .", "case.edu. .", false), (".", "", false),
            ("\tCASE.EDU. ", "case.edu", true), (" CASE.EDU. ", "case.edu", true),
            ("x\u{0D4E}.case.edu.", "x\u{0D4E}.case.edu", true)
        ] {
            let folded = NetworkValidation.normalizedDomain(text)
            #expect(folded.utf8.elementsEqual(expected.utf8))
            #expect(NetworkValidation.normalizedDomain(folded).utf8.elementsEqual(folded.utf8))
            #expect(CampusNetworkPolicy.isCWRUDomain(text) == campus)
            #expect(CampusNetworkPolicy.isCWRUDomain(folded) == campus)
        }
    }

    @Test func campusPolicy() {
        let policy = CampusNetworkPolicy.fixed
        #expect(policy.ipv4Routes == ["129.22.0.0/16", "192.5.109.0/24", "192.5.110.0/24", "192.5.111.0/24", "192.5.112.0/24", "192.5.113.0/24"])
        #expect(policy.ipv6Routes == ["2606:ea00::/32"])
        #expect(policy.dnsServers == ["129.22.4.32", "129.22.104.132", "129.22.4.31", "129.22.104.25"])
        #expect(CampusNetworkPolicy.fixedHealthCheckHosts == ["129.22.4.32", "129.22.104.132"])
        #expect(CampusNetworkPolicy.bootstrapDomains == ["openvpn.com", "openvpn.net"])
        let domains = ["case.edu", "cwru.edu"] + (109...113).map { "\($0).5.192.in-addr.arpa" } + ["22.129.in-addr.arpa"]
        #expect(policy.resolverDomains(forIPv4Routes: policy.ipv4Routes, ipv6Routes: []) == domains)
        #expect(CampusNetworkPolicy.fixedResolverDomains == domains + ["0.0.a.e.6.0.6.2.ip6.arpa"])
        #expect(CampusNetworkPolicy.isCWRUDomain(" VPN.CASE.EDU "))
        #expect(!CampusNetworkPolicy.isCWRUDomain("notcase.edu"))
    }
}
