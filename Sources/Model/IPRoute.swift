import Darwin
import Foundation

package struct CanonicalIPv4Route: Hashable, Sendable {
    package let networkAddress: UInt32
    package let prefixLength: Int
    package var addressString: String { IPRoute.ipv4String(fromAddress: networkAddress) }
    package var routeString: String { "\(addressString)/\(prefixLength)" }
}

package struct CanonicalIPv6Route: Hashable, Sendable {
    package let networkBytes: [UInt8]
    package let prefixLength: Int
    package var addressString: String {
        var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        return networkBytes.withUnsafeBytes { bytes in
            text.withUnsafeMutableBufferPointer { buffer in
                String(cString: inet_ntop(AF_INET6, bytes.baseAddress, buffer.baseAddress, socklen_t(buffer.count)))
            }
        }
    }
    package var routeString: String { "\(addressString)/\(prefixLength)" }

    fileprivate init(bytes: [UInt8], prefix: Int) {
        networkBytes = bytes
        prefixLength = prefix
    }
}

package enum IPRoute {
    package static func canonicalIPv4Address(_ address: String) -> UInt32? {
        var result = in_addr()
        guard address.utf8.count <= 15, !address.utf8.contains(0),
              inet_pton(AF_INET, address, &result) == 1 else { return nil }
        return UInt32(bigEndian: result.s_addr)
    }

    package static func ipv4String(fromAddress address: UInt32) -> String {
        [24, 16, 8, 0].map { String(UInt8(truncatingIfNeeded: address >> $0)) }.joined(separator: ".")
    }

    package static func ipv4Mask(prefixLength: Int) -> UInt32 { UInt32.max << (32 - prefixLength) }

    package static func canonicalIPv4(_ route: String) -> CanonicalIPv4Route? {
        let text = route.trimmingCharacters(in: .whitespacesAndNewlines)
        let fields = text.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
        let parts = fields[0].split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count <= 4, parts.allSatisfy({ octet in
            (1...3).contains(octet.utf8.count) && (octet.utf8.count == 1 || octet.first != "0")
        }) else { return nil }
        let expanded = (parts.map(String.init) + Array(repeating: "0", count: 4 - parts.count)).joined(separator: ".")
        guard let address = canonicalIPv4Address(expanded),
              let bits = fields.count == 1 ? parts.count * 8 : Int(fields[1]), (0...32).contains(bits) else { return nil }
        return CanonicalIPv4Route(networkAddress: address & ipv4Mask(prefixLength: bits), prefixLength: bits)
    }

    static func parseIPv6Address(_ literal: Substring) -> in6_addr? {
        let parts = literal.unicodeScalars.split(separator: "%", maxSplits: 1, omittingEmptySubsequences: false)
        guard parts.count == 1 || NetworkValidation.isSafeInterfaceName(String(parts[1])) else { return nil }
        let address = String(parts[0])
        var parsed = in6_addr()
        guard !address.utf8.contains(0), inet_pton(AF_INET6, address, &parsed) == 1 else { return nil }
        return parsed
    }

    package static func canonicalIPv6(_ route: String) -> CanonicalIPv6Route? {
        let text = route.trimmingCharacters(in: .whitespacesAndNewlines)
        let fields = (text == "default" ? "::/0" : text).split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
        guard let bits = fields.count == 1 ? 128 : Int(fields[1]), (0...128).contains(bits),
              let parsed = parseIPv6Address(fields[0]) else { return nil }
        let bytes = withUnsafeBytes(of: parsed) { raw in
            raw.enumerated().map { index, byte in byte & byteMask(bits - 8 * index) }
        }
        return CanonicalIPv6Route(bytes: bytes, prefix: bits)
    }

    private static func byteMask(_ bits: Int) -> UInt8 { UInt8.max << (8 - min(8, max(bits, 0))) }

    package static func ipv4Address(_ address: UInt32, isIn route: CanonicalIPv4Route) -> Bool {
        address & ipv4Mask(prefixLength: route.prefixLength) == route.networkAddress
    }

    package static func ipv4Route(_ route: CanonicalIPv4Route, contains candidate: CanonicalIPv4Route) -> Bool {
        candidate.prefixLength >= route.prefixLength && ipv4Address(candidate.networkAddress, isIn: route)
    }

    package static func ipv6Route(_ route: CanonicalIPv6Route, contains candidate: CanonicalIPv6Route) -> Bool {
        candidate.prefixLength >= route.prefixLength && route.networkBytes.indices.allSatisfy {
            candidate.networkBytes[$0] & byteMask(route.prefixLength - 8 * $0) == route.networkBytes[$0]
        }
    }

    package static func ipv6Address(_ address: String, isIn route: CanonicalIPv6Route) -> Bool {
        canonicalIPv6("\(address)/128").map { ipv6Route(route, contains: $0) } ?? false
    }

    package static func reverseResolverZone(forIPv4Address address: UInt32, prefixLength: Int) -> String? {
        guard (1...32).contains(prefixLength), prefixLength.isMultiple(of: 8) else { return nil }
        let octets = ipv4String(fromAddress: address).split(separator: ".")
        return octets.prefix(prefixLength / 8).reversed().joined(separator: ".") + ".in-addr.arpa"
    }

    package static func reverseResolverZone(forIPv6AddressBytes bytes: [UInt8], prefixLength: Int) -> String? {
        guard bytes.count == 16, (1...128).contains(prefixLength), prefixLength.isMultiple(of: 4) else { return nil }
        let digits = bytes.flatMap { [$0 >> 4, $0 & 15] }
        return digits.prefix(prefixLength / 4).reversed().map { String($0, radix: 16) }.joined(separator: ".") + ".ip6.arpa"
    }
}
