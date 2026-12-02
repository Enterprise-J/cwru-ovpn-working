import Foundation

package enum NetworkValidation {
    package static let maxIPv4CIDRLength = 18, maxIPv6CIDRLength = 49, maxIPAddressLength = 45
    package static let maxDomainNameLength = 253, maxDomainLabelLength = 63

    package static func isValidIPv4Address(_ value: String) -> Bool { IPRoute.canonicalIPv4Address(value) != nil }

    package static func isValidIPv6Address(_ value: String) -> Bool {
        value.utf8.count <= maxIPAddressLength && IPRoute.parseIPv6Address(value[...]) != nil
    }

    package static func isValidIPAddress(_ value: String) -> Bool { isValidIPv4Address(value) || isValidIPv6Address(value) }

    private static func validCIDR(_ text: String, maximum: Int, bits: Int, address: (String) -> Bool) -> Bool {
        guard text.utf8.count <= maximum else { return false }
        let fields = text.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
        return fields.count == 2 && Int(fields[1]).map { (0...bits).contains($0) } == true && address(String(fields[0]))
    }

    package static func isValidIPv4CIDR(_ value: String) -> Bool {
        validCIDR(value, maximum: maxIPv4CIDRLength, bits: 32, address: isValidIPv4Address)
    }

    package static func isValidIPv6CIDR(_ value: String) -> Bool {
        validCIDR(value, maximum: maxIPv6CIDRLength, bits: 128, address: isValidIPv6Address)
    }

    package static func isValidDomainName(_ value: String) -> Bool {
        guard value.utf8.count <= maxDomainNameLength else { return false }
        return value.split(separator: ".", omittingEmptySubsequences: false).allSatisfy { label in
            (1...maxDomainLabelLength).contains(label.utf8.count) && label.first != "-" && label.last != "-"
                && label.utf8.allSatisfy { byte in
                    (65...90).contains(byte) || (97...122).contains(byte) || (48...57).contains(byte) || byte == 45
                }
        }
    }

    package static func normalizedDomain(_ value: String) -> String {
        func whitespace(_ byte: UInt8) -> Bool { byte == 32 || (9...13).contains(byte) }
        var bytes = value.utf8.drop(while: whitespace)
        while let last = bytes.last, whitespace(last) { bytes = bytes.dropLast() }
        if bytes.last == 46 {
            let stem = bytes.dropLast()
            if stem.last.map({ $0 != 46 && !whitespace($0) }) ?? true { bytes = stem }
        }
        return String(decoding: bytes.map { (65...90).contains($0) ? $0 + 32 : $0 }, as: UTF8.self)
    }

    package static func isDomain(_ name: String, under zone: String) -> Bool {
        let bytes = name.utf8, suffix = ("." + zone).utf8
        return bytes.elementsEqual(zone.utf8) || bytes.suffix(suffix.count).elementsEqual(suffix)
    }

    package static func isSafeInterfaceName(_ value: String) -> Bool {
        let bytes = value.utf8
        return (1...32).contains(bytes.count) && bytes.first != 45 && bytes.allSatisfy {
            (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || $0 == 46 || $0 == 95 || $0 == 45
        }
    }

    package static func isNonPhysicalUplinkInterface(_ value: String) -> Bool {
        ["lo", "utun", "ppp", "awdl", "llw", "ap", "nan"].contains { prefix in
            let suffix = value.utf8.dropFirst(prefix.utf8.count)
            return value.utf8.starts(with: prefix.utf8) && !suffix.isEmpty && suffix.allSatisfy { (48...57).contains($0) }
        }
    }

    package static func isPrintable(_ value: String) -> Bool {
        value.unicodeScalars.allSatisfy { $0.properties.generalCategory != .control }
    }
}
