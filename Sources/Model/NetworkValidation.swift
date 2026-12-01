import Darwin
import Foundation

package enum NetworkValidation {
    package static let maxIPv4CIDRLength = 18, maxIPv6CIDRLength = 49, maxIPAddressLength = 45
    package static let maxDomainNameLength = 253, maxDomainLabelLength = 63

    package static func isValidIPv4Address(_ value: String) -> Bool { IPRoute.canonicalIPv4Address(value) != nil }

    package static func isValidIPv6Address(_ value: String) -> Bool {
        guard value.utf8.count <= maxIPAddressLength, !value.utf8.contains(0) else { return false }
        var address = in6_addr()
        return inet_pton(AF_INET6, value, &address) == 1
    }

    package static func isValidIPAddress(_ value: String) -> Bool { isValidIPv4Address(value) || isValidIPv6Address(value) }

    static func isValidDNSServer(_ value: String) -> Bool {
        guard isValidIPAddress(value) else { return false }
        guard let separator = value.firstIndex(of: "%") else { return true }
        return isSafeInterfaceName(String(value[value.index(after: separator)...]))
    }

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
        guard !value.isEmpty, value.utf8.count <= maxDomainNameLength else { return false }
        return value.split(separator: ".", omittingEmptySubsequences: false).allSatisfy { label in
            (1...maxDomainLabelLength).contains(label.utf8.count) && label.first != "-" && label.last != "-"
                && label.utf8.allSatisfy { byte in
                    (65...90).contains(byte) || (97...122).contains(byte) || (48...57).contains(byte) || byte == 45
                }
        }
    }

    package static func normalizedDomain(_ value: String) -> String {
        let lower = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return lower.hasSuffix(".") ? String(lower.dropLast()) : lower
    }

    package static func isSafeInterfaceName(_ value: String) -> Bool {
        !value.isEmpty && value.first != "-" && value.count <= 32
            && value.allSatisfy { $0.isLetter || $0.isNumber || "._-".contains($0) }
    }

    package static func isNonPhysicalUplinkInterface(_ value: String) -> Bool {
        ["lo", "utun", "ppp", "awdl", "llw", "ap", "nan"].contains { prefix in
            let suffix = value.dropFirst(prefix.count)
            return value.hasPrefix(prefix) && !suffix.isEmpty && suffix.allSatisfy(\.isNumber)
        }
    }

    package static func isPrintable(_ value: String) -> Bool {
        value.unicodeScalars.allSatisfy { $0.properties.generalCategory != .control }
    }
}
