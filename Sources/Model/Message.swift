import Foundation

package protocol MessageError: Error {
    var message: Message { get }
}

package struct Message: Codable, Equatable, Sendable, ExpressibleByStringInterpolation, CustomStringConvertible {
    package static let maximumBytes = 1024
    package let text: String
    package var description: String { text }

    package init(stringLiteral value: StaticString) {
        self = "\(value)"
    }

    package init(stringInterpolation: Interpolation) {
        var remaining = Self.maximumBytes
        text = String(stringInterpolation.text.unicodeScalars.prefix {
            remaining -= UTF8.width($0)
            return remaining >= 0
        })
    }

    package init(_ error: any Error) {
        if let failure = error as? any MessageError {
            self = failure.message
        } else if error._domain == NSPOSIXErrorDomain, let number = Int32(exactly: error._code) {
            self = "\(errno: number)"
        } else {
            self = "System error \(error._code)."
        }
    }

    package init(from decoder: any Decoder) throws {
        let value = try decoder.singleValueContainer().decode(String.self)
        guard value.utf8.count <= Self.maximumBytes, NetworkValidation.isPrintable(value) else {
            throw JSONFault.invalid
        }
        text = value
    }

    package func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(text)
    }

    package struct Interpolation: StringInterpolationProtocol {
        fileprivate var text = ""

        package init(literalCapacity: Int, interpolationCount: Int) {}
        package mutating func appendLiteral(_ literal: StaticString) { text += literal.description }
        package mutating func appendInterpolation(_ value: Message) { text += value.text }
        package mutating func appendInterpolation(_ value: StaticString) { appendLiteral(value) }
        package mutating func appendInterpolation(_ value: some BinaryInteger) { text += String(value) }
        package mutating func appendInterpolation(_ value: UUID) { text += value.uuidString }
        package mutating func appendInterpolation<F: FormatStyle>(_ value: Date, format: F) where F.FormatInput == Date, F.FormatOutput == String {
            text += format.format(value)
        }

        package mutating func appendInterpolation(address value: String) {
            let valid = NetworkValidation.isValidIPAddress(value) || NetworkValidation.isValidIPv4CIDR(value) || NetworkValidation.isValidIPv6CIDR(value)
            text += valid ? value : "?"
        }

        package mutating func appendInterpolation(host value: String) {
            text += NetworkValidation.isValidDomainName(value) || NetworkValidation.isValidIPAddress(value) ? value : "?"
        }

        package mutating func appendInterpolation(interface value: String) {
            text += NetworkValidation.isSafeInterfaceName(value) ? value : "?"
        }

        package mutating func appendInterpolation(path value: String) {
            text += !value.isEmpty && value.utf8.count <= Message.maximumBytes && NetworkValidation.isPrintable(value) ? value : "?"
        }

        package mutating func appendInterpolation(event value: String) {
            let valid = (1...32).contains(value.utf8.count) && value.utf8.allSatisfy { (65...90).contains($0) || (48...57).contains($0) || $0 == 95 }
            text += valid ? value : "?"
        }

        package mutating func appendInterpolation(errno value: Int32) { text += String(cString: strerror(value)) }
    }
}
