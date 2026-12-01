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
        text = Self.boundedPrefix(of: stringInterpolation.text)
    }

    private static func boundedPrefix(of value: String) -> String {
        var remaining = maximumBytes
        return String(value.unicodeScalars.prefix {
            remaining -= UTF8.width($0)
            return remaining >= 0 && $0.properties.generalCategory != .control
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
        guard Self.boundedPrefix(of: value) == value else {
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
        package mutating func appendInterpolation(_ value: Date) { text += value.formatted(.iso8601) }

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
            text += !value.isEmpty && Message.boundedPrefix(of: value) == value ? value : "?"
        }

        package mutating func appendInterpolation(event value: String) {
            let valid = (1...32).contains(value.utf8.count) && value.utf8.allSatisfy { (65...90).contains($0) || (48...57).contains($0) || $0 == 95 }
            text += valid ? value : "?"
        }

        package mutating func appendInterpolation(errno value: Int32) {
            var buffer = [UInt8](repeating: 0, count: 256)
            strerror_r(value, &buffer, buffer.count)
            text += String(decoding: buffer.prefix { $0 != 0 }, as: UTF8.self)
        }
    }
}
