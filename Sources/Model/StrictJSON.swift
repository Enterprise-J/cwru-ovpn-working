import Foundation

package enum JSONFault: MessageError, Equatable {
    case encoding, duplicateKey, unsupportedKey, invalid

    package var message: Message {
        switch self {
        case .encoding: "The text is not UTF-8 JSON."
        case .duplicateKey: "A key appears twice in one JSON object."
        case .unsupportedKey: "The JSON text has a key or a case that is not supported."
        case .invalid: "The JSON text is malformed, or a value in it is missing or not valid."
        }
    }
}

private struct JSONKey: CodingKey {
    let stringValue: String
    var intValue: Int? { nil }
    init(stringValue: String) { self.stringValue = stringValue }
    init?(intValue: Int) { return nil }
}

private func checkedKeys<K: CodingKey>(_ decoder: any Decoder, _ type: K.Type) throws -> KeyedDecodingContainer<K> {
    let keys = try decoder.container(keyedBy: JSONKey.self).allKeys
    guard keys.allSatisfy({ K(stringValue: $0.stringValue) != nil }) else { throw JSONFault.unsupportedKey }
    return try KeyedDecodingContainer(CheckedObject(base: decoder.container(keyedBy: type)))
}

package func strictContainer<K: CodingKey & CaseIterable>(_ decoder: any Decoder, keyedBy: K.Type) throws
    -> KeyedDecodingContainer<K> where K.AllCases.Element == K {
    try checkedKeys((decoder as? CheckedDecoder)?.base ?? decoder, keyedBy)
}

private struct CheckedValue<T: Decodable>: Decodable {
    let value: T
    init(from decoder: any Decoder) throws {
        if T.self == URL.self || T.self == Data.self {
            value = try decoder.singleValueContainer().decode(T.self)
        } else {
            value = try T(from: CheckedDecoder(base: decoder))
        }
    }
}

private struct CheckedDecoder: Decoder {
    let base: any Decoder
    var codingPath: [any CodingKey] { base.codingPath }
    var userInfo: [CodingUserInfoKey: Any] { base.userInfo }
    func container<K: CodingKey>(keyedBy type: K.Type) throws -> KeyedDecodingContainer<K> {
        try checkedKeys(base, type)
    }
    func singleValueContainer() throws -> any SingleValueDecodingContainer { try CheckedScalar(base: base.singleValueContainer()) }
    func unkeyedContainer() throws -> any UnkeyedDecodingContainer { try CheckedArray(base: base.unkeyedContainer()) }
}

private struct CheckedScalar: SingleValueDecodingContainer {
    let base: any SingleValueDecodingContainer
    var codingPath: [any CodingKey] { base.codingPath }
    func decodeNil() -> Bool { base.decodeNil() }
    func decode(_ type: Bool.Type) throws -> Bool { try base.decode(type) }
    func decode(_ type: String.Type) throws -> String { try base.decode(type) }
    func decode(_ type: Int.Type) throws -> Int { try base.decode(type) }
    func decode(_ type: Int8.Type) throws -> Int8 { try base.decode(type) }
    func decode(_ type: Int16.Type) throws -> Int16 { try base.decode(type) }
    func decode(_ type: Int32.Type) throws -> Int32 { try base.decode(type) }
    func decode(_ type: Int64.Type) throws -> Int64 { try base.decode(type) }
    func decode(_ type: Int128.Type) throws -> Int128 { try base.decode(type) }
    func decode(_ type: UInt.Type) throws -> UInt { try base.decode(type) }
    func decode(_ type: UInt8.Type) throws -> UInt8 { try base.decode(type) }
    func decode(_ type: UInt16.Type) throws -> UInt16 { try base.decode(type) }
    func decode(_ type: UInt32.Type) throws -> UInt32 { try base.decode(type) }
    func decode(_ type: UInt64.Type) throws -> UInt64 { try base.decode(type) }
    func decode(_ type: UInt128.Type) throws -> UInt128 { try base.decode(type) }
    func decode(_ type: Float.Type) throws -> Float { try base.decode(type) }
    func decode(_ type: Double.Type) throws -> Double { try base.decode(type) }
    func decode<T: Decodable>(_ type: T.Type) throws -> T { try base.decode(CheckedValue<T>.self).value }
}

private struct CheckedObject<Key: CodingKey>: KeyedDecodingContainerProtocol {
    let base: KeyedDecodingContainer<Key>
    var allKeys: [Key] { base.allKeys }
    var codingPath: [any CodingKey] { base.codingPath }
    func contains(_ key: Key) -> Bool { base.contains(key) }
    func decodeNil(forKey key: Key) throws -> Bool { try base.decodeNil(forKey: key) }
    func decode<T: Decodable>(_ type: T.Type, forKey key: Key) throws -> T {
        try base.decode(CheckedValue<T>.self, forKey: key).value
    }
    func superDecoder(forKey key: Key) throws -> any Decoder { try CheckedDecoder(base: base.superDecoder(forKey: key)) }
    func superDecoder() throws -> any Decoder { try CheckedDecoder(base: base.superDecoder()) }
    func nestedContainer<K: CodingKey>(keyedBy type: K.Type, forKey key: Key) throws -> KeyedDecodingContainer<K> {
        try superDecoder(forKey: key).container(keyedBy: type)
    }
    func nestedUnkeyedContainer(forKey key: Key) throws -> any UnkeyedDecodingContainer {
        try superDecoder(forKey: key).unkeyedContainer()
    }
}

private struct CheckedArray: UnkeyedDecodingContainer {
    var base: any UnkeyedDecodingContainer
    var codingPath: [any CodingKey] { base.codingPath }
    var isAtEnd: Bool { base.isAtEnd }
    var count: Int? { base.count }
    var currentIndex: Int { base.currentIndex }
    mutating func decodeNil() throws -> Bool { try base.decodeNil() }
    mutating func decode<T: Decodable>(_ type: T.Type) throws -> T { try base.decode(CheckedValue<T>.self).value }
    mutating func superDecoder() throws -> any Decoder { try CheckedDecoder(base: base.superDecoder()) }
    mutating func nestedContainer<K: CodingKey>(keyedBy type: K.Type) throws -> KeyedDecodingContainer<K> {
        try superDecoder().container(keyedBy: type)
    }
    mutating func nestedUnkeyedContainer() throws -> any UnkeyedDecodingContainer { try superDecoder().unkeyedContainer() }
}

package enum StrictJSON {
    package static func encode<T: Encodable>(_ value: T) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(value)
    }

    package static func decode<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
        guard !data.contains(0) else { throw JSONFault.encoding }
        let decoder = JSONDecoder()
        do {
            try rejectDuplicateKeys(in: data, using: decoder)
            return try decoder.decode(CheckedValue<T>.self, from: data).value
        } catch let fault as any MessageError {
            throw fault
        } catch {
            throw JSONFault.invalid
        }
    }

    private static func rejectDuplicateKeys(in bytes: Data, using decoder: JSONDecoder) throws {
        var objects = [Set<String>]()
        var index = bytes.startIndex
        let whitespace: [UInt8] = [9, 10, 13, 32]
        var afterComma = false
        while index < bytes.endIndex {
            let start = index
            let byte = bytes[index]
            bytes.formIndex(after: &index)
            if whitespace.contains(byte) { continue }
            if afterComma && (byte == UInt8(ascii: "}") || byte == UInt8(ascii: "]")) { throw JSONFault.invalid }
            afterComma = byte == UInt8(ascii: ",")
            switch byte {
            case UInt8(ascii: "{"): objects.append([])
            case UInt8(ascii: "}"):
                guard objects.popLast() != nil else { throw JSONFault.invalid }
            case UInt8(ascii: "\""):
                while index < bytes.endIndex, bytes[index] != UInt8(ascii: "\"") {
                    if bytes[index] == UInt8(ascii: "\\") { bytes.formIndex(after: &index) }
                    if index < bytes.endIndex { bytes.formIndex(after: &index) }
                }
                guard index < bytes.endIndex else { throw JSONFault.invalid }
                bytes.formIndex(after: &index)
                let literal = bytes[start..<index]
                while index < bytes.endIndex && whitespace.contains(bytes[index]) { bytes.formIndex(after: &index) }
                if index < bytes.endIndex, bytes[index] == UInt8(ascii: ":") {
                    guard !objects.isEmpty else { throw JSONFault.invalid }
                    let key = try decoder.decode(String.self, from: Data(literal))
                    guard objects[objects.count - 1].insert(key).inserted else {
                        throw JSONFault.duplicateKey
                    }
                }
            default: break
            }
        }
    }
}

extension Sequence where Element: Hashable {
    package func uniqued() -> [Element] {
        var seen = Set<Element>()
        return filter { seen.insert($0).inserted }
    }
}
