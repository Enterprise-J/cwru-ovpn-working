import Foundation

private struct JSONKey: CodingKey {
    let stringValue: String
    var intValue: Int? { nil }
    init(stringValue: String) { self.stringValue = stringValue }
    init?(intValue: Int) { return nil }
}

private func checkedKeys<K: CodingKey>(_ decoder: any Decoder, _ type: K.Type, context: String) throws -> KeyedDecodingContainer<K> {
    let keys = try decoder.container(keyedBy: JSONKey.self).allKeys
    let unknown = keys.map(\.stringValue).filter { K(stringValue: $0) == nil }.sorted()
    guard unknown.isEmpty else {
        let suffix = unknown.count == 1 ? "" : "s"
        throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath,
            debugDescription: "\(context) contains unsupported key\(suffix): \(unknown.joined(separator: ", "))"))
    }
    return try KeyedDecodingContainer(CheckedObject(base: decoder.container(keyedBy: type)))
}

package func strictContainer<K: CodingKey & CaseIterable>(_ decoder: any Decoder, keyedBy: K.Type, context: String) throws
    -> KeyedDecodingContainer<K> where K.AllCases.Element == K {
    try checkedKeys((decoder as? CheckedDecoder)?.base ?? decoder, keyedBy, context: context)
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
        try checkedKeys(base, type, context: codingPath.last?.stringValue ?? "JSON object")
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
        let bytes = try utf8(data)
        guard !bytes.contains(0) else {
            throw DecodingError.dataCorrupted(.init(codingPath: [], debugDescription: "Unexpected NUL in JSON text."))
        }
        let decoder = JSONDecoder()
        try rejectDuplicateKeys(in: bytes, using: decoder)
        return try decoder.decode(CheckedValue<T>.self, from: bytes).value
    }

    private static func utf8(_ data: Data) throws -> Data {
        let signature = Array(data.prefix(4))
        let (encoding, unitBytes): (String.Encoding, Int)
        switch signature {
        case [0, 0, 0xfe, 0xff], [0xff, 0xfe, 0, 0]: (encoding, unitBytes) = (.utf32, 4)
        case _ where signature.starts(with: [0xfe, 0xff]) || signature.starts(with: [0xff, 0xfe]): (encoding, unitBytes) = (.utf16, 2)
        case _ where signature.starts(with: [0, 0, 0]): (encoding, unitBytes) = (.utf32BigEndian, 4)
        case _ where signature.suffix(3).elementsEqual([0, 0, 0]): (encoding, unitBytes) = (.utf32LittleEndian, 4)
        case _ where signature.first == 0: (encoding, unitBytes) = (.utf16BigEndian, 2)
        case _ where signature.dropFirst().first == 0: (encoding, unitBytes) = (.utf16LittleEndian, 2)
        default: return data
        }
        guard data.count.isMultiple(of: unitBytes), let json = String(data: data, encoding: encoding) else {
            throw DecodingError.dataCorrupted(.init(codingPath: [], debugDescription: "Invalid JSON text encoding."))
        }
        return Data(json.utf8)
    }

    private static func rejectDuplicateKeys(in bytes: Data, using decoder: JSONDecoder) throws {
        var objects = [Set<String>]()
        var index = bytes.startIndex
        let invalid = DecodingError.dataCorrupted(.init(codingPath: [], debugDescription: "Invalid JSON object or string."))
        while index < bytes.endIndex {
            let start = index
            let byte = bytes[index]
            bytes.formIndex(after: &index)
            switch byte {
            case UInt8(ascii: "{"): objects.append([])
            case UInt8(ascii: "}"):
                guard objects.popLast() != nil else { throw invalid }
            case UInt8(ascii: "\""):
                while index < bytes.endIndex, bytes[index] != UInt8(ascii: "\"") {
                    if bytes[index] == UInt8(ascii: "\\") { bytes.formIndex(after: &index) }
                    if index < bytes.endIndex { bytes.formIndex(after: &index) }
                }
                guard index < bytes.endIndex else { throw invalid }
                bytes.formIndex(after: &index)
                let literal = bytes[start..<index]
                while index < bytes.endIndex && [9, 10, 13, 32].contains(bytes[index]) { bytes.formIndex(after: &index) }
                if index < bytes.endIndex, bytes[index] == UInt8(ascii: ":") {
                    guard !objects.isEmpty else { throw invalid }
                    let key = try decoder.decode(String.self, from: Data(literal))
                    guard objects[objects.count - 1].insert(key).inserted else {
                        throw DecodingError.dataCorrupted(.init(codingPath: [], debugDescription: "Duplicate JSON key: \(key)"))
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
