import Foundation
import MachO
import Model

package enum ExecutableTrust {
    private static let dependencies: Set<UInt32> = [
        UInt32(LC_LOAD_DYLIB), UInt32(LC_LOAD_WEAK_DYLIB), UInt32(LC_REEXPORT_DYLIB),
        UInt32(LC_LOAD_UPWARD_DYLIB), UInt32(LC_LAZY_LOAD_DYLIB)
    ]
    private static let required = dependencies.union([
        UInt32(LC_DYLD_INFO_ONLY), UInt32(LC_DYLD_EXPORTS_TRIE), UInt32(LC_DYLD_CHAINED_FIXUPS),
        UInt32(LC_MAIN), UInt32(LC_RPATH)
    ])

    package static func validate(_ data: Data) throws {
        let invalid = InstallFailure("Could not validate the executable for passwordless installation.")
        try data.withUnsafeBytes { (bytes: UnsafeRawBufferPointer) in
            func word(_ index: Int) -> UInt32 {
                UInt32(littleEndian: bytes.loadUnaligned(fromByteOffset: index, as: UInt32.self))
            }
            guard (32...AppIdentity.maximumExecutableBytes).contains(bytes.count), word(0) == MH_MAGIC_64,
                  word(4) == UInt32(CPU_TYPE_ARM64), word(12) == MH_EXECUTE else { throw invalid }
            let count = Int(word(16)), size = Int(word(20))
            guard size <= bytes.count - 32, count > 0, count <= size / 8 else { throw invalid }
            var cursor = 32, foundLoader = false
            let end = cursor + size
            for _ in 0..<count {
                guard end - cursor >= 8 else { throw invalid }
                let kind = word(cursor), length = Int(word(cursor + 4))
                guard length >= 8, length.isMultiple(of: 8), length <= end - cursor,
                      kind & UInt32(LC_REQ_DYLD) == 0 || required.contains(kind) else { throw invalid }
                defer { cursor += length }
                if kind == LC_DYLD_ENVIRONMENT {
                    throw InstallFailure("Passwordless installation refuses the dynamic loader path \"embedded loader environment\".")
                }
                let library = dependencies.contains(kind)
                guard library || kind == LC_RPATH || kind == LC_LOAD_DYLINKER else { continue }
                let minimum = library ? 24 : 12
                guard length >= minimum else { throw invalid }
                let start = Int(word(cursor + 8))
                guard (minimum..<length).contains(start) else { throw invalid }
                let field = bytes[(cursor + start)..<(cursor + length)]
                guard let zero = field.firstIndex(of: 0), zero != field.startIndex,
                      let path = String(validating: field[..<zero], as: UTF8.self) else { throw invalid }
                if library {
                    let raw = path.utf8
                    let parts = raw.dropFirst().split(separator: 47, omittingEmptySubsequences: false)
                    guard raw.starts(with: "/usr/lib/".utf8) || raw.starts(with: "/System/Library/".utf8),
                          parts.allSatisfy({ !$0.isEmpty && !$0.elementsEqual(".".utf8) && !$0.elementsEqual("..".utf8) }) else {
                        throw InstallFailure("Passwordless installation requires statically linked third-party libraries. Unsupported dependency.")
                    }
                } else {
                    guard kind == LC_LOAD_DYLINKER, !foundLoader, path.utf8.elementsEqual("/usr/lib/dyld".utf8) else {
                        throw InstallFailure("Passwordless installation refuses the dynamic loader path.")
                    }
                    foundLoader = true
                }
            }
            guard foundLoader, cursor == end else { throw invalid }
        }
    }
}
