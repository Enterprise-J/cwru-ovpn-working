import Darwin
import Foundation
import Model

package struct SystemFailure: MessageError, Equatable {
    package let code: Int32
    package var message: Message { "\(errno: code)" }
    package init(_ code: Int32 = errno) { self.code = code }
}

struct AccessFailure: MessageError {
    let message: Message
    init(_ message: Message) { self.message = message }
}

package enum FileIO {
    @discardableResult
    static func checked(_ result: Int32) throws -> Int32 {
        guard result != -1 else { throw SystemFailure() }
        return result
    }

    package static func withCleanup<T>(_ operation: () throws -> T, cleanup: () throws -> Void) throws -> T {
        let result = Result(catching: operation)
        let cleaned = Result(catching: cleanup)
        let value = try result.get()
        try cleaned.get()
        return value
    }

    static func info(_ descriptor: Int32) throws -> stat {
        var value = stat()
        try checked(fstat(descriptor, &value))
        return value
    }

    static func assertNoModifyingACL(_ descriptor: Int32) throws {
        guard let acl = acl_get_fd_np(descriptor, ACL_TYPE_EXTENDED) else {
            if errno == ENOENT { return }
            throw SystemFailure()
        }
        defer { acl_free(UnsafeMutableRawPointer(acl)) }
        let allowed = [ACL_READ_DATA, ACL_EXECUTE, ACL_READ_ATTRIBUTES, ACL_READ_EXTATTRIBUTES,
                       ACL_READ_SECURITY, ACL_SYNCHRONIZE].reduce(UInt64(0)) { $0 | UInt64($1.rawValue) }
        var position = ACL_FIRST_ENTRY.rawValue
        var entry: acl_entry_t?
        while acl_get_entry(acl, position, &entry) == 0 {
            position = ACL_NEXT_ENTRY.rawValue
            var tag = ACL_UNDEFINED_TAG
            try checked(acl_get_tag_type(entry, &tag))
            if tag == ACL_EXTENDED_ALLOW {
                var mask: acl_permset_mask_t = 0
                try checked(acl_get_permset_mask_np(entry, &mask))
                guard mask & ~allowed == 0 else { throw SystemFailure(EPERM) }
            }
        }
    }

    package static func readAll(from descriptor: Int32, maximumBytes: Int) throws -> Data {
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: min(16384, maximumBytes) + 1)
        while true {
            let count = read(descriptor, &buffer, min(buffer.count, maximumBytes - data.count + 1))
            if count < 0 {
                if errno == EINTR { continue }
                throw SystemFailure()
            }
            if count == 0 { return data }
            guard count <= maximumBytes - data.count else { throw SystemFailure(EFBIG) }
            data.append(buffer, count: count)
        }
    }

    package static func writeAll(_ data: Data, to descriptor: Int32) throws {
        try data.withUnsafeBytes { bytes in
            var offset = 0
            while offset < bytes.count {
                let written = write(descriptor, bytes.baseAddress! + offset, bytes.count - offset)
                if written < 0 {
                    if errno == EINTR { continue }
                    throw SystemFailure()
                }
                guard written > 0 else { throw SystemFailure(EIO) }
                offset += written
            }
        }
    }
}
