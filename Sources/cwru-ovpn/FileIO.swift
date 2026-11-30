import Darwin
import Foundation

enum FileIO {
    static func assertNoModifyingACL(_ acl: acl_t?, path: String) throws {
        guard let acl else {
            guard errno == ENOENT else { throw failure("Failed to inspect the access control list of \(path)", errno) }
            return
        }
        defer { acl_free(UnsafeMutableRawPointer(acl)) }
        let modifying = [ACL_WRITE_DATA, ACL_APPEND_DATA, ACL_DELETE, ACL_DELETE_CHILD, ACL_WRITE_ATTRIBUTES,
                         ACL_WRITE_EXTATTRIBUTES, ACL_WRITE_SECURITY, ACL_CHANGE_OWNER]
        var entry: acl_entry_t?
        var position = ACL_FIRST_ENTRY.rawValue
        while acl_get_entry(acl, position, &entry) == 0 {
            position = ACL_NEXT_ENTRY.rawValue
            var tag = ACL_UNDEFINED_TAG
            var permissions: acl_permset_t?
            guard acl_get_tag_type(entry, &tag) == 0, acl_get_permset(entry, &permissions) == 0 else {
                throw failure("Failed to read the access control list of \(path)", errno)
            }
            if tag == ACL_EXTENDED_ALLOW, modifying.contains(where: { acl_get_perm_np(permissions, $0) == 1 }) {
                throw posixError(EPERM, "Refusing \(path): an access control entry grants modification rights.")
            }
        }
    }

    static func readAll(from fileDescriptor: Int32, maximumBytes: Int) throws -> Data {
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            let bytesRead = buffer.withUnsafeMutableBytes { read(fileDescriptor, $0.baseAddress, $0.count) }
            if bytesRead == 0 {
                return data
            }
            if bytesRead < 0 {
                if errno == EINTR {
                    continue
                }
                throw failure("Read failed", errno)
            }
            guard data.count + bytesRead <= maximumBytes else {
                throw posixError(EFBIG, "Refusing to read more than \(maximumBytes) bytes.")
            }
            data.append(buffer, count: bytesRead)
        }
    }

    static func writeAll(_ data: Data, to fileDescriptor: Int32) throws {
        try data.withUnsafeBytes { bytes in
            var written = 0
            while written < bytes.count {
                let result = write(fileDescriptor, bytes.baseAddress!.advanced(by: written), bytes.count - written)
                if result < 0 {
                    if errno == EINTR {
                        continue
                    }
                    throw failure("Write failed", errno)
                }
                guard result > 0 else {
                    throw posixError(EIO, "Write made no progress.")
                }
                written += result
            }
        }
    }

    static func posixError(_ code: Int32, _ message: String? = nil) -> POSIXError {
        let errorCode = POSIXErrorCode(rawValue: code) ?? .EIO
        guard let message else {
            return POSIXError(errorCode)
        }
        return POSIXError(errorCode, userInfo: [NSLocalizedDescriptionKey: message])
    }

    static func failure(_ context: String, _ code: Int32) -> POSIXError {
        posixError(code, "\(context): \(String(cString: strerror(code)))")
    }

    static func octal(_ mode: mode_t) -> String {
        String(format: "%03o", Int(mode & 0o7777))
    }
}
