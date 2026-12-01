import Darwin
import Foundation
import SystemAccess

package enum Fixtures {
    package static func withRoot<T>(_ body: (StateRoot, Account) throws -> T) throws -> T {
        let account = try Invoker.account(uid: geteuid())
        var template = account.home.appending(path: "Library/Caches/cwru-test.XXXXXX").path.utf8CString
        let path = try template.withUnsafeMutableBufferPointer { bytes in
            guard let path = mkdtemp(bytes.baseAddress!) else { throw SystemFailure() }
            return String(cString: path)
        }
        let base = URL(filePath: path, directoryHint: .isDirectory)
        let root = StateRoot(stateDirectory: base.appending(path: "state"), lockFile: base.appending(path: "lock"),
                             helperDirectory: base.appending(path: "helper"), sudoersFile: base.appending(path: "sudoers"),
                             resolverDirectory: base.appending(path: "resolver"), systemOwner: FileOwner(uid: account.uid, gid: account.gid),
                             homeOverride: base)
        let result = Result { try body(root, account) }
        try FileManager.default.removeItem(at: base)
        return try result.get()
    }
}
