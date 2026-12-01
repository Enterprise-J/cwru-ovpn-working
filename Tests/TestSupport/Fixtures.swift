import Darwin
import Foundation
import Model
import Networking
import SystemAccess

package enum Fixtures {
    private static func temporaryRoot() throws -> (StateRoot, Account, URL) {
        let account = try Invoker.account(uid: geteuid())
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN))
        let length = confstr(_CS_DARWIN_USER_TEMP_DIR, &buffer, buffer.count)
        guard length > 0 else { throw SystemFailure() }
        guard length <= buffer.count else { throw SystemFailure(ENAMETOOLONG) }
        guard let physical = realpath(buffer, nil) else { throw SystemFailure() }
        defer { free(physical) }
        var template = (String(cString: physical) + "/cwru.XXXXXX").utf8CString
        let path = try template.withUnsafeMutableBufferPointer { bytes in
            guard let path = mkdtemp(bytes.baseAddress!) else { throw SystemFailure() }
            return String(cString: path)
        }
        let base = URL(filePath: path, directoryHint: .isDirectory)
        let root = StateRoot(stateDirectory: base.appending(path: "state"), lockFile: base.appending(path: "lock"),
                             helperDirectory: base.appending(path: "helper"), sudoersFile: base.appending(path: "sudoers"),
                             resolverDirectory: base.appending(path: "resolver"), systemOwner: FileOwner(uid: account.uid, gid: account.gid),
                             homeOverride: base)
        return (root, account, base)
    }

    package static func withRoot<T>(_ body: (StateRoot, Account) throws -> T) throws -> T {
        let (root, account, base) = try temporaryRoot()
        return try FileIO.withCleanup { try body(root, account) } cleanup: { try FileManager.default.removeItem(at: base) }
    }

    package static func withNetwork<T>(_ body: (StateRoot, Account, LifecycleLock, FakeSystemNetwork) async throws -> T) async throws -> T {
        let (root, account, base) = try temporaryRoot()
        let result: Result<T, any Error>
        do {
            let system = try FakeSystemNetwork(root: root)
            defer { system.record() }
            result = .success(try await body(root, account, LifecycleLock(in: root), system))
        }
        catch { result = .failure(error) }
        try FileManager.default.removeItem(at: base)
        return try result.get()
    }

    package static let tunnel = TunnelSnapshot(name: "utun3", index: 9, vpnIPv4: "129.22.1.9", vpnIPv6: nil, serverHost: "vpn.case.edu",
                                              serverIP: "129.22.3.4", dns: TunnelDNS(servers: [], searchDomains: []))
}
