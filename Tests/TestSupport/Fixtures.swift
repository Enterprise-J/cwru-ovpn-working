import Darwin
import Foundation
import Model
import Networking
import SystemAccess

package enum Fixtures {
    package static func entryIsAbsent(at path: String) throws -> Bool {
        try path.withCString { name in
            var info = stat()
            if lstat(name, &info) == 0 { return false }
            let code = errno
            guard code == ENOENT else { throw SystemFailure(code) }
            return true
        }
    }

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
        return try FileIO.withCleanup({ try result.get() }, cleanup: { try FileManager.default.removeItem(at: base) })
    }

    package static let tunnel = TunnelSnapshot(name: "utun3", index: 9, vpnIPv4: "129.22.1.9", vpnIPv6: nil, serverHost: "vpn.case.edu",
                                              serverIP: "129.22.3.4", dns: TunnelDNS(servers: [], searchDomains: []))
}

extension Fixtures {
    package static func makeDirectory(_ url: URL) throws {
        let path = directoryPath(url)
        guard try entryIsAbsent(at: path) else { return }
        try makeDirectory(url.deletingLastPathComponent())
        guard mkdir(path, 0o755) == 0 else { throw SystemFailure() }
        guard chmod(path, 0o755) == 0 else { throw SystemFailure() }
    }

    package static func write(_ data: Data, to url: URL) throws {
        let path = url.path(percentEncoded: false)
        var fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o644)
        let created = fd >= 0
        if !created {
            guard errno == EEXIST else { throw SystemFailure() }
            fd = open(path, O_WRONLY | O_TRUNC | O_CLOEXEC)
            guard fd >= 0 else { throw SystemFailure() }
        }
        try FileIO.withCleanup {
            if created, fchmod(fd, 0o644) != 0 { throw SystemFailure() }
            try FileIO.writeAll(data, to: fd)
        } cleanup: {
            guard close(fd) == 0 else { throw SystemFailure() }
        }
    }
}

extension Fixtures {
    package static let profile = """
    client
    dev tun
    remote 192.0.2.1 1194 udp
    <ca>
    -----BEGIN CERTIFICATE-----
    MIIBVDCB+6ADAgECAgEBMAoGCCqGSM49BAMCMBoxGDAWBgNVBAMMD0NXUlUgUzUg
    VGVzdCBDQTAeFw0yNjEyMDIxNDE3MThaFw0zNjExMjkxNDE3MThaMBoxGDAWBgNV
    BAMMD0NXUlUgUzUgVGVzdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABADF
    UdmxHKYtMRLCVdQNn6FMcv8mt/W+sk6gxa4LBB3R02pJQjlcrG+/1XECkRlcMaHm
    Mh9WNs/DblnLmAKvETWjMjAwMB0GA1UdDgQWBBQpkNvhDRt4rmguF9UUuGKZ0ojb
    6zAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIQDdV8lFh0HM20jq
    2TObtPNNogn4LGODd4CWqSKt5nVcmQIgO6DihHB4dbkLcHiLs/tCQduTy6+CiAqi
    CGaUOYVqO4g=
    -----END CERTIFICATE-----
    </ca>
    <cert>
    -----BEGIN CERTIFICATE-----
    MIIBaTCCAQ+gAwIBAgIBAjAKBggqhkjOPQQDAjAaMRgwFgYDVQQDDA9DV1JVIFM1
    IFRlc3QgQ0EwHhcNMjYxMjAyMTQxMzMyWhcNMzYxMTI5MTQxMzMyWjAeMRwwGgYD
    VQQDDBNDV1JVIFM1IFRlc3QgQ2xpZW50MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcD
    QgAEZh0pgSmjOFRMvSdpw1KHKHtURjJEwA2z6Lpvbkd+bB70rOfJ0j4aocg+fvHt
    /fsjSJy8LClRiXS9HhkskZV9NqNCMEAwHQYDVR0OBBYEFAccL1L7ZfBdjshJh51n
    TwVGvANwMB8GA1UdIwQYMBaAFCmQ2+ENG3iuaC4X1RS4YpnSiNvrMAoGCCqGSM49
    BAMCA0gAMEUCIQCenszndibTop3VHd2Mzgw6Vkmr10RhSwdslsGhnCgxxwIgJVTa
    f3H8EviqqHx6OYHypFYZ1IWjR9DTVknugNl44RU=
    -----END CERTIFICATE-----
    </cert>
    <key>
    -----BEGIN EC PRIVATE KEY-----
    MHcCAQEEIGAkAkHUkpCzw93T7QtDfFl+8lKojOPDy5WoroFIWenioAoGCCqGSM49
    AwEHoUQDQgAEZh0pgSmjOFRMvSdpw1KHKHtURjJEwA2z6Lpvbkd+bB70rOfJ0j4a
    ocg+fvHt/fsjSJy8LClRiXS9HhkskZV9Ng==
    -----END EC PRIVATE KEY-----
    </key>
    """
}

package actor CoreScope {
    package static let shared = CoreScope()
    private var occupied = false
    private var waiting = [CheckedContinuation<Void, Never>]()

    package func run(_ body: @Sendable () async throws -> Void) async rethrows {
        if occupied {
            await withCheckedContinuation { waiting.append($0) }
        } else {
            occupied = true
        }
        defer {
            if waiting.isEmpty { occupied = false }
            else { waiting.removeFirst().resume() }
        }
        try await body()
    }
}
