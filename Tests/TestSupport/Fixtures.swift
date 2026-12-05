import Darwin
import Foundation
import MachO.dyld.utils
import Model
import Networking
import SystemAccess

package enum Fixtures {
    package static func releasedLock(in root: StateRoot) async throws -> LifecycleLock {
        let deadline = ContinuousClock.now + .seconds(10)
        repeat {
            do { return try LifecycleLock(in: root) }
            catch LifecycleLockError.busy {
                try await ContinuousClock().sleep(until: min(.now + .milliseconds(1), deadline))
            }
        } while ContinuousClock.now < deadline
        throw LifecycleLockError.busy
    }

    package static func socketPair() throws -> (Int32, Int32) {
        var fds: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0 else { throw SystemFailure() }
        for fd in fds {
            guard fcntl(fd, F_SETFD, FD_CLOEXEC) != -1 else {
                let failure = SystemFailure()
                fds.forEach { close($0) }
                throw failure
            }
        }
        return (fds[0], fds[1])
    }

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

extension Fixtures {
    package static func harnessRoot(at base: URL) throws -> StateRoot {
        var info = stat()
        guard lstat(directoryPath(base), &info) == 0 else { throw SystemFailure() }
        return StateRoot(stateDirectory: base.appending(path: "state"), lockFile: base.appending(path: "lock"),
                         helperDirectory: base.appending(path: "helper"), sudoersFile: base.appending(path: "sudoers"),
                         resolverDirectory: base.appending(path: "resolver"), systemOwner: FileOwner(uid: info.st_uid, gid: info.st_gid),
                         homeOverride: base)
    }

    package static func waitForFile(_ url: URL) async throws {
        try await waitForChange(in: url.deletingLastPathComponent()) { try !entryIsAbsent(at: url.path(percentEncoded: false)) }
    }

    package static func waitForChange(in directory: URL, until deadline: ContinuousClock.Instant = .now + .seconds(30),
                                      _ condition: @escaping @Sendable () throws -> Bool) async throws {
        let fd = open(directoryPath(directory), O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard fd >= 0 else { throw SystemFailure() }
        try await waitForChange(on: fd, until: deadline, condition)
    }

    package static func waitForAppend(to file: URL, _ condition: @escaping @Sendable () throws -> Bool) async throws {
        let fd = open(file.path(percentEncoded: false), O_RDONLY | O_CLOEXEC)
        guard fd >= 0 else { throw SystemFailure() }
        try await waitForChange(on: fd, until: .now + .seconds(30), condition)
    }

    private static func waitForChange(on fd: Int32, until deadline: ContinuousClock.Instant,
                                      _ condition: @escaping @Sendable () throws -> Bool) async throws {
        let (events, continuation) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
        let source = DispatchSource.makeFileSystemObjectSource(fileDescriptor: fd, eventMask: [.write, .delete, .rename], queue: .global())
        source.setRegistrationHandler { continuation.yield(()) }
        source.setEventHandler { continuation.yield(()) }
        source.setCancelHandler { close(fd); continuation.finish() }
        source.activate()
        defer { source.cancel() }
        try await withThrowingTaskGroup(of: Void.self) { group in
            group.addTask {
                var iterator = events.makeAsyncIterator()
                repeat { if try condition() { return } } while await iterator.next() != nil
                throw CancellationError()
            }
            group.addTask { try await ContinuousClock().sleep(until: deadline); throw SystemFailure(ETIMEDOUT) }
            defer { group.cancelAll() }
            try await group.next()
        }
    }

    package static func withSessionRoot<T: Sendable>(_ body: @Sendable (StateRoot, Account) async throws -> T) async throws -> T {
        let (root, owner, base) = try temporaryRoot()
        let result: Result<T, any Error>
        do { result = .success(try await body(root, owner)) } catch { result = .failure(error) }
        return try FileIO.withCleanup({ try result.get() }, cleanup: { try FileManager.default.removeItem(at: base) })
    }
}

extension Fixtures {
    package static func waitForExit(_ pid: pid_t, afterRegistration: () throws -> Void = {}, now: () -> ContinuousClock.Instant = { .now }) throws {
        let queue = kqueue()
        guard queue >= 0 else { throw SystemFailure() }
        defer { close(queue) }
        var event = kevent64_s()
        event.ident = UInt64(pid)
        event.filter = Int16(EVFILT_PROC)
        event.flags = UInt16(EV_ADD | EV_ONESHOT)
        event.fflags = UInt32(NOTE_EXIT)
        let deadline = now() + .seconds(30)
        while kevent64(queue, &event, 1, nil, 0, 0, nil) < 0 {
            if errno == EINTR {
                guard now() < deadline else { throw SystemFailure(ETIMEDOUT) }
                continue
            }
            if errno == ESRCH { return }
            throw SystemFailure()
        }
        try afterRegistration()
        while true {
            let sample = now()
            guard sample < deadline else { throw SystemFailure(ETIMEDOUT) }
            let left = sample.duration(to: deadline).components
            var bound = timespec(tv_sec: Int(left.seconds), tv_nsec: Int(left.attoseconds / 1_000_000_000))
            let count = kevent64(queue, nil, 0, &event, 1, 0, &bound)
            if count == 1 { return }
            if count == 0 { break }
            if errno != EINTR { throw SystemFailure() }
        }
        throw SystemFailure(ETIMEDOUT)
    }

    package static func awaitSocketClose(_ fd: Int32) async throws {
        try await Task.detached {
            let deadline = ContinuousClock.now + .seconds(10)
            let queue = kqueue()
            guard queue >= 0 else { throw SystemFailure() }
            defer { close(queue) }
            var change = kevent64_s()
            change.ident = UInt64(fd)
            change.filter = Int16(EVFILT_READ)
            change.flags = UInt16(EV_ADD | EV_CLEAR)
            while kevent64(queue, &change, 1, nil, 0, 0, nil) < 0 {
                if errno != EINTR { throw SystemFailure() }
                guard ContinuousClock.now < deadline else { throw SystemFailure(ETIMEDOUT) }
            }
            var event = kevent64_s()
            while true {
                let remaining = ContinuousClock.now.duration(to: deadline)
                guard remaining > .zero else { throw SystemFailure(ETIMEDOUT) }
                let parts = remaining.components
                var timeout = timespec(tv_sec: Int(parts.seconds), tv_nsec: Int(parts.attoseconds / 1_000_000_000))
                let count = kevent64(queue, nil, 0, &event, 1, 0, &timeout)
                if count == 0 { break }
                if count < 0 {
                    if errno != EINTR { throw SystemFailure() }
                } else if event.flags & UInt16(EV_EOF) != 0 { return }
            }
            throw SystemFailure(ETIMEDOUT)
        }.value
    }
}

package func packet<T: Encodable>(_ value: T) throws -> Data {
    let body = try StrictJSON.encode(value)
    var length = UInt32(body.count).bigEndian
    return withUnsafeBytes(of: &length) { Data($0) } + body
}

package func readFrame<I, O>(_ channel: MessageChannel<I, O>, timeout: Duration = .seconds(5),
                             now: @Sendable () -> ContinuousClock.Instant = { .now }) async throws -> MessageChannel<I, O>.Frame? {
    let deadline = now() + timeout
    let timer = Task {
        do { try await ContinuousClock().sleep(until: deadline) } catch { return }
        channel.close()
    }
    var iterator = channel.frames().makeAsyncIterator()
    let frame = await iterator.next()
    let receivedAt = now()
    timer.cancel()
    await timer.value
    guard receivedAt < deadline else {
        if let right = frame?.descriptor { close(right) }
        throw SystemFailure(ETIMEDOUT)
    }
    return frame
}

package func readReply<I, O>(_ channel: MessageChannel<I, O>, timeout: Duration = .seconds(5)) async throws -> I? {
    let frame = try await readFrame(channel, timeout: timeout)
    if let right = frame?.descriptor {
        close(right)
        channel.close()
        throw SystemFailure(EPROTO)
    }
    return frame?.message
}

extension Fixtures {
    package static func sendPacket(_ bytes: Data, to fd: Int32, rights: [Int32] = []) throws {
        if rights.isEmpty {
            try FileIO.writeAll(bytes, to: fd)
            return
        }
        let length = MemoryLayout<cmsghdr>.size + rights.count * MemoryLayout<Int32>.size
        var control = Data(count: length)
        var header = cmsghdr(cmsg_len: socklen_t(length), cmsg_level: SOL_SOCKET, cmsg_type: SCM_RIGHTS)
        withUnsafeBytes(of: &header) { control.replaceSubrange(0..<$0.count, with: $0) }
        rights.withUnsafeBytes { control.replaceSubrange(MemoryLayout<cmsghdr>.size..<length, with: $0) }
        let sent = bytes.withUnsafeBytes { raw in
            var io = iovec(iov_base: UnsafeMutableRawPointer(mutating: raw.baseAddress), iov_len: raw.count)
            return control.withUnsafeMutableBytes { metadata in
                withUnsafeMutablePointer(to: &io) { vector in
                    var message = msghdr()
                    message.msg_iov = vector
                    message.msg_iovlen = 1
                    message.msg_control = metadata.baseAddress
                    message.msg_controllen = socklen_t(length)
                    return sendmsg(fd, &message, 0)
                }
            }
        }
        guard sent == bytes.count else { throw SystemFailure(sent < 0 ? errno : EIO) }
    }
}

package enum Termination: Equatable, Sendable {
    case exit(Int32), signal(Int32)
    package init(_ process: Process) {
        self = process.terminationReason == .exit ? .exit(process.terminationStatus) : .signal(process.terminationStatus)
    }
}

package final class OwnedSocket {
    private var fd: Int32?
    package var descriptor: Int32 { fd! }

    package init(_ fd: Int32) { self.fd = fd }

    package static func pair() throws -> (OwnedSocket, OwnedSocket) {
        let (a, b) = try Fixtures.socketPair()
        return (OwnedSocket(a), OwnedSocket(b))
    }

    package func take() -> Int32 {
        defer { fd = nil }
        return descriptor
    }

    deinit { if let fd { close(fd) } }
}

package enum ChildCheck {
    private static func arguments(test: String, bundle: String) -> [String] {
        ["--test-bundle-path", bundle, "--filter", test, bundle, "--testing-library", "swift-testing"]
    }

    package static func selected(test: String, modes: [String]) -> (mode: String, bundle: String)? {
        let args = ProcessInfo.processInfo.arguments
        guard args.count > 2, args[0].hasSuffix("/swiftpm-testing-helper"),
              args.dropFirst().elementsEqual(arguments(test: test, bundle: args[2])),
              let mode = ProcessInfo.processInfo.environment["CWRU_S5_CHILD"], modes.contains(mode) else { return nil }
        return (mode, args[2])
    }

    package static func completed(_ name: String) throws {
        try FileHandle.standardOutput.write(contentsOf: Data(("completed " + name + "\n").utf8))
    }

    private struct Failure: Error, CustomStringConvertible {
        let description: String
    }

    private static func importedSymbols(for ordinal: Int, table: symtab_command, in slice: UnsafeRawBufferPointer) -> [String]? {
        let symbolOffset = Int(table.symoff), stride = MemoryLayout<nlist_64>.stride
        let strings = Int(table.stroff), end = strings + Int(table.strsize)
        guard symbolOffset + Int(table.nsyms) * stride <= slice.count, end <= slice.count else { return nil }
        var names = [String]()
        for index in 0..<Int(table.nsyms) {
            let symbol = slice.loadUnaligned(fromByteOffset: symbolOffset + index * stride, as: nlist_64.self)
            guard symbol.n_type == (N_UNDF | N_EXT), Int(symbol.n_desc >> 8) == ordinal else { continue }
            let start = strings + Int(symbol.n_un.n_strx)
            guard start < end, let nul = slice[start..<end].firstIndex(of: 0) else { return nil }
            if slice[start] == UInt8(ascii: "_"), let name = String(bytes: slice[(start + 1)..<nul], encoding: .utf8) {
                names.append(name)
            }
        }
        return names
    }

    private static func loadedPath(in candidates: [String], symbols: [String]) -> String? {
        for candidate in candidates {
            guard let handle = dlopen(candidate, RTLD_NOLOAD | RTLD_LAZY | RTLD_FIRST) else { continue }
            defer { dlclose(handle) }
            for symbol in symbols {
                var image = Dl_info()
                if let address = dlsym(handle, symbol), dladdr(address, &image) != 0 {
                    return String(validatingCString: image.dli_fname)
                }
            }
        }
        return nil
    }

    private static func sanitizerRuntimes(bundle: String, executable: String) throws -> [String] {
        let names = ["libclang_rt.asan_osx_dynamic.dylib", "libclang_rt.tsan_osx_dynamic.dylib", "libclang_rt.ubsan_osx_dynamic.dylib"]
        var linkage: (runtimes: [(dependency: String, symbols: [String])], runPaths: [String])?
        let status = macho_best_slice(bundle) { header, _, size in
            var offset = MemoryLayout<mach_header_64>.size
            let end = offset + Int(header.pointee.sizeofcmds)
            guard header.pointee.magic == MH_MAGIC_64, end <= size else { return }
            var dependencies = [String](), runPaths = [String]()
            var table: symtab_command?
            for _ in 0..<header.pointee.ncmds {
                guard end - offset >= MemoryLayout<load_command>.size else { return }
                let base = UnsafeRawPointer(header) + offset
                let command = base.loadUnaligned(as: load_command.self)
                let length = Int(command.cmdsize)
                guard length >= MemoryLayout<load_command>.size, length <= end - offset else { return }
                offset += length
                let field: Int
                switch command.cmd {
                case UInt32(LC_SYMTAB):
                    guard length >= MemoryLayout<symtab_command>.size else { return }
                    table = base.loadUnaligned(as: symtab_command.self)
                    continue
                case UInt32(LC_RPATH):
                    guard length >= MemoryLayout<rpath_command>.size else { return }
                    field = Int(base.loadUnaligned(as: rpath_command.self).path.offset)
                case UInt32(LC_LOAD_DYLIB), UInt32(LC_LOAD_WEAK_DYLIB), UInt32(LC_REEXPORT_DYLIB),
                     UInt32(LC_LOAD_UPWARD_DYLIB), UInt32(LC_LAZY_LOAD_DYLIB):
                    guard length >= MemoryLayout<dylib_command>.size else { return }
                    field = Int(base.loadUnaligned(as: dylib_command.self).dylib.name.offset)
                default: continue
                }
                guard field < length else { return }
                let bytes = UnsafeRawBufferPointer(start: base + field, count: length - field)
                guard let nul = bytes.firstIndex(of: 0), let path = String(bytes: bytes[..<nul], encoding: .utf8) else { return }
                if command.cmd == UInt32(LC_RPATH) { runPaths.append(path) }
                else { dependencies.append(path) }
            }
            let slice = UnsafeRawBufferPointer(start: header, count: size)
            var runtimes = [(String, [String])]()
            for (index, dependency) in dependencies.enumerated() where names.contains((dependency as NSString).lastPathComponent) {
                guard let table, let symbols = importedSymbols(for: index + 1, table: table, in: slice) else { return }
                runtimes.append((dependency, symbols))
            }
            linkage = (runtimes, runPaths)
        }
        guard status == 0, let linkage else { throw Failure(description: "Could not read the test bundle's Mach-O load commands.") }
        func expanded(_ path: String) -> String {
            for (token, image) in [("@loader_path", bundle), ("@executable_path", executable)] {
                if path == token || path.hasPrefix(token + "/") {
                    return (image as NSString).deletingLastPathComponent + path.dropFirst(token.count)
                }
            }
            return path
        }
        var runtimes = [String]()
        for (dependency, symbols) in linkage.runtimes {
            let candidates = dependency.hasPrefix("@rpath/") ? linkage.runPaths.map {
                expanded($0) + "/" + dependency.dropFirst("@rpath/".count)
            } : [expanded(dependency)]
            guard let path = loadedPath(in: candidates, symbols: symbols) else {
                throw Failure(description: "The test bundle's sanitizer runtime is not loaded: " + dependency)
            }
            if !runtimes.contains(path) { runtimes.append(path) }
        }
        return runtimes
    }

    private static func launch(_ name: String, test: String, configuration: Data?) throws -> (Termination, String) {
        let args = ProcessInfo.processInfo.arguments
        guard let bundleFlag = args.firstIndex(of: "--test-bundle-path") else { throw Failure(description: "The test runner did not supply a bundle path.") }
        let bundle = args[bundleFlag + 1]
        let child = Process()
        child.executableURL = URL(filePath: args[0], directoryHint: .notDirectory)
        child.arguments = arguments(test: test, bundle: bundle)
        var environment = ProcessInfo.processInfo.environment
        environment["CWRU_S5_CHILD"] = name
        let runtimes = try sanitizerRuntimes(bundle: bundle, executable: args[0])
        if !runtimes.isEmpty {
            let inherited = (environment["DYLD_INSERT_LIBRARIES"] ?? "").split(separator: ":").map(String.init)
            environment["DYLD_INSERT_LIBRARIES"] = (runtimes + inherited.filter { !runtimes.contains($0) }).joined(separator: ":")
        }
        if let configuration {
            environment["OPENSSL_CONF"] = "/dev/fd/0"
            let input = Pipe()
            try input.fileHandleForWriting.write(contentsOf: configuration)
            try input.fileHandleForWriting.close()
            child.standardInput = input.fileHandleForReading
        }
        child.environment = environment
        let output = Pipe()
        child.standardOutput = output
        try child.run()
        let bytes = try output.fileHandleForReading.readToEnd() ?? Data()
        child.waitUntilExit()
        return (Termination(child), String(decoding: bytes, as: UTF8.self))
    }

    package static func run(_ name: String, test: String, configuration: Data? = nil) throws {
        let (termination, output) = try launch(name, test: test, configuration: configuration)
        let mark = "completed " + name
        guard termination == .exit(0), output.split(separator: "\n").contains(Substring(mark)) else {
            throw Failure(description: "Child test \(name) ended with \(termination).\n\(output)")
        }
        print(mark)
    }
}
