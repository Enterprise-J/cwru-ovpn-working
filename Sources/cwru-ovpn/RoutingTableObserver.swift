import Darwin
import Foundation

@MainActor
final class RoutingTableObserver {
    private let source: DispatchSourceRead

    init(handler: @escaping @MainActor () -> Void) throws {
        let descriptor = socket(PF_ROUTE, SOCK_RAW, AF_UNSPEC)
        guard descriptor >= 0 else {
            throw FileIO.failure("Could not open the routing socket", errno)
        }
        guard fcntl(descriptor, F_SETFD, FD_CLOEXEC) == 0, fcntl(descriptor, F_SETFL, O_NONBLOCK) == 0 else {
            let code = errno
            close(descriptor)
            throw FileIO.failure("Could not configure the routing socket", code)
        }
        source = DispatchSource.makeReadSource(fileDescriptor: descriptor, queue: .main)
        source.setEventHandler {
            if Self.drainRouteChanges(descriptor) {
                MainActor.assumeIsolated { handler() }
            }
        }
        source.setCancelHandler { close(descriptor) }
        source.resume()
    }

    func cancel() {
        source.cancel()
    }

    isolated deinit {
        source.cancel()
    }

    nonisolated static func isRouteChange(type: Int32, flags: Int32) -> Bool {
        [RTM_ADD, RTM_DELETE, RTM_CHANGE].contains(type) && flags & (RTF_LLINFO | RTF_WASCLONED) == 0
    }

    private nonisolated static func drainRouteChanges(_ descriptor: Int32) -> Bool {
        var buffer = [UInt8](repeating: 0, count: 4096)
        var changed = false
        for _ in 0..<64 {
            let count = read(descriptor, &buffer, buffer.count)
            guard count > 0 else {
                break
            }
            if count >= MemoryLayout<rt_msghdr>.size {
                let header = buffer.withUnsafeBytes { $0.loadUnaligned(as: rt_msghdr.self) }
                changed = changed || isRouteChange(type: Int32(header.rtm_type), flags: header.rtm_flags)
            }
        }
        return changed
    }
}
