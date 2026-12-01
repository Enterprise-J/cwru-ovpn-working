import Darwin
import Foundation

package enum ReachabilityProbe {
    package static func run(hosts: [String], interfaceIndex: UInt32) async -> String? {
        guard interfaceIndex != 0 else { return nil }
        let hosts = Set(hosts.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty })
        guard !hosts.isEmpty else { return nil }
        let (results, sink) = AsyncStream<String?>.makeStream()
        for host in hosts {
            Task.detached { sink.yield(reachable(host, on: interfaceIndex) ? host : nil) }
        }
        defer { sink.finish() }
        var received = 0
        for await result in results {
            if let result { return result }
            received += 1
            if received == hosts.count { break }
        }
        return nil
    }

    private static func reachable(_ host: String, on interface: UInt32) -> Bool {
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = UInt16(53).bigEndian
        guard inet_pton(AF_INET, host, &address.sin_addr) == 1 else { return false }
        let fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        var index = interface
        guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0, fcntl(fd, F_SETFL, O_NONBLOCK) == 0,
              setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &index, socklen_t(MemoryLayout<UInt32>.size)) == 0 else { return false }
        let deadline = ContinuousClock.now + .seconds(2)
        let connected = withUnsafePointer(to: &address) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        if connected == 0 { return ContinuousClock.now < deadline }
        guard errno == EINPROGRESS else { return false }
        var event = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        while true {
            let remaining = ContinuousClock.now.duration(to: deadline)
            guard remaining > .zero else { return false }
            let (s, a) = remaining.components
            let millis = Int32(s * 1000 + (a + 999_999_999_999_999) / 1_000_000_000_000_000)
            let count = poll(&event, 1, millis)
            let interrupted = count == -1 && errno == EINTR
            guard ContinuousClock.now < deadline else { return false }
            if interrupted { continue }
            var code: Int32 = 0, size = socklen_t(MemoryLayout<Int32>.size)
            return count == 1 && getsockopt(fd, SOL_SOCKET, SO_ERROR, &code, &size) == 0 && code == 0 && ContinuousClock.now < deadline
        }
    }
}
