import Darwin
import Foundation
import Model

package enum ReachabilityProbe {
    package static func run(hosts: [String], interfaceIndex: UInt32) async -> String? {
        guard interfaceIndex != 0 else { return nil }
        let candidates = hosts.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.uniqued().compactMap { host in
            IPRoute.canonicalIPv4Address(host).map { (host, $0) }
        }
        let (results, replies) = AsyncStream<String?>.makeStream()
        defer { replies.finish() }
        for (host, ip) in candidates {
            Task.detached {
                let connected = connectDNS(ip, interface: interfaceIndex)
                replies.yield(connected ? host : nil)
            }
        }
        var iterator = results.makeAsyncIterator()
        for _ in candidates {
            guard let result = await iterator.next() else { break }
            if let result { return result }
        }
        return nil
    }

    private static func connectDNS(_ ip: UInt32, interface: UInt32) -> Bool {
        let descriptor = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard descriptor != -1 else { return false }
        defer { close(descriptor) }
        var boundInterface = interface
        let length = socklen_t(MemoryLayout.size(ofValue: boundInterface))
        guard fcntl(descriptor, F_SETFD, FD_CLOEXEC) == 0,
              setsockopt(descriptor, IPPROTO_IP, IP_BOUND_IF, &boundInterface, length) == 0,
              fcntl(descriptor, F_SETFL, O_NONBLOCK) == 0 else { return false }

        var peer = sockaddr_in()
        peer.sin_addr.s_addr = ip.bigEndian
        peer.sin_family = sa_family_t(AF_INET)
        peer.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        peer.sin_port = UInt16(53).bigEndian
        let until = ContinuousClock.now + .seconds(2)
        let result = withUnsafePointer(to: &peer) { address in
            address.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(descriptor, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if result == 0 { return ContinuousClock.now < until }
        return errno == EINPROGRESS && completed(descriptor, before: until)
    }

    private static func completed(_ descriptor: Int32, before deadline: ContinuousClock.Instant) -> Bool {
        var writable = pollfd(fd: descriptor, events: Int16(POLLOUT), revents: 0)
        while true {
            let left = ContinuousClock.now.duration(to: deadline)
            guard left > .zero else { return false }
            let (seconds, attoseconds) = left.components
            let timeout = seconds * 1000 + (attoseconds + 999_999_999_999_999) / 1_000_000_000_000_000
            let ready = poll(&writable, 1, Int32(timeout))
            let interrupted = ready < 0 && errno == EINTR
            guard ContinuousClock.now < deadline else { return false }
            if interrupted { continue }
            guard ready > 0 else { return false }
            var error: Int32 = 0
            var length = socklen_t(MemoryLayout.size(ofValue: error))
            guard getsockopt(descriptor, SOL_SOCKET, SO_ERROR, &error, &length) == 0, error == 0 else { return false }
            return ContinuousClock.now < deadline
        }
    }
}
