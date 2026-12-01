import CSystemSupport
import Darwin
import Foundation
import IOKit.pwr_mgt
import Model

package protocol SessionClock: Sendable {
    var now: ContinuousClock.Instant { get }
    var wallNow: Date { get }
    func sleep(until deadline: ContinuousClock.Instant) async throws
}

package struct SystemClock: SessionClock {
    package init() {}
    package var now: ContinuousClock.Instant { .now }
    package var wallNow: Date { Date() }
    package func sleep(until deadline: ContinuousClock.Instant) async throws {
        try await ContinuousClock().sleep(until: deadline)
    }
}

package enum PowerEvent: Sendable { case willSleep, didWake }

private final class PowerHandler: Sendable {
    let deliver: @Sendable (PowerEvent) -> Void
    init(_ deliver: @escaping @Sendable (PowerEvent) -> Void) { self.deliver = deliver }
}

package enum SystemEvents {
    package static func directoryChanges(_ directory: Int32, queue: DispatchQueue) -> AsyncStream<Void> {
        AsyncStream(bufferingPolicy: .bufferingNewest(16)) { continuation in
            let fd = fcntl(directory, F_DUPFD_CLOEXEC, 0)
            guard fd >= 0 else { continuation.finish(); return }
            let source = DispatchSource.makeFileSystemObjectSource(fileDescriptor: fd, eventMask: [.write, .delete, .rename], queue: queue)
            source.setEventHandler { continuation.yield(()) }
            source.setCancelHandler { close(fd) }
            continuation.onTermination = { @Sendable _ in source.cancel() }
            source.activate()
        }
    }

    package static func observePower(queue: DispatchQueue, _ handler: @escaping @Sendable (PowerEvent) -> Void) throws {
        let context = Unmanaged.passRetained(PowerHandler(handler))
        guard cwru_system_observe_power(queue, { pointer, awake in
            Unmanaged<PowerHandler>.fromOpaque(pointer!).takeUnretainedValue().deliver(awake ? .didWake : .willSleep)
        }, context.toOpaque()) else {
            context.release()
            throw AccessFailure("System error \(kIOReturnError).")
        }
    }
}

package final class SleepAssertion: @unchecked Sendable {
    private let assertion: IOPMAssertionID
    package init(reason: String) throws {
        var id = IOPMAssertionID()
        let status = IOPMAssertionCreateWithName(kIOPMAssertionTypePreventUserIdleSystemSleep as CFString,
                                                 IOPMAssertionLevel(kIOPMAssertionLevelOn), reason as CFString, &id)
        guard status == kIOReturnSuccess else { throw AccessFailure("System error \(status).") }
        assertion = id
    }
    deinit { IOPMAssertionRelease(assertion) }
}

private func collectAddress(_ context: UnsafeMutableRawPointer?, _ text: UnsafePointer<CChar>?) {
    context!.assumingMemoryBound(to: [String].self).pointee.append(String(cString: text!))
}

package enum HostResolver {
    package static func system(host: String, dualStack: Bool, timeoutSeconds: Int) -> [String]? {
        guard !host.utf8.contains(0), let timeout = Int32(exactly: timeoutSeconds) else { return nil }
        var addresses = [String]()
        let complete = withUnsafeMutablePointer(to: &addresses) {
            cwru_system_resolve_addresses(host, dualStack, timeout, collectAddress, $0)
        }
        return complete ? addresses.uniqued() : nil
    }

    package static func bootstrap(host: String, server: String, timeoutSeconds: Int) -> [String] {
        guard !host.utf8.contains(0), NetworkValidation.isValidIPAddress(server),
              let timeout = Int32(exactly: timeoutSeconds) else { return [] }
        var addresses = [String]()
        withUnsafeMutablePointer(to: &addresses) { cwru_system_resolve_gateway(host, server, timeout, collectAddress, $0) }
        return addresses.uniqued()
    }

    package static func isUnusable(_ address: String) -> Bool {
        if let value = IPRoute.canonicalIPv4Address(address) { return value == 0 || value >> 24 == 127 }
        return address == "::" || address == "::1"
    }
}
