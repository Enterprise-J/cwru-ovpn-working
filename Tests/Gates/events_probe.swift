import Darwin
import Dispatch
import Foundation
import IOKit
import IOKit.pwr_mgt
import SystemConfiguration

private let messageCanSystemSleep: UInt32 = 0xE0000270
private let messageSystemWillSleep: UInt32 = 0xE0000280
private let messageSystemWillNotSleep: UInt32 = 0xE0000290
private let messageSystemHasPoweredOn: UInt32 = 0xE0000300
private let messageSystemWillPowerOn: UInt32 = 0xE0000320

private enum Output {
    static let queue = DispatchQueue(label: "cwru-ovpn.probe.output")
    static let time: DateFormatter = {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "HH:mm:ss.SSS"
        return formatter
    }()
}

private nonisolated func storeChanged(_: SCDynamicStore, _ keys: CFArray, _: UnsafeMutableRawPointer?) {
    let date = Date()
    let list = (keys as! [String]).joined(separator: ",")
    Output.queue.async {
        print("dynamic-store \(Output.time.string(from: date)) keys=\(list)")
    }
}

private nonisolated func powerChanged(_ context: UnsafeMutableRawPointer?, _: io_service_t,
                                     _ message: UInt32, _ argument: UnsafeMutableRawPointer?) {
    let acknowledgement: IOReturn?
    if message == messageCanSystemSleep || message == messageSystemWillSleep {
        let port = context!.assumingMemoryBound(to: io_connect_t.self).pointee
        acknowledgement = IOAllowPowerChange(port, Int(bitPattern: argument))
    } else {
        acknowledgement = nil
    }
    let date = Date()
    Output.queue.async {
        let detail: String
        if let acknowledgement {
            let kind = message == messageCanSystemSleep ? "canSystemSleep" : "willSleep"
            detail = "\(kind) allow=\(acknowledgement)"
        } else {
            switch message {
            case messageSystemWillNotSleep: detail = "willNotSleep"
            case messageSystemWillPowerOn: detail = "willPowerOn"
            case messageSystemHasPoweredOn: detail = "didWake"
            default: detail = String(format: "message=0x%08x", message)
            }
        }
        print("power \(Output.time.string(from: date)) \(detail)")
    }
}

private func runStamp(pidText: String) -> Never {
    guard let pid = Int32(pidText), pid > 0 else {
        fputs("invalid pid: \(pidText)\n", stderr)
        exit(2)
    }
    var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
    var info = kinfo_proc()
    var size = MemoryLayout<kinfo_proc>.size
    let rc = sysctl(&mib, UInt32(mib.count), &info, &size, nil, 0)
    if rc != 0 {
        fputs("sysctl(KERN_PROC_PID) failed: \(String(cString: strerror(errno)))\n", stderr)
        exit(1)
    }
    if size != MemoryLayout<kinfo_proc>.size || info.kp_proc.p_pid != pid {
        fputs("process not found: \(pid)\n", stderr)
        exit(1)
    }
    let tv = info.kp_proc.p_un.__p_starttime
    guard geteuid() != 0, info.kp_eproc.e_ucred.cr_uid == 0, tv.tv_sec != 0 || tv.tv_usec != 0 else {
        print("V7 NOT TESTED pid=\(pid) start=\(tv.tv_sec).\(String(format: "%06d", tv.tv_usec))")
        exit(1)
    }
    let seconds = TimeInterval(tv.tv_sec) + TimeInterval(tv.tv_usec) / 1_000_000.0
    let date = Date(timeIntervalSince1970: seconds)
    let iso = ISO8601DateFormatter().string(from: date)
    print(String(format: "V7 PASS pid=%d start=%ld.%06d iso=%@", pid, tv.tv_sec, tv.tv_usec, iso))
    exit(0)
}

guard setvbuf(stdout, nil, _IOLBF, 0) == 0 else {
    fputs("setvbuf failed\n", stderr)
    exit(1)
}

let args = CommandLine.arguments
if args.count == 3 && args[1] == "--stamp" {
    runStamp(pidText: args[2])
}
if args.count != 1 {
    fputs("usage: events_probe [--stamp PID]\n", stderr)
    exit(2)
}

let observerQueue = DispatchQueue(label: "cwru-ovpn.probe.observers")
let powerQueue = DispatchQueue(label: "cwru-ovpn.probe.power")

guard let store = SCDynamicStoreCreate(
    nil,
    "cwru-ovpn.events-probe" as CFString,
    storeChanged,
    nil
) else {
    fputs("SCDynamicStoreCreate failed\n", stderr)
    exit(1)
}

let patterns = [
    "^State:/Network/(Interface|Service)/[^/]+/(IPv4|IPv6|DNS)$",
    "^State:/Network/Global/(IPv4|IPv6|DNS)$",
    "^Setup:/Network/(Global|Service/[^/]+)/(IPv4|IPv6|DNS)$"
] as CFArray

guard SCDynamicStoreSetNotificationKeys(store, nil, patterns) else {
    fputs("SCDynamicStoreSetNotificationKeys failed\n", stderr)
    exit(1)
}

guard SCDynamicStoreSetDispatchQueue(store, observerQueue) else {
    fputs("SCDynamicStoreSetDispatchQueue failed\n", stderr)
    exit(1)
}

let rootPortBox = UnsafeMutablePointer<io_connect_t>.allocate(capacity: 1)
rootPortBox.initialize(to: 0)
var notifyPort: IONotificationPortRef?
var notifier: io_object_t = 0

let rootPort = IORegisterForSystemPower(rootPortBox, &notifyPort, powerChanged, &notifier)
guard rootPort != 0, let portRef = notifyPort else {
    fputs("IORegisterForSystemPower failed\n", stderr)
    exit(1)
}
rootPortBox.pointee = rootPort
IONotificationPortSetDispatchQueue(portRef, powerQueue)

Output.queue.async { print("events_probe ready (dispatchMain)") }
withExtendedLifetime(store) { dispatchMain() }
