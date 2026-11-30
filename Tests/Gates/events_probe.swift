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

private func nowTimestamp() -> String {
    var tv = timeval()
    gettimeofday(&tv, nil)
    var tmValue = tm()
    var sec = tv.tv_sec
    localtime_r(&sec, &tmValue)
    var buf = [CChar](repeating: 0, count: 32)
    strftime(&buf, buf.count, "%H:%M:%S", &tmValue)
    let len = buf.firstIndex(of: 0) ?? buf.count
    let hms = String(decoding: buf[..<len].map { UInt8(bitPattern: $0) }, as: UTF8.self)
    return String(format: "%@.%03d", hms, tv.tv_usec / 1000)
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
    let seconds = TimeInterval(tv.tv_sec) + TimeInterval(tv.tv_usec) / 1_000_000.0
    let date = Date(timeIntervalSince1970: seconds)
    let iso = ISO8601DateFormatter().string(from: date)
    print(String(format: "V7 PASS pid=%d start=%ld.%06d iso=%@", pid, tv.tv_sec, tv.tv_usec, iso))
    exit(0)
}

setvbuf(stdout, nil, _IOLBF, 0)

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
    { _, keys, _ in
        let list = (keys as? [String])?.joined(separator: ",") ?? ""
        print("dynamic-store \(nowTimestamp()) keys=\(list)")
        fflush(stdout)
    },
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

let _ = Unmanaged.passRetained(store)

let rootPortBox = UnsafeMutablePointer<io_connect_t>.allocate(capacity: 1)
rootPortBox.initialize(to: 0)
var notifyPort: IONotificationPortRef?
var notifier: io_object_t = 0

let powerCallback: IOServiceInterestCallback = { refcon, _, messageType, messageArgument in
    let port = refcon?.assumingMemoryBound(to: io_connect_t.self).pointee ?? 0
    let arg = Int(bitPattern: messageArgument)
    let ts = nowTimestamp()
    switch messageType {
    case messageCanSystemSleep:
        let ret = IOAllowPowerChange(port, arg)
        print("power \(ts) canSystemSleep allow=\(ret)")
    case messageSystemWillSleep:
        let ret = IOAllowPowerChange(port, arg)
        print("power \(ts) willSleep allow=\(ret)")
    case messageSystemWillNotSleep:
        print("power \(ts) willNotSleep")
    case messageSystemWillPowerOn:
        print("power \(ts) willPowerOn")
    case messageSystemHasPoweredOn:
        print("power \(ts) didWake")
    default:
        print(String(format: "power %@ message=0x%08x", ts, messageType))
    }
    fflush(stdout)
}

let rootPort = IORegisterForSystemPower(rootPortBox, &notifyPort, powerCallback, &notifier)
guard rootPort != 0, let portRef = notifyPort else {
    fputs("IORegisterForSystemPower failed\n", stderr)
    exit(1)
}
rootPortBox.pointee = rootPort
IONotificationPortSetDispatchQueue(portRef, powerQueue)

print("events_probe ready (dispatchMain)")
fflush(stdout)
dispatchMain()
