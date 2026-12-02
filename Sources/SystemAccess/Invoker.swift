import Darwin
import Foundation
import MachO
import Model

package struct Account: Sendable, Equatable {
    package let uid: uid_t, gid: gid_t, name: String, home: URL, shell: String
    package init(uid: uid_t, gid: gid_t, name: String, home: URL, shell: String) {
        self.uid = uid
        self.gid = gid
        self.name = name
        self.home = home
        self.shell = shell
    }
}

package func directoryPath(_ url: URL) -> String {
    var bytes = url.path(percentEncoded: false).utf8[...]
    while bytes.count > 1, bytes.last == 0x2F {
        bytes = bytes.dropLast()
    }
    return String(decoding: bytes, as: UTF8.self)
}

package enum Invoker {
    package static var isPrivileged: Bool { geteuid() == 0 && getuid() == 0 }

    package static func current() throws -> Account {
        try current(privileged: isPrivileged, environment: ProcessInfo.processInfo.environment)
    }

    static func current(privileged: Bool, environment: [String: String]) throws -> Account {
        guard privileged else { return try account(uid: getuid()) }
        func value(_ key: String) -> String? {
            environment[key].flatMap { $0.isEmpty ? nil : $0 }
        }
        let name = value("SUDO_USER"), user = value("SUDO_UID"), group = value("SUDO_GID")
        if name == nil, user == nil, group == nil { return try account(uid: getuid()) }
        guard let name, let user, let group else {
            throw AccessFailure("Refusing to use a partial sudo identity. SUDO_USER, SUDO_UID, and SUDO_GID must either all be set or all be absent.")
        }
        guard let uid = uid_t(user), let gid = gid_t(group) else {
            throw AccessFailure("Refusing to use an invalid sudo identity. SUDO_UID and SUDO_GID must be numeric.")
        }
        let owner = try account(uid: uid)
        try validateSudoIdentity(owner, name: name, gid: gid)
        return owner
    }

    static func validateSudoIdentity(_ owner: Account, name: String, gid: gid_t) throws {
        guard owner.name.utf8.elementsEqual(name.utf8) else {
            throw AccessFailure("Refusing to use a mismatched sudo identity. SUDO_USER does not match the passwd entry for SUDO_UID.")
        }
        guard owner.gid == gid else {
            throw AccessFailure("Refusing to use a mismatched sudo identity. SUDO_GID does not match the passwd entry for SUDO_UID.")
        }
    }

    package static func account(uid: uid_t) throws -> Account {
        var size = max(1024, sysconf(_SC_GETPW_R_SIZE_MAX))
        while true {
            var buffer = [CChar](repeating: 0, count: size)
            var record = passwd()
            var found: UnsafeMutablePointer<passwd>?
            let value: Account? = try buffer.withUnsafeMutableBufferPointer { bytes in
                let code = getpwuid_r(uid, &record, bytes.baseAddress!, bytes.count, &found)
                if code == ERANGE { return nil }
                guard code == 0 else { throw SystemFailure(code) }
                guard found != nil else { throw AccessFailure("Could not resolve the local account for uid \(uid).") }
                return Account(uid: record.pw_uid, gid: record.pw_gid, name: String(cString: record.pw_name),
                               home: URL(filePath: String(cString: record.pw_dir), directoryHint: .isDirectory), shell: String(cString: record.pw_shell))
            }
            if let value { return value }
            size *= 2
        }
    }

    package static func executablePath() throws -> String {
        var size: UInt32 = 0
        _NSGetExecutablePath(nil, &size)
        var buffer = [CChar](repeating: 0, count: Int(size))
        guard _NSGetExecutablePath(&buffer, &size) == 0 else { throw AccessFailure("Could not determine the current executable path.") }
        let path = buffer.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }
        return URL(filePath: path, directoryHint: .notDirectory).resolvingSymlinksInPath().standardizedFileURL.path(percentEncoded: false)
    }

    package static func expand(_ path: String, home: URL) -> String {
        let bytes = path.utf8
        guard bytes.first == 126 else { return path }
        let suffix = bytes.dropFirst()
        if suffix.isEmpty { return directoryPath(home) }
        guard suffix.first == 47 else { return path }
        let base = directoryPath(home)
        return (base.utf8.elementsEqual("/".utf8) ? "" : base) + String(decoding: suffix, as: UTF8.self)
    }

    private static func stamp(_ pid: pid_t) throws -> ProcessStamp? {
        guard pid > 0 else { return nil }
        var mib = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        var process = kinfo_proc()
        var length = MemoryLayout.size(ofValue: process)
        try FileIO.checked(sysctl(&mib, 4, &process, &length, nil, 0))
        if length == 0 { return nil }
        guard length == MemoryLayout<kinfo_proc>.size else { throw SystemFailure(EIO) }
        guard process.kp_proc.p_stat != SZOMB else { return nil }
        let time = process.kp_proc.p_un.__p_starttime
        guard time.tv_sec > 0 else { throw SystemFailure(EACCES) }
        return ProcessStamp(pid: pid, startSeconds: UInt64(time.tv_sec), startMicroseconds: UInt64(time.tv_usec))
    }

    package static func currentStamp() throws -> ProcessStamp {
        guard let current = try stamp(getpid()) else { throw SystemFailure(ESRCH) }
        return current
    }

    package static func liveness(of expected: ProcessStamp) -> DisplayLiveness {
        do { return try stamp(expected.pid) == expected ? .alive : .dead }
        catch { return .unknown }
    }
}
