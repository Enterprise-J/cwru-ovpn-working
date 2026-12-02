import Darwin
import Foundation

package enum UserProcess {
    package static func launchInterface(for account: Account, executable: String, input: Int32) throws {
        guard account.uid != 0 else { throw AccessFailure("The VPN user interface requires a logged-in macOS user.") }
        let uid = String(account.uid)
        let pid = try CommandRunner.spawn("/bin/launchctl", ["asuser", uid, executable, "ui", "--uid", uid],
                                          environment: CommandRunner.environment, input: input)
        let source = DispatchSource.makeProcessSource(identifier: pid, eventMask: .exit, queue: .global())
        source.setEventHandler {
            defer { source.cancel(); source.setEventHandler(handler: nil) }
            var status: Int32 = 0
            while waitpid(pid, &status, 0) < 0 && errno == EINTR {}
        }
        source.activate()
    }

    static func environment(for account: Account) -> [String: String] {
        var environment = CommandRunner.environment
        environment["HOME"] = directoryPath(account.home)
        environment["USER"] = account.name
        environment["LOGNAME"] = account.name
        return environment
    }

    package static func enterInterface(uid: uid_t?) throws {
        guard let uid else {
            guard getuid() != 0, getgid() != 0, geteuid() == getuid(), getegid() == getgid() else { throw SystemFailure(EPERM) }
            return
        }
        guard Invoker.isPrivileged, uid != 0 else { throw SystemFailure(EPERM) }
        let account = try Invoker.account(uid: uid)
        guard account.gid != 0 else { throw SystemFailure(EPERM) }
        let executable = try Invoker.executablePath()
        let arguments = try CStringVector([executable, "ui"])
        defer { arguments.release() }
        let variables = try CStringVector(environment(for: account).map { "\($0.key)=\($0.value)" })
        defer { variables.release() }
        try FileIO.checked(initgroups(account.name, Int32(bitPattern: account.gid)))
        try FileIO.checked(setgid(account.gid))
        try FileIO.checked(setuid(uid))
        guard getuid() == uid, geteuid() == uid, getgid() == account.gid, getegid() == account.gid else {
            throw SystemFailure(EPERM)
        }
        try arguments.withPointers { args in
            try variables.withPointers { env in _ = try FileIO.checked(execve(executable, args, env)) }
        }
    }
}
