import Darwin
import Foundation

enum ChildProcess {
    static func launchUserInterface(arguments: [String], input: Int32? = nil) throws {
        let identity = try userInterfaceIdentity()
        try spawn(executablePath: LaunchdJob.launchctlPath,
                  arguments: userInterfaceArguments(userID: identity.userID,
                                                    executablePath: try ExecutionIdentity.currentExecutablePath(),
                                                    arguments: arguments),
                  sudoIdentity: identity,
                  input: input)
    }

    private static func userInterfaceIdentity() throws -> ResolvedUserIdentity {
        guard let identity = try ExecutionIdentity.validatedSudoUserIfAvailable(), identity.userID != 0 else {
            throw VPNControllerError.operationFailed("The VPN user interface requires a logged-in macOS user.")
        }
        return identity
    }

    static func userInterfaceArguments(userID: uid_t, executablePath: String, arguments: [String]) -> [String] {
        ["asuser", String(userID), executablePath] + arguments
    }

    private static func spawn(executablePath: String, arguments: [String],
                              sudoIdentity: ResolvedUserIdentity?, input: Int32?) throws {
        let null = open("/dev/null", O_RDWR | O_CLOEXEC)
        guard null >= 0 else { throw FileIO.failure("Failed to open /dev/null", errno) }
        defer { close(null) }
        let processIdentifier = try CommandRunner.spawnProcessGroup(executablePath: executablePath, arguments: arguments,
            environment: sanitizedPrivilegedEnvironment(sudoIdentity: sudoIdentity), inputDescriptor: input,
            outputDescriptor: null, errorDescriptor: null)
        let exitSource = DispatchSource.makeProcessSource(identifier: processIdentifier, eventMask: .exit, queue: .global())
        exitSource.setEventHandler {
            var status: Int32 = 0
            while waitpid(processIdentifier, &status, 0) < 0 && errno == EINTR {}
            exitSource.cancel()
            exitSource.setEventHandler(handler: nil)
        }
        exitSource.activate()
    }

    static func enterUserInterface() throws {
        if ExecutionIdentity.isPrivileged {
            let identity = try userInterfaceIdentity()
            let path = try ExecutionIdentity.currentExecutablePath()
            let arguments = try CStringVector([path] + Array(CommandLine.arguments.dropFirst()))
            let environment = try CStringVector(["PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C", "LC_ALL=C",
                                                 "HOME=" + identity.homeDirectory.path, "USER=" + identity.username,
                                                 "LOGNAME=" + identity.username])
            guard initgroups(identity.username, Int32(bitPattern: identity.groupID)) == 0,
                  setgid(identity.groupID) == 0, setuid(identity.userID) == 0,
                  getuid() == identity.userID, geteuid() == identity.userID,
                  getgid() == identity.groupID, getegid() == identity.groupID else {
                throw POSIXError(.EPERM)
            }
            _ = arguments.withUnsafeMutablePointer { argv in
                environment.withUnsafeMutablePointer { env in execve(path, argv, env) }
            }
            throw FileIO.failure("Failed to enter the user interface session", errno)
        }
        guard getuid() != 0, geteuid() == getuid(), getegid() == getgid() else { throw POSIXError(.EPERM) }
    }

    static func sanitizedPrivilegedEnvironment(sudoIdentity: ResolvedUserIdentity?) -> [String: String] {
        var environment = CommandRunner.subprocessEnvironment
        environment["HOME"] = "/var/empty"
        environment["USER"] = "root"
        environment["LOGNAME"] = "root"
        if let sudoIdentity {
            environment["SUDO_USER"] = sudoIdentity.username
            environment["SUDO_UID"] = String(sudoIdentity.userID)
            environment["SUDO_GID"] = String(sudoIdentity.groupID)
        }
        return environment
    }
}
