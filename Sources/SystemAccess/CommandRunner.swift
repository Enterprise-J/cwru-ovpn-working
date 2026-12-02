import Darwin
import Foundation
import Model

package enum CommandTermination: Sendable, Equatable { case exited(Int32), signalled(Int32) }
package struct CommandResult: Sendable {
    package let termination: CommandTermination, stdout: String
    package init(termination: CommandTermination, stdout: String) {
        self.termination = termination
        self.stdout = stdout
    }
}

struct CStringVector {
    private let strings: [UnsafeMutablePointer<CChar>?]

    init(_ values: [String]) throws {
        var pointers = [UnsafeMutablePointer<CChar>?]()
        do {
            for value in values {
                guard !value.utf8.contains(0) else { throw SystemFailure(EINVAL) }
                guard let copy = strdup(value) else { throw SystemFailure() }
                pointers.append(copy)
            }
        } catch {
            pointers.forEach { free($0) }
            throw error
        }
        strings = pointers + [nil]
    }

    func withPointers<T>(_ body: (UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>) throws -> T) rethrows -> T {
        var pointers = strings
        return try pointers.withUnsafeMutableBufferPointer { try body($0.baseAddress!) }
    }

    func release() { strings.forEach { free($0) } }
}

struct ToolSignal: MessageError {
    let path: String, signal: Int32
    var message: Message { "\(path: path) ended on signal \(signal)." }
}

func armTimer(in queue: Int32, at instant: ContinuousClock.Instant) throws {
    let start = mach_continuous_time()
    let remaining = max(.zero, ContinuousClock.now.duration(to: instant)).components
    var scale = mach_timebase_info_data_t()
    mach_timebase_info(&scale)
    let attoseconds = Int128(remaining.seconds) * 1_000_000_000_000_000_000 + Int128(remaining.attoseconds)
    let ticks = attoseconds * Int128(scale.denom) / (Int128(scale.numer) * 1_000_000_000)
    var timer = kevent64_s()
    timer.filter = Int16(EVFILT_TIMER)
    timer.flags = UInt16(EV_ADD | EV_ONESHOT)
    timer.fflags = UInt32(NOTE_MACHTIME | NOTE_ABSOLUTE | NOTE_MACH_CONTINUOUS_TIME)
    timer.data = Int64(start) + Int64(ticks)
    try FileIO.checked(kevent64(queue, &timer, 1, nil, 0, 0, nil))
}

func nextEvent(in queue: Int32, timerAt instant: ContinuousClock.Instant) throws -> kevent64_s {
    while true {
        var event = kevent64_s()
        if kevent64(queue, nil, 0, &event, 1, 0, nil) < 0 {
            if errno == EINTR { continue }
            throw SystemFailure()
        }
        if event.filter != EVFILT_TIMER || ContinuousClock.now >= instant { return event }
        try armTimer(in: queue, at: instant)
    }
}

func wait(until instant: ContinuousClock.Instant) throws {
    let queue = try FileIO.checked(kqueue())
    defer { close(queue) }
    try armTimer(in: queue, at: instant)
    _ = try nextEvent(in: queue, timerAt: instant)
}

package struct CommandRunner: Sendable {
    package static let environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C", "LC_ALL": "C"]
    private let execute: @Sendable (String, [String], Bool, ContinuousClock.Instant) throws -> CommandResult
    package init() { execute = Self.executeTool }
    package init(handler: @escaping @Sendable (String, [String], Bool, ContinuousClock.Instant) throws -> CommandResult) {
        execute = handler
    }

    @discardableResult
    package func run(_ path: String, _ arguments: [String], allowNonZero: Bool = false,
                     until deadline: ContinuousClock.Instant) throws -> CommandResult {
        try execute(path, arguments, allowNonZero, deadline)
    }

    private static func success(_ code: Int32) throws {
        if code != 0 { throw SystemFailure(code) }
    }

    private static func start(_ path: String, _ arguments: [String], environment: [String: String],
                              input: Int32?, output: Int32?) throws -> pid_t {
        guard path.utf8.first == 47 else { throw SystemFailure(EINVAL) }
        let argv = try CStringVector([path] + arguments)
        defer { argv.release() }
        let envp = try CStringVector(environment.map { "\($0.key)=\($0.value)" })
        defer { envp.release() }
        var actions: posix_spawn_file_actions_t?, attributes: posix_spawnattr_t?
        try success(posix_spawn_file_actions_init(&actions))
        defer { posix_spawn_file_actions_destroy(&actions) }
        try success(posix_spawnattr_init(&attributes))
        defer { posix_spawnattr_destroy(&attributes) }
        try success(posix_spawn_file_actions_addchdir(&actions, "/"))
        var copies = [Int32]()
        defer { for fd in copies { close(fd) } }
        for (stream, source, access) in [(STDIN_FILENO, input, O_RDONLY), (STDOUT_FILENO, output, O_WRONLY),
                                          (STDERR_FILENO, nil, O_WRONLY)] {
            if var source {
                if source <= STDERR_FILENO {
                    source = try FileIO.checked(fcntl(source, F_DUPFD_CLOEXEC, STDERR_FILENO + 1))
                    copies.append(source)
                }
                try success(posix_spawn_file_actions_adddup2(&actions, source, stream))
            } else {
                try success(posix_spawn_file_actions_addopen(&actions, stream, "/dev/null", access, 0))
            }
        }
        var defaults = sigset_t(), mask = sigset_t()
        sigemptyset(&defaults)
        sigemptyset(&mask)
        for number in [SIGINT, SIGTERM, SIGHUP, SIGPIPE] { sigaddset(&defaults, number) }
        try success(posix_spawnattr_setsigdefault(&attributes, &defaults))
        try success(posix_spawnattr_setsigmask(&attributes, &mask))
        try success(posix_spawnattr_setpgroup(&attributes, 0))
        try success(posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETPGROUP |
                                                                  POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK)))
        var pid: pid_t = 0
        try argv.withPointers { av in
            try envp.withPointers { ev in try success(posix_spawn(&pid, path, &actions, &attributes, av, ev)) }
        }
        return pid
    }

    package static func spawn(_ path: String, _ arguments: [String], environment: [String: String], input: Int32?) throws -> pid_t {
        try start(path, arguments, environment: environment, input: input, output: nil)
    }

    static func reap(_ pid: pid_t) throws -> CommandTermination {
        var status: Int32 = 0
        while waitpid(pid, &status, 0) < 0 {
            if errno != EINTR { throw SystemFailure() }
        }
        let signal = status & 0x7f
        return signal == 0 ? .exited((status >> 8) & 0xff) : .signalled(signal)
    }

    private static func signalGroup(_ pid: pid_t, _ signal: Int32) throws {
        if kill(-pid, signal) == 0 { return }
        let code = errno
        if code == ESRCH { return }
        if code == EPERM && getpgid(pid) < 0 && errno == ESRCH { return }
        throw SystemFailure(code)
    }

    private static func watch(_ queue: Int32, _ id: Int32, _ filter: Int32, _ flags: UInt32 = 0) throws {
        var change = kevent64_s()
        change.ident = UInt64(id)
        change.filter = Int16(filter)
        change.flags = UInt16(EV_ADD)
        change.fflags = flags
        try FileIO.checked(kevent64(queue, &change, 1, nil, 0, 0, nil))
    }

    private static func collect(_ pid: pid_t, from fd: Int32, queue: Int32, until deadline: ContinuousClock.Instant,
                                path: String) throws -> Data {
        var exited = false, eof = false
        var expiry = deadline
        do { try watch(queue, pid, EVFILT_PROC, UInt32(NOTE_EXIT)) }
        catch let failure as SystemFailure where failure.code == ESRCH { exited = true }
        var output = Data()
        let cap = 1024 * 1024
        var buffer = [UInt8](repeating: 0, count: 16384)
        while !exited || !eof {
            let event = try nextEvent(in: queue, timerAt: expiry)
            if event.filter == EVFILT_PROC {
                exited = true
            } else if event.filter == EVFILT_READ {
                let n = read(fd, &buffer, min(buffer.count, cap + 1 - output.count))
                if n < 0 {
                    if errno == EINTR { continue }
                    throw SystemFailure()
                }
                if n == 0 {
                    eof = true
                    var change = event
                    change.flags = UInt16(EV_DELETE)
                    try FileIO.checked(kevent64(queue, &change, 1, nil, 0, 0, nil))
                } else {
                    guard output.count + n <= cap else { throw AccessFailure("\(path: path) wrote output that could not be read.") }
                    output.append(buffer, count: n)
                }
            }
            if ContinuousClock.now >= expiry {
                if expiry != deadline { break }
                try signalGroup(pid, SIGTERM)
                expiry = deadline + .seconds(2)
                try armTimer(in: queue, at: expiry)
            }
        }
        guard expiry == deadline else { throw AccessFailure("\(path: path) did not finish in time.") }
        return output
    }

    private static func executeTool(_ path: String, _ arguments: [String], _ allowNonZero: Bool,
                                    _ deadline: ContinuousClock.Instant) throws -> CommandResult {
        guard ContinuousClock.now < deadline else { throw AccessFailure("\(path: path) did not finish in time.") }
        let queue = try FileIO.checked(kqueue())
        defer { close(queue) }
        try armTimer(in: queue, at: deadline)
        var descriptors: [Int32] = [0, 0]
        try FileIO.checked(pipe(&descriptors))
        let reader = descriptors[0], writer = descriptors[1]
        defer { close(reader) }
        let pid: pid_t
        do {
            try watch(queue, reader, EVFILT_READ)
            pid = try start(path, arguments, environment: environment, input: nil, output: writer)
        } catch {
            close(writer)
            throw error
        }
        close(writer)
        let bytes: Data
        do { bytes = try collect(pid, from: reader, queue: queue, until: deadline, path: path) }
        catch {
            _ = Result { try signalGroup(pid, SIGKILL) }
            _ = Result { try reap(pid) }
            throw error
        }
        let termination = try reap(pid)
        guard let stdout = String(validating: bytes, as: UTF8.self) else {
            throw AccessFailure("\(path: path) wrote output that could not be read.")
        }
        switch termination {
        case .signalled(let signal): throw ToolSignal(path: path, signal: signal)
        case .exited(let code) where code != 0 && !allowNonZero: throw AccessFailure("\(path: path) exited with status \(code).")
        default: return CommandResult(termination: termination, stdout: stdout)
        }
    }
}
