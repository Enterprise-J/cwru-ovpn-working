import Darwin
import Foundation
import Model
import SystemAccess

struct InstallFailure: MessageError {
    let message: Message
    init(_ message: Message) { self.message = message }
}

struct EditFailure: MessageError {
    let cause: Message, undo: Message?, cleanup: Message?
    var message: Message { combined(cause, [undo, cleanup].compactMap { $0 }) }
}

func ifPresent<T>(_ operation: () throws -> T) throws -> T? {
    do { return try operation() }
    catch let e as SystemFailure where e.code == ENOENT { return nil }
}

func combined(_ first: Message, _ rest: some Sequence<Message>) -> Message {
    rest.reduce(first) { "\($0); \($1)" }
}

final class InstallDirectory {
    let fd: Int32, url: URL
    init(_ descriptor: Int32, at url: URL) throws {
        fd = fcntl(descriptor, F_DUPFD_CLOEXEC, 0)
        guard fd >= 0 else { throw SystemFailure() }
        self.url = url
    }
    deinit { close(fd) }

    func file(_ name: String) -> InstallName { InstallName(directory: self, name: name) }
}

struct InstallName {
    let directory: InstallDirectory, name: String
    var path: String { directory.url.appending(path: name, directoryHint: .notDirectory).path(percentEncoded: false) }

    func move(to other: Self, exchange: Bool) throws {
        try AnchoredFileIO.rename(name, in: directory.fd, to: other.name, in: other.directory.fd, exchange: exchange)
    }

    func remove() throws {
        _ = try AnchoredFileIO.removeFileIfPresent(in: directory.fd, name: name)
    }

    func discard() throws {
        do { try remove() }
        catch { throw InstallFailure("could not remove setup temporary file \(path: path): \(Message(error))") }
    }

    func read(owner: FileOwner, mode: mode_t?, limit: Int) throws -> Data {
        try SecureFile.readRegularFile(in: directory.fd, name: name, owner: owner, mode: mode, maximumBytes: limit)
    }
}

struct InstallChange {
    enum Kind {
        case created, exchanged(InstallName), retired(InstallName)
    }
    let destination: InstallName, kind: Kind

    func undo() throws -> InstallName? {
        var recovery: InstallName?
        do {
            switch kind {
            case .created: try destination.remove()
            case .exchanged(let previous):
                recovery = previous
                try previous.move(to: destination, exchange: true)
                return previous
            case .retired(let previous):
                recovery = previous
                try previous.move(to: destination, exchange: false)
            }
            return nil
        } catch {
            let failure: Message = "\(path: destination.path): \(Message(error))"
            if let recovery { throw InstallFailure("\(failure); recovery file: \(path: recovery.path)") }
            throw InstallFailure(failure)
        }
    }

    func release() throws {
        switch kind {
        case .created: break
        case .exchanged(let stage), .retired(let stage): try stage.discard()
        }
    }
}

enum InstallArtifact {
    case profile, digest, info, resources, executable, helper, sudoers

    var mode: mode_t {
        switch self {
        case .profile: 0o600
        case .executable: 0o555
        case .sudoers: 0o440
        default: 0o644
        }
    }

    var limit: Int {
        switch self {
        case .profile: ProfileApproval.maximumProfileBytes
        case .digest: 1024
        case .executable: AppIdentity.maximumExecutableBytes
        default: AppIdentity.maximumBundleMetadataBytes
        }
    }
}

struct InstallEntry {
    let destination: InstallName, staging: InstallDirectory
    let content: Data?, owner: FileOwner, artifact: InstallArtifact

    func checkExisting() throws {
        _ = try ifPresent { try destination.read(owner: owner, mode: artifact.mode, limit: artifact.limit) }
    }

    func stage() throws -> InstallName? {
        try content.map {
            staging.file(try AnchoredFileIO.stageFile($0, in: staging.fd, for: destination.name, owner: owner, mode: artifact.mode))
        }
    }

    func checkContent(at file: InstallName, staged: Bool) throws {
        let bytes = try file.read(owner: owner, mode: artifact.mode, limit: artifact.limit)
        if staged && artifact == .executable { try ExecutableTrust.validate(bytes) }
        guard bytes == content else {
            if staged {
                switch artifact {
                case .executable: throw InstallFailure("The staged executable changed before validation.")
                case .info, .resources: throw InstallFailure("The staged application metadata changed before validation.")
                case .profile: throw InstallFailure("The staged profile changed before validation.")
                default: break
                }
            }
            throw InstallFailure("The setup file changed unexpectedly: \(path: file.path)")
        }
    }

    func commit(_ stage: InstallName?) throws -> InstallChange? {
        if let stage {
            do {
                try stage.move(to: destination, exchange: false)
                return InstallChange(destination: destination, kind: .created)
            } catch let e as SystemFailure where e.code == EEXIST {
                try stage.move(to: destination, exchange: true)
                return InstallChange(destination: destination, kind: .exchanged(stage))
            }
        }
        guard artifact == .digest else { return nil }
        let backup = staging.file(".\(destination.name).\(UUID().uuidString).tmp")
        do { try destination.move(to: backup, exchange: false) }
        catch let e as SystemFailure where e.code == ENOENT { return nil }
        return InstallChange(destination: destination, kind: .retired(backup))
    }
}

enum InstallTransaction {
    static func run(entries: [InstallEntry], validateSudoers: (String) throws -> Void, verifyBundle: () throws -> Void,
                    editShell: (inout [InstallChange]) throws -> Void) throws {
        for entry in entries { try entry.checkExisting() }
        var stages = [InstallName?](), changes = [InstallChange]()
        let sudoers = entries.count - 1
        func commit(_ index: Int) throws {
            if let change = try entries[index].commit(stages[index]) { changes.append(change) }
            stages[index] = nil
        }
        var committing = false
        do {
            for entry in entries { stages.append(try entry.stage()) }
            for (entry, stage) in zip(entries, stages) {
                if let stage { try entry.checkContent(at: stage, staged: true) }
            }
            try validateSudoers(stages[sudoers]!.path)
            committing = true
            for index in 0..<sudoers { try commit(index) }
            try verifyBundle()
            for entry in entries[..<sudoers] where entry.content != nil { try entry.checkContent(at: entry.destination, staged: false) }
            try editShell(&changes)
            try commit(sudoers)
        } catch {
            let nested = error as? EditFailure
            let cause = nested?.cause ?? Message(error)
            var failures = [nested?.undo].compactMap { $0 }
            for change in changes.reversed() {
                do { if let edited = try change.undo() { stages.append(edited) } }
                catch { failures.append(Message(error)) }
            }
            if let cleanup = nested?.cleanup { failures.append(cleanup) }
            for stage in stages.compactMap({ $0 }) {
                do { try stage.discard() } catch { failures.append(Message(error)) }
            }
            if !committing {
                if failures.isEmpty { throw error }
                throw InstallFailure(combined(cause, failures))
            }
            guard let first = failures.first else { throw InstallFailure("Setup failed: \(cause) The previous installation was restored.") }
            throw InstallFailure("Setup failed: \(cause) Could not fully restore the previous installation: \(combined(first, failures.dropFirst())).")
        }
        var first: Message?
        for change in changes {
            do { try change.release() } catch { if first == nil { first = Message(error) } }
        }
        if let first { throw InstallFailure(first) }
    }
}
