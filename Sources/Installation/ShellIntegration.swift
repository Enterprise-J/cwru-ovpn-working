import Darwin
import Foundation
import Model
import SystemAccess

package enum ShellIntegration {
    package static let startMarker = "# >>> cwru-ovpn >>>", endMarker = "# <<< cwru-ovpn <<<"
    static let loginFiles = [".bash_profile", ".bash_login", ".profile"]
    static let candidates = [".zshrc", ".bashrc"] + loginFiles
    private static let limit = 1024 * 1024

    package static func helperScript(executable: String) -> String {
        var script = #"""
        CWRU_OVPN_BIN="\#(executable)"

        for _cwru_ovpn_name in ovpn ovpnd ovpnfull ovpnsplit ovpnstatus; do
          unalias "$_cwru_ovpn_name" 2>/dev/null || true
          unset -f "$_cwru_ovpn_name" 2>/dev/null || true
        done
        unset _cwru_ovpn_name

        _cwru_ovpn_reject_arguments() {
          [ "$#" -le 1 ] && return 0
          printf '%s\n' "$1 takes no arguments. Unexpected argument: '$2'." >&2
          if [ "$1" = ovpnd ]; then
            printf '%s\n' "Use sudo \"$CWRU_OVPN_BIN\" disconnect --force to retry cleanup of a stale session." >&2
          fi
          return 2
        }

        """#
        for (name, command) in [("ovpn", "connect"), ("ovpnfull", "connect --mode full"), ("ovpnsplit", "connect --mode split"),
                                ("ovpnd", "disconnect"), ("ovpnstatus", "status")] {
            script += "\n\(name)() {\n  _cwru_ovpn_reject_arguments \(name) \"$@\" || return\n  "
            script += (name == "ovpnstatus" ? "" : "sudo ") + "\"$CWRU_OVPN_BIN\" \(command)\n}\n"
        }
        return script
    }

    private static func openFailure(_ path: String, _ number: Int32) -> InstallFailure {
        InstallFailure("Failed to open \(path: path): \(errno: number)")
    }

    package static func startupFiles(for owner: Account, homeDirectory: Int32) throws -> [String] {
        try startupFiles(for: owner, homeDirectory: homeDirectory, homeURL: owner.home)
    }

    static func startupFiles(for owner: Account, homeDirectory: Int32, homeURL: URL) throws -> [String] {
        guard owner.shell.utf8.split(separator: 47).last?.elementsEqual("bash".utf8) == true else { return [".zshrc"] }
        for name in loginFiles {
            var info = stat()
            guard fstatat(homeDirectory, name, &info, AT_SYMLINK_NOFOLLOW) == 0 else {
                let code = errno
                if code == ENOENT { continue }
                throw openFailure(homeURL.appending(path: name, directoryHint: .notDirectory).path(percentEncoded: false), code)
            }
            if info.st_mode & S_IFMT == S_IFREG, info.st_uid == owner.uid, info.st_mode & S_IRUSR != 0 { return [name, ".bashrc"] }
        }
        return [".profile", ".bashrc"]
    }

    static func home(for owner: Account, in root: StateRoot) throws -> InstallDirectory {
        let url = root.home(of: owner)
        return try AnchoredFileIO.withAncestor(at: url.deletingLastPathComponent(), systemOwner: root.systemOwner) { parent in
            try AnchoredFileIO.withExistingDirectory(in: parent, name: url.lastPathComponent, owner: FileOwner(uid: owner.uid, gid: owner.gid)) {
                try InstallDirectory($0, at: url)
            }
        }
    }

    private static func tooLarge(_ path: String) -> InstallFailure {
        InstallFailure("\(path: path) is larger than 1 MiB and was not changed.")
    }

    static func snapshot(_ file: InstallName, owner: FileOwner) throws -> Data? {
        let fd = openat(file.directory.fd, file.name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else {
            let code = errno
            if code == ENOENT { return nil }
            throw openFailure(file.path, code)
        }
        defer { close(fd) }
        let unsafe = InstallFailure("Refusing to update an unsafe shell configuration file: \(path: file.path)")
        do { try SecureFile.regularFileInfo(fd, owner: owner) }
        catch {
            var rejected = stat()
            guard fstat(fd, &rejected) == 0 else { throw SystemFailure() }
            guard rejected.st_mode & S_IFMT == S_IFREG, rejected.st_nlink == 1,
                  rejected.st_uid == owner.uid, rejected.st_gid == owner.gid, rejected.st_mode & 0o022 != 0 else { throw unsafe }
            guard rejected.st_size <= limit else { throw tooLarge(file.path) }
            throw InstallFailure("Other users can write to the shell configuration file at \(path: file.path). Run chmod go-w on the file and retry.")
        }
        let data: Data
        do { data = try FileIO.readAll(from: fd, maximumBytes: limit) }
        catch let failure as SystemFailure where failure.code == EFBIG { throw tooLarge(file.path) }
        guard String(validating: data, as: UTF8.self) != nil else { throw unsafe }
        return data
    }

    private static func markers(in original: Data) throws -> (block: Range<Int>?, ending: String) {
        var start: Int?, finish: Int?, firstLine = true, ending = "\n"
        var pos = original.startIndex
        while pos < original.endIndex {
            let lf = original[pos...].firstIndex(of: 10) ?? original.endIndex
            var line = original[pos..<lf]
            if line.last == 13 {
                line = line.dropLast()
                if firstLine && lf != original.endIndex { ending = "\r\n" }
            }
            let next = lf == original.endIndex ? lf : lf + 1
            if line.elementsEqual(startMarker.utf8) {
                guard start == nil else { throw InstallFailure("The shell configuration contains malformed cwru-ovpn markers: duplicate start marker") }
                start = pos
            } else if line.elementsEqual(endMarker.utf8) {
                guard start != nil, finish == nil else { throw InstallFailure("The shell configuration contains malformed cwru-ovpn markers: orphan end marker") }
                finish = next
            }
            firstLine = false
            pos = next
        }
        guard let start else { return (nil, ending) }
        guard let finish else { throw InstallFailure("The shell configuration contains malformed cwru-ovpn markers: orphan start marker") }
        return (start..<finish, ending)
    }

    static func edit(_ file: InstallName, original: Data?, helper: String, owner: FileOwner) throws -> InstallChange {
        var data = original ?? Data()
        let (block, ending) = try markers(in: data)
        var replacement = Data()
        if block == nil, !data.isEmpty, data.last != 10 { replacement.append(contentsOf: ending.utf8) }
        let quoted = helper.utf8.split(separator: 39, omittingEmptySubsequences: false)
            .map { String(decoding: $0, as: UTF8.self) }.joined(separator: "'\"'\"'")
        let comment = ending == "\r\n" ? " #" : ""
        replacement.append(contentsOf: [startMarker, ". '\(quoted)'\(comment)", endMarker, ""].joined(separator: ending).utf8)
        data.replaceSubrange(block ?? data.endIndex..<data.endIndex, with: replacement)
        guard data.count <= limit else { throw InstallFailure("Refusing to write \(path: file.path): content exceeds \(limit) bytes.") }
        return try replace(file, original: original, with: data, owner: owner)
    }

    static func removeBlock(_ file: InstallName, original: Data?, owner: FileOwner) throws -> InstallChange? {
        guard let original, let block = try markers(in: original).block else { return nil }
        var data = original
        data.removeSubrange(block)
        return try replace(file, original: original, with: data, owner: owner)
    }

    private static func replace(_ file: InstallName, original: Data?, with data: Data, owner: FileOwner) throws -> InstallChange {
        let dir = file.directory
        let stage: InstallName
        if original != nil {
            stage = dir.file(try AnchoredFileIO.stageReplacement(data, in: dir.fd, of: file.name, owner: owner))
        } else {
            stage = dir.file(try AnchoredFileIO.stageFile(data, in: dir.fd, for: file.name, owner: owner, mode: 0o644))
        }
        let changed = InstallFailure("The shell configuration changed while it was being updated: \(path: file.path)")
        do { try stage.move(to: file, exchange: original != nil) }
        catch {
            let cause: any Error
            if original == nil, let failure = error as? SystemFailure, failure.code == EEXIST { cause = changed }
            else { cause = error }
            do { try stage.discard() } catch let cleanup { throw EditFailure(cause: Message(cause), undo: nil, cleanup: Message(cleanup)) }
            throw cause
        }
        guard let original else { return InstallChange(destination: file, kind: .created) }
        let change = InstallChange(destination: file, kind: .exchanged(stage))
        do {
            guard try stage.read(owner: owner, mode: nil, limit: limit) == original else {
                throw changed
            }
        } catch {
            do { _ = try change.undo() }
            catch let undo { throw EditFailure(cause: Message(error), undo: Message(undo), cleanup: nil) }
            do { try stage.discard() }
            catch let cleanup { throw EditFailure(cause: Message(error), undo: nil, cleanup: Message(cleanup)) }
            throw error
        }
        return change
    }

    static func remove(in directory: InstallDirectory, owner: FileOwner) -> (changed: [URL], failures: [Message]) {
        var updated = [URL](), failures = [Message]()
        for name in candidates {
            let file = directory.file(name)
            do {
                if let change = try removeBlock(file, original: snapshot(file, owner: owner), owner: owner) {
                    updated.append(directory.url.appending(path: name, directoryHint: .notDirectory))
                    try change.release()
                }
            } catch { failures.append("\(path: file.path): \(Message(error))") }
        }
        return (updated, failures)
    }
}
