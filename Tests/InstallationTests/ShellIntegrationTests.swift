import Darwin
import Foundation
import SystemAccess
import TestSupport
import Testing
@testable import Installation

struct ShellIntegrationTests {
    @Test func helperCommands() throws {
        try Fixtures.withRoot { root, owner in
            let url = root.home(of: owner).appending(path: "shortcuts")
            let script = ShellIntegration.helperScript(executable: "/bin/echo")
            try Data(script.utf8).write(to: url)
            for shell in ["/bin/zsh", "/bin/bash"] {
                let body = #"""
                . "$1"
                sudo() { printf '%s\n' "$*"; }
                ovpn && ovpnfull && ovpnsplit && ovpnd && ovpnstatus || exit 9
                for f in ovpn ovpnfull ovpnsplit ovpnd ovpnstatus; do
                  "$f" surprise 2>/dev/null
                  [ "$?" -eq 2 ] || exit 8
                done
                """#
                let result = try CommandRunner().run(shell, ["-c", body, "test", url.path(percentEncoded: false)], until: .now + .seconds(10))
                #expect(result.stdout.split(separator: "\n") == ["/bin/echo connect", "/bin/echo connect --mode full", "/bin/echo connect --mode split", "/bin/echo disconnect", "status"])
            }
            #expect(script.contains("Use sudo \\\"$CWRU_OVPN_BIN\\\" disconnect --force"))
        }
    }

    @Test func loginSelection() throws {
        try Fixtures.withRoot { root, owner in
            let home = try ShellIntegration.home(for: owner, in: root)
            func choices(_ shell: String) -> [String] {
                ShellIntegration.startupFiles(for: Account(uid: owner.uid, gid: owner.gid, name: owner.name, home: owner.home, shell: shell), homeDirectory: home.fd)
            }
            #expect(choices("/bin/zsh") == [".zshrc"])
            #expect(choices("/bin/baſh") == [".zshrc"])
            #expect(choices("/bin/bash") == [".profile", ".bashrc"])
            for name in [".bash_login", ".bash_profile"] {
                try Data().write(to: home.url.appending(path: name))
                #expect(choices("/bin/bash") == [name, ".bashrc"])
            }
            #expect(chmod(home.file(".bash_profile").path, 0) == 0)
            #expect(choices("/bin/bash") == [".bash_login", ".bashrc"])
        }
    }

    @Test func editUndoAndRelease() throws {
        try Fixtures.withRoot { root, owner in
            let home = try ShellIntegration.home(for: owner, in: root), name = home.file(".zshrc")
            let helper = "/home/it's mine", url = home.url.appending(path: name.name), id = root.systemOwner
            let before = Data("é\r\n".utf8) + Data("# >>> cwru-ovpn >>>\r\nold\r\n# <<< cwru-ovpn <<<\r\nend".utf8)
            try before.write(to: url)
            #expect(chmod(name.path, 0o640) == 0)
            var attribute: UInt8 = 73
            let key = "edu.case.cwru-ovpn.rc-test"
            try #require(setxattr(name.path, key, &attribute, 1, 0, 0) == 0)
            func inode(_ path: String) throws -> ino_t {
                var info = stat()
                guard lstat(path, &info) == 0 else { throw SystemFailure() }
                return info.st_ino
            }
            let original = try inode(name.path)
            func edit(_ old: Data?) throws -> InstallChange {
                let result = try ShellIntegration.edit(name, original: old, helper: helper, owner: id)
                return try #require(result)
            }
            let replaced = try edit(before)
            guard case .exchanged(let backup) = replaced.kind else { Issue.record("Missing rc backup"); return }
            #expect(try inode(backup.path) == original)
            _ = try replaced.undo()
            try backup.discard()
            #expect(try inode(name.path) == original)
            #expect(try Data(contentsOf: url) == before)
            let snapshot = try ShellIntegration.snapshot(name, owner: id)
            try edit(snapshot).release()
            var retained: UInt8 = 0
            #expect(getxattr(name.path, key, &retained, 1, 0, 0) == 1 && retained == attribute)
            #expect(try name.read(owner: id, mode: 0o640, limit: 1024) == Data("é\r\n".utf8) + Data("# >>> cwru-ovpn >>>\r\n. '/home/it'\"'\"'s mine'\r\n# <<< cwru-ovpn <<<\r\nend".utf8))
            #expect(try ShellIntegration.remove(for: owner, in: root) == [url])
            #expect(try Data(contentsOf: url) == Data("é\r\n".utf8) + Data("end".utf8))
            try name.remove()
            _ = try edit(nil).undo()
            #expect(try FileManager.default.contentsOfDirectory(atPath: home.url.path(percentEncoded: false)).isEmpty)
        }
    }

    @Test func concurrentAndUnsafeEdits() throws {
        try Fixtures.withRoot { root, owner in
            let home = try ShellIntegration.home(for: owner, in: root), file = home.file(".bashrc"), id = root.systemOwner
            let url = home.url.appending(path: file.name)
            let old = Data("first".utf8), changed = Data("later".utf8)
            try changed.write(to: url)
            var occupant = stat(), after = stat()
            try #require(lstat(file.path, &occupant) == 0)
            let collision = #expect(throws: InstallFailure.self) { try ShellIntegration.edit(file, original: nil, helper: "/tool", owner: id) }
            #expect(collision?.message.text == "The shell configuration changed while it was being updated: \(file.path)")
            #expect(try Data(contentsOf: url) == changed)
            #expect(lstat(file.path, &after) == 0 && after.st_ino == occupant.st_ino)
            #expect(try FileManager.default.contentsOfDirectory(atPath: home.url.path(percentEncoded: false)) == [file.name])
            #expect(throws: InstallFailure.self) { try ShellIntegration.edit(file, original: old, helper: "/tool", owner: id) }
            #expect(try Data(contentsOf: url) == changed)
            try file.remove()
            let target = home.file("other")
            try old.write(to: home.url.appending(path: target.name))
            #expect(symlink(target.path, file.path) == 0)
            let openError = #expect(throws: InstallFailure.self) { try ShellIntegration.snapshot(file, owner: id) }
            #expect(openError?.message.text == "Failed to open \(file.path): \(SystemFailure(ELOOP).message.text)")
            #expect(throws: SystemFailure.self) { try ShellIntegration.edit(file, original: old, helper: "/tool", owner: id) }
            #expect(try ShellIntegration.snapshot(target, owner: id) == old)
            try file.remove()
            #expect(link(target.path, file.path) == 0)
            func diagnosis(_ owner: FileOwner) -> String? {
                let error = #expect(throws: InstallFailure.self) { try ShellIntegration.snapshot(file, owner: owner) }
                return error?.message.text
            }
            let unsafe = "Refusing to update an unsafe shell configuration file: \(file.path)"
            #expect(diagnosis(id) == unsafe)
            #expect(chmod(file.path, 0o660) == 0)
            #expect(diagnosis(id) == unsafe)
            try file.remove()
            try old.write(to: url)
            #expect(chmod(file.path, 0o660) == 0)
            #expect(diagnosis(id) == "Other users can write to the shell configuration file at \(file.path). Run chmod go-w on the file and retry.")
            let foreign = FileOwner(uid: id.uid + 1, gid: id.gid)
            #expect(diagnosis(foreign) == unsafe)
            let large = Data(repeating: 97, count: 1024 * 1024 + 1)
            try large.write(to: url)
            let sizeText = "\(file.path) is larger than 1 MiB and was not changed."
            #expect(diagnosis(id) == sizeText)
            #expect(chmod(file.path, 0o600) == 0)
            #expect(diagnosis(foreign) == unsafe)
            #expect(diagnosis(id) == sizeText)
            #expect(try Data(contentsOf: url) == large)
            let fits = Data(large.dropLast())
            try fits.write(to: url)
            let input = try ShellIntegration.snapshot(file, owner: id)
            let tooLong = #expect(throws: InstallFailure.self) { try ShellIntegration.edit(file, original: input, helper: "/tool", owner: id) }
            #expect(tooLong?.message.text == "Refusing to write \(file.path): content exceeds 1048576 bytes.")
            #expect(try Data(contentsOf: url) == fits)
        }
    }

    @Test func removalAdmission() throws {
        try Fixtures.withRoot { root, owner in
            let home = try ShellIntegration.home(for: owner, in: root), file = home.file(".bash_login")
            let url = home.url.appending(path: file.name), plain = Data("export EXAMPLE=1".utf8)
            try plain.write(to: url)
            var before = stat(), after = stat()
            try #require(lstat(file.path, &before) == 0)
            #expect(try ShellIntegration.remove(for: owner, in: root).isEmpty)
            #expect(try Data(contentsOf: url) == plain)
            #expect(lstat(file.path, &after) == 0 && after.st_ino == before.st_ino)
            let invalid = Data([0xff])
            try invalid.write(to: url)
            try #require(lstat(file.path, &before) == 0)
            let refused = #expect(throws: InstallFailure.self) { try ShellIntegration.snapshot(file, owner: root.systemOwner) }
            #expect(refused?.message.text == "Refusing to update an unsafe shell configuration file: \(file.path)")
            #expect(try Data(contentsOf: url) == invalid)
            #expect(lstat(file.path, &after) == 0 && after.st_ino == before.st_ino)
            try Data(ShellIntegration.startMarker.utf8).write(to: url)
            let malformed = #expect(throws: InstallFailure.self) { try ShellIntegration.remove(for: owner, in: root) }
            #expect(malformed?.message.text == "\(file.path): The shell configuration contains malformed cwru-ovpn markers: orphan start marker")
        }
    }

    @Test func malformedMarkersAndAppend() throws {
        try Fixtures.withRoot { root, owner in
            let home = try ShellIntegration.home(for: owner, in: root), file = home.file(".zshrc"), id = root.systemOwner
            let url = home.url.appending(path: file.name)
            let start = ShellIntegration.startMarker, end = ShellIntegration.endMarker
            for text in [start, end, "\(start)\n\(start)\n\(end)", "\(start)\n\(end)\n\(end)", "\(end)\n\(start)", "\(start)\n\(end)\n\(start)\n\(end)"] {
                let old = Data(text.utf8)
                try old.write(to: url)
                for helper in [nil, "/tool"] {
                    #expect(throws: InstallFailure.self) { try ShellIntegration.edit(file, original: old, helper: helper, owner: id) }
                    #expect(try Data(contentsOf: url) == old)
                }
            }
            let old = Data("last line".utf8)
            try old.write(to: url)
            try ShellIntegration.edit(file, original: old, helper: "/tool", owner: id)?.release()
            #expect(try Data(contentsOf: url) == Data("last line\n\(start)\n. '/tool'\n\(end)\n".utf8))
        }
    }
}
