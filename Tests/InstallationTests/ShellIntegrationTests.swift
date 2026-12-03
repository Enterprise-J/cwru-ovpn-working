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
            let script = ShellIntegration.helperScript(executable: "/bin/tool")
            try Data(script.utf8).write(to: url)
            for shell in ["/bin/zsh", "/bin/bash"] {
                let body = #"""
                . "$1"
                sudo() { printf '%s\n' "$*"; }
                ovpn && ovpnfull && ovpnsplit && ovpnd || exit 9
                for f in ovpn ovpnfull ovpnsplit ovpnd ovpnstatus; do
                  "$f" surprise 2>/dev/null
                  [ "$?" -eq 2 ] || exit 8
                done
                """#
                let result = try CommandRunner().run(shell, ["-c", body, "test", url.path(percentEncoded: false)], until: .now + .seconds(10))
                #expect(result.stdout.split(separator: "\n") == ["/bin/tool connect", "/bin/tool connect --mode full", "/bin/tool connect --mode split", "/bin/tool disconnect"])
            }
            #expect(script.contains("\"$CWRU_OVPN_BIN\" status\n"))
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
            let before = Data([255, 13, 10]) + Data("# >>> cwru-ovpn >>>\r\nold\r\n# <<< cwru-ovpn <<<\r\nend".utf8)
            try before.write(to: url)
            #expect(chmod(name.path, 0o640) == 0)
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
            try replaced.undo()?.discard()
            #expect(try inode(name.path) == original)
            #expect(try Data(contentsOf: url) == before)
            try edit(before).release()
            #expect(try name.read(owner: id, mode: 0o640, limit: 1024) == Data([255, 13, 10]) + Data("# >>> cwru-ovpn >>>\r\n. '/home/it'\"'\"'s mine'\r\n# <<< cwru-ovpn <<<\r\nend".utf8))
            #expect(try ShellIntegration.remove(for: owner, in: root) == [url])
            #expect(try Data(contentsOf: url) == Data([255, 13, 10]) + Data("end".utf8))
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
            #expect(throws: InstallFailure.self) { try ShellIntegration.edit(file, original: old, helper: "/tool", owner: id) }
            #expect(try Data(contentsOf: url) == changed)
            try file.remove()
            let target = home.file("other")
            try old.write(to: home.url.appending(path: target.name))
            #expect(symlink(target.path, file.path) == 0)
            #expect(throws: SystemFailure.self) { try ShellIntegration.edit(file, original: old, helper: "/tool", owner: id) }
            #expect(try ShellIntegration.snapshot(target, owner: id) == old)
            try file.remove()
            #expect(link(target.path, file.path) == 0)
            #expect(throws: InstallFailure.self) { try ShellIntegration.snapshot(file, owner: id) }
            try file.remove()
            try old.write(to: url)
            #expect(chmod(file.path, 0o660) == 0)
            #expect(throws: InstallFailure.self) { try ShellIntegration.snapshot(file, owner: id) }
            #expect(chmod(file.path, 0o600) == 0)
            #expect(throws: InstallFailure.self) { try ShellIntegration.snapshot(file, owner: FileOwner(uid: id.uid + 1, gid: id.gid)) }
            try Data(repeating: 0, count: 1024 * 1024 + 1).write(to: url)
            #expect(throws: InstallFailure.self) { try ShellIntegration.snapshot(file, owner: id) }
        }
    }

    @Test func malformedMarkersAndAppend() throws {
        try Fixtures.withRoot { root, owner in
            let home = try ShellIntegration.home(for: owner, in: root), file = home.file(".zshrc"), id = root.systemOwner
            let url = home.url.appending(path: file.name)
            let start = ShellIntegration.startMarker, end = ShellIntegration.endMarker
            for text in [start, end, "\(start)\n\(start)\n\(end)", "\(start)\n\(end)\n\(end)"] {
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
