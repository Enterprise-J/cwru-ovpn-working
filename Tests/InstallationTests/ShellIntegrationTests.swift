import Darwin
import Foundation
import SystemAccess
import TestSupport
import Testing
@testable import Installation

struct ShellIntegrationTests {
    @Test func helperCommands() throws {
        try Fixtures.withRoot { root, owner in
            let home = try ShellIntegration.home(for: owner, in: root)
            let helper = home.url.appending(path: "shortcuts"), rc = home.file(".zshrc")
            let recorder = home.url.appending(path: "recorder", directoryHint: .notDirectory)
            let bin = recorder.path(percentEncoded: false)
            let recorderScript = #"""
            #!/bin/sh
            printf 'exec %s\n' "$#" >&3
            for a in "$@"; do printf '<%s>\n' "$a" >&3; done
            printf 'out exec\n'

            """#
            try Fixtures.write(Data(recorderScript.utf8), to: recorder)
            try #require(chmod(bin, 0o700) == 0)
            let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-/".utf8
            try #require(bin.utf8.allSatisfy { alphabet.contains($0) })
            let script = ShellIntegration.helperScript(executable: bin)
            try Fixtures.write(Data(script.utf8), to: helper)
            let original = Data("# fixture\r\n".utf8)
            try Fixtures.write(original, to: home.url.appending(path: rc.name))
            try #require(chmod(rc.path, 0o600) == 0)
            try ShellIntegration.edit(rc, original: original, helper: helper.path(percentEncoded: false), owner: root.systemOwner).release()
            let body = #"""
            exec 3>&1
            sudo() {
              printf 'sudo %s\n' "$#" >&3
              for a in "$@"; do printf '<%s>\n' "$a" >&3; done
              printf 'out sudo\n'
            }
            . "$1"
            printf 'sourced %s\n' "$?"
            for f in ovpn ovpnfull ovpnsplit ovpnd ovpnstatus; do
              "$f"
              printf 'status %s %s\n' "$f" "$?"
            done
            for f in ovpn ovpnfull ovpnsplit ovpnd ovpnstatus; do
              "$f" surprise 2>/dev/null
              printf 'status %s %s\n' "$f" "$?"
            done
            for f in ovpn ovpnfull ovpnsplit ovpnd ovpnstatus; do
              "$f" "" 2>/dev/null
              printf 'status %s %s\n' "$f" "$?"
            done

            """#
            let expected = """
            sourced 0
            sudo 2
            <\(bin)>
            <connect>
            out sudo
            status ovpn 0
            sudo 4
            <\(bin)>
            <connect>
            <--mode>
            <full>
            out sudo
            status ovpnfull 0
            sudo 4
            <\(bin)>
            <connect>
            <--mode>
            <split>
            out sudo
            status ovpnsplit 0
            sudo 2
            <\(bin)>
            <disconnect>
            out sudo
            status ovpnd 0
            exec 1
            <status>
            out exec
            status ovpnstatus 0
            status ovpn 2
            status ovpnfull 2
            status ovpnsplit 2
            status ovpnd 2
            status ovpnstatus 2
            status ovpn 2
            status ovpnfull 2
            status ovpnsplit 2
            status ovpnd 2
            status ovpnstatus 2

            """
            for (shell, option) in [("/bin/zsh", "-fc"), ("/bin/bash", "-c")] {
                let result = try CommandRunner().run(shell, [option, body, "test", rc.path], allowNonZero: true, until: .now + .seconds(10))
                #expect(result.termination == .exited(0), "\(shell)")
                #expect(result.stdout.utf8.elementsEqual(expected.utf8), "\(shell)")
            }
            #expect(script.contains("Use sudo \\\"$CWRU_OVPN_BIN\\\" disconnect --force"))
        }
    }

    @Test func loginSelection() throws {
        try Fixtures.withRoot { root, owner in
            let home = try ShellIntegration.home(for: owner, in: root)
            func choices(_ shell: String, uid: uid_t = owner.uid, descriptor: Int32 = home.fd) throws -> [String] {
                let account = Account(uid: uid, gid: owner.gid, name: owner.name, home: home.url, shell: shell)
                return try ShellIntegration.startupFiles(for: account, homeDirectory: descriptor)
            }
            #expect(try choices("/bin/zsh") == [".zshrc"])
            #expect(try choices("/bin/baſh") == [".zshrc"])
            #expect(try choices("/bin/bash") == [".profile", ".bashrc"])
            for name in [".bash_login", ".bash_profile"] {
                try Fixtures.write(Data(), to: home.url.appending(path: name))
                #expect(try choices("/bin/bash") == [name, ".bashrc"])
            }
            #expect(try choices("/bin/bash", uid: owner.uid + 1) == [".profile", ".bashrc"])
            let profile = home.file(".bash_profile"), login = home.file(".bash_login")
            try #require(chmod(profile.path, 0) == 0)
            #expect(try choices("/bin/bash") == [".bash_login", ".bashrc"])
            try profile.remove()
            try #require(symlink(login.path, profile.path) == 0)
            #expect(try choices("/bin/bash") == [".bash_login", ".bashrc"])
            let file = open(login.path, O_RDONLY | O_CLOEXEC)
            try #require(file >= 0)
            defer { close(file) }
            let failure = #expect(throws: InstallFailure.self) { try choices("/bin/bash", descriptor: file) }
            #expect(failure?.message.text == "Failed to open \(profile.path): \(SystemFailure(ENOTDIR).message.text)")
            #expect(try choices("/bin/zsh", descriptor: file) == [".zshrc"])
            let bash = Account(uid: owner.uid, gid: owner.gid, name: owner.name, home: owner.home, shell: "/bin/bash")
            let overrideFailure = #expect(throws: InstallFailure.self) {
                try ShellIntegration.startupFiles(for: bash, homeDirectory: file, homeURL: home.url)
            }
            #expect(overrideFailure?.message.text == "Failed to open \(profile.path): \(SystemFailure(ENOTDIR).message.text)")
        }
    }

    @Test func editUndoAndRelease() throws {
        try Fixtures.withRoot { root, owner in
            let home = try ShellIntegration.home(for: owner, in: root), name = home.file(".zshrc")
            let helper = "/home/it's mine", url = home.url.appending(path: name.name), id = root.systemOwner
            let before = Data("é\r\n".utf8) + Data("# >>> cwru-ovpn >>>\r\nold\r\n# <<< cwru-ovpn <<<\r\nend".utf8)
            try Fixtures.write(before, to: url)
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
                try ShellIntegration.edit(name, original: old, helper: helper, owner: id)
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
            #expect(try name.read(owner: id, mode: 0o640, limit: 1024) == Data("é\r\n".utf8) + Data("# >>> cwru-ovpn >>>\r\n. '/home/it'\"'\"'s mine' #\r\n# <<< cwru-ovpn <<<\r\nend".utf8))
            let removal = ShellIntegration.remove(in: home, owner: id)
            #expect(removal.changed == [url] && removal.failures.isEmpty)
            #expect(try Data(contentsOf: url) == Data("é\r\n".utf8) + Data("end".utf8))
            try name.remove()
            _ = try edit(nil).undo()
            #expect(try FileManager.default.contentsOfDirectory(atPath: directoryPath(home.url)).isEmpty)
        }
    }

    @Test func concurrentAndUnsafeEdits() throws {
        try Fixtures.withRoot { root, owner in
            let home = try ShellIntegration.home(for: owner, in: root), file = home.file(".bashrc"), id = root.systemOwner
            let url = home.url.appending(path: file.name)
            let old = Data("first".utf8), changed = Data("later".utf8)
            try Fixtures.write(changed, to: url)
            try #require(chmod(file.path, 0o600) == 0)
            var occupant = stat(), after = stat()
            try #require(lstat(file.path, &occupant) == 0)
            let collision = #expect(throws: InstallFailure.self) { try ShellIntegration.edit(file, original: nil, helper: "/tool", owner: id) }
            #expect(collision?.message.text == "The shell configuration changed while it was being updated: \(file.path)")
            #expect(try Data(contentsOf: url) == changed)
            #expect(lstat(file.path, &after) == 0 && after.st_ino == occupant.st_ino)
            #expect(try FileManager.default.contentsOfDirectory(atPath: directoryPath(home.url)) == [file.name])
            #expect(throws: InstallFailure.self) { try ShellIntegration.edit(file, original: old, helper: "/tool", owner: id) }
            #expect(try Data(contentsOf: url) == changed)
            try #require(lstat(file.path, &after) == 0)
            #expect(after.st_ino == occupant.st_ino)
            #expect(try FileManager.default.contentsOfDirectory(atPath: directoryPath(home.url)) == [file.name])
            try file.remove()
            let target = home.file("other")
            try Fixtures.write(old, to: home.url.appending(path: target.name))
            try #require(chmod(target.path, 0o600) == 0)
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
            try Fixtures.write(old, to: url)
            #expect(chmod(file.path, 0o660) == 0)
            #expect(diagnosis(id) == "Other users can write to the shell configuration file at \(file.path). Run chmod go-w on the file and retry.")
            let foreign = FileOwner(uid: id.uid + 1, gid: id.gid)
            #expect(diagnosis(foreign) == unsafe)
            let large = Data(repeating: 97, count: 1024 * 1024 + 1)
            try Fixtures.write(large, to: url)
            let sizeText = "\(file.path) is larger than 1 MiB and was not changed."
            #expect(diagnosis(id) == sizeText)
            #expect(chmod(file.path, 0o600) == 0)
            #expect(diagnosis(foreign) == unsafe)
            #expect(diagnosis(id) == sizeText)
            #expect(try Data(contentsOf: url) == large)
            let fits = Data(large.dropLast())
            try Fixtures.write(fits, to: url)
            let input = try ShellIntegration.snapshot(file, owner: id)
            #expect(input == fits)
            let tooLong = #expect(throws: InstallFailure.self) { try ShellIntegration.edit(file, original: input, helper: "/tool", owner: id) }
            #expect(tooLong?.message.text == "Refusing to write \(file.path): content exceeds 1048576 bytes.")
            #expect(try Data(contentsOf: url) == fits)
        }
    }

    @Test func removalAdmission() throws {
        try Fixtures.withRoot { root, owner in
            let home = try ShellIntegration.home(for: owner, in: root), file = home.file(".bash_login")
            let url = home.url.appending(path: file.name), plain = Data("export EXAMPLE=1".utf8)
            try Fixtures.write(plain, to: url)
            try #require(chmod(file.path, 0o600) == 0)
            var before = stat(), after = stat()
            try #require(lstat(file.path, &before) == 0)
            let untouched = ShellIntegration.remove(in: home, owner: root.systemOwner)
            #expect(untouched.changed.isEmpty && untouched.failures.isEmpty)
            #expect(try Data(contentsOf: url) == plain)
            #expect(lstat(file.path, &after) == 0 && after.st_ino == before.st_ino)
            let invalid = Data([0xff])
            try Fixtures.write(invalid, to: url)
            try #require(lstat(file.path, &before) == 0)
            let refused = #expect(throws: InstallFailure.self) { try ShellIntegration.snapshot(file, owner: root.systemOwner) }
            #expect(refused?.message.text == "Refusing to update an unsafe shell configuration file: \(file.path)")
            #expect(try Data(contentsOf: url) == invalid)
            #expect(lstat(file.path, &after) == 0 && after.st_ino == before.st_ino)
            try Fixtures.write(Data(ShellIntegration.startMarker.utf8), to: url)
            let block = home.url.appending(path: ".zshrc", directoryHint: .notDirectory)
            try Fixtures.write(Data("keep\n# >>> cwru-ovpn >>>\nold\n# <<< cwru-ovpn <<<\n".utf8), to: block)
            try #require(chmod(block.path(percentEncoded: false), 0o600) == 0)
            let removal = ShellIntegration.remove(in: home, owner: root.systemOwner)
            #expect(removal.changed == [block])
            #expect(try Data(contentsOf: block) == Data("keep\n".utf8))
            #expect(removal.failures.map(\.text) == ["\(file.path): The shell configuration contains malformed cwru-ovpn markers: orphan start marker"])
        }
    }

    @Test func malformedMarkersAndAppend() throws {
        try Fixtures.withRoot { root, owner in
            let home = try ShellIntegration.home(for: owner, in: root), file = home.file(".zshrc"), id = root.systemOwner
            let url = home.url.appending(path: file.name)
            let start = ShellIntegration.startMarker, end = ShellIntegration.endMarker
            try Fixtures.write(Data(), to: url)
            try #require(chmod(file.path, 0o600) == 0)
            for text in [start, end, "\(start)\n\(start)\n\(end)", "\(start)\n\(end)\n\(end)", "\(end)\n\(start)", "\(start)\n\(end)\n\(start)\n\(end)"] {
                let old = Data(text.utf8)
                try Fixtures.write(old, to: url)
                #expect(throws: InstallFailure.self) { try ShellIntegration.edit(file, original: old, helper: "/tool", owner: id) }
                #expect(try Data(contentsOf: url) == old)
                #expect(throws: InstallFailure.self) { try ShellIntegration.removeBlock(file, original: old, owner: id) }
                #expect(try Data(contentsOf: url) == old)
            }
            let old = Data("last line".utf8)
            try Fixtures.write(old, to: url)
            try ShellIntegration.edit(file, original: old, helper: "/tool", owner: id).release()
            #expect(try Data(contentsOf: url) == Data("last line\n\(start)\n. '/tool'\n\(end)\n".utf8))
        }
    }
}
