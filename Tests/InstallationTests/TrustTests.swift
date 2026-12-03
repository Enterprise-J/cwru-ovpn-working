import Foundation
import MachO
import Model
import Security
import SystemAccess
import TestSupport
import Testing
@testable import Installation

struct TrustTests {
    private func words(_ values: [UInt32]) -> Data {
        values.flatMap { word in (0..<4).map { UInt8(truncatingIfNeeded: word >> ($0 * 8)) } }.withUnsafeBytes { Data($0) }
    }

    private func command(_ kind: UInt32, _ path: String, library: Bool = false) -> Data {
        let offset = library ? 24 : 12, length = (offset + path.utf8.count + 8) / 8 * 8
        var bytes = words([kind, UInt32(length), UInt32(offset)])
        bytes.append(Data(repeating: 0, count: offset - bytes.count))
        bytes.append(contentsOf: path.utf8)
        bytes.append(Data(repeating: 0, count: length - bytes.count))
        return bytes
    }

    private func executable(_ commands: [Data]) -> Data {
        let payload = commands.reduce(Data(), +)
        return words([UInt32(MH_MAGIC_64), UInt32(CPU_TYPE_ARM64), 0, UInt32(MH_EXECUTE), UInt32(commands.count), UInt32(payload.count), 0, 0]) + payload
    }

    @Test func executablePolicy() throws {
        let dyld = command(UInt32(LC_LOAD_DYLINKER), "/usr/lib/dyld")
        let system = command(UInt32(LC_LOAD_DYLIB), "/System/Library/Frameworks/Test", library: true)
        try ExecutableTrust.validate(executable([dyld, system]))
        let badCommands = [
            [dyld, dyld], [system], [command(UInt32(LC_LOAD_DYLINKER), "/tmp/dyld")],
            [dyld, command(UInt32(LC_RPATH), "/usr/lib")], [dyld, words([UInt32(LC_DYLD_ENVIRONMENT), 8])],
            [dyld, command(UInt32(LC_LOAD_DYLIB), "/usr/lib/../tmp/lib", library: true)],
            [dyld, words([UInt32(LC_REQ_DYLD) | 0x777, 8])], [words([UInt32(LC_LOAD_DYLINKER), 8])],
            [words([UInt32(LC_LOAD_DYLINKER), 16, 8, 0])], [words([UInt32(LC_LOAD_DYLINKER), 16, 12, 0])],
            [words([UInt32(LC_LOAD_DYLINKER), 16, 12, 0xffffffff])], [words([0, 0])], [words([0, 9, 0])], [words([0, 24])]
        ]
        for commands in badCommands { #expect(throws: InstallFailure.self) { try ExecutableTrust.validate(executable(commands)) } }
        let good = executable([dyld])
        let opcodes = [UInt32(LC_LOAD_DYLIB), UInt32(LC_LOAD_WEAK_DYLIB), UInt32(LC_REEXPORT_DYLIB),
                       UInt32(LC_LOAD_UPWARD_DYLIB), UInt32(LC_LAZY_LOAD_DYLIB)]
        for (kind, path) in opcodes.map({ ($0, "/opt/lib") }) + [(UInt32(LC_LOAD_DYLIB), "/usr/lib//lib"), (UInt32(LC_LOAD_DYLIB), "/usr/lib/./lib")] {
            let failure = #expect(throws: InstallFailure.self) { try ExecutableTrust.validate(executable([dyld, command(kind, path, library: true)])) }
            #expect(failure?.message == "Passwordless installation requires statically linked third-party libraries. Unsupported dependency.")
        }
        var invalidPath = command(UInt32(LC_LOAD_DYLIB), "/usr/lib/x", library: true)
        invalidPath[24 + "/usr/lib/".utf8.count] = 0xff
        let decoding = #expect(throws: InstallFailure.self) { try ExecutableTrust.validate(executable([dyld, invalidPath])) }
        #expect(decoding?.message == "Could not validate the executable for passwordless installation.")
        var padded = good
        padded.append(Data(count: 67_108_864 - good.count))
        try ExecutableTrust.validate(padded)
        padded.append(0)
        let tooLarge = #expect(throws: InstallFailure.self) { try ExecutableTrust.validate(padded) }
        #expect(tooLarge?.message == "Could not validate the executable for passwordless installation.")
        for index in [0, 4, 12, 16, 20] {
            var invalid = good
            invalid[index] ^= 0x7f
            #expect(throws: InstallFailure.self) { try ExecutableTrust.validate(invalid) }
        }
        #expect(throws: InstallFailure.self) { try ExecutableTrust.validate(Data(good.prefix(31))) }
    }

    @Test func stagedContentDiagnostics() throws {
        try Fixtures.withRoot { root, owner in
            let home = try ShellIntegration.home(for: owner, in: root)
            let dyld = command(UInt32(LC_LOAD_DYLINKER), "/usr/lib/dyld")
            let original = executable([dyld])
            let different = executable([dyld, command(UInt32(LC_LOAD_DYLIB), "/usr/lib/example", library: true)])
            let cases: [(InstallArtifact, Message)] = [(.executable, "The staged executable changed before validation."),
                                                     (.info, "The staged application metadata changed before validation."),
                                                     (.resources, "The staged application metadata changed before validation."),
                                                     (.profile, "The staged profile changed before validation.")]
            for (artifact, expected) in cases {
                let entry = InstallEntry(destination: home.file("payload"), staging: home, content: original, owner: root.systemOwner, artifact: artifact)
                let stage = home.file(try AnchoredFileIO.stageFile(different, in: home.fd, for: "payload", owner: root.systemOwner, mode: artifact.mode))
                let failure = #expect(throws: InstallFailure.self) { try entry.checkContent(at: stage, staged: true) }
                #expect(failure?.message == expected)
                try stage.discard()
            }
        }
    }

    static var info: [String: Any] {
        ["CFBundleIdentifier": AppIdentity.bundleIdentifier, "CFBundleExecutable": AppIdentity.executableName,
         "CFBundleName": AppIdentity.bundleName.description, "CFBundleVersion": AppIdentity.version.description,
         "CFBundleShortVersionString": AppIdentity.version.description, "CFBundlePackageType": "APPL", "LSUIElement": true]
    }

    @Test func identityAndSignaturePolicy() throws {
        func plist(_ input: [String: Any]) throws -> Data { try PropertyListSerialization.data(fromPropertyList: input, format: .xml, options: 0) }
        try BundleVerifier.validateInfo(plist(Self.info))
        let malformed = Data([0xff])
        let decoding = #expect(throws: (any Error).self) { try PropertyListSerialization.propertyList(from: malformed, format: nil) }
        let failure = #expect(throws: InstallFailure.self) { try BundleVerifier.validateInfo(malformed) }
        #expect(failure?.message == decoding.map { Message($0) })
        for key in Self.info.keys {
            var wrong = Self.info
            wrong[key] = "other"
            let wrongIdentity = #expect(throws: InstallFailure.self) { try BundleVerifier.validateInfo(plist(wrong)) }
            #expect(wrongIdentity?.message == "The application bundle identity does not match this executable.")
        }
        let flags: SecCodeSignatureFlags = [.adhoc, .runtime]
        let valid = [kSecCodeInfoIdentifier as String: AppIdentity.bundleIdentifier, kSecCodeInfoFlags as String: flags.rawValue] as [String: Any]
        try BundleVerifier.validateSigning(valid)
        var empty = valid
        empty[kSecCodeInfoEntitlementsDict as String] = [String: Any]()
        try BundleVerifier.validateSigning(empty)
        for change: [String: Any] in [[kSecCodeInfoFlags as String: SecCodeSignatureFlags.adhoc.rawValue],
                                      [kSecCodeInfoIdentifier as String: "wrong"],
                                      [kSecCodeInfoEntitlements as String: Data([1])],
                                      [kSecCodeInfoEntitlementsDict as String: "invalid"],
                                      [kSecCodeInfoEntitlementsDict as String: ["test": true]]] {
            #expect(throws: InstallFailure.self) { try BundleVerifier.validateSigning(valid.merging(change) { _, new in new }) }
        }
    }

    @Test func sudoersAndApproval() throws {
        let digest = ProfileApproval.digest(of: Data("abc".utf8))
        #expect(digest == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        let expected = ["connect", "connect --mode full", "connect --mode split", "disconnect", "disconnect --force"].map {
            "#501 ALL=(root) NOPASSWD: sha256:\(digest) /bin/test \($0)"
        }
        #expect(Setup.renderSudoers(uid: 501, executable: "/bin/test", digest: digest) == expected.joined(separator: "\n"))
        for path in ["relative", "/bad+", "/a b", "/x\n", "/a/../b", "/K", "/" + String(repeating: "a", count: 1024)] {
            #expect(Setup.renderSudoers(uid: 501, executable: path, digest: digest).isEmpty)
        }
        #expect(Setup.renderSudoers(uid: 501, executable: "/bin/test", digest: digest.uppercased()).isEmpty)
        try Fixtures.withRoot { root, owner in
            try FileManager.default.createDirectory(at: root.helperDirectory, withIntermediateDirectories: false)
            let data = Data("abc".utf8)
            try root.withUserState(of: owner, create: true) {
                try AnchoredFileIO.writeOwnedRegularFileAtomically(data, in: $0, name: StateRoot.profileName, owner: root.systemOwner)
            }
            let manifest = root.approvedProfileDigest
            try Data((digest + "\n").utf8).write(to: manifest)
            try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: manifest.path(percentEncoded: false))
            #expect(try ProfileApproval.approvedProfile(for: owner, in: root) == data)
            try root.withUserState(of: owner, create: false) {
                try AnchoredFileIO.writeOwnedRegularFileAtomically(Data("abd".utf8), in: $0, name: StateRoot.profileName, owner: root.systemOwner)
            }
            let failure = #expect(throws: InstallFailure.self) { try ProfileApproval.approvedProfile(for: owner, in: root) }
            #expect(failure?.message.text.hasPrefix("The VPN profile was not approved by setup, or it changed since setup.") == true)
        }
    }
}
