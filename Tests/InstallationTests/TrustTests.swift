import Darwin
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
            [dyld, command(UInt32(LC_LOAD_DYLIB), "/opt/lib", library: true)],
            [dyld, command(UInt32(LC_LOAD_DYLIB), "/usr/lib/../tmp/lib", library: true)],
            [dyld, words([UInt32(LC_REQ_DYLD) | 0x777, 8])], [words([UInt32(LC_LOAD_DYLINKER), 8])],
            [words([UInt32(LC_LOAD_DYLINKER), 16, 8, 0])], [words([UInt32(LC_LOAD_DYLINKER), 16, 12, 0])],
            [words([UInt32(LC_LOAD_DYLINKER), 16, 12, 0xffffffff])], [words([0, 0])], [words([0, 9, 0])], [words([0, 24])]
        ]
        for commands in badCommands { #expect(throws: InstallFailure.self) { try ExecutableTrust.validate(executable(commands)) } }
        let good = executable([dyld])
        for index in [0, 4, 12, 16, 20] {
            var invalid = good
            invalid[index] ^= 0x7f
            #expect(throws: InstallFailure.self) { try ExecutableTrust.validate(invalid) }
        }
        #expect(throws: InstallFailure.self) { try ExecutableTrust.validate(Data(good.prefix(31))) }
    }

    static var info: [String: Any] {
        ["CFBundleIdentifier": AppIdentity.bundleIdentifier, "CFBundleExecutable": AppIdentity.executableName,
         "CFBundleName": AppIdentity.bundleName.description, "CFBundleVersion": AppIdentity.version.description,
         "CFBundleShortVersionString": AppIdentity.version.description, "CFBundlePackageType": "APPL", "LSUIElement": true]
    }

    @Test func identityAndSignaturePolicy() throws {
        func plist(_ input: [String: Any]) throws -> Data { try PropertyListSerialization.data(fromPropertyList: input, format: .xml, options: 0) }
        try BundleVerifier.validateInfo(plist(Self.info))
        for key in Self.info.keys {
            var wrong = Self.info
            wrong[key] = "other"
            #expect(throws: InstallFailure.self) { try BundleVerifier.validateInfo(plist(wrong)) }
        }
        let flags: SecCodeSignatureFlags = [.adhoc, .runtime]
        let valid = [kSecCodeInfoIdentifier as String: AppIdentity.bundleIdentifier, kSecCodeInfoFlags as String: flags.rawValue] as [String: Any]
        try BundleVerifier.validateSigning(valid)
        for change: [String: Any] in [[kSecCodeInfoFlags as String: SecCodeSignatureFlags.adhoc.rawValue],
                                      [kSecCodeInfoIdentifier as String: "wrong"],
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
            try Data(repeating: 48, count: 64).write(to: manifest)
            #expect(throws: InstallFailure.self) { try ProfileApproval.approvedProfile(for: owner, in: root) }
        }
    }
}
