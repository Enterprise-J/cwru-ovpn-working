import CryptoKit
import Foundation
import Model
import SystemAccess

package enum ProfileApproval {
    package static let maximumProfileBytes = 262_144

    package static func digest(of data: Data) -> String {
        let hex = Array("0123456789abcdef".utf8)
        return String(decoding: SHA256.hash(data: data).flatMap { [hex[Int($0 >> 4)], hex[Int($0 & 15)]] }, as: UTF8.self)
    }

    static func installed(in directory: Int32, owner: Account) throws -> Data {
        try SecureFile.readRegularFile(in: directory, name: StateRoot.profileName, owner: FileOwner(uid: owner.uid, gid: owner.gid),
                                       mode: 0o600, maximumBytes: maximumProfileBytes)
    }

    package static func approvedProfile(for owner: Account, in root: StateRoot) throws -> Data {
        let refused = InstallFailure("The VPN profile was not approved by setup, or it changed since setup. Run sudo \"$CWRU_OVPN_BIN\" setup --profile /path/to/profile.ovpn to approve the current profile.")
        let profile = try root.withUserState(of: owner, create: false) { try installed(in: $0, owner: owner) }
        let manifest = try ifPresent { try AnchoredFileIO.withAncestor(at: root.helperDirectory, systemOwner: root.systemOwner, requireSystemOwner: true) {
            try SecureFile.readRegularFile(in: $0, name: root.approvedProfileDigest.lastPathComponent, owner: root.systemOwner,
                                           mode: 0o644, maximumBytes: 1024)
        } }
        guard let manifest, manifest.elementsEqual((digest(of: profile) + "\n").utf8) else { throw refused }
        return profile
    }

    package static func externalProfile(at url: URL, owner: Account) throws -> Data {
        do { return try SecureFile.readRegularFile(at: url, uid: owner.uid, maximumBytes: maximumProfileBytes) }
        catch let e as SystemFailure where e.code == ENOENT {
            throw InstallFailure("No OpenVPN profile was found at \(path: url.path(percentEncoded: false)).")
        }
    }
}
