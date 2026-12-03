import CoreFoundation
import Foundation
import Model
import Security
import SystemAccess

package enum BundleVerifier {
    package static func validateInfo(_ data: Data) throws {
        let expected = ["CFBundleIdentifier": AppIdentity.bundleIdentifier, "CFBundleExecutable": AppIdentity.executableName,
                        "CFBundleName": AppIdentity.bundleName.description, "CFBundlePackageType": "APPL",
                        "CFBundleVersion": AppIdentity.version.description, "CFBundleShortVersionString": AppIdentity.version.description]
        guard let info = (try? PropertyListSerialization.propertyList(from: data, format: nil)) as? [String: Any],
              expected.allSatisfy({ (info[$0.key] as? String)?.utf8.elementsEqual($0.value.utf8) == true }),
              let agent = info["LSUIElement"] as? NSNumber, CFGetTypeID(agent) == CFBooleanGetTypeID(), agent.boolValue else {
            throw InstallFailure("The application bundle identity does not match this executable.")
        }
    }

    static func validateSigning(_ signing: [String: Any]) throws {
        let required: SecCodeSignatureFlags = [.adhoc, .runtime]
        guard let flags = signing[kSecCodeInfoFlags as String] as? UInt32,
              SecCodeSignatureFlags(rawValue: flags).contains(required),
              let identifier = signing[kSecCodeInfoIdentifier as String] as? String,
              identifier.utf8.elementsEqual(AppIdentity.bundleIdentifier.utf8),
              signing[kSecCodeInfoEntitlementsDict as String] == nil ||
                  (signing[kSecCodeInfoEntitlementsDict as String] as? NSDictionary)?.count == 0 else {
            throw InstallFailure("The application signing identifier, runtime flags or entitlements are unexpected.")
        }
    }

    static func signingInformation(of application: URL) throws -> [String: Any] {
        var code: SecStaticCode?, metadata: CFDictionary?
        let flags = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSStrictValidate | kSecCSCheckNestedCode)
        guard SecStaticCodeCreateWithPath(application as CFURL, [], &code) == errSecSuccess, let code,
              SecStaticCodeCheckValidity(code, flags, nil) == errSecSuccess else {
            throw InstallFailure("The application signature is invalid.")
        }
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &metadata) == errSecSuccess,
              let signing = metadata as? [String: Any] else {
            throw InstallFailure("The application signing identifier, runtime flags or entitlements are unexpected.")
        }
        return signing
    }

    package static func verify(_ application: URL) throws {
        try validateSigning(signingInformation(of: application))
        try validateInfo(SecureFile.readRegularFile(at: application.appending(path: "Contents/Info.plist"),
                                                    maximumBytes: AppIdentity.maximumBundleMetadataBytes))
        try ExecutableTrust.validate(SecureFile.readRegularFile(at: application.appending(path: "Contents/MacOS/" + AppIdentity.executableName),
                                                               maximumBytes: AppIdentity.maximumExecutableBytes))
    }
}
