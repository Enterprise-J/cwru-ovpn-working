package enum AppIdentity {
    package static let executableName = "cwru-ovpn"
    package static let bundleIdentifier = "io.github.enterprise-j.cwru-ovpn"
    package static let bundleName = "CWRU OpenVPN"
    package static let version = "2.0.0"
    package static let displayName = "\(bundleName) \(version)"
    package static let reportedClientVersion = "\(executableName) \(version)"
    package static let stateDirectoryName = ".cwru-ovpn"
    package static let callbackScheme = "cwru-ovpn"
    package static let maximumExecutableBytes = 64 * 1024 * 1024
    package static let maximumBundleMetadataBytes = 1024 * 1024
}
