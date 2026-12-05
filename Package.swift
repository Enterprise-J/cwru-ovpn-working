// swift-tools-version: 6.2
import Foundation
import PackageDescription

#if !arch(arm64)
#error("cwru-ovpn requires Apple Silicon.")
#endif

let environment = ProcessInfo.processInfo.environment
let repository = URL(filePath: #filePath, directoryHint: .notDirectory).deletingLastPathComponent()
let deploymentTarget = environment["CWRU_OVPN_MACOS_DEPLOYMENT_TARGET"] ?? "26.0"
let minimumSupportedMacOSMajor = 26

func appIdentityVersion() -> String {
    let source = repository.appending(path: "Sources/Model/AppIdentity.swift", directoryHint: .notDirectory)
    guard let contents = try? String(contentsOf: source, encoding: .utf8) else { return "unknown" }
    var version = "unknown"
    contents.enumerateLines { line, stop in
        guard line.contains("static let version") else { return }
        let fields = line.split(separator: "\"", maxSplits: 2, omittingEmptySubsequences: false)
        if fields.count == 3 {
            version = String(fields[1])
            stop = true
        }
    }
    return version
}

guard let major = deploymentTarget.split(separator: ".").first.flatMap({ Int($0) }) else {
    fatalError("Invalid CWRU_OVPN_MACOS_DEPLOYMENT_TARGET: \(deploymentTarget)")
}
guard major >= minimumSupportedMacOSMajor else {
    fatalError("cwru-ovpn \(appIdentityVersion()) supports macOS \(minimumSupportedMacOSMajor) or later.")
}

func directoryPath(_ url: URL) -> String {
    var bytes = url.path(percentEncoded: false).utf8[...]
    while bytes.count > 1, bytes.last == 0x2F {
        bytes = bytes.dropLast()
    }
    return String(decoding: bytes, as: UTF8.self)
}

let repositoryPath = directoryPath(repository)
let parent = directoryPath(repository.deletingLastPathComponent())

func locate(_ candidates: [String?], _ label: String) -> String {
    let paths = candidates.compactMap { $0 }
    guard let path = paths.first(where: FileManager.default.fileExists(atPath:)) else {
        fatalError("Unable to locate \(label) in \(paths.joined(separator: ", ")).")
    }
    return path
}

let core = locate([environment["OPENVPN3_DIR"], repositoryPath + "/openvpn3", parent + "/openvpn3"], "OpenVPN 3")
let markerFile = URL(filePath: core + "/openvpn/tun/mac/client/tunsetup.hpp", directoryHint: .notDirectory)
let marker = Data("#define CWRU_OVPN_NATIVE_DNS_DISABLED 1".utf8)
guard let header = try? Data(contentsOf: markerFile), header.split(separator: 10).contains(where: { $0.elementsEqual(marker) }) else {
    fatalError("Apply scripts/patches/openvpn3-cwru-policy.patch to the pinned OpenVPN 3 checkout.")
}
let asio = locate([environment["ASIO_DIR"], parent + "/asio", parent + "/asio/asio", repositoryPath + "/asio",
                   repositoryPath + "/asio/asio"], "Asio")
let asioHeaders = locate([asio + "/include", asio + "/asio/include"], "Asio headers")
let prefix = environment["CWRU_OVPN_THIRD_PARTY_PREFIX"]
let brew = [environment["HOMEBREW_PREFIX"], "/opt/homebrew"].compactMap { $0 }
let staticLink = environment["CWRU_OVPN_STATIC_THIRD_PARTY"] == "1"

func libraryPrefix(_ variable: String, _ formula: String) -> String {
    if staticLink {
        guard let prefix, !prefix.isEmpty else { fatalError("CWRU_OVPN_THIRD_PARTY_PREFIX is required for static third-party builds.") }
        return prefix
    }
    let paths = [environment[variable], prefix].compactMap { $0 } + brew.map { $0 + "/opt/" + formula }
    if let existing = paths.first(where: FileManager.default.fileExists(atPath:)) { return existing }
    if let specified = environment[variable] ?? prefix { return specified }
    let base = brew.first(where: FileManager.default.fileExists(atPath:)) ?? brew[0]
    return base + "/opt/" + formula
}
let ssl = libraryPrefix("OPENSSL_PREFIX", "openssl@4")
let lz4 = libraryPrefix("LZ4_PREFIX", "lz4")
func distinct(_ paths: [String]) -> [String] {
    var seen = Set<String>()
    return paths.filter { seen.insert($0).inserted }
}
let roots = [prefix, ssl, lz4].compactMap { $0 } + (staticLink ? [] : brew)
let includes = distinct([core, asioHeaders] + roots.map { $0 + "/include" } + [core + "/openvpn/crypto"])
let native: [CXXSetting] = [
    .unsafeFlags(includes.flatMap { ["-isystem", $0] } + ["-U_LIBCPP_HARDENING_MODE", "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST"]),
    .define("ASIO_STANDALONE"), .define("USE_ASIO"), .define("HAVE_LZ4"), .define("USE_OPENSSL"),
    .define("CWRU_OVPN_DISABLE_REMOTE_BYPASS"), .define("USE_TUN_BUILDER")
]
let bridgeFlags = native + [.unsafeFlags(["-Wall", "-Wextra", "-Wpedantic", "-Wconversion", "-Wshadow"])]
let libraries: [LinkerSetting] = {
    if staticLink {
        let archives = [ssl + "/lib/libssl.a", ssl + "/lib/libcrypto.a", lz4 + "/lib/liblz4.a"]
        guard archives.allSatisfy(FileManager.default.fileExists(atPath:)) else { fatalError("Required static third-party archives are missing.") }
        return [.unsafeFlags(archives)]
    }
    return [.unsafeFlags(distinct([ssl, lz4] + brew).map { "-L" + $0 + "/lib" }),
            .linkedLibrary("ssl"), .linkedLibrary("crypto"), .linkedLibrary("lz4")]
}()

let package = Package(
    name: "cwru-ovpn",
    platforms: [.macOS(deploymentTarget)],
    products: [.executable(name: "cwru-ovpn", targets: ["cwru-ovpn"])],
    targets: [
        .target(name: "Interface", dependencies: ["Model", "SystemAccess"], swiftSettings: [.swiftLanguageMode(.v6)],
                linkerSettings: [.linkedFramework("AppKit"), .linkedFramework("AuthenticationServices")]),
        .executableTarget(name: "cwru-ovpn", dependencies: ["Model", "SystemAccess", "Installation", "Networking", "Tunnel", "Session", "Interface"],
                          swiftSettings: [.swiftLanguageMode(.v6)]),
        .testTarget(name: "CLITests", dependencies: ["cwru-ovpn", "Interface", "Model", "SystemAccess", "Networking", "TestSupport"],
                    swiftSettings: [.swiftLanguageMode(.v6)]),
        .target(name: "COpenVPN3", cxxSettings: native + [.define("CWRU_OVPN_NATIVE_DNS_DISABLED", to: "1")]),
        .target(name: "COpenVPNBridge", dependencies: ["COpenVPN3"],
                cxxSettings: bridgeFlags,
                linkerSettings: libraries),
        .executableTarget(name: "BridgeChecks", dependencies: ["COpenVPN3"], path: "Tests/BridgeChecks",
                          cxxSettings: bridgeFlags + [.headerSearchPath("../../Sources/COpenVPNBridge/include")], linkerSettings: libraries),
        .target(name: "Session", dependencies: ["Model", "Networking", "Tunnel", "SystemAccess", "Installation"], swiftSettings: [.swiftLanguageMode(.v6)]),
        .testTarget(name: "SessionTests", dependencies: ["Session", "TestSupport", "Model", "Networking", "Tunnel", "SystemAccess"], swiftSettings: [.swiftLanguageMode(.v6)]),
        .target(name: "Installation", dependencies: ["Model", "SystemAccess", "Networking", "Tunnel"], swiftSettings: [.swiftLanguageMode(.v6)]),
        .testTarget(name: "InstallationTests", dependencies: ["Installation", "Model", "SystemAccess", "Networking", "TestSupport"], swiftSettings: [.swiftLanguageMode(.v6)]),
        .target(name: "Tunnel", dependencies: ["Model", "COpenVPNBridge"], swiftSettings: [.swiftLanguageMode(.v6)]),
        .testTarget(name: "TunnelTests", dependencies: ["Tunnel", "TestSupport", "Model", "Networking", "SystemAccess", "COpenVPNBridge"], swiftSettings: [.swiftLanguageMode(.v6)]),
        .target(name: "Model", swiftSettings: [.swiftLanguageMode(.v6)]),
        .target(name: "CSystemSupport", linkerSettings: [.linkedLibrary("resolv"), .linkedFramework("IOKit")]),
        .target(name: "SystemAccess", dependencies: ["Model", "CSystemSupport"], swiftSettings: [.swiftLanguageMode(.v6)]),
        .target(name: "Networking", dependencies: ["Model", "SystemAccess"], swiftSettings: [.swiftLanguageMode(.v6)]),
        .executableTarget(name: "SessionHarness", dependencies: ["Session", "Installation", "Networking", "Model", "Tunnel", "SystemAccess", "TestSupport"],
                          path: "Tests/SessionHarness", swiftSettings: [.swiftLanguageMode(.v6)]),
        .testTarget(name: "HarnessTests", dependencies: ["SessionHarness", "Installation", "TestSupport", "Session", "Model", "Networking", "SystemAccess"],
                    swiftSettings: [.swiftLanguageMode(.v6)]),
        .testTarget(name: "PrivilegedTests", dependencies: ["SessionHarness", "TestSupport", "Session", "Networking", "SystemAccess", "Model"], swiftSettings: [.swiftLanguageMode(.v6)]),
        .testTarget(name: "NetworkingTests", dependencies: ["Networking", "TestSupport", "SystemAccess", "Model"], swiftSettings: [.swiftLanguageMode(.v6)]),
        .target(name: "TestSupport", dependencies: ["Model", "SystemAccess", "Networking", "Tunnel", "Session"], path: "Tests/TestSupport", swiftSettings: [.swiftLanguageMode(.v6)]),
        .testTarget(name: "SystemAccessTests", dependencies: ["SystemAccess", "TestSupport", "Model"], swiftSettings: [.swiftLanguageMode(.v6)]),
        .testTarget(name: "ModelTests", dependencies: ["Model"], swiftSettings: [.swiftLanguageMode(.v6)])
    ],
    cxxLanguageStandard: .cxx20
)
