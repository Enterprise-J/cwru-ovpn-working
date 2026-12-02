// swift-tools-version: 6.2
import Foundation
import PackageDescription

#if !arch(arm64)
#error("cwru-ovpn requires Apple Silicon.")
#endif

let deploymentTarget = ProcessInfo.processInfo.environment["CWRU_OVPN_MACOS_DEPLOYMENT_TARGET"] ?? "26.0"
let minimumSupportedMacOSMajor = 26

func appIdentityVersion() -> String {
    let source = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .appendingPathComponent("Sources/Model/AppIdentity.swift")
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

let package = Package(
    name: "cwru-ovpn",
    platforms: [.macOS(deploymentTarget)],
    targets: [
        .target(name: "Model", swiftSettings: [.swiftLanguageMode(.v6)]),
        .target(name: "CSystemSupport", linkerSettings: [.linkedLibrary("resolv"), .linkedFramework("IOKit")]),
        .target(name: "SystemAccess", dependencies: ["Model", "CSystemSupport"], swiftSettings: [.swiftLanguageMode(.v6)]),
        .target(name: "Networking", dependencies: ["Model", "SystemAccess"], swiftSettings: [.swiftLanguageMode(.v6)]),
        .testTarget(name: "PrivilegedTests", dependencies: ["Networking", "SystemAccess", "Model"], swiftSettings: [.swiftLanguageMode(.v6)]),
        .testTarget(name: "NetworkingTests", dependencies: ["Networking", "TestSupport", "SystemAccess", "Model"], swiftSettings: [.swiftLanguageMode(.v6)]),
        .target(name: "TestSupport", dependencies: ["Model", "SystemAccess", "Networking"], path: "Tests/TestSupport", swiftSettings: [.swiftLanguageMode(.v6)]),
        .testTarget(name: "SystemAccessTests", dependencies: ["SystemAccess", "TestSupport", "Model"], swiftSettings: [.swiftLanguageMode(.v6)]),
        .testTarget(name: "ModelTests", dependencies: ["Model"], swiftSettings: [.swiftLanguageMode(.v6)])
    ],
    cxxLanguageStandard: .cxx20
)
