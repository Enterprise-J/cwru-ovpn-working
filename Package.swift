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
    guard let contents = try? String(contentsOf: source, encoding: .utf8),
          let version = contents.split(separator: "\n").compactMap({ line -> Substring? in
              guard line.contains("static let version") else { return nil }
              let fields = line.split(separator: "\"", maxSplits: 2, omittingEmptySubsequences: false)
              return fields.count == 3 ? fields[1] : nil
          }).first else { return "unknown" }
    return String(version)
}

guard let major = deploymentTarget.split(separator: ".").first.flatMap({ Int($0) }) else {
    fatalError("Invalid CWRU_OVPN_MACOS_DEPLOYMENT_TARGET: \(deploymentTarget)")
}
let version = appIdentityVersion()
guard major >= minimumSupportedMacOSMajor else {
    fatalError("cwru-ovpn \(version) supports macOS \(minimumSupportedMacOSMajor) or later.")
}

let package = Package(
    name: "cwru-ovpn",
    platforms: [.macOS(deploymentTarget)],
    targets: [
        .target(name: "Model", swiftSettings: [.swiftLanguageMode(.v6)]),
        .testTarget(name: "ModelTests", dependencies: ["Model"], swiftSettings: [.swiftLanguageMode(.v6)])
    ]
)
