import Foundation

struct PrivilegedConnectIntent: Codable, Equatable {
    let profilePath: String
    let configFilePath: String?
    let configuration: AppConfig
    let verbosity: AppVerbosity
    var tunnelMode: AppTunnelMode

    init(configFileURL: URL?,
         configuration: AppConfig,
         verbosity: AppVerbosity,
         tunnelMode: AppTunnelMode,
         homeProfileFile: URL? = nil) throws {
        profilePath = try AppConfig.approvedProfilePath(homeProfileFile: homeProfileFile)
        configFilePath = configFileURL?.path
        self.configuration = configuration
        self.verbosity = verbosity
        self.tunnelMode = tunnelMode
    }
}
