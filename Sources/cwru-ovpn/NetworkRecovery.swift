import Foundation

enum SessionRecoveryOutcome: Equatable {
    case restored
    case recoveryRequired(String)
}

enum NetworkRecovery {
    static func restore(_ session: inout SessionState,
                        routeManager: RouteManager,
                        renewDHCP: Bool,
                        checkpoint: (SessionState) throws -> Void) -> String? {
        guard session.cleanupNeeded else {
            return nil
        }
        do {
            if renewDHCP {
                routeManager.refreshDHCPLeaseIfAvailable(using: session)
            }
            let healthy = try routeManager.cleanup(using: session) { next in
                try checkpoint(next)
                session = next
            }
            return healthy ? nil : unhealthyCleanupMessage(routeManager: routeManager)
        } catch {
            return "Cleanup failed: \(error.localizedDescription)"
        }
    }

    static func recover(_ expected: SessionState,
                        in store: StateDirectory,
                        routeManager: RouteManager,
                        renewDHCP: Bool) throws -> SessionRecoveryOutcome {
        var session = expected
        let failure: String?
        do {
            if session.cleanupNeeded {
                try session.validateForPrivilegedCleanup()
            }
            failure = restore(&session, routeManager: routeManager, renewDHCP: renewDHCP) { try $0.save(in: store) }
        } catch {
            failure = "Cleanup failed: \(error.localizedDescription)"
        }
        guard let failure else {
            try SessionState.retire(from: store)
            return .restored
        }
        session.markRecoveryRequired(message: failure)
        try session.save(in: store)
        return .recoveryRequired(failure)
    }

    static func unhealthyCleanupMessage(networkOffline: Bool) -> String {
        networkOffline
            ? "Cleanup ran, but this Mac appears offline or behind a captive portal, so network restoration could not be confirmed. Join a network and complete any sign-in first."
            : "Cleanup ran, but network restoration could not be confirmed."
    }

    private static func unhealthyCleanupMessage(routeManager: RouteManager) -> String {
        let networkOffline: Bool
        do {
            networkOffline = try routeManager.routeLookup(for: "default") == nil
        } catch {
            networkOffline = false
        }
        return unhealthyCleanupMessage(networkOffline: networkOffline)
    }
}
