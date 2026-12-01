import Darwin
import Foundation
import Model
import SystemAccess

package enum RecoveryOutcome: Sendable, Equatable {
    case nothing, restored(owner: uid_t), recoveryRequired(owner: uid_t, detail: Message), unreadable(Message)
}

package enum Recovery {
    package static func run(holding lock: LifecycleLock, renewDHCP: Bool, in root: StateRoot, system: any SystemNetwork,
                            policy: CampusNetworkPolicy, clock: any SessionClock) async -> RecoveryOutcome {
        switch JournalStore.read(in: root) {
        case .absent: return .nothing
        case .unreadable(let issue): return .unreadable(issue)
        case .loaded(let journal, let invalid):
            let engine = NetworkEngine(recovering: journal, rewriting: invalid == 0, system: system, root: root, policy: policy, clock: clock, holding: lock)
            let restored = await engine.restore(renewDHCP: renewDHCP)
            var failure: Message? = invalid == 0 ? restored : "The recovery record holds entries that are not valid."
            let owner = try? Invoker.account(uid: journal.owner)
            if failure == nil {
                if let owner { StatusStore.remove(for: owner, in: root) }
                do { try await engine.retire(keepingEmptyJournal: false); return .restored(owner: journal.owner) }
                catch { failure = Message(error) }
            }
            let detail = failure!
            if let owner {
                try? StatusStore.write(StatusProjection(session: journal.session, phase: .recoveryRequired, recoveryMessage: detail), for: owner, in: root)
            }
            return .recoveryRequired(owner: journal.owner, detail: detail)
        }
    }

    package static func sweep(holding lock: LifecycleLock, in root: StateRoot, system: any SystemNetwork) throws {
        let files = ResolverDirectory(root: root), scan = files.scan()
        if let issue = scan.failure { throw NetworkFailure(issue) }
        _ = try files.remove(scan.domainsToRecover)
        let table = try system.routes(AF_INET6)
        let rejects = Journal.halves.map(RouteSpec.reject)
        for spec in rejects {
            if table.contains(where: { $0.matches(spec) }) { try system.delete(spec) }
        }
        try system.flushDNS()
        let after = try system.routes(AF_INET6)
        guard !rejects.contains(where: { spec in after.contains { $0.matches(spec) } }) else { throw NetworkFailure("Failed to restore full-tunnel default routes.") }
        try JournalStore.remove(in: root, holding: lock)
    }
}
