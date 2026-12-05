import Darwin
import Foundation
import Model
import Networking
import Session
import SystemAccess

struct Diagnostics {
    let owner: Account, root: StateRoot, system: any SystemNetwork, clock: any SessionClock
    let liveness: (ProcessStamp) -> DisplayLiveness

    private func userFile(_ name: String) -> URL {
        root.userState(of: owner).appending(path: name, directoryHint: .notDirectory)
    }

    func logs(tail: Int, output: (Message) -> Void, stored: (String) -> Void) throws {
        output("Event log: \(path: userFile(StateRoot.eventLogName).path(percentEncoded: false))")
        let lines = try EventLog.tail(for: owner, count: tail, in: root)
        if lines.isEmpty { output("No event log entries found.") }
        else { lines.forEach(stored) }
    }

    private func health(_ projection: StatusProjection) -> [Message] {
        guard let mode = projection.mode, let inputs = projection.health else { return [] }
        var lines: [Message] = ["\(mode.displayName) health at \(clock.wallNow):"]
        do {
            let observation = try NetworkEngine.observe(system, root: root, mode: mode, policy: .fixed, inputs: inputs)
            let assessment = PolicyAssessment(mode: mode, policy: .fixed, inputs: inputs, observation: observation, settling: projection.transportHealth != nil)
            for check in assessment.healthChecks() {
                let status: StaticString = switch check.status { case .pass: "PASS"; case .warn: "WARN"; case .fail: "FAIL" }
                lines.append("  \(status) \(check.name): \(check.detail)")
            }
        } catch {
            let failure = Message(error)
            if mode == .full { lines.append("  FAIL policy: \(failure)") }
            else {
                for name: StaticString in ["routes", "ipv6-routes", "dns", "resolvers", "ipv6"] {
                    lines.append("  WARN \(name): \(failure)")
                }
            }
        }
        return lines
    }

    private func sessionLines(_ p: StatusProjection, doctor: Bool) -> [Message] {
        let live = p.controller.map(liveness) ?? .dead
        let title = SessionPresentation.statusTitle(for: p.phase, health: p.transportHealth, liveness: live)
        var lines: [Message] = doctor ? ["Session status: \(title)"] : ["Status: \(title)", "Version: \(AppIdentity.version)"]
        if let stamp = p.controller {
            if doctor {
                lines.append("Session PID: \(stamp.pid)")
                switch live {
                case .alive: lines += ["Session alive: yes", "Session identity: verified"]
                case .unknown: lines += ["Session alive: unknown (identity unavailable)", "Session identity: unavailable"]
                case .dead: lines += ["Session alive: no", "Session identity: process absent"]
                }
            } else {
                let suffix: StaticString = switch live { case .alive: ""; case .dead: " (not running)"; case .unknown: " (identity unavailable)" }
                lines.append("Controller PID: \(stamp.pid)\(suffix)")
            }
        }
        if let mode = p.mode { lines.append("Mode: \(mode.displayName)") }
        if doctor, let date = p.startedAt { lines.append("Started: \(date)") }
        if let path = p.configFilePath { lines.append(doctor ? "Session config: \(path: path)" : "Config: \(path: path)") }
        if doctor {
            if let host = p.gatewayHost { lines.append("VPN gateway: \(host: host)") }
        } else {
            if let path = p.profilePath { lines.append("Profile: \(path: path)") }
            if let date = p.startedAt { lines.append("Started: \(date)") }
        }
        if live != .dead, let pending = p.pendingMode {
            lines.append("Pending mode switch: \(pending.displayName)")
            if let detail = p.pendingDetail { lines.append(detail) }
        }
        if live == .dead || p.recoveryMessage != nil {
            let reason: Message = p.recoveryMessage ?? "The previous session ended before restoring routes and DNS."
            lines.append("Recovery: \(SessionPresentation.recoveryMessage(reason))")
        } else if let detail = p.detail { lines.append("Last info: \(detail)") }
        if !doctor, live != .dead, p.phase == .connected {
            if let time = SessionPresentation.countdown(phase: p.phase, connectedAt: p.connectedAt, now: clock.wallNow) { lines.append(time) }
            if let host = p.gatewayHost { lines.append("Gateway: \(host: host)") }
        }
        if live == .alive, p.phase == .connected { lines += health(p) }
        return lines
    }

    func status() -> [Message] {
        switch StatusStore.read(for: owner, in: root) {
        case .absent: ["Status: Disconnected", "Version: \(AppIdentity.version)"]
        case .invalid(let error): ["Status: Recovery Needed", "Version: \(AppIdentity.version)", "Saved session error: \(error)"]
        case .loaded(let p): sessionLines(p, doctor: false)
        }
    }

    private func describe(_ inspect: () throws -> Message) -> Message {
        do { return try inspect() } catch { return "unavailable (\(Message(error)))" }
    }

    func doctor(privileged: Bool) -> [Message] {
        let read = StatusStore.read(for: owner, in: root)
        let live = describe {
            let interfaces = try system.interfaces().map(\.name).filter { $0.utf8.starts(with: "utun".utf8) }.sorted()
            var list: Message?
            for name in interfaces { list = list.map { "\($0), \(interface: name)" } ?? "\(interface: name)" }
            return list ?? "none"
        }
        let config = describe {
            if let url = try CLI.configuration(path: nil, for: owner, in: root).url { return "\(path: url.path(percentEncoded: false))" }
            return "not found"
        }
        let sudoers = describe {
            let url = root.sudoersFile
            do {
                let present = try AnchoredFileIO.withAncestor(at: url.deletingLastPathComponent(), systemOwner: root.systemOwner, requireSystemOwner: true) {
                    try AnchoredFileIO.containsEntry(in: $0, name: url.lastPathComponent)
                }
                return present ? "\(path: url.path(percentEncoded: false))" : "not installed"
            } catch let e as SystemFailure where e.code == ENOENT { return "not installed" }
        }
        let executable = describe { "\(path: try Invoker.executablePath())" }
        var lines: [Message] = ["Executable: \(executable)", "Version: \(AppIdentity.version)",
                                "State directory: \(path: directoryPath(root.userState(of: owner)))",
                                "Status file: \(path: userFile(StateRoot.statusName).path(percentEncoded: false))",
                                "Event log: \(path: userFile(StateRoot.eventLogName).path(percentEncoded: false))", "Live utun interfaces: \(live)",
                                "Config file: \(config)", "Profile file: \(path: userFile(StateRoot.profileName).path(percentEncoded: false))",
                                "Sudoers rule: \(sudoers)"]
        switch read {
        case .absent: lines.append("Session status: Disconnected")
        case .invalid(let message):
            lines += ["Session status: Recovery Needed", "Saved session error: \(message)"]
            if !privileged { lines.append("The status copy could not be read. Run sudo \"$CWRU_OVPN_BIN\" doctor to inspect the saved session.") }
        case .loaded(let p): lines += sessionLines(p, doctor: true)
        }
        if privileged {
            switch JournalStore.read(in: root) {
            case .absent: lines.append("Recovery record: absent")
            case .unreadable(let detail): lines.append("Recovery record: unreadable (\(detail))")
            case .loaded(let j, _):
                let withdrawn: StaticString = j.dnsWithdrawal == nil ? "no" : "yes"
                lines.append("Recovery record: session \(j.session), owner \(j.owner), resolver domains \(j.resolverDomains.count), service changes \(j.serviceChanges.count), IPv6 blocks \(j.ipv6Rejects.count), DNS withdrawal \(withdrawn), transport routes \(j.transportRoutes.count)")
            }
        }
        let scan = ResolverDirectory(root: root).scan()
        for domain in scan.managed.keys.sorted() { lines.append("Managed resolver: \(host: domain)") }
        for domain in scan.independent.keys.sorted() { lines.append("Independent resolver: \(host: domain)") }
        for (file, domain) in scan.conflicts.sorted(by: { $0.key < $1.key }) {
            lines.append("Conflicting resolver files for \(host: domain): \(path: domain), \(path: file)")
        }
        if let failure = scan.failure { lines.append("Resolver directory unavailable: \(failure)") }
        return lines
    }
}
