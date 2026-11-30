import COpenVPN3Wrapper
import Darwin
import Foundation
import Testing

@testable import cwru_ovpn

@Suite
struct AuditRegressionTests {
    private func session() -> SessionState {
        makeSessionState(pid: Int32.max - 1, profilePath: "/tmp/profile.ovpn", configFilePath: nil,
                         physicalGateway: "192.0.2.1", physicalInterface: "en0",
                         originalDNSServers: ["fe80::1%en0"], originalSearchDomains: ["test_.example."],
                         originalIPv6Mode: "Automatic", tunnelName: "utun7", tunnelMode: .split, cleanupNeeded: false)
    }

    @Test
    func systemResolverAnchorOpensThePhysicalEtcDirectory() throws {
        let manager = RouteManager()
        #expect(manager.resolverDirectory.deletingLastPathComponent().path == "/private/etc")
        #expect(ResolverPaths.fileURL(for: "case.edu", in: manager.resolverDirectory).deletingLastPathComponent().deletingLastPathComponent().path == "/private/etc")
        do {
            try manager.withResolverDirectory { directory in
                var info = stat()
                #expect(fstat(directory.fd, &info) == 0)
                #expect(info.st_uid == 0)
            }
        } catch let error as POSIXError where error.code == .ENOENT {
            var info = stat()
            #expect(lstat("/private/etc", &info) == 0 && info.st_uid == 0 && (info.st_mode & S_IFMT) == S_IFDIR,
                    "Without a resolver directory the anchor must still have validated the physical /private/etc.")
        }
    }

    @Test
    func systemLookupDeliversLocalAnswersWithoutWaitingForTheDeadline() {
        let started = ContinuousClock.now
        let addresses = RouteManager.resolveAddresses(host: "localhost", server: nil, dualStack: true, timeout: 5)
        #expect(addresses.contains("127.0.0.1"))
        #expect(ContinuousClock.now - started < .seconds(4), "Both families answer locally, so the lookup must not run to its deadline.")
    }

    @Test
    func nativeProtocolEnableFlagIsIndependentOfTheConfigurationDictionary() throws {
        let baseline = ["ConfigMethod": "Automatic", "UserOption": "unchanged"]
        var disabled = baseline as [String: Any]
        disabled["__INACTIVE__"] = 1
        let off = try ProtocolConfiguration(enabled: false, fields: disabled)
        let on = try ProtocolConfiguration(enabled: true, fields: baseline)
        #expect(try off.fields() as NSDictionary? == baseline as NSDictionary)
        #expect(try off.merging(on, from: off, for: .ipv6).matches(on, for: .ipv6))
    }

    @Test
    func mostSpecificPublishedDomainControlsOrdinaryQueries() {
        let manager = RouteManager()
        let fixture = """
            DNS configuration
            resolver #1
              domain :
              nameserver[0] : 192.0.2.53
            resolver #2
              domain : CASE.EDU.
              nameserver[0] : 129.22.4.32
            resolver #3
              domain : dept.case.edu
              nameserver[0] : 192.0.2.53
            DNS configuration (for scoped queries)
            resolver #1
              domain : case.edu
              nameserver[0] : 192.0.2.53
            """
        let list = manager.parseActiveDNSResolvers(fixture)
        #expect(list.first?.domain == nil)
        #expect(!RouteManager.scopedPublicationMatches(list, domains: ["case.edu"], servers: ["129.22.4.32"]))
        let sibling = manager.parseActiveDNSResolvers(fixture.replacingOccurrences(of: "dept.case.edu", with: "notcase.edu"))
        #expect(RouteManager.scopedPublicationMatches(sibling, domains: ["case.edu"], servers: ["129.22.4.32"]))
    }

    @Test
    func scopedDefaultAndOnlyTheTunnelsOwnLoopbackHostArePermitted() throws {
        var state = session()
        state.appliedSplitIPv6Routes = ["2606:ea00::/32"]
        let entries = ["default fe80::%utun7 UGcIg utun7", "2606:ea00::/32 link#12 Uc utun7",
                       "2606:ea00::100 lo0 UHL lo0"].compactMap(parseRouteTableLine)
        let manager = RouteManager()
        #expect(manager.splitTunnelRoutingIsSafe(tunnelName: "utun7", using: state, ipv4Entries: [], ipv6Entries: entries))
        let other = try #require(parseRouteTableLine("2606:ea00::101 lo0 UHL lo0"))
        #expect(!manager.protectedSplitIPv6RouteOverrides(on: "utun7", using: state, in: entries + [other]).isEmpty)
    }

    @Test
    func onlyUnscopedMoreSpecificPhysicalRoutesOverrideProtectedSplitRoutes() throws {
        var state = session()
        state.appliedSplitIPv4Routes = ["129.22.0.0/16"]
        state.appliedSplitIPv6Routes = ["2606:ea00::/32"]
        let manager = RouteManager()
        let ipv4 = ["129.22/16 link#12 UCS utun7", "129.22/16 192.0.2.1 UGSI en0", "129.22.4.9 192.0.2.1 UGHWIi en0",
                    "129.22.8/24 192.0.2.1 UGSc en0"].compactMap(parseRouteTableLine)
        let ipv6 = ["2606:ea00::/32 link#12 UCS utun7", "2606:ea00::/32 fe80::1%en0 UGSI en0", "2606:ea00::9 fe80::1%en0 UGHWIi en0",
                    "2606:ea00:8::/48 fe80::1%en0 UGSc en0"].compactMap(parseRouteTableLine)
        #expect(ipv4.count == 4 && ipv6.count == 4)
        #expect(manager.protectedSplitIPv4RouteOverrides(on: "utun7", using: state, in: ipv4) == ["129.22.8.0/24"])
        #expect(manager.protectedSplitIPv6RouteOverrides(on: "utun7", using: state, in: ipv6) == ["2606:ea00:8::/48"])
    }

    @Test
    func scopedPhysicalCampusRoutesDoNotBlockTunnelRouteInstallation() throws {
        let manager = RouteManager()
        let tunnelIPv4 = ManagedIPv4Route(destination: "129.22.0.0/16", viaInterface: "utun7")
        let tunnelIPv6 = ManagedIPv6Route(destination: "2606:ea00::/32", viaInterface: "utun7")
        let scopedIPv4 = ["129.22/16 192.0.2.1 UGSI en0"].compactMap(parseRouteTableLine)
        let scopedIPv6 = ["2606:ea00::/32 fe80::1%en0 UGSI en0"].compactMap(parseRouteTableLine)
        #expect(scopedIPv4.count == 1 && scopedIPv6.count == 1)
        #expect(try manager.managedIPv4RouteNeedsInstallation(tunnelIPv4, in: scopedIPv4))
        #expect(try manager.managedIPv6RouteNeedsInstallation(tunnelIPv6, in: scopedIPv6))
        #expect(throws: RouteManagerError.self, "An unscoped physical route occupies the key the tunnel route needs.") {
            try manager.managedIPv4RouteNeedsInstallation(tunnelIPv4, in: ["129.22/16 192.0.2.1 UGS en0"].compactMap(parseRouteTableLine))
        }
    }

    @Test
    func noncontiguousMasksFailRouteAuditsClosed() throws {
        var state = session()
        state.appliedSplitIPv4Routes = ["129.22.0.0/16"]
        let manager = RouteManager()
        let protected = try #require(parseRouteTableLine("129.22/16 link#12 UCS utun7"))
        #expect(manager.splitTunnelRoutingIsSafe(tunnelName: "utun7", using: state, ipv4Entries: [protected], ipv6Entries: []))
        for line in ["129.22&0xffff00ff 192.0.2.1 UGS en0", "8&0xff00ff00 link#12 UCS utun7"] {
            let entries = [protected] + [line].compactMap(parseRouteTableLine)
            #expect(entries.count == 2)
            #expect(!manager.splitTunnelRoutingIsSafe(tunnelName: "utun7", using: state, ipv4Entries: entries, ipv6Entries: []),
                    "A route whose mask cannot be represented must fail the split audit on either side: \(line)")
        }
    }

    @Test
    func storedDetailsAreBoundedByEncodedBytes() {
        var state = session()
        state.diagnosticDetail = "line\none\t" + String(repeating: "\u{0301}", count: 10_000)
        let detail = state.diagnosticDetail ?? ""
        #expect(detail.utf8.count == 1_023, "Nine sanitized bytes and 507 two-byte marks fit; the next mark does not.")
        #expect(detail.unicodeScalars.starts(with: "line one ".unicodeScalars), "Control characters must not inflate the encoded ledger.")
        #expect(!detail.unicodeScalars.contains("\u{FFFD}"), "Truncation must stop on a scalar boundary.")
        state.diagnosticDetail = "line\none\t\t" + String(repeating: "\u{0301}", count: 10_000)
        #expect(state.diagnosticDetail?.utf8.count == SessionState.maximumDetailBytes)
    }

    @Test
    func oversizedLedgersShedDiagnosticsBeforeRecoveryData() throws {
        let directory = temporaryDirectory(named: "cwru-ovpn-ledger-budget")
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = StateDirectory(directory: directory.appendingPathComponent("state"))
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        var state = session()
        state.modeReceipts = (0..<3).map { ModeReceipt(id: UUID(), outcome: .rolledBack, detail: "Rollback \($0) failed.") }
        var routes: [String] = []
        while try encoder.encode(state).count < 64 * 1024 - 1_500 {
            routes += (routes.count..<routes.count + 50).map { "10.\($0 / 256).\($0 % 256).0/24" }
            state.appliedSplitIPv4Routes = routes
        }
        state.diagnosticDetail = String(repeating: "\"", count: 1_000)
        #expect(try encoder.encode(state).count > 64 * 1024)
        try state.save(in: store)
        let saved = try #require(SessionState.load(from: store))
        #expect(saved.appliedSplitIPv4Routes == routes, "Recovery data must survive when diagnostics are shed.")
        #expect(saved.diagnosticDetail == nil)
        #expect(saved.modeReceipts.map(\.id) == state.modeReceipts.map(\.id))
        #expect(saved.modeReceipts.map(\.outcome) == state.modeReceipts.map(\.outcome))
        #expect(saved.modeReceipts.allSatisfy { $0.detail == nil })
    }

    @Test
    func profilesWithEmbeddedNULOrInvalidUTF8AreRejected() {
        #expect(throws: OpenVPNProfileError.self, "Bytes after a NUL would be hashed but never parsed.") {
            try OpenVPNProfile(data: Data(approvableProfile.utf8) + Data([0]) + Data("up /tmp/run.sh\n".utf8))
        }
        #expect(throws: OpenVPNProfileError.self) {
            try OpenVPNProfile(data: Data([0x63, 0x6C, 0x69, 0xFF, 0x0A]))
        }
    }

    @Test(arguments: ["UGHSR", "UGHSB"])
    func blockedHostRouteRetainsItsForwardingSemantics(flags: String) throws {
        let entry = try #require(parseRouteTableLine("192.0.2.9 192.0.2.1 \(flags) en0"))
        let manager = RouteManager()
        #expect(!manager.ipv4RouteEntryIsRestorable(entry))
        #expect(manager.managedIPv4Route(from: entry) == nil)
    }

    @Test
    func phaseChangesPreserveAClaimedRequestAndANewerRequest() throws {
        var state = session().requestingModeSwitch(to: .full)
        let first = try #require(state.modeRequest)
        let claimed = state.claim(first)
        #expect(claimed)
        state = state.requestingModeSwitch(to: .split)
        let second = try #require(state.modeRequest)
        state.finish(first, outcome: .rolledBack, detail: "Failed before publication")
        #expect(state.modeRequest == second)
        #expect(state.modeReceipts.first?.id == first.id)
        var stop = state
        stop.stopRequestedByUser = true
        let claimedAfterStop = stop.claim(second)
        #expect(!claimedAfterStop)
    }

    @Test
    func eventOverflowPreservesOneDisconnectFromItsOwnGeneration() {
        var buffer = VPNEventBuffer()
        let overflow = buffer.append(name: nil, info: nil, isError: false, isFatal: false, generation: 7)
        #expect(overflow)
        #expect(buffer.drain().map(\.name) == ["EVENT_OVERFLOW"])
        let stale = buffer.append(name: "DISCONNECTED", info: "", isError: false, isFatal: false, generation: 6)
        #expect(!stale)
        let terminal = buffer.append(name: "DISCONNECTED", info: "", isError: false, isFatal: false, generation: 7)
        #expect(terminal)
        let duplicate = buffer.append(name: "DISCONNECTED", info: "", isError: false, isFatal: false, generation: 7)
        #expect(!duplicate)
        #expect(buffer.drain().map(\.name) == ["DISCONNECTED"])
    }

    @Test @MainActor
    func rawCredentialsAreRemovedAtStateAndStartupBoundaries() throws {
        let token = "test-credential-value"
        let text = "session_token='\(token) with spaces' cwru-ovpn://name:\(token)@callback?code=\(token)#\(token)"
        let pem = "-----BEGIN PRIVATE KEY-----\n\(token)\n-----END PRIVATE KEY-----"
        var state = session()
        state.markRecoveryRequired(message: text + "\n" + pem)
        let journal = try JSONEncoder().encode(state)
        #expect(!String(decoding: journal, as: UTF8.self).contains(token))
        let (controllerEnd, launcherEnd) = try launchChannelPair()
        #expect(StartupReporter(channel: controllerEnd).report(.failed(text)))
        guard case .failed(let reported)? = try launcherEnd.receive(until: .now + .seconds(5)) else {
            Issue.record("The launcher must receive the startup failure.")
            return
        }
        #expect(!reported.contains(token))
        #expect(!redactSensitiveText(text).contains("with spaces"))
    }

    @Test
    func pushedDNSMetadataCannotBlockPrivilegedCleanup() throws {
        let pushed = TunnelDNSConfiguration(
            servers: [.init(priority: 0, addresses: [.init(address: "129.22.4.32", port: 53)], domains: ["case.edu."],
                            security: "Unset", transport: "Plain", sni: "")],
            searchDomains: ["case.edu.", "."])
        let relative = pushed.withRelativeDomainNames
        #expect(relative.searchDomains == ["case.edu", "."])
        #expect(relative.servers.first?.domains == ["case.edu"])
        var state = session()
        state.cleanupNeeded = true
        state.pushedDNS = pushed
        #expect(throws: Never.self, "Pushed DNS metadata alone must not invalidate the privileged recovery record.") {
            try state.validateForPrivilegedCleanup()
        }
    }

    @Test
    func leaseDomainSearchSupportsCompressionAndRejectsCycles() throws {
        var data = Data([4])
        data.append(contentsOf: "case".utf8)
        data.append(3)
        data.append(contentsOf: "edu".utf8)
        data.append(contentsOf: [0, 4])
        data.append(contentsOf: "dept".utf8)
        data.append(contentsOf: [0xc0, 0])
        #expect(try SystemNetworkServiceStore.searchList(in: data) == ["case.edu", "dept.case.edu"])
        #expect(throws: POSIXError.self) { try SystemNetworkServiceStore.searchList(in: Data([0xc0, 0])) }
    }

    @Test
    func setupPreservesUnrecognizedRecoveryData() throws {
        let directory = temporaryDirectory(named: "unrecognized-recovery")
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = StateDirectory(directory: directory.appendingPathComponent("state"))
        let original = Data(#"{"unrecognized":true}"#.utf8)
        try store.withAnchor { fd, uid, gid in
            try AnchoredFileIO.writeOwnedRegularFileAtomically(original, in: fd, name: SessionState.fileName, userID: uid, groupID: gid)
        }
        #expect(throws: SetupError.self) { _ = try Setup.acquireInstallationGuard(operation: "setup", sessionStore: store) }
        #expect(try Data(contentsOf: store.url.appendingPathComponent(SessionState.fileName)) == original)
    }

    @Test @MainActor
    func interfaceChannelDeliversQueuedMessagesAfterTheReaderBecomesReady() async throws {
        var pair = [Int32](repeating: -1, count: 2)
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
        var size: Int32 = 2048
        try #require(setsockopt(pair[0], SOL_SOCKET, SO_SNDBUF, &size, socklen_t(MemoryLayout.size(ofValue: size))) == 0)
        var disconnected = false
        let sender = try InterfaceChannel<String, String>(owning: pair[0], onMessage: { _ in }, onClose: { disconnected = true })
        let messages = (0..<8).map { "\($0) " + String(repeating: "x", count: 1500) }
        for message in messages { sender.send(message) }
        var received: [String] = []
        let reader = try InterfaceChannel<String, String>(owning: pair[1], onMessage: { received.append($0) }, onClose: {})
        defer { sender.close(); reader.close() }
        let deadline = ContinuousClock.now + .seconds(2)
        while !disconnected, received.count != messages.count, ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(10)) }
        #expect(!disconnected)
        #expect(received == messages)
    }

    @Test @MainActor
    func interfaceChannelReportsPeerLossAfterTheCurrentTurn() async throws {
        var pair = [Int32](repeating: -1, count: 2)
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
        var closed = false
        let channel = try InterfaceChannel<String, String>(owning: pair[0], onMessage: { _ in }, onClose: { closed = true })
        defer { channel.close() }
        Darwin.close(pair[1])
        channel.send("status")
        #expect(!closed, "A failed write must not tear its owner down in the middle of the current work.")
        for _ in 0..<100 where !closed {
            try await Task.sleep(for: .milliseconds(10))
        }
        #expect(closed)
    }

    @Test(arguments: [true, false]) @MainActor
    func interfaceChannelClosesTheSocketWithQueuedWrites(explicitClose: Bool) async throws {
        var pair = [Int32](repeating: -1, count: 2)
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
        var peerClosed = false
        let peer = try InterfaceChannel<String, String>(owning: pair[1], onMessage: { _ in }, onClose: { peerClosed = true })
        defer { peer.close() }
        var localDisconnect = false
        var channel: InterfaceChannel<String, String>? = try InterfaceChannel(
            owning: pair[0], onMessage: { _ in }, onClose: { localDisconnect = true }
        )
        var size: Int32 = 2048
        try #require(setsockopt(pair[0], SOL_SOCKET, SO_SNDBUF, &size, socklen_t(MemoryLayout.size(ofValue: size))) == 0)
        let message = String(repeating: "x", count: 4096)
        for _ in 0..<8 { channel?.send(message) }
        var readiness = pollfd(fd: pair[0], events: Int16(POLLOUT), revents: 0)
        try #require(poll(&readiness, 1, 0) == 0)

        if explicitClose {
            channel?.close()
        } else {
            channel = nil
        }

        let deadline = ContinuousClock.now + .seconds(2)
        while !peerClosed, ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(10)) }
        withExtendedLifetime(channel) {
            #expect(peerClosed)
            #expect(!localDisconnect)
        }
    }

    @Test
    func optionalFFIErrorOutputAndRequiredCallbackAreIndependent() {
        #expect(!cwru_ovpn_profile_enumerate_options(nil, nil, nil, nil))
        #expect(!cwru_ovpn_profile_enumerate_connection_block_options("remote example.edu", nil, nil, nil))
        let parsed = cwru_ovpn_profile_enumerate_options("client", { _, _, _, _ in }, nil, nil)
        #expect(parsed)
    }
}
