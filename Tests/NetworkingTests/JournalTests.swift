import Darwin
import Foundation
import Model
@testable import SystemAccess
import TestSupport
import Testing
@testable import Networking

struct JournalTests {
    private func plistFields(size: Int) throws -> [String: Any] {
        var bytes = Data(repeating: 7, count: size)
        let length = try PropertyListSerialization.data(fromPropertyList: ["opaque": bytes], format: .binary, options: 0).count
        bytes.removeLast(length - size)
        return ["opaque": bytes]
    }

    private func overlongPlist() throws -> [String: Any] {
        let data = try PropertyListSerialization.data(fromPropertyList: plistFields(size: 2049), format: .binary, options: 0)
        return ["enabled": true, "propertyList": data.base64EncodedString()]
    }

    private func widest(session: UUID, escaped: Bool) throws -> Journal {
        let domains = (100..<204).map { suffix in
            String(suffix) + String(repeating: "a", count: 60) + "." + String(repeating: "b", count: 63) + "." +
            String(repeating: "c", count: 63) + "." + String(repeating: "d", count: 61)
        }
        let ips = (100..<140).map { "2001:abcd:abcd:abcd:abcd:abcd:123.123.123.\($0)" }
        let iface = "en1234567890123"
        let configuration = try ProtocolConfiguration(enabled: false, fields: plistFields(size: 2048))
        #expect(configuration.propertyList?.count == 2048)
        let alphabet = escaped ? ["\"", "\\"] : ["a", "b"]
        let ids = (0..<4).map { n in
            String(repeating: alphabet[0], count: 254) + alphabet[n / 2] + alphabet[n % 2]
        }
        var j = Journal(session: session, owner: 501)
        j.physical = .init(interface: iface, serviceID: ids[0])
        j.serviceChanges = ids.map { .init(serviceID: $0, kind: .ipv6, original: configuration, previous: configuration, desired: configuration) }
        j.resolverDomains = domains[..<32].map { String($0.prefix(210)) }
        j.ipv6Rejects = Journal.halves
        j.dnsWithdrawal = .init(serviceID: ids[0], servers: Array(ips[16...]), searchDomains: Array(domains[64...]), baselineServers: Array(ips[..<16]),
                                baselineSearchDomains: Array(domains[32..<48]), baselineDefaultSearchDomains: Array(domains[48..<64]))
        j.transportRoutes = (100..<104).map { .init(address: "203.123.123.\($0)", gateway: "203.123.123.254", interface: iface) }
        return j
    }

    @Test func capsAndEncodedSize() throws {
        try Fixtures.withRoot { root, _ in
            let lock = try LifecycleLock(in: root)
            let base = try widest(session: UUID(), escaped: false)
            func write(_ j: Journal) throws { try JournalStore.write(j, durable: true, in: root, holding: lock) }
            let path = root.stateDirectory.appending(path: StateRoot.journalName)
            try write(base)
            let escaped = try widest(session: base.session, escaped: true)
            try write(escaped)
            guard case .loaded(escaped, 0) = JournalStore.read(in: root) else { Issue.record("Round trip failed"); return }
            var before = try Data(contentsOf: path)
            before.append(Data(repeating: 32, count: 65536 - before.count))
            try JournalStore.writeEncoded(before, durable: true, in: root, holding: lock)
            #expect(try Data(contentsOf: path) == before)
            guard case .loaded(escaped, 0) = JournalStore.read(in: root) else { Issue.record("Padded journal failed to load"); return }
            let over = before + Data([32])
            do { try JournalStore.writeEncoded(over, durable: true, in: root, holding: lock); Issue.record("Accepted oversized encoding") }
            catch let e as NetworkFailure { #expect(e.message == NetworkFailure.capacity.message) }
            #expect(try Data(contentsOf: path) == before)
            #expect(try FileManager.default.contentsOfDirectory(atPath: directoryPath(root.stateDirectory)) == [StateRoot.journalName])
            func refused(_ value: Journal) throws {
                do { try write(value); Issue.record("Accepted oversized or invalid journal") }
                catch let e as NetworkFailure { #expect(e.message == NetworkFailure.capacity.message) }
                #expect(try Data(contentsOf: path) == before)
                #expect(try FileManager.default.contentsOfDirectory(atPath: directoryPath(root.stateDirectory)) == [StateRoot.journalName])
            }
            let mutations: [(inout Journal) -> Void] = [
                { $0.physical = .init(interface: "en0", serviceID: String(repeating: "s", count: 257)) },
                { $0.physical = .init(interface: String(repeating: "e", count: 16), serviceID: "A") },
                { $0.physical = .init(interface: "e" + String(repeating: "\u{301}", count: 8), serviceID: "A") },
                { $0.resolverDomains.append("extra.test") }, { $0.resolverDomains[0] += "a" },
                { $0.ipv6Rejects.append("2000::/3") }, { j in
                    let config = j.serviceChanges[0].original
                    j.serviceChanges.append(.init(serviceID: "fifth", kind: .dns, original: config, previous: config, desired: config))
                },
                { $0.transportRoutes.append(.init(address: "1.1.1.1", gateway: "192.168.1.1", interface: "en0")) },
                { $0.dnsWithdrawal?.servers.append("::1") }, { $0.dnsWithdrawal?.searchDomains.append("more") },
                { $0.dnsWithdrawal?.baselineServers.append("::1") }, { $0.dnsWithdrawal?.baselineSearchDomains.append("more") },
                { $0.dnsWithdrawal?.baselineDefaultSearchDomains.append("more") },
                { $0.dnsWithdrawal?.servers[0] += "0" }, { $0.dnsWithdrawal?.searchDomains[0] += "a" }
            ]
            for mutate in mutations { var j = base; mutate(&j); try refused(j) }
            let malformed = try StrictJSON.decode(ProtocolConfiguration.self, from: JSONSerialization.data(withJSONObject: overlongPlist()))
            var j = base
            j.serviceChanges[0].desired = malformed
            try refused(j)
            try Fixtures.write(over, to: path)
            guard case .unreadable = JournalStore.read(in: root) else { Issue.record("Oversized file loaded"); return }
        }
    }

    @Test func perClaimAndEnvelope() throws {
        try Fixtures.withRoot { root, account in
            let lock = try LifecycleLock(in: root)
            var j = Journal(session: UUID(), owner: account.uid)
            let config = try ProtocolConfiguration(enabled: true, fields: [:])
            j.physical = .init(interface: "en0", serviceID: "A")
            j.resolverDomains = ["case.edu"]
            j.serviceChanges = [.init(serviceID: "A", kind: .dns, original: config, previous: config, desired: config)]
            j.ipv6Rejects = Journal.halves
            j.dnsWithdrawal = .init(serviceID: "A", servers: [], searchDomains: [], baselineServers: [], baselineSearchDomains: [], baselineDefaultSearchDomains: [])
            j.transportRoutes = [.init(address: "8.8.8.8", gateway: "192.168.1.1", interface: "en0")]
            try JournalStore.write(j, durable: false, in: root, holding: lock)
            let url = root.stateDirectory.appending(path: StateRoot.journalName)
            let original = try #require(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
            func put(_ envelope: [String: Any]) throws -> JournalRead {
                try Fixtures.write(JSONSerialization.data(withJSONObject: envelope), to: url)
                return JournalStore.read(in: root)
            }
            for key in ["physical", "dnsWithdrawal", "serviceChanges", "original", "previous", "desired", "transportRoutes"] {
                var dict = original
                switch key {
                case "physical", "dnsWithdrawal":
                    var value = dict[key] as! [String: Any]; value["extra"] = true; dict[key] = value
                case "serviceChanges", "transportRoutes":
                    var items = dict[key] as! [[String: Any]]; items[0]["extra"] = true; dict[key] = items
                default:
                    var changes = dict["serviceChanges"] as! [[String: Any]]
                    var config = changes[0][key] as! [String: Any]; config["extra"] = true; changes[0][key] = config; dict["serviceChanges"] = changes
                }
                guard case .loaded(let valid, 1) = try put(dict) else { Issue.record("Unknown nested key accepted"); continue }
                #expect(valid.resolverDomains == ["case.edu"])
            }
            var dict = original
            dict["extra"] = true
            guard case .unreadable = try put(dict) else { Issue.record("Unknown envelope key accepted"); return }
            dict = original
            dict["resolverDomains"] = ["case.edu", "../x", "bad\0name", String(repeating: "abc.", count: 52) + "end", String(repeating: "a", count: 300), "case.edu"]
            dict["ipv6Rejects"] = ["::/1", "8000::/1", "2000::/3"]
            let route = (original["transportRoutes"] as! [[String: String]])[0]
            var changes = original["serviceChanges"] as! [[String: Any]]
            changes += [changes[0]]
            dict["serviceChanges"] = changes
            for (key, value) in [("address", "::1"), ("address", "host.example"), ("gateway", "router"), ("interface", "utun3"), ("interface", "lo0"),
                                 ("interface", "en/0"), ("interface", "e" + String(repeating: "\u{301}", count: 8)), ("interface", "en\u{0D4E} ")] {
                var bad = route; bad[key] = value
                dict["transportRoutes"] = [route, bad, route]
                guard case .loaded(let valid, 9) = try put(dict) else { Issue.record("Incorrect invalid claim count"); continue }
                #expect(valid == j)
            }
            dict = original
            dict["transportRoutes"] = (1...5).map { n in route.merging(["address": "8.8.8.\(n)"]) { $1 } }
            guard case .loaded(let valid, 1) = try put(dict) else { Issue.record("Fifth route accepted"); return }
            #expect(valid.transportRoutes.count == 4)
            dict = original
            let change = (original["serviceChanges"] as! [[String: Any]])[0]
            dict["serviceChanges"] = (1...5).map { n in change.merging(["serviceID": "service-\(n)"]) { $1 } }
            guard case .loaded(let four, 1) = try put(dict) else { Issue.record("Fifth service change accepted"); return }
            #expect(four.serviceChanges.count == 4)
            var oversized = change
            oversized["serviceID"] = "B"
            oversized["desired"] = try overlongPlist()
            dict["serviceChanges"] = [change, oversized]
            dict["physical"] = ["serviceID": "a/\u{301}b", "interface": "en0"]
            var withdrawal = original["dnsWithdrawal"] as! [String: Any]
            withdrawal["serviceID"] = "service-\u{212A}"
            dict["dnsWithdrawal"] = withdrawal
            guard case .loaded(let retained, 3) = try put(dict) else { Issue.record("Invalid service claims accepted"); return }
            #expect(retained.physical == nil && retained.dnsWithdrawal == nil && retained.serviceChanges == j.serviceChanges)
        }
    }

    @Test func fileBoundary() throws {
        try Fixtures.withRoot { root, account in
            let lock = try LifecycleLock(in: root), j = Journal(session: UUID(), owner: account.uid)
            try JournalStore.write(j, durable: true, in: root, holding: lock)
            let url = root.stateDirectory.appending(path: StateRoot.journalName)
            try Fixtures.write(Data([0xff]), to: root.stateDirectory.appending(path: ".journal.json.\(UUID()).tmp"))
            guard case .loaded(j, 0) = JournalStore.read(in: root) else { Issue.record("Stage changed journal selection"); return }
            func unreadable() { if case .unreadable = JournalStore.read(in: root) {} else { Issue.record("Accepted unsafe journal") } }
            #expect(chmod(url.path(percentEncoded: false), 0o620) == 0)
            unreadable()
            #expect(chmod(url.path(percentEncoded: false), 0o600) == 0)
            let other = FileOwner(uid: account.uid ^ 1, gid: account.gid)
            guard case .unreadable(SystemFailure(EPERM).message) = JournalStore.read(in: root, ownedBy: other) else {
                Issue.record("Accepted a journal owned by a different UID"); return
            }
            try FileManager.default.removeItem(at: url)
            #expect(mkfifo(url.path(percentEncoded: false), 0o600) == 0)
            unreadable()
            try FileManager.default.removeItem(at: url)
            #expect(symlink("absent", url.path(percentEncoded: false)) == 0)
            unreadable()
        }
    }
}
