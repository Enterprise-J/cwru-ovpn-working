import Darwin
import Foundation
import Model
@testable import Networking
@testable import Session
import SystemAccess
import TestSupport
import Testing

struct OutputTests {
    @Test func projectionsAtBound() throws {
        try Fixtures.withRoot { root, owner in
            _ = try root.withUserState(of: owner, create: true) { _ in () }
            let names = (0..<64).map { index in
                let tag = String(index)
                let label = String(repeating: "a", count: 63)
                return [tag + String(repeating: "b", count: 63 - tag.count), label, label, String(repeating: "c", count: 61)].joined(separator: ".")
            }
            let health = HealthInputs(tunnelName: "utun3", tunnelIndex: 9, vpnIPv4: nil, vpnIPv6: nil, physicalInterface: "en0",
                                      physicalGateway: "192.0.2.1", physicalServiceID: "wifi", baselineServers: [],
                                      baselineSearchDomains: Array(names[..<16]), baselineDefaultSearchDomains: Array(names[16..<32]),
                                      pushedServers: [], pushedSearchDomains: Array(names[32...]), fullServers: [], transportAddresses: [])
            let session = UUID()
            func projection(_ path: String?) -> StatusProjection { .init(session: session, phase: .connected, mode: .split, configFilePath: path, health: health) }
            func expectStored(_ expected: StatusProjection) {
                guard case .loaded(let loaded) = StatusStore.read(for: owner, in: root) else { Issue.record("Missing projection"); return }
                #expect(loaded == expected)
            }
            let ordinary = projection(nil), overhead = try StrictJSON.encode(projection("")).count
            let exact = projection(String(repeating: "x", count: 65536 - overhead))
            let excess = projection(String(repeating: "x", count: 65537 - overhead))
            try StatusStore.write(ordinary, for: owner, in: root)
            expectStored(ordinary)
            try StatusStore.write(exact, for: owner, in: root)
            expectStored(exact)
            #expect(throws: NetworkFailure.self) { try StatusStore.write(excess, for: owner, in: root) }
            expectStored(exact)
            #expect(try FileManager.default.contentsOfDirectory(atPath: directoryPath(root.userState(of: owner))) == [StateRoot.statusName])
            try StatusStore.write(ordinary, for: owner, in: root)
            expectStored(ordinary)
            let url = root.userState(of: owner).appending(path: StateRoot.statusName, directoryHint: .notDirectory)
            try Fixtures.write(StrictJSON.encode(excess), to: url)
            guard case .invalid = StatusStore.read(for: owner, in: root) else { Issue.record("Oversized status accepted"); return }
        }
    }

    @Test func projectionSymlink() throws {
        try Fixtures.withRoot { root, owner in
            _ = try root.withUserState(of: owner, create: true) { _ in () }
            let url = root.userState(of: owner).appending(path: StateRoot.statusName, directoryHint: .notDirectory)
            let target = URL(filePath: "/System/Library/CoreServices/SystemVersion.plist", directoryHint: .notDirectory)
            let original = try Data(contentsOf: target)
            try #require(symlink(target.path(percentEncoded: false), url.path(percentEncoded: false)) == 0)
            #expect(throws: SystemFailure.self) { try StatusStore.write(.init(session: UUID(), phase: .connected), for: owner, in: root) }
            #expect(try FileManager.default.destinationOfSymbolicLink(atPath: url.path(percentEncoded: false)) == target.path(percentEncoded: false))
            #expect(try Data(contentsOf: target) == original)
        }
    }

    @Test func recordsAndLockedWriter() throws {
        let test = "OutputTests/recordsAndLockedWriter", name = "recordsAndLockedWriter"
        guard ChildCheck.selected(test: test, modes: [name]) != nil else {
            try ChildCheck.run(name, test: test)
            return
        }
        try Fixtures.withRoot { root, owner in
            _ = try root.withUserState(of: owner, create: true) { _ in () }
            let log = EventLog(owner: owner, root: root)
            log.append(.sessionStart(profilePath: "/profile"))
            log.append(.event(name: "AUTH_FAILED", isError: true, isFatal: false, phase: .authPending))
            log.append(.note("Stopped.", phase: .disconnecting))
            let lines = try EventLog.tail(for: owner, count: 10, in: root)
            try #require(lines.count == 3)
            for (i, expected) in [["kind", "timestamp", "profilePath"], ["kind", "timestamp", "name", "isError", "isFatal", "phase"],
                                  ["kind", "timestamp", "phase", "message"]].enumerated() {
                let row = try #require(try JSONSerialization.jsonObject(with: Data(lines[i].utf8)) as? [String: Any])
                #expect(Set(row.keys) == Set(expected))
                #expect(row["kind"] as? String == ["session_start", "vpn_event", "note"][i])
                switch i {
                case 0: #expect(row["profilePath"] as? String == "/profile")
                case 1:
                    #expect(row["name"] as? String == "AUTH_FAILED" && row["phase"] as? String == "auth-pending")
                    #expect(row["isError"] as? Bool == true && row["isFatal"] as? Bool == false)
                default: #expect(row["message"] as? String == "Stopped." && row["phase"] as? String == "disconnecting")
                }
            }
            let file = root.userState(of: owner).appending(path: StateRoot.eventLogName, directoryHint: .notDirectory)
            let fd = open(file.path(percentEncoded: false), O_RDWR | O_CLOEXEC)
            try #require(fd >= 0)
            defer { close(fd) }
            try #require(flock(fd, LOCK_EX | LOCK_NB) == 0)
            log.append(.note("Busy.", phase: nil))
            #expect(try EventLog.tail(for: owner, count: 10, in: root) == lines)
        }
        try ChildCheck.completed(name)
    }

    @Test(arguments: [true, false]) func wholeLineCompaction(json: Bool) throws {
        let test = "OutputTests/wholeLineCompaction", name = json ? "json" : "bytes"
        guard let (selected, _) = ChildCheck.selected(test: test, modes: ["json", "bytes"]) else {
            try ChildCheck.run(name, test: test)
            return
        }
        guard selected == name else { return }
        try Fixtures.withRoot { root, owner in
            let log = EventLog(owner: owner, root: root)
            _ = try root.withUserState(of: owner, create: true) { _ in () }
            log.append(.note("Create.", phase: nil))
            let url = root.userState(of: owner).appending(path: StateRoot.eventLogName, directoryHint: .notDirectory)
            let cap = EventLog.maximumBytes
            func line(_ id: Int, failure: Bool = false) -> Data {
                let key = failure ? #""isFatal":true,"# : ""
                let head = json ? "{\(key)\"id\":\(id),\"message\":\"" : "\(key)\(id) "
                let tail = json ? "\"}\n" : "\n"
                return Data((head + String(repeating: "x", count: 1024 - head.utf8.count - tail.utf8.count) + tail).utf8)
            }
            var original = Data(), expected = Data()
            for index in 0..<(cap / 1024) {
                let bytes = line(index, failure: index == 1400)
                original.append(bytes)
                if index < 1024 || (1400..<1912).contains(index) || index >= 2560 { expected.append(bytes) }
            }
            try Fixtures.write(original, to: url)
            log.append(.note("After.", phase: nil))
            let result = try Data(contentsOf: url)
            try #require(result.starts(with: expected))
            let lines = result.dropFirst(expected.count).split(separator: 10, omittingEmptySubsequences: false)
            try #require(lines.count == 3 && lines[2].isEmpty)
            for (line, message) in zip(lines.prefix(2), ["Event log reached its size limit and was compacted while retaining failure evidence.", "After."]) {
                let record = try #require(try JSONSerialization.jsonObject(with: Data(line)) as? [String: Any])
                #expect(record["kind"] as? String == "note" && record["message"] as? String == message)
            }
            #expect(try EventLog.tail(for: owner, count: 1, in: root).first?.contains("After.") == true)

            for size in [65536, 65537] {
                let body = Data(repeating: 97, count: size)
                var longLine = body + Data([10])
                longLine.append(original.suffix(cap - longLine.count))
                try Fixtures.write(longLine, to: url)
                log.append(.note("Next.", phase: nil))
                let compacted = try Data(contentsOf: url)
                if size == 65536 { #expect(compacted.starts(with: body + Data([10]))) }
                else { #expect(compacted.first != 97) }
            }
            try Fixtures.write(Data(repeating: 65, count: cap + 65537), to: url)
            log.append(.note("Reset.", phase: nil))
            let reset = try EventLog.tail(for: owner, count: 2, in: root)
            #expect(reset.count == 1 && reset[0].contains("Reset."))
            if !json {
                try Fixtures.write(Data("first\n\nlast\n".utf8), to: url)
                #expect(try EventLog.tail(for: owner, count: 3, in: root) == ["first", "", "last"])
            }
        }
        try ChildCheck.completed(name)
    }
}


extension OutputTests {
    @Test func publicationOrderAndFailure() throws {
        try Fixtures.withRoot { root, owner in
            _ = try root.withUserState(of: owner, create: true) { _ in () }
            let session = UUID(), output = SessionOutput(owner: owner, root: root)
            let intent = ConnectIntent(owner: owner.uid, profilePath: "/profile", configFilePath: nil, configuration: .defaults,
                                       verbosity: .daily, tunnelMode: .split)
            var machine = SessionMachine(session: session, intent: intent, foreground: false, stamp: try Invoker.currentStamp(),
                                         startedAt: Date(), installedExecutable: root.executable.path(percentEncoded: false))
            let commands = machine.takeCommands()
            let publications = commands.compactMap { command -> StatusProjection? in
                if case .publish(let projection) = command { projection } else { nil }
            }
            let initial = try #require(publications.first)
            output.publish(initial)
            let duplicate = machine.handle(.launcherGone, at: .now, wallNow: Date()).contains { if case .publish = $0 { true } else { false } }
            #expect(!duplicate)
            let excess = StatusProjection(session: session, phase: .connected, configFilePath: String(repeating: "x", count: 65537))
            output.publish(excess)
            SessionOutput.queue.sync {
                if case .loaded(let value) = StatusStore.read(for: owner, in: root) { #expect(value == initial) }
                else { Issue.record("The previous projection was lost") }
            }
            #expect(try EventLog.tail(for: owner, count: 1, in: root).first?.contains("The status file is too large.") == true)
            let next = StatusProjection(session: session, phase: .disconnecting)
            output.publish(next)
            SessionOutput.queue.sync {
                if case .loaded(let value) = StatusStore.read(for: owner, in: root) { #expect(value == next) }
                else { Issue.record("The output queue did not continue") }
            }
        }
    }
}
