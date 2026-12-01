import Foundation
import Synchronization
import SystemAccess

package final class ManualClock: SessionClock, Sendable {
    private struct Sleeper {
        let deadline: ContinuousClock.Instant
        let continuation: CheckedContinuation<Void, any Error>
    }

    private struct State {
        var now = ContinuousClock.now
        var wall: Date
        var sleepers: [UUID: Sleeper] = [:]
    }

    private let state: Mutex<State>
    package init(wallNow: Date = Date(timeIntervalSince1970: 0)) { state = Mutex(State(wall: wallNow)) }
    package var now: ContinuousClock.Instant { state.withLock { $0.now } }
    package var wallNow: Date { state.withLock { $0.wall } }

    package func advance(by duration: Duration) {
        let ready = state.withLock { value in
            value.now += duration
            let parts = duration.components
            value.wall.addTimeInterval(Double(parts.seconds) + Double(parts.attoseconds) / 1e18)
            let due = value.sleepers.filter { $0.value.deadline <= value.now }
            for key in due.keys { value.sleepers.removeValue(forKey: key) }
            return due.values
        }
        for sleeper in ready { sleeper.continuation.resume() }
    }

    package func sleep(until deadline: ContinuousClock.Instant) async throws {
        let id = UUID()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
                state.withLock { value in
                    if Task.isCancelled { continuation.resume(throwing: CancellationError()) }
                    else if deadline <= value.now { continuation.resume() }
                    else { value.sleepers[id] = Sleeper(deadline: deadline, continuation: continuation) }
                }
            }
        } onCancel: {
            let sleeper = state.withLock { $0.sleepers.removeValue(forKey: id) }
            sleeper?.continuation.resume(throwing: CancellationError())
        }
    }
}
