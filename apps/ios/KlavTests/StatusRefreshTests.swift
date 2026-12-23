import XCTest
@testable import Klav

/// `status()` can wait for the server (750 ms in `klav-ffi`), so
/// `AppModel.refresh()` reads it in the background: locking changes the
/// screen right away, and a read that something newer overtook is dropped
/// when it comes back.
final class StatusRefreshTests: XCTestCase {
    private func state(unlocked: Bool, passwordRequired: String? = nil) -> AppModel.DeviceState {
        (status: CoreStatus(hasAccount: true, unlocked: unlocked, email: "ana@example.com",
                            server: "https://klav.example.com", deviceName: "iPhone de Ana",
                            accountWords: unlocked ? "uno dos tres cuatro cinco seis" : nil,
                            temporaryItemsSupported: true),
         biometrics: BiometricState(available: true, enrolled: true, passwordRequired: passwordRequired))
    }

    /// Lets the model's tasks run until `done` holds (or gives up).
    @MainActor
    private func until(_ done: () -> Bool) async {
        var tries = 0
        while !done(), tries < 1_000 {
            tries += 1
            await Task.yield()
        }
    }

    /// The vault locks while a read from before is still waiting on the
    /// server: the lock screen shows at once, and the late read, which
    /// says unlocked, never brings the vault or its words back.
    @MainActor
    func testALateReadNeverReopensALockedVault() async {
        let model = AppModel()
        var reads: [CheckedContinuation<AppModel.DeviceState?, Never>] = []
        model.readState = { await withCheckedContinuation { reads.append($0) } }

        let first = Task { await model.refresh() }
        await until { reads.count == 1 }
        XCTAssertEqual(model.phase, .starting, "the screen waits for the first read")
        reads[0].resume(returning: state(unlocked: true))
        await first.value
        XCTAssertEqual(model.phase, .unlocked)
        XCTAssertNotNil(model.status?.accountWords)

        // A read waits on a slow server; the person locks meanwhile.
        let late = Task { await model.refresh() }
        await until { reads.count == 2 }
        model.lock(byHand: true)
        XCTAssertEqual(model.phase, .locked, "locked before any read answers")
        XCTAssertEqual(model.status?.unlocked, false)
        XCTAssertNil(model.status?.accountWords)
        XCTAssertEqual(model.status?.email, "ana@example.com", "the lock screen still names the account")

        reads[1].resume(returning: state(unlocked: true))
        await late.value
        XCTAssertEqual(model.phase, .locked, "the read from before the lock is dropped")
        XCTAssertNil(model.status?.accountWords)

        // The lock reads the state again, and that read counts.
        await until { reads.count == 3 }
        guard reads.count == 3 else { return XCTFail("the lock reads the state again") }
        reads[2].resume(returning: state(unlocked: false, passwordRequired: "restart"))
        await until { model.biometrics?.passwordRequired != nil }
        XCTAssertEqual(model.phase, .locked)
        XCTAssertEqual(model.biometrics?.passwordRequired, "restart")
    }

    /// A session the server refused is told apart from being offline, and
    /// locking forgets it: the next sync says it again if it still holds.
    @MainActor
    func testARefusedSessionIsNotShownAsOffline() async {
        let model = AppModel()
        model.readState = { self.state(unlocked: true) }
        await model.refresh()
        XCTAssertEqual(model.phase, .unlocked)
        XCTAssertFalse(model.sessionEnded)

        model.endSession()
        XCTAssertTrue(model.sessionEnded)
        XCTAssertNil(model.offline)

        model.readState = { self.state(unlocked: false) }
        model.lock(byHand: true)
        XCTAssertFalse(model.sessionEnded)
    }

    /// Two reads at once: the one that started last wins, whichever
    /// answers first.
    @MainActor
    func testAnOlderReadNeverOverwritesANewerOne() async {
        let model = AppModel()
        var reads: [CheckedContinuation<AppModel.DeviceState?, Never>] = []
        model.readState = { await withCheckedContinuation { reads.append($0) } }

        let older = Task { await model.refresh() }
        await until { reads.count == 1 }
        let newer = Task { await model.refresh() }
        await until { reads.count == 2 }

        reads[1].resume(returning: state(unlocked: false, passwordRequired: "restart"))
        await newer.value
        XCTAssertEqual(model.phase, .locked)

        reads[0].resume(returning: state(unlocked: true))
        await older.value
        XCTAssertEqual(model.phase, .locked, "the older read is dropped")
        XCTAssertEqual(model.status?.unlocked, false)
        XCTAssertEqual(model.biometrics?.passwordRequired, "restart")
    }
}
