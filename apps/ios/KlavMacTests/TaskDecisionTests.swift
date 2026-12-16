import XCTest
@testable import Klav

/// A task decision over a slow `klavd` (the sample engine, held by the
/// test): the card says it waits for Touch ID and the server and sends
/// once; the requests are read one at a time and not at all while it is
/// under way, so the decision gets its turn; a list read before its answer
/// never brings the card back; a lock or a lost answer says nothing untrue.
@MainActor
final class TaskDecisionTests: XCTestCase {
    private func settle(until done: @escaping @MainActor () -> Bool) async throws {
        for _ in 0..<200 where !done() {
            try await Task.sleep(for: .milliseconds(30))
        }
        XCTAssertTrue(done(), "timed out")
    }

    private func sampleEngine(touchID: Bool = true) -> SampleEngine {
        let engine = SampleEngine(locked: false, touchID: touchID, signedOut: false, deletion: "")
        engine.slowServer = 0
        return engine
    }

    /// Unlocked, its requests read, and no read in flight.
    private func loaded(_ engine: SampleEngine) async throws -> (MacModel, TaskItem) {
        let model = MacModel.sample(engine)
        model.refresh()
        try await settle { model.phase == .unlocked && model.requestsRead == nil && !model.tasks.isEmpty }
        model.prefetch?.cancel()
        let card = try XCTUnwrap(model.tasks.first { $0.status == "pending" })
        return (model, card)
    }

    private func pending(_ model: MacModel, _ card: TaskItem) -> Bool {
        model.tasks.contains { $0.id == card.id && $0.status == "pending" }
    }

    /// klavd asks for Touch ID and talks to the server in one call: the
    /// card says it waits for both for as long as that takes, and pressing
    /// again sends nothing.
    func testTheCardWaitsForTouchIDAndTheServerAndSendsOnce() async throws {
        let engine = sampleEngine()
        let (model, card) = try await loaded(engine)
        let server = DispatchSemaphore(value: 0)
        engine.decideGate = server
        let deciding = Task { try await model.decideTask(card, approve: true) }
        try await settle { engine.taskDecideCalls == 1 }
        let decision = try XCTUnwrap(model.taskDecisions[card.id])
        XCTAssertEqual(decision, TaskDecision(approve: true, step: .confirmingAndSending))
        XCTAssertEqual(TaskWords.progress(decision, presence: model.waitingForPresence),
                       "Waiting for Touch ID and the server…")

        try await model.decideTask(card, approve: true)
        try await model.decideTask(card, approve: false)
        try await Task.sleep(for: .milliseconds(300))
        XCTAssertEqual(engine.taskDecideCalls, 1, "a second press sends nothing")
        XCTAssertNotNil(model.taskDecisions[card.id], "still under way, however long it takes")

        server.signal()
        try await deciding.value
        XCTAssertNil(model.taskDecisions[card.id])
        XCTAssertFalse(pending(model, card))
        XCTAssertTrue(model.tasks.contains { $0.id == card.id && $0.status == "approved" })
        XCTAssertEqual(model.toast?.text, "Task approved. release-agent can start.")
    }

    /// The 10 s poll used to start a read whenever 10 s had passed since the
    /// last one started: on a slow server they piled up in klavd, whose
    /// shared hold then never let the decision in. Now one read runs at a
    /// time, and those asked for meanwhile come after it, once.
    func testRequestReadsNeverPileUp() async throws {
        let engine = sampleEngine()
        let (model, _) = try await loaded(engine)
        let before = engine.taskReads
        let server = DispatchSemaphore(value: 0)
        engine.taskReadGate = server
        for _ in 0..<4 { model.loadRequests() }
        model.refresh()
        try await settle { engine.taskReads == before + 1 }
        try await Task.sleep(for: .milliseconds(300))
        XCTAssertEqual(engine.taskReads, before + 1, "one read at a time")

        engine.taskReadGate = nil
        server.signal()
        try await settle { model.requestsRead == nil && engine.taskReads == before + 2 }
        try await Task.sleep(for: .milliseconds(300))
        XCTAssertEqual(engine.taskReads, before + 2, "the four asked for meanwhile are one read")
        XCTAssertEqual(engine.taskReadsAtOnce, 1)
    }

    /// While a decision waits for klavd, the poll starts no read: the next
    /// one is the read that follows the decision.
    func testThePollWaitsForADecision() async throws {
        let engine = sampleEngine()
        let model = MacModel.sample(engine)
        let list = try await model.run { try $0.tasks() }
        let card = try XCTUnwrap(list.first { $0.status == "pending" })
        let before = engine.taskReads
        let server = DispatchSemaphore(value: 0)
        engine.decideGate = server
        let deciding = Task { try await model.decideTask(card, approve: false) }
        try await settle { engine.taskDecideCalls == 1 }
        XCTAssertEqual(model.taskDecisions[card.id], TaskDecision(approve: false, step: .sending))
        XCTAssertEqual(TaskWords.progress(try XCTUnwrap(model.taskDecisions[card.id]), presence: model.waitingForPresence),
                       "Denying…")
        // The first status read: unlocked, and no read of the requests yet.
        model.refresh()
        try await settle { model.phase == .unlocked }
        model.refresh()
        try await Task.sleep(for: .milliseconds(300))
        XCTAssertEqual(engine.taskReads, before, "no read while the decision is under way")

        server.signal()
        try await deciding.value
        try await settle { model.requestsRead == nil && engine.taskReads == before + 1 }
        XCTAssertFalse(model.tasks.contains { $0.id == card.id })
        XCTAssertEqual(model.toast?.text, "Task denied.")
    }

    /// A list read before the decision's answer lands after it: the card
    /// it still has as pending doesn't come back, enabled, to be approved
    /// twice. The read that follows the decision shows the tasks.
    func testAListReadBeforeTheAnswerDoesNotBringTheCardBack() async throws {
        let engine = sampleEngine()
        let (model, card) = try await loaded(engine)
        let before = engine.taskReads
        let late = DispatchSemaphore(value: 0)
        engine.taskReadGate = late
        model.loadRequests()
        try await settle { engine.taskReads == before + 1 }
        engine.taskReadGate = nil

        try await model.decideTask(card, approve: true)
        XCTAssertFalse(pending(model, card))
        late.signal()
        try await settle { model.requestsRead == nil && engine.taskReads == before + 2 }
        XCTAssertFalse(pending(model, card), "the read from before is not shown")
        XCTAssertTrue(model.tasks.contains { $0.id == card.id && $0.status == "approved" })
    }

    /// Locked while klavd works on the decision: nothing of it shows, no
    /// toast says it was approved, and the card is gone with the lock.
    func testALockWhileDecidingShowsNothing() async throws {
        let engine = sampleEngine()
        let (model, card) = try await loaded(engine)
        let server = DispatchSemaphore(value: 0)
        engine.decideGate = server
        let deciding = Task { try await model.decideTask(card, approve: true) }
        try await settle { engine.taskDecideCalls == 1 }
        model.lock()
        try await settle { model.phase == .locked }
        XCTAssertNil(model.taskDecisions[card.id])
        server.signal()
        try await deciding.value
        XCTAssertNil(model.taskDecisions[card.id])
        XCTAssertTrue(model.tasks.isEmpty)
        XCTAssertNotEqual(model.toast?.text, "Task approved. release-agent can start.")
    }

    /// The decision went through and its answer was lost on the way: the
    /// list says the task runs, so the card says it was approved instead
    /// of claiming the server couldn't be reached.
    func testALostAnswerIsCheckedAgainstTheList() async throws {
        let engine = sampleEngine()
        let (model, card) = try await loaded(engine)
        engine.decisionAnswerLost = true
        try await model.decideTask(card, approve: true)
        XCTAssertFalse(pending(model, card))
        XCTAssertTrue(model.tasks.contains { $0.id == card.id && $0.status == "approved" })
        XCTAssertEqual(model.toast?.text, "Task approved. release-agent can start.")
    }

    func testAMissingTaskDoesNotConfirmADenial() async throws {
        let engine = sampleEngine()
        let (model, card) = try await loaded(engine)
        engine.decisionAnswerLost = true
        try await model.decideTask(card, approve: false)
        XCTAssertFalse(pending(model, card))
        XCTAssertEqual(model.toast?.text, "That request is no longer pending.")
    }

    /// Lost, and the list can't be read either: the card says nobody can
    /// tell yet, never that it failed, and can be decided again.
    func testALostAnswerWithNoListSaysItIsUnknown() async throws {
        let engine = sampleEngine()
        let (model, card) = try await loaded(engine)
        engine.decisionAnswerLost = true
        engine.tasksFail = KlavError.Network(message: "offline")
        do {
            try await model.decideTask(card, approve: true)
            XCTFail("a lost answer with no list is not a success")
        } catch RequestError.decisionUnknown {}
        XCTAssertNil(model.taskDecisions[card.id], "it can be decided again")
        XCTAssertEqual(describeRequest(RequestError.decisionUnknown),
                       "Klav couldn’t tell whether your decision reached the server. If the task is still waiting once you’re back online, decide again.")
    }

    /// Without Touch ID, klavd says first whether it needs the master
    /// password («Checking…»), and the card waits for the sheet: closing
    /// it sends nothing more, the password sends it once.
    func testWithoutTouchIDTheCardWaitsForThePassword() async throws {
        let engine = sampleEngine(touchID: false)
        let (model, card) = try await loaded(engine)
        let first = Task { try await model.decideTask(card, approve: true) }
        try await settle { model.passwordPrompt != nil }
        XCTAssertEqual(model.taskDecisions[card.id], TaskDecision(approve: true, step: .checking))
        XCTAssertEqual(TaskWords.progress(try XCTUnwrap(model.taskDecisions[card.id]), presence: model.waitingForPresence),
                       "Checking…")
        model.passwordPrompt = nil
        try await first.value
        XCTAssertNil(model.taskDecisions[card.id])
        XCTAssertTrue(pending(model, card), "closed without an answer: nothing approved")
        XCTAssertEqual(engine.taskDecideCalls, 1)

        let second = Task { try await model.decideTask(card, approve: true) }
        try await settle { model.passwordPrompt != nil }
        let prompt = try XCTUnwrap(model.passwordPrompt)
        try await prompt.retry("sample")
        try await second.value
        XCTAssertFalse(pending(model, card))
        XCTAssertEqual(engine.taskDecideCalls, 3)
        XCTAssertEqual(model.toast?.text, "Task approved. release-agent can start.")
    }

    func testTheProgressWordsInSpanish() throws {
        let es = try XCTUnwrap(Bundle(for: MacModel.self).path(forResource: "es", ofType: "lproj").flatMap(Bundle.init(path:)))
        func say(_ key: String) -> String { es.localizedString(forKey: key, value: "∅", table: nil) }
        XCTAssertEqual(say("Waiting for Touch ID and the server…"), "Esperando a Touch ID y al servidor…")
        XCTAssertEqual(say("Approving…"), "Aprobando…")
        XCTAssertEqual(say("Denying…"), "Denegando…")
        XCTAssertEqual(say("Klav couldn’t tell whether your decision reached the server. If the task is still waiting once you’re back online, decide again."),
                       "Klav no pudo confirmar si tu decisión llegó al servidor. Si la tarea sigue pendiente cuando recuperes la conexión, vuelve a decidir.")
    }
}
