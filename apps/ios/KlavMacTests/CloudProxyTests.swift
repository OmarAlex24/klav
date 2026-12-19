import SwiftUI
import XCTest
@testable import Klav

/// Klav Cloud's proxy on the Mac (ADR 0051, layer 5): the row for each
/// state the check in `klav-client` leaves (attested, the red rows, can't
/// be checked, not used), «Use», «Stop using it» and «Set it up again»
/// through presence, and the proxy on this Mac beside it (Q5 (a)), in
/// English and in Spanish.
final class CloudProxyTests: XCTestCase {
    private func es() throws -> Bundle {
        try XCTUnwrap(Bundle(for: MacModel.self).path(forResource: "es", ofType: "lproj").flatMap(Bundle.init(path:)))
    }

    private func say(_ bundle: Bundle, _ key: String, _ args: CVarArg...) -> String {
        String(format: bundle.localizedString(forKey: key, value: "∅", table: nil), arguments: args)
    }

    // MARK: The row

    func testTheRowFollowsTheCheck() {
        let verified = SampleCloud.verified(agent: "6f1c")
        XCTAssertEqual(CloudProxyWords.headline(verified),
                       "Attested: version 0.12.0, commit 3b8f0c2, checked just now.")
        XCTAssertFalse(verified.needsAttention)
        XCTAssertNil(CloudProxyWords.reason(verified))

        // Each red row says what happened and keeps what it holds.
        for state in [HostedProxyState.unverified, .notEntitled, .lostKeys, .revoked] {
            let info = SampleCloud.failing(state, reason: nil)
            XCTAssertTrue(info.needsAttention, "\(state)")
            XCTAssertNotNil(CloudProxyWords.headline(info), "\(state)")
        }
        // Can't be checked: not red, nothing shared meanwhile.
        let unreachable = SampleCloud.failing(.unreachable, reason: "unreachable")
        XCTAssertFalse(unreachable.needsAttention)
        XCTAssertEqual(CloudProxyWords.headline(unreachable),
                       "Klav Cloud Sentinel can’t be checked right now. Nothing new is shared with it until it can.")

        // Offered only to an entitled account.
        XCTAssertNotNil(CloudProxyWords.headline(SampleCloud.notUsed(entitled: true)))
        XCTAssertNil(CloudProxyWords.headline(SampleCloud.notUsed(entitled: false)))
        XCTAssertNil(CloudProxyWords.headline(SampleCloud.notUsed(entitled: nil)))
    }

    /// §6.3: the red row says whether a stale release is likelier than an attack.
    func testTheRedRowSaysWhy() {
        let expired = SampleCloud.failing(.unverified, reason: "manifest_expired")
        XCTAssertEqual(CloudProxyWords.reason(expired),
                       "Its list of approved images expired. That’s most likely a late release, not an attack.")
        let revoked = SampleCloud.failing(.unverified, reason: "image_revoked")
        XCTAssertEqual(CloudProxyWords.reason(revoked),
                       "It runs an image Klav revoked. Stop using it, then rotate the provider tokens it held.")
        let other = SampleCloud.failing(.unverified, reason: "signature")
        XCTAssertEqual(CloudProxyWords.reason(other),
                       "Its attestation or its list of approved images doesn’t check out.")
        XCTAssertNil(CloudProxyWords.reason(SampleCloud.failing(.lostKeys, reason: "lost_keys")))
    }

    // MARK: The actions

    func testProgressNamesTheActionInBothLanguages() throws {
        let spanish = try es()
        let labels: [(HostedProxyAction, String, String)] = [
            (.use, "Enabling Klav Cloud Sentinel…", "Activando Klav Cloud Sentinel…"),
            (.reset, "Setting it up again…", "Configurándolo de nuevo…"),
            (.stop, "Stopping…", "Deteniendo…"),
        ]
        for (action, english, translation) in labels {
            XCTAssertEqual(CloudProxyWords.busyLabel(action), english)
            XCTAssertEqual(say(spanish, english), translation)
        }
    }

    func testUseStopAndResetNeedPresence() throws {
        let engine = SampleEngine(locked: false, touchID: false)
        engine.cloudProxyInfo = SampleCloud.notUsed()
        XCTAssertThrowsError(try engine.hostedProxyActWithPassword(action: .use, password: nil))
        XCTAssertEqual(try engine.hostedProxy().state, .notUsed)

        let used = try engine.hostedProxyActWithPassword(action: .use, password: "sample")
        XCTAssertEqual(used.info.state, .verified)
        XCTAssertEqual(try engine.hostedProxy().version, "0.12.0")
        // Used already: «Use» again is refused.
        XCTAssertThrowsError(try engine.hostedProxyActWithPassword(action: .use, password: "sample"))

        let reset = try engine.hostedProxyActWithPassword(action: .reset, password: "sample")
        XCTAssertEqual(reset.info.state, .verified)
        XCTAssertNotEqual(reset.info.agentId, used.info.agentId)

        let stopped = try engine.hostedProxyActWithPassword(action: .stop, password: "sample")
        XCTAssertEqual(stopped.info.state, .notUsed)
        XCTAssertFalse(stopped.notes.isEmpty, "it says which tokens to rotate")
        XCTAssertThrowsError(try engine.hostedProxyActWithPassword(action: .stop, password: "sample"))
    }

    @MainActor
    private func unlocked(_ engine: SampleEngine) async throws -> MacModel {
        let model = MacModel.sample(engine)
        model.refresh()
        for _ in 0..<100 where model.phase != .unlocked {
            try await Task.sleep(for: .milliseconds(30))
        }
        XCTAssertEqual(model.phase, .unlocked)
        return model
    }

    @MainActor
    private func waitForPassword(_ model: MacModel) async throws -> PasswordPrompt {
        for _ in 0..<100 where model.passwordPrompt == nil {
            try await Task.sleep(for: .milliseconds(30))
        }
        return try XCTUnwrap(model.passwordPrompt)
    }

    /// Without Touch ID, progress spans the password prompt and retry.
    @MainActor
    func testStoppingAsksForThePasswordFirst() async throws {
        let engine = SampleEngine(locked: false, touchID: false)
        engine.cloudProxyInfo = SampleCloud.failing(.unverified, reason: "image_revoked")
        let model = try await unlocked(engine)
        await model.loadCloudProxy()
        XCTAssertEqual(model.cloudProxy?.state, .unverified)
        XCTAssertFalse(model.cloudProxyBusy)
        let stopping = Task { await model.actOnCloudProxy(.stop) }
        let prompt = try await waitForPassword(model)
        XCTAssertEqual(prompt.reason, CloudProxyWords.reasonFor(.stop))
        XCTAssertEqual(model.cloudProxyBusyAction, .stop)
        XCTAssertTrue(model.cloudProxyBusy)
        XCTAssertEqual(try engine.hostedProxy().state, .unverified, "nothing before the password")
        try await prompt.retry("sample")
        await stopping.value
        XCTAssertFalse(model.cloudProxyBusy)
        XCTAssertEqual(model.cloudProxy?.state, .notUsed)
        XCTAssertFalse(model.cloudProxyNotes.isEmpty)
    }

    @MainActor
    func testResetKeepsItsProgressUntilCancelledAndCanBeRetried() async throws {
        let engine = SampleEngine(locked: false, touchID: false)
        engine.cloudProxyInfo = SampleCloud.failing(.lostKeys, reason: "lost_keys")
        let model = try await unlocked(engine)
        await model.loadCloudProxy()
        let resetting = Task { await model.actOnCloudProxy(.reset) }
        let prompt = try await waitForPassword(model)
        XCTAssertEqual(model.cloudProxyBusyAction, .reset)
        await model.actOnCloudProxy(.stop)
        XCTAssertEqual(model.passwordPrompt?.id, prompt.id, "a second press cannot replace the reset")
        XCTAssertEqual(model.cloudProxyBusyAction, .reset)
        model.passwordPrompt = nil
        await resetting.value
        XCTAssertNil(model.cloudProxyBusyAction)
        XCTAssertNil(model.cloudProxyProblem)
        XCTAssertEqual(model.cloudProxy?.state, .lostKeys)

        let retry = Task { await model.actOnCloudProxy(.reset) }
        let next = try await waitForPassword(model)
        try await next.retry("sample")
        await retry.value
        XCTAssertFalse(model.cloudProxyBusy)
        XCTAssertEqual(model.cloudProxy?.state, .verified)
    }

    @MainActor
    func testFailedUseClearsProgress() async {
        let engine = SampleEngine(locked: false, touchID: true)
        engine.cloudProxyInfo = SampleCloud.verified(agent: "6f1c")
        let model = MacModel.sample(engine)
        await model.actOnCloudProxy(.use)
        XCTAssertNotNil(model.cloudProxyProblem)
        XCTAssertFalse(model.cloudProxyBusy)
    }

    /// The row loads itself when it appears, also while it shows nothing
    /// yet: no pane has to call `loadCloudProxy` for it.
    @MainActor
    func testTheRowLoadsWhenItAppears() async throws {
        let engine = SampleEngine(locked: false, touchID: true)
        engine.cloudProxyInfo = SampleCloud.verified(agent: "6f1c")
        let model = try await unlocked(engine)
        XCTAssertNil(model.cloudProxy)
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 600, height: 300),
                              styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = NSHostingView(rootView: CloudProxyRow().environmentObject(model))
        defer { window.close() }
        for _ in 0..<100 where model.cloudProxy == nil {
            try await Task.sleep(for: .milliseconds(30))
        }
        XCTAssertEqual(model.cloudProxy?.state, .verified)
    }

    // MARK: Q5: the proxy on this Mac stays

    func testTheProxyOnThisMacServesLocalAgentsBesideKlavCloud() {
        let info = SandboxSamples.localProxy
        let board = LocalProxyBoard(state: .running(info: info), accountProxy: "a-hosted-agent", cloud: true)
        XCTAssertFalse(board.otherProxy, "it is this Mac's own proxy, not another account's")
        XCTAssertFalse(board.onThisMac)
        XCTAssertEqual(LocalProxyWords.status(board, agent: .enabled),
                       "Running on this Mac for its local agents, at 127.0.0.1:\(info.port). Sandboxes use Klav Cloud Sentinel.")
        let without = LocalProxyBoard(state: .running(info: info), accountProxy: "a-hosted-agent")
        XCTAssertTrue(without.otherProxy)
    }

    // MARK: Spanish

    func testSpanishIsWrittenNatively() throws {
        let es = try es()
        XCTAssertEqual(say(es, "Klav Cloud Sentinel couldn’t be verified. Klav won’t share new credentials with it."),
                       "No se pudo verificar Klav Cloud Sentinel. Klav no le compartirá credenciales nuevas.")
        XCTAssertEqual(say(es, "Stop using it"), "Dejar de usarlo")
        XCTAssertEqual(say(es, "Use Klav Cloud Sentinel"), "Usar Klav Cloud Sentinel")
        XCTAssertEqual(say(es, "Attested: version %@, commit %@, checked just now.", "0.12.0", "3b8f0c2"),
                       "Atestado: versión 0.12.0, commit 3b8f0c2, comprobado hace un momento.")
    }
}

extension CloudProxyTests {
    func testTrafficThresholdsAndUnlimitedUsage() throws {
        let now: Int64 = 1_800_000_000_000
        var info = SampleCloud.verified(agent: "a")
        func read(_ used: UInt64, _ limit: UInt64?) -> CloudTraffic? {
            info.traffic = HostedTrafficInfo(usedBytes: used, limitBytes: limit,
                                            resetsAtMs: now + 1, reportedAtMs: now)
            return CloudTraffic(info, agent: "a", fresh: true, now: now)
        }
        XCTAssertNil(read(0, 0))
        XCTAssertEqual(read(0, 10)?.level, .normal)
        XCTAssertEqual(read(80, 101)?.level, .normal)
        XCTAssertEqual(read(81, 101)?.level, .approaching)
        XCTAssertEqual(read(80, 100)?.level, .approaching)
        XCTAssertEqual(read(100, 100)?.level, .exhausted)
        XCTAssertEqual(read(.max, 100)?.level, .exhausted)
        XCTAssertEqual(read(.max - 1, .max)?.level, .approaching)
        XCTAssertEqual(read(.max, nil)?.level, .unlimited)
        XCTAssertEqual(read(8 << 30, 10 << 30)?.summary, "8 GiB of 10 GiB used")
        XCTAssertEqual(read((10 << 30) - 1, 10 << 30)?.summary, "<10 GiB of 10 GiB used")
        XCTAssertEqual(read(10 << 30, 10 << 30)?.summary, "10 GiB of 10 GiB used")
        XCTAssertEqual(read(12 << 30, nil)?.summary, "12 GiB used · No daily limit")
        XCTAssertEqual(say(try es(), "%@ used · No daily limit", "12 GiB"), "12 GiB usados · Sin límite diario")
    }

    func testTrafficIsScopedToTheVerifiedProxyAndCurrentWindow() {
        let now: Int64 = 1_800_000_000_000
        var info = SampleCloud.verified(agent: "a")
        func read(agent: String? = "a", fresh: Bool = true, at: Int64 = 1_800_000_000_000) -> CloudTraffic? {
            CloudTraffic(info, agent: agent, fresh: fresh, now: at)
        }
        XCTAssertNil(read())
        info.traffic = HostedTrafficInfo(usedBytes: 0, limitBytes: nil,
                                        resetsAtMs: now + 1_500_000, reportedAtMs: now)
        XCTAssertNotNil(read())
        XCTAssertNil(read(agent: "b"))
        XCTAssertNil(read(agent: nil))
        XCTAssertNil(read(fresh: false))
        XCTAssertNil(read(at: now - 1))
        XCTAssertNotNil(read(at: now + 300_001))
        XCTAssertNotNil(read(at: now + 1_200_000))
        XCTAssertNil(read(at: now + 1_200_001))
        info.entitled = nil
        XCTAssertNil(read())
        info.entitled = false
        XCTAssertNil(read())
        info.entitled = true
        info.traffic?.resetsAtMs = now + 1
        XCTAssertNil(read(at: now + 1))
        info.traffic?.resetsAtMs = .max
        XCTAssertNil(read())
        info.traffic?.resetsAtMs = now + 1
        info.state = .unverified
        XCTAssertNil(read())
    }
}
