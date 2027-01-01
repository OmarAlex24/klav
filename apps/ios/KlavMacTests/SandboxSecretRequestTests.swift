import XCTest
@testable import Klav

/// A secret request from a sandbox on the Mac (ADR 0053 §3.3, layer 9):
/// the badge and the verified label and issuer, the taken-name rule (Q7,
/// T300), the attach toggle (Q6 (a)) and the one for its issuer's future
/// sandboxes (ADR 0068 §4), the two quick actions (T297) and
/// "added by you for this sandbox" in Active Sandboxes (§5), in English and
/// in Spanish. Over `SandboxRequestSamples` and the sample engine.
@MainActor
final class SandboxSecretRequestTests: XCTestCase {
    private let now = Int64(Date().timeIntervalSince1970 * 1000)

    private func es() throws -> Bundle {
        try XCTUnwrap(Bundle(for: MacModel.self).path(forResource: "es", ofType: "lproj").flatMap(Bundle.init(path:)))
    }

    private func say(_ bundle: Bundle, _ key: String, _ args: CVarArg...) -> String {
        String(format: bundle.localizedString(forKey: key, value: "∅", table: nil), arguments: args)
    }

    private func card(_ id: String) throws -> SecretRequestItem {
        try XCTUnwrap(SandboxRequestSamples.cards(now: now).first { $0.id == id }, id)
    }

    private var live: SecretRequestItem { get throws { try card("sr-sandbox-openai") } }
    private var taken: SecretRequestItem { get throws { try card("sr-sandbox-railway") } }
    private var ended: SecretRequestItem { get throws { try card("sr-sandbox-ended") } }

    /// An agent's own request (ADR 0046): none of this applies.
    private var plain: SecretRequestItem {
        get throws {
            var c = try live
            c.fromSandbox = false
            c.sandboxId = nil
            c.sandboxLabel = nil
            c.sandboxIssuerId = nil
            c.sandboxIssuer = nil
            c.sandboxLive = false
            c.attachAvailable = false
            c.futureAvailable = false
            c.agent = "claude-code"
            return c
        }
    }

    private func settle(until done: @escaping @MainActor () -> Bool) async throws {
        for _ in 0..<100 where !done() {
            try await Task.sleep(for: .milliseconds(30))
        }
        XCTAssertTrue(done(), "timed out")
    }

    private func unlockedModel(_ engine: SampleEngine) async throws -> MacModel {
        let model = MacModel.sample(engine)
        model.refresh()
        try await settle { model.phase == .unlocked }
        return model
    }

    private func input(_ card: SecretRequestItem, grantProxy: Bool, attach: Bool = false, future: Bool = false,
                       profile: String? = nil) -> SecretRequestFulfillInput {
        SecretRequestFulfillInput(digest: card.proposalDigest, secret: "sk-sample", vault: nil, project: nil,
                                  title: nil, field: card.field, urls: nil, notes: nil, allowDuplicate: false,
                                  grantProxy: grantProxy, proxyBaseVersion: nil, everyDeviceUpdated: false,
                                  shownWords: nil, proxyProfile: profile, attachSandbox: attach, futureSandboxes: future)
    }

    // MARK: The badge and the header

    /// The badge comes from `fromSandbox`; the label and the issuer are
    /// the issuer's words, said as the proxy's (risk 123).
    func testASandboxCardNamesTheSandboxAndItsIssuerAccordingToTheProxy() throws {
        let c = try live
        XCTAssertTrue(SandboxRequestWords.isFromSandbox(c))
        XCTAssertEqual(SandboxRequestWords.badge, "From a sandbox")
        XCTAssertEqual(SandboxRequestWords.header(c),
                       "“chat-123” (a sandbox started by t3code, according to the proxy) asks for a secret")
        XCTAssertEqual(SandboxRequestWords.reason(c),
                       "“The eval script needs an OpenAI key and this sandbox has none.” (according to the agent)")
        // The proxy only carried it: links and sites are the sandbox agent's.
        XCTAssertEqual(SandboxRequestWords.suggester(c), "the agent in the sandbox")
        XCTAssertFalse(SandboxRequestWords.marksSharing(c), "a proxy has no projects to share")
    }

    func testTheHeaderFallsBackWithoutTheIssuerNameOrTheLabel() throws {
        var c = try live
        c.sandboxIssuer = nil
        XCTAssertEqual(SandboxRequestWords.header(c),
                       "“chat-123” (a sandbox started by issuer a41c9e07, according to the proxy) asks for a secret")
        c.sandboxIssuerId = nil
        XCTAssertEqual(SandboxRequestWords.header(c), "“chat-123” (a sandbox, according to the proxy) asks for a secret")
        // The log can't show it (then `proposalError` refuses the card):
        // still a sandbox, never the proxy alone.
        c.sandboxLabel = nil
        XCTAssertEqual(SandboxRequestWords.header(c), "A sandbox of proxy-fly asks for a secret")
        XCTAssertFalse(SandboxRequestWords.canStopIssuer(c))
    }

    /// The label is one clean line: no newline or bidi mark reaches the header.
    func testTheLabelIsOneCleanLine() throws {
        var c = try live
        c.sandboxLabel = "chat\u{202E}-1\n23"
        XCTAssertEqual(SandboxRequestWords.header(c),
                       "“chat-1 23” (a sandbox started by t3code, according to the proxy) asks for a secret")
    }

    func testAnAgentsOwnRequestKeepsItsWords() throws {
        let c = try plain
        XCTAssertFalse(SandboxRequestWords.isFromSandbox(c))
        XCTAssertEqual(SandboxRequestWords.header(c), "claude-code asks for a secret")
        XCTAssertEqual(SandboxRequestWords.reason(c), "“The eval script needs an OpenAI key and this sandbox has none.”")
        XCTAssertEqual(SandboxRequestWords.suggester(c), "claude-code")
        XCTAssertTrue(SandboxRequestWords.marksSharing(c))
        XCTAssertNil(SandboxRequestWords.endedNotice(c))
        XCTAssertFalse(SandboxRequestWords.canStop(c))
        XCTAssertFalse(SandboxRequestWords.canStopIssuer(c))
        XCTAssertFalse(SandboxRequestWords.showsAttach(c, grantProxy: true))
    }

    // MARK: The taken name (Q7, T300)

    func testATakenNameIsRefusedAndItsSuggestionPrefilled() throws {
        let c = try taken
        XCTAssertEqual(SandboxRequestWords.profileToGrant(c), "railway-2")
        XCTAssertEqual(SandboxRequestWords.takenNotice(c),
                       "Your proxy already has a profile named “railway”. A sandbox can’t propose a name that’s taken, because the grant would re-point every sandbox that uses it. This one goes under “railway-2”.")
        XCTAssertEqual(SandboxRequestWords.keepingNotice(c),
                       "Sandboxes of boat-runner use the existing “railway”; it doesn’t change.")
        // The prefilled suggestion is klav-ffi's choice; another name is sent.
        XCTAssertNil(SandboxRequestWords.chosenProfile(c, typed: "railway-2"))
        XCTAssertNil(SandboxRequestWords.chosenProfile(c, typed: "  "))
        XCTAssertEqual(SandboxRequestWords.chosenProfile(c, typed: " railway-staging "), "railway-staging")
        // A free name is never changed on the card.
        let free = try live
        XCTAssertEqual(SandboxRequestWords.profileToGrant(free), "openai")
        XCTAssertNil(SandboxRequestWords.takenNotice(free))
        XCTAssertNil(SandboxRequestWords.keepingNotice(free))
        XCTAssertNil(SandboxRequestWords.chosenProfile(free, typed: "other"))
    }

    // MARK: Attaching (Q6 (a))

    /// Only under the proxy toggle, only while the sandbox lives, and
    /// never sent unless the toggle shows and is checked.
    func testTheAttachToggleShowsOnlyUnderTheProxyToggleForALiveSandbox() throws {
        let c = try live
        XCTAssertFalse(SandboxRequestWords.showsAttach(c, grantProxy: false))
        XCTAssertTrue(SandboxRequestWords.showsAttach(c, grantProxy: true))
        XCTAssertFalse(SandboxRequestWords.attach(c, grantProxy: true, checked: false), "unchecked by default")
        XCTAssertTrue(SandboxRequestWords.attach(c, grantProxy: true, checked: true))
        XCTAssertFalse(SandboxRequestWords.attach(c, grantProxy: false, checked: true), "a stale check never leaks")
        XCTAssertEqual(SandboxRequestWords.attachLabel(c), "Also let “chat-123” use it now, until that sandbox ends")

        let gone = try ended
        XCTAssertFalse(SandboxRequestWords.showsAttach(gone, grantProxy: true))
        XCTAssertFalse(SandboxRequestWords.attach(gone, grantProxy: true, checked: true))
        XCTAssertEqual(SandboxRequestWords.endedNotice(gone),
                       "This sandbox has ended. You can still save the item; it can’t use it.")
        XCTAssertFalse(SandboxRequestWords.canStop(gone))
        XCTAssertTrue(SandboxRequestWords.canStopIssuer(gone))

        // Live, but klav-ffi says no (not a base-URL proposal, not this proxy).
        var no = c
        no.attachAvailable = false
        XCTAssertFalse(SandboxRequestWords.showsAttach(no, grantProxy: true))
    }

    /// Saving with attach: the signed decision attaches the granted name to
    /// the asking sandbox, and Active Sandboxes shows it as the person's.
    func testSavingWithAttachAddsTheProfileToTheSandbox() async throws {
        let engine = SampleEngine(locked: false, touchID: true)
        engine.showSandboxRequests()
        let model = try await unlockedModel(engine)
        let c = try live
        let output = try await model.fulfillSecretRequest(c, input: input(c, grantProxy: true, attach: true))
        XCTAssertEqual(output.proxyProfile, "openai")
        XCTAssertEqual(output.attachedSandbox, SandboxRequestSamples.live)
        XCTAssertFalse(output.inGrant)
        XCTAssertEqual(SandboxRequestWords.saved(c, output: output, attachAsked: true),
                       "Saved to Klav. “chat-123” can use “openai” now.")
        await model.loadSandboxes(maxAge: 0)
        let row = try XCTUnwrap(model.sandboxList?.sandboxes.first { $0.sandboxId == SandboxRequestSamples.live })
        XCTAssertEqual(row.attachedProfiles, ["openai"])
        XCTAssertEqual(SandboxWords.attached(row), "openai · added by you for this sandbox")
    }

    // MARK: Its issuer's future sandboxes (ADR 0068 §4)

    /// Off by default, only once the attach is checked, and never sent from
    /// a stale check.
    func testTheFutureToggleShowsOnlyUnderACheckedAttach() throws {
        let c = try live
        XCTAssertFalse(SandboxRequestWords.showsFuture(c, grantProxy: true, attach: false))
        XCTAssertFalse(SandboxRequestWords.showsFuture(c, grantProxy: false, attach: true))
        XCTAssertTrue(SandboxRequestWords.showsFuture(c, grantProxy: true, attach: true))
        XCTAssertFalse(SandboxRequestWords.future(c, grantProxy: true, attach: true, checked: false), "unchecked by default")
        XCTAssertTrue(SandboxRequestWords.future(c, grantProxy: true, attach: true, checked: true))
        XCTAssertFalse(SandboxRequestWords.future(c, grantProxy: true, attach: false, checked: true), "a stale check never leaks")
        XCTAssertEqual(SandboxRequestWords.futureLabel(c), "Also let the sandboxes t3code starts from now on use it")
        XCTAssertFalse(SandboxRequestWords.futureReason.contains("t3code"), "never a name the agent chose")

        // klav-ffi says the issuer can't gain it (revoked, or no room).
        var full = c
        full.futureAvailable = false
        XCTAssertFalse(SandboxRequestWords.showsFuture(full, grantProxy: true, attach: true))
        XCTAssertTrue(SandboxRequestWords.showsAttach(full, grantProxy: true), "this sandbox still can")
        let (gone, own) = (try ended, try plain)
        XCTAssertFalse(SandboxRequestWords.showsFuture(gone, grantProxy: true, attach: true))
        XCTAssertFalse(SandboxRequestWords.showsFuture(own, grantProxy: true, attach: true))
    }

    func testSavingForFutureSandboxesNamesTheIssuer() throws {
        let engine = SampleEngine(locked: false, touchID: true)
        engine.showSandboxRequests()
        let c = try live
        XCTAssertThrowsError(try engine.fulfillSecretRequest(id: c.id, input: input(c, grantProxy: true, future: true)),
                             "never without the attach")
        var output = try engine.fulfillSecretRequest(id: c.id, input: input(c, grantProxy: true, attach: true, future: true))
        XCTAssertEqual(output.futureIssuer, c.sandboxIssuerId)
        XCTAssertEqual(SandboxRequestWords.saved(c, output: output, attachAsked: true),
                       "Saved to Klav. “chat-123” can use “openai” now, and so can the sandboxes t3code starts from now on.")
        // The sandbox ended before the decision: the grant still holds.
        output.attachedSandbox = nil
        XCTAssertEqual(SandboxRequestWords.saved(c, output: output, attachAsked: true),
                       "Saved to Klav and granted to the proxy. That sandbox ended meanwhile, but the ones t3code starts from now on can use it.")
    }

    /// A taken name goes under its suggestion, and attach after the sandbox
    /// ended is refused before anything is saved.
    func testATakenNameGoesUnderItsSuggestionAndAnEndedSandboxCantAttach() throws {
        let engine = SampleEngine(locked: false, touchID: true)
        engine.showSandboxRequests()
        let c = try taken
        XCTAssertThrowsError(try engine.fulfillSecretRequest(id: c.id, input: input(c, grantProxy: true, profile: "railway")))
        let output = try engine.fulfillSecretRequest(id: c.id, input: input(c, grantProxy: true))
        XCTAssertEqual(output.proxyProfile, "railway-2")
        XCTAssertNil(output.attachedSandbox)
        XCTAssertEqual(SandboxRequestWords.saved(c, output: output, attachAsked: false), "Saved to Klav.")

        let gone = try ended
        XCTAssertThrowsError(try engine.fulfillSecretRequest(id: gone.id, input: input(gone, grantProxy: true, attach: true)))
        XCTAssertNoThrow(try engine.fulfillSecretRequest(id: gone.id, input: input(gone, grantProxy: true)))
    }

    /// klav-client falls back to no attach on a 409: the toast never says
    /// it was attached when the decision didn't.
    func testTheToastSaysWhenTheSandboxDidntGetIt() throws {
        let c = try live
        let output = SecretRequestFulfillOutput(card: c, item: ItemInfo(
            id: "i", reference: "klav://Personal/General/OpenAI", vaultId: "v", vault: "Personal", projectId: "p",
            project: "General", kind: .apiKey, title: "OpenAI", username: nil, urls: [], tags: [], version: 1,
            updatedAt: now, trashed: false, confirmedUrls: []), inGrant: false, proxyProfile: "openai",
            proxyWarnings: [], attachedSandbox: nil)
        XCTAssertEqual(SandboxRequestWords.saved(c, output: output, attachAsked: true),
                       "Saved to Klav and granted to the proxy. The sandbox didn’t get it, because it ended meanwhile; a new sandbox can.")
    }

    // MARK: The quick actions (T297)

    /// «Stop this sandbox» revokes it with the proxy as the card's agent;
    /// its pending requests expire with it, so the card leaves the list and
    /// the outcome is a toast.
    func testStopThisSandboxRevokesItAndTheCardLosesAttach() async throws {
        let engine = SampleEngine(locked: false, touchID: true)
        engine.showSandboxRequests()
        let model = try await unlockedModel(engine)
        await model.loadSandboxes(maxAge: 0)
        let c = try live
        XCTAssertTrue(SandboxRequestWords.canStop(c))
        XCTAssertEqual(SandboxRequestWords.stopTitle, "Stop this sandbox")
        let said = try await model.stopSandbox(c)
        XCTAssertEqual(engine.sandboxRevokeCalls, ["\(SandboxSamples.proxy) \(SandboxRequestSamples.live)"])
        XCTAssertNil(try engine.secretRequests().first { $0.id == c.id }, "expired with its sandbox")
        XCTAssertEqual(model.toast?.text, said)
        XCTAssertEqual(SandboxRequestWords.stopped(.revoked(scope: "s", atMs: 0, sandboxIds: ["s"])),
                       "Stopped on the server: the sandbox gets no access from now on, and its requests expire.")
        // An ended sandbox's card never asks to stop it.
        do {
            _ = try await model.stopSandbox(try ended)
            XCTFail("an ended sandbox is not stopped again")
        } catch {}
    }

    /// «Don't let <issuer>'s sandboxes ask again» asks for presence with
    /// fixed words (T140) and turns off that issuer's opt-in.
    func testTheIssuerActionAsksForPresenceAndNamesTheIssuer() async throws {
        let c = try taken
        XCTAssertEqual(SandboxRequestWords.stopIssuerTitle(c), "Don’t let boat-runner’s sandboxes ask again")
        var long = c
        long.sandboxIssuer = "a-rather-long-issuer-name-for-a-boat-runner"
        XCTAssertEqual(SandboxRequestWords.stopIssuerTitle(long), "Don’t let a-rather-long-issuer-name-for-a…’s sandboxes ask again")
        XCTAssertEqual(SandboxRequestWords.stopIssuerReason, "Turn off secret requests from these sandboxes")
        XCTAssertFalse(SandboxRequestWords.stopIssuerReason.contains("boat-runner"), "never a name the agent chose")
        XCTAssertEqual(SandboxRequestWords.stoppedIssuer(c, complete: true),
                       "boat-runner’s sandboxes can no longer ask you for secrets.")
        XCTAssertTrue(SandboxRequestWords.stoppedIssuer(c, complete: false).hasPrefix("Not every grant was signed again"))

        let engine = SampleEngine(locked: false, touchID: true)
        engine.showSandboxRequests()
        let model = try await unlockedModel(engine)
        try await model.stopIssuerSecretRequests(c)
        XCTAssertEqual(engine.issuerSecretRequestsOff, [SandboxSamples.runner])

        // Without Touch ID: the master password, then the same call.
        let noTouch = SampleEngine(locked: false, touchID: false)
        noTouch.showSandboxRequests()
        let typed = try await unlockedModel(noTouch)
        try await typed.stopIssuerSecretRequests(c)
        XCTAssertTrue(noTouch.issuerSecretRequestsOff.isEmpty, "waits for the password")
        let prompt = try XCTUnwrap(typed.passwordPrompt)
        try await prompt.retry("sample")
        XCTAssertEqual(noTouch.issuerSecretRequestsOff, [SandboxSamples.runner])
    }

    // MARK: Spanish

    func testSpanishSaysItNatively() throws {
        let es = try es()
        XCTAssertEqual(say(es, "From a sandbox"), "Desde un sandbox")
        XCTAssertEqual(say(es, "“%@” (a sandbox started by %@, according to the proxy) asks for a secret", "chat-123", "t3code"),
                       "«chat-123» (un sandbox que inició t3code, según el proxy) te pide un secreto")
        XCTAssertEqual(say(es, "“%@” (a sandbox, according to the proxy) asks for a secret", "chat-123"),
                       "«chat-123» (un sandbox, según el proxy) te pide un secreto")
        XCTAssertEqual(say(es, "A sandbox of %@ asks for a secret", "proxy-fly"), "Un sandbox de proxy-fly te pide un secreto")
        XCTAssertEqual(say(es, "issuer %@", "a41c9e07"), "emisor a41c9e07")
        XCTAssertEqual(say(es, "the agent in the sandbox"), "el agente del sandbox")
        XCTAssertEqual(say(es, "Your proxy already has a profile named “%@”. A sandbox can’t propose a name that’s taken, because the grant would re-point every sandbox that uses it. This one goes under “%@”.", "railway", "railway-2"),
                       "Tu proxy ya tiene un perfil llamado «railway». Un sandbox no puede proponer un nombre que ya existe: la concesión cambiaría el destino de todos los sandboxes que lo usan. Este se concede como «railway-2».")
        XCTAssertEqual(say(es, "Sandboxes of %@ use the existing “%@”; it doesn’t change.", "boat-runner", "railway"),
                       "Los sandboxes de boat-runner usan el «railway» que ya existe, y ese no cambia.")
        XCTAssertEqual(say(es, "Also let “%@” use it now, until that sandbox ends", "chat-123"),
                       "Dejar que «chat-123» lo use desde ya, hasta que ese sandbox termine")
        XCTAssertEqual(say(es, "Also let the sandboxes %@ starts from now on use it", "t3code"),
                       "Dejar que lo usen también los sandboxes que t3code inicie a partir de ahora")
        XCTAssertEqual(say(es, "Saved to Klav. “%@” can use “%@” now, and so can the sandboxes %@ starts from now on.",
                           "chat-123", "openai", "t3code"),
                       "Guardado en Klav. «chat-123» ya puede usar «openai», igual que los sandboxes que t3code inicie a partir de ahora.")
        XCTAssertEqual(say(es, "Saved to Klav. “%@” can use “%@” now.", "chat-123", "openai"),
                       "Guardado en Klav. «chat-123» ya puede usar «openai».")
        XCTAssertEqual(say(es, "Don’t let %@’s sandboxes ask again", "t3code"), "Que los sandboxes de t3code ya no pidan nada")
        XCTAssertEqual(say(es, "%@’s sandboxes can no longer ask you for secrets.", "t3code"),
                       "Los sandboxes de t3code ya no pueden pedirte secretos.")
        XCTAssertEqual(say(es, "%@ · added by you for this sandbox", "openai"), "openai · añadido por ti para este sandbox")
        for key in ["Save, grant to the proxy and allow future sandboxes",
                    "Saved to Klav and granted to the proxy. That sandbox ended meanwhile, but the ones %@ starts from now on can use it.",
                    "Stop this sandbox", "this sandbox", "this issuer", "Profile name", "Turn off",
                    "This sandbox has ended. You can still save the item; it can’t use it.",
                    "Your proxy already has a profile named “%@”. A sandbox can’t propose a name that’s taken, because the grant would re-point every sandbox that uses it.",
                    "Saved to Klav and granted to the proxy. The sandbox didn’t get it, because it ended meanwhile; a new sandbox can.",
                    "It loses every access at once, and its pending requests expire. This doesn’t ask for Face ID or Touch ID: it only takes access away.",
                    "Your proxy’s grant is signed again with secret requests off for %@. Its sandboxes keep running; they just can’t ask you for secrets. You can turn it back on with klav proxy issuer add --secret-requests.",
                    "Turn off secret requests from these sandboxes",
                    "Stopped on the server: the sandbox gets no access from now on, and its requests expire.",
                    "Not applied: the server already has a later stop of this sandbox.",
                    "Not every grant was signed again, so some of %@’s sandboxes may still ask. Try again."] {
            let text = es.localizedString(forKey: key, value: "∅", table: nil)
            XCTAssertNotEqual(text, "∅", key)
            XCTAssertNotEqual(text, key, "\(key) has no Spanish")
        }
    }
}
