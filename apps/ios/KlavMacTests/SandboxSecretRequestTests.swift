import XCTest
@testable import Klav

/// A secret request from a sandbox on the Mac (ADR 0053 §3.3, layer 9):
/// the badge and the verified label and issuer, the taken-name rule (Q7,
/// T300), the attach toggle (Q6 (a)) and the one for its issuer's future
/// sandboxes (ADR 0068 §4), the two quick actions (T297) and
/// "added by you for this sandbox" in Active Sandboxes (§5), in English and
/// in Spanish. And answering with what the person already has (ADR 0068 §8)
/// through `klavd`: a proxy profile, an item of the vault, one saved for
/// another site, and a local agent's issuers; its pure rules are in
/// `ProxyAccessTests`, which the iPhone's tests run. Over
/// `SandboxRequestSamples` and the sample engine.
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

    // MARK: With what the person already has (ADR 0068 §8)

    private func preview(_ model: MacModel, _ card: SecretRequestItem, _ draft: AccessDraft) async throws -> ProxyAccessPreview {
        try await model.previewAccess(card, input: try XCTUnwrap(ProxyAccess.question(card, draft)))
    }

    private func accessModel(_ engine: SampleEngine) async throws -> MacModel {
        engine.showSandboxRequests()
        return try await unlockedModel(engine)
    }

    /// One tap: the profile the proxy has goes to the sandbox that asked, as
    /// it is, with nothing typed and no issuer gaining anything.
    func testAProxyProfileAnswersWithNothingTyped() async throws {
        let engine = SampleEngine(locked: false, touchID: true)
        let model = try await accessModel(engine)
        let c = try card(SandboxRequestSamples.profile)
        let draft = AccessDraft(c)
        XCTAssertEqual(draft.source, .profile("northflank"), "the match is chosen from the start")
        let shown = try await preview(model, c, draft)
        XCTAssertTrue(shown.existing)
        XCTAssertEqual(shown.upstream, "https://api.northflank.com")
        XCTAssertEqual(shown.askMethods, ["DELETE"], "the profile's own rules, not the request's")
        let input = try XCTUnwrap(ProxyAccess.answer(c, draft, review: shown))
        let output = try await model.fulfillSecretRequest(c, input: input)
        XCTAssertEqual(output.proxyProfile, "northflank")
        XCTAssertEqual(output.attachedSandbox, SandboxRequestSamples.nightly)
        XCTAssertNil(output.futureIssuer)
        XCTAssertEqual(model.toast?.text, "“nightly-deps” can use “northflank” now.")
        XCTAssertFalse(model.secretRequests.contains { $0.id == c.id })

        let sent = try XCTUnwrap(engine.accessAnswers.first)
        XCTAssertEqual(sent.secret, "")
        XCTAssertEqual(sent.existingProfile, "northflank")
        XCTAssertNil(sent.existingItemId)
        XCTAssertNil(sent.proxyProfile, "an existing profile keeps its name")
        XCTAssertTrue(sent.grantProxy)
        XCTAssertFalse(sent.futureSandboxes, "unchecked by default")
        XCTAssertEqual(sent.proxyBaseVersion, SandboxRequestSamples.baseVersion)
    }

    func testAVaultItemAnswersUnderTheProposedProfile() async throws {
        let engine = SampleEngine(locked: false, touchID: true)
        let model = try await accessModel(engine)
        let c = try card(SandboxRequestSamples.item)
        var draft = AccessDraft(c)
        XCTAssertEqual(draft.source, .item("i-gh"))
        draft.future = true
        let shown = try await preview(model, c, draft)
        XCTAssertFalse(shown.existing)
        XCTAssertEqual(shown.site, .matches, "klav-client suggested it for this host")
        XCTAssertEqual(shown.issuers, ["t3code"])
        let output = try await model.fulfillSecretRequest(c, input: try XCTUnwrap(ProxyAccess.answer(c, draft, review: shown)))
        XCTAssertEqual(output.proxyProfile, "github")
        XCTAssertEqual(output.futureIssuer, SandboxSamples.t3code)
        XCTAssertEqual(model.toast?.text, "“chat-123” can use “github” now, and so can the sandboxes t3code starts from now on.")
        XCTAssertTrue(engine.sampleProxy.own.contains { $0.itemId == "i-gh" && $0.profile == "github" })
    }

    /// An item saved for another site waits for its own confirmation: the
    /// card says so from the sites the person saved, and `klavd` refuses it
    /// before Touch ID whatever the card thought.
    func testAnItemForAnotherSiteNeedsItsOwnConfirmation() async throws {
        let engine = SampleEngine(locked: false, touchID: true)
        let model = try await accessModel(engine)
        let c = try card(SandboxRequestSamples.item)
        let listed = ProxyAccess.pickable(try await model.accessItems(), for: c)
        XCTAssertFalse(listed.contains { $0.id == "i-gh" }, "the card lists it already")
        XCTAssertFalse(listed.contains { $0.kind == .database }, "only what has a main secret")
        let stripe = try XCTUnwrap(listed.first { $0.id == "i-stripe" })
        var draft = AccessDraft(c)
        draft.choose(.item(stripe.id), picked: ProxyAccess.choice(stripe))
        let shown = try await preview(model, c, draft)
        XCTAssertEqual(shown.site, .other)
        XCTAssertNil(ProxyAccess.answer(c, draft, review: shown), "nothing goes until the person says so")

        // Sent anyway, as by a card that could not tell: klavd asks.
        do {
            _ = try await model.fulfillSecretRequest(c, input: try XCTUnwrap(ProxyAccess.question(c, draft)))
            XCTFail("klavd refuses another site")
        } catch {
            XCTAssertTrue(ProxyAccess.asksForOtherSite(error), "\(error)")
        }
        XCTAssertTrue(engine.accessAnswers.isEmpty)
        XCTAssertTrue(model.secretRequests.contains { $0.id == c.id }, "the card stays")

        draft.askForOtherSite()
        draft.acceptOtherSite = true
        let input = try XCTUnwrap(ProxyAccess.answer(c, draft, review: shown))
        XCTAssertTrue(input.acceptOtherSite)
        _ = try await model.fulfillSecretRequest(c, input: input)
        XCTAssertEqual(engine.accessAnswers.map(\.existingItemId), ["i-stripe"])
    }

    /// An item the proxy holds already has its profile: sharing it again
    /// would change it for every sandbox that uses it (ADR 0053 Q7).
    func testAnItemTheProxyHoldsIsNotSharedAgain() async throws {
        let model = try await accessModel(SampleEngine(locked: false, touchID: true))
        let c = try card(SandboxRequestSamples.item)
        var draft = AccessDraft(c)
        draft.choose(.item("i-nf"), picked: ExistingVaultItem(itemId: "i-nf", title: "Northflank", place: "Trabajo/Backend", kind: "api_key"))
        do {
            _ = try await preview(model, c, draft)
            XCTFail("it already has a profile")
        } catch {
            XCTAssertEqual(describe(error), ProxyAccess.alreadyHeld)
        }
    }

    /// A local agent's request goes to the issuers the person checks, by ID:
    /// two of them call themselves the same.
    func testALocalAgentsProfileGoesToTheIssuersThePersonChecks() async throws {
        let engine = SampleEngine(locked: false, touchID: true)
        let model = try await accessModel(engine)
        let c = try card(SandboxRequestSamples.local)
        var draft = AccessDraft(c)
        XCTAssertNil(ProxyAccess.question(c, draft), "nobody is checked for the person")
        draft.issuers = [SandboxSamples.t3code]
        let shown = try await preview(model, c, draft)
        XCTAssertEqual(shown.issuers, ["t3code"])
        let output = try await model.fulfillSecretRequest(c, input: try XCTUnwrap(ProxyAccess.answer(c, draft, review: shown)))
        XCTAssertEqual(output.issuers, [SandboxSamples.t3code])
        XCTAssertNil(output.attachedSandbox)
        XCTAssertEqual(engine.sampleIssuers.first { $0.agentId == SandboxSamples.t3code }?.profiles, ["northflank", "maple"])
        XCTAssertEqual(model.toast?.text, "The sandboxes of t3code can use “maple” from now on.")
    }

    /// On a Mac without Touch ID the card waits for the master password, in
    /// fixed words; closing its window signs nothing.
    func testWithoutTouchIDItWaitsForTheMasterPassword() async throws {
        let engine = SampleEngine(locked: false, touchID: false)
        let model = try await accessModel(engine)
        let c = try card(SandboxRequestSamples.profile)
        let draft = AccessDraft(c)
        let shown = try await preview(model, c, draft)
        let input = try XCTUnwrap(ProxyAccess.answer(c, draft, review: shown))
        let answering = Task { try await model.fulfillSecretRequest(c, input: input) }
        try await settle { model.passwordPrompt != nil }
        XCTAssertEqual(model.passwordPrompt?.reason, "Allow access through your proxy")
        XCTAssertTrue(engine.accessAnswers.isEmpty, "waits for the password")
        try await model.passwordPrompt?.retry("sample")
        let output = try await answering.value
        XCTAssertEqual(output.proxyProfile, "northflank")

        let again = SampleEngine(locked: false, touchID: false)
        let other = try await accessModel(again)
        let closed = Task { try await other.fulfillSecretRequest(c, input: input) }
        try await settle { other.passwordPrompt != nil }
        other.passwordPrompt = nil
        do {
            _ = try await closed.value
            XCTFail("the window went away")
        } catch {
            XCTAssertTrue(error is CancellationError, "\(error)")
        }
        XCTAssertTrue(again.accessAnswers.isEmpty)
    }

    /// The grant moved on since the card: nothing is signed.
    func testAnOlderGrantIsRefused() async throws {
        let engine = SampleEngine(locked: false, touchID: true)
        let model = try await accessModel(engine)
        let c = try card(SandboxRequestSamples.profile)
        engine.sampleProxy.ownVersion += 1
        do {
            _ = try await model.fulfillSecretRequest(c, input: try XCTUnwrap(ProxyAccess.question(c, AccessDraft(c))))
            XCTFail("a stale card")
        } catch {
            XCTAssertTrue(describe(error).contains("changed since it was shown"), describe(error))
        }
        XCTAssertTrue(engine.accessAnswers.isEmpty)
    }

    /// Which samples the launch argument shows.
    func testTheSampleArgumentPicksCards() {
        XCTAssertTrue(SandboxRequestSamples.cards(nil, now: now).isEmpty)
        XCTAssertEqual(SandboxRequestSamples.cards("YES", now: now).count, 6)
        XCTAssertEqual(SandboxRequestSamples.cards(SandboxRequestSamples.profile, now: now).map(\.id), [SandboxRequestSamples.profile])
    }

    // MARK: Spanish

    func testTheAccessWordsInSpanish() throws {
        let es = try es()
        XCTAssertEqual(say(es, "Answer with"), "Responder con")
        XCTAssertEqual(say(es, "Allow access"), "Permitir el acceso")
        XCTAssertEqual(say(es, "Wants access to %@ through your proxy", "api.github.com"), "Quiere acceso a api.github.com a través de tu proxy")
        XCTAssertEqual(say(es, "“%@”, already on your proxy", "GitHub"), "«GitHub», ya está en tu proxy")
        XCTAssertEqual(say(es, "“%@” can use it now, until that sandbox ends.", "chat-123"),
                       "«chat-123» podrá usarlo desde ya, hasta que ese sandbox termine.")
        XCTAssertEqual(say(es, "“%@” is saved for another site, not for %@. An address that only looks like the real one would get its value, so check every letter.", "Stripe", "api.github.com"),
                       "«Stripe» está guardado para otro sitio, no para api.github.com. Una dirección que solo se parezca a la verdadera recibiría su valor, así que revisa cada letra.")
        XCTAssertEqual(say(es, "Send it to %@ anyway", "api.github.com"), "Enviarlo a api.github.com de todos modos")
        XCTAssertEqual(say(es, "Let the sandboxes of these issuers use it"), "Dejar que lo usen los sandboxes de estos emisores")
        for key in ["Allow access through your proxy", "Allow access through your proxy, for future sandboxes too",
                    "Another item from your vault…", "A new secret you type", "Every path", "From your vault, %@",
                    "Already on your proxy", "It’s the one asking", "Checking what this would sign…",
                    "Choose at least one issuer. Its sandboxes are the ones that will use it.",
                    "Every issuer already has it or has no room for another profile.",
                    "The sandbox that asked can’t get it. Check the box to give it to the next ones.",
                    "The sandboxes %@ starts can already use “%@”. This one can’t get it now: start a new one.",
                    "The profile goes to %@, which isn’t the address that was asked for.",
                    "“%@” has no site saved, so Klav can’t tell whether it’s for %@. Check the address.",
                    "Your proxy already has a profile with the proposed name. This one needs its own.",
                    "Your proxy already uses this item with another profile. Sharing it again would change it for every sandbox that uses it, so choose another one.",
                    "Saved to Klav. The sandboxes of %@ can use “%@” from now on.", "Save and grant to the credential proxy",
                    "The sandboxes of %@ can use “%@” from now on.", "“%@” can use “%@” now."] {
            let text = es.localizedString(forKey: key, value: "∅", table: nil)
            XCTAssertNotEqual(text, "∅", key)
            XCTAssertNotEqual(text, key, "\(key) has no Spanish")
        }
    }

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
