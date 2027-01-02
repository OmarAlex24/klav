import XCTest
@testable import Klav

/// Answering a request with what the person already has (ADR 0068 §8), on
/// the card the iPhone and the Mac share: what is chosen from the start,
/// what each answer sends, that nothing left checked for one answer goes
/// with another (T397), what has to be confirmed, and the fixed words Face
/// ID gets (T140). Over `SandboxRequestSamples`.
@MainActor
final class ProxyAccessTests: XCTestCase {
    private let now = Int64(Date().timeIntervalSince1970 * 1000)

    private func card(_ id: String) throws -> SecretRequestItem {
        try XCTUnwrap(SandboxRequestSamples.cards(now: now).first { $0.id == id }, id)
    }

    private var profile: SecretRequestItem { get throws { try card(SandboxRequestSamples.profile) } }
    private var item: SecretRequestItem { get throws { try card(SandboxRequestSamples.item) } }
    private var local: SecretRequestItem { get throws { try card(SandboxRequestSamples.local) } }

    private func review(_ card: SecretRequestItem, site: SiteCheckInfo = .matches, first: Bool = false,
                        updated: Bool = false, version: UInt64 = 2, warnings: [String] = []) -> ProxyAccessPreview {
        ProxyAccessPreview(proxy: "proxy-fly", title: "GitHub", place: "Work/Backend",
                           upstream: card.proxyProposal?.upstream ?? "", site: site, profile: "github", existing: false,
                           allowedMethods: ["GET"], askMethods: [], pathPrefixes: ["/"], sandbox: nil, issuers: [],
                           baseVersion: version, first: first, pairingWords: first ? SampleSentinel.words : "",
                           needsEveryDeviceUpdated: updated, warnings: warnings)
    }

    // MARK: What the card offers

    func testTheMatchIsChosenFromTheStart() throws {
        XCTAssertEqual(AccessDraft(try profile).source, .profile("northflank"))
        XCTAssertEqual(AccessDraft(try item).source, .item("i-gh"))
        XCTAssertEqual(AccessDraft(try card("sr-sandbox-openai")).source, .typed, "a proxy that can't say has nothing to offer")
        XCTAssertFalse(ProxyAccess.applies(try card("sr-sandbox-openai")))

        // Nothing matches, but any item of the vault can still answer.
        var none = try item
        none.existingItems = []
        XCTAssertEqual(AccessDraft(none).source, .typed)
        XCTAssertTrue(ProxyAccess.takesItems(none))
    }

    /// `update` asks for a new value of a credential: another item in its
    /// place would re-point it.
    func testAnUpdateAndABrokenProposalOnlyTakeATypedValue() throws {
        var update = try item
        update.mode = "update"
        XCTAssertFalse(ProxyAccess.applies(update))
        var broken = try item
        broken.proposalError = "x"
        XCTAssertEqual(AccessDraft(broken).source, .typed)
    }

    /// The sandbox ended: an item would serve nobody, and a profile can
    /// only go to its issuer's next ones.
    func testAnEndedSandboxOnlyLeavesTheNextOnes() throws {
        var ended = try item
        ended.sandboxLive = false
        ended.attachAvailable = false
        XCTAssertFalse(ProxyAccess.takesItems(ended))

        var gone = try profile
        gone.sandboxLive = false
        gone.existingProfiles[0].attachable = false
        var draft = AccessDraft(gone)
        XCTAssertFalse(ProxyAccess.attaches(gone, draft))
        XCTAssertEqual(ProxyAccess.problem(gone, draft), "The sandbox that asked can’t get it. Check the box to give it to the next ones.")
        XCTAssertNil(ProxyAccess.question(gone, draft))
        draft.future = true
        let input = try XCTUnwrap(ProxyAccess.question(gone, draft))
        XCTAssertFalse(input.attachSandbox)
        XCTAssertTrue(input.futureSandboxes)
    }

    /// A match nobody can get from here is explained, not hidden.
    func testAProfileItsIssuerHasAndTheSandboxCantGetIsExplained() throws {
        var c = try profile
        c.existingProfiles[0].attachable = false
        c.existingProfiles[0].futureAvailable = false
        c.existingProfiles[0].issuerHas = true
        XCTAssertTrue(ProxyAccess.profiles(c).isEmpty)
        XCTAssertEqual(ProxyAccess.unusable(c).map { ProxyAccess.unusableNote(c, $0) },
                       ["The sandboxes boat-runner starts can already use “northflank”. This one can’t get it now: start a new one."])
    }

    // MARK: What is sent

    /// One source, the grant's version, and nothing that belongs to a typed
    /// value: `klav-client` refuses anything else.
    func testAnAnswerCarriesOnlyItsOwnSource() throws {
        let c = try profile
        let existing = try XCTUnwrap(ProxyAccess.question(c, AccessDraft(c)))
        XCTAssertEqual(existing, SecretRequestFulfillInput(
            digest: c.proposalDigest, secret: "", vault: nil, project: nil, title: nil, field: nil, urls: nil, notes: nil,
            allowDuplicate: false, grantProxy: true, proxyBaseVersion: 2, everyDeviceUpdated: false, shownWords: nil,
            attachSandbox: true, existingProfile: "northflank"))
        let d = try item
        let vault = try XCTUnwrap(ProxyAccess.question(d, AccessDraft(d)))
        XCTAssertEqual(vault.existingItemId, "i-gh")
        XCTAssertNil(vault.existingProfile)
        XCTAssertNil(vault.field, "klav-client takes the main secret; the request never names it (T396)")
        XCTAssertTrue(vault.attachSandbox)

        var typed = AccessDraft(d)
        typed.choose(.typed)
        XCTAssertNil(ProxyAccess.question(d, typed), "typing goes the way it always did")
        XCTAssertNil(ProxyAccess.answer(d, typed, review: review(d)))
    }

    /// «Also for the next ones» starts unchecked, and a box checked for one
    /// answer never goes with the next.
    func testNothingCheckedForOneAnswerGoesWithAnother() throws {
        var c = try item
        c.existingProfiles = try profile.existingProfiles
        c.existingProfiles[0].futureAvailable = false
        var draft = AccessDraft(c)
        draft.choose(.item("i-gh"))
        XCTAssertFalse(draft.future)
        draft.future = true
        draft.acceptOtherSite = true
        draft.wordsMatch = true
        draft.everyDeviceUpdated = true
        XCTAssertTrue(ProxyAccess.future(c, draft))
        draft.choose(.profile("northflank"))
        XCTAssertEqual([draft.future, draft.acceptOtherSite, draft.wordsMatch, draft.everyDeviceUpdated], [false, false, false, false])

        // And a stale check on a profile that can't go to its issuer isn't sent.
        draft.future = true
        XCTAssertFalse(ProxyAccess.showsFuture(c, draft))
        XCTAssertEqual(try XCTUnwrap(ProxyAccess.question(c, draft)).futureSandboxes, false)
    }

    /// The card is read again every few seconds: a choice it no longer
    /// offers starts over, and what was confirmed about another grant too.
    func testReadingTheCardAgainDropsWhatNoLongerHolds() throws {
        let c = try profile
        var draft = AccessDraft(c)
        draft.future = true
        draft.acceptOtherSite = true
        let mine = draft
        draft.refresh(from: c, to: c)
        XCTAssertEqual(draft, mine)

        var newer = c
        newer.proxyBaseVersion = 3
        draft.refresh(from: c, to: newer)
        XCTAssertFalse(draft.acceptOtherSite)
        XCTAssertTrue(draft.future, "the choice itself still holds")

        var gone = c
        gone.existingProfiles = []
        draft.refresh(from: newer, to: gone)
        XCTAssertEqual(draft.source, .typed)
        XCTAssertFalse(draft.future)
    }

    // MARK: The profile's name (ADR 0053 Q7, T300)

    func testOnlyATakenNameCanChange() throws {
        var c = try item
        var draft = AccessDraft(c)
        draft.profileName = "other"
        XCTAssertFalse(ProxyAccess.showsName(c, draft))
        XCTAssertNil(try XCTUnwrap(ProxyAccess.question(c, draft)).proxyProfile)

        c.proxyProfileTaken = true
        c.proxyProfileSuggested = "github-2"
        draft = AccessDraft(c)
        XCTAssertTrue(ProxyAccess.showsName(c, draft))
        XCTAssertEqual(draft.profileName, "github-2")
        XCTAssertNil(ProxyAccess.chosenName(c, draft), "klav-client already takes its suggestion")
        draft.profileName = " github-ci "
        XCTAssertEqual(ProxyAccess.chosenName(c, draft), "github-ci")
        draft.choose(.typed)
        XCTAssertNil(ProxyAccess.chosenName(c, draft))

        // A local agent's card doesn't say it is taken: the refusal does.
        let refusal = KlavError.Invalid(message: "your credential proxy already has a profile named \"maple\": answer with that profile, or give this one another name")
        XCTAssertTrue(ProxyAccess.saysNameTaken(refusal))
        XCTAssertFalse(ProxyAccess.saysNameTaken(KlavError.Invalid(message: "x")))
        XCTAssertEqual(ProxyAccess.freeName(try local), "maple-2")
    }

    // MARK: What has to be confirmed

    func testAnotherSiteWaitsForItsOwnConfirmation() throws {
        let c = try item
        var draft = AccessDraft(c)
        XCTAssertNil(ProxyAccess.answer(c, draft, review: nil), "nothing goes before the review is on screen")
        XCTAssertEqual(ProxyAccess.answer(c, draft, review: review(c))?.acceptOtherSite, false)
        XCTAssertNil(ProxyAccess.answer(c, draft, review: review(c, site: .other)))
        draft.acceptOtherSite = true
        XCTAssertEqual(ProxyAccess.answer(c, draft, review: review(c, site: .other))?.acceptOtherSite, true)
        // Checked for another review, it isn't sent with one that matches.
        XCTAssertEqual(ProxyAccess.answer(c, draft, review: review(c))?.acceptOtherSite, false)

        // `klavd` asks although this device saw nothing wrong.
        draft.askForOtherSite()
        XCTAssertNil(ProxyAccess.answer(c, draft, review: review(c)))
        draft.acceptOtherSite = true
        XCTAssertEqual(ProxyAccess.answer(c, draft, review: review(c))?.acceptOtherSite, true)
        XCTAssertTrue(ProxyAccess.asksForOtherSite(KlavError.Invalid(message: "… share it anyway (`--accept-other-site`)")))
        XCTAssertFalse(ProxyAccess.asksForOtherSite(KlavError.Security(message: "--accept-other-site")))
        XCTAssertEqual(ProxyAccess.otherSite(review(c, site: .other)),
                       "“GitHub” is saved for another site, not for api.github.com. An address that only looks like the real one would get its value, so check every letter.")
    }

    /// A review stands for the answer it was made for and no other.
    func testAReviewNeverStandsForAnotherChoice() throws {
        let c = try item
        var draft = AccessDraft(c)
        let asked = try XCTUnwrap(ProxyAccess.question(c, draft))
        let ready = AccessReview.ready(review(c), for: asked)
        XCTAssertNotNil(ready.about(ProxyAccess.question(c, draft)).shown)
        draft.choose(.item("i-stripe"), picked: ExistingVaultItem(itemId: "i-stripe", title: "Stripe", place: "Work/Backend", kind: "api_key"))
        XCTAssertEqual(ready.about(ProxyAccess.question(c, draft)), .loading)
        draft = AccessDraft(c)
        draft.future = true
        XCTAssertEqual(ready.about(ProxyAccess.question(c, draft)), .loading, "who gets it changed")
        draft.choose(.typed)
        XCTAssertEqual(ready.about(ProxyAccess.question(c, draft)), .none)
        XCTAssertEqual(AccessReview.failed("x").about(asked), .failed("x"))
    }

    func testAProxysWordsAndOlderDevicesAreConfirmed() throws {
        let c = try item
        var draft = AccessDraft(c)
        let first = review(c, first: true, updated: true, version: 0)
        XCTAssertNil(ProxyAccess.answer(c, draft, review: first))
        draft.wordsMatch = true
        XCTAssertNil(ProxyAccess.answer(c, draft, review: first))
        draft.everyDeviceUpdated = true
        let input = try XCTUnwrap(ProxyAccess.answer(c, draft, review: first))
        XCTAssertEqual(input.shownWords, SampleSentinel.words)
        XCTAssertTrue(input.everyDeviceUpdated)
        XCTAssertEqual(input.proxyBaseVersion, 0, "the grant the review was built on")
        // A proxy that has a grant sends neither.
        let later = try XCTUnwrap(ProxyAccess.answer(c, draft, review: review(c)))
        XCTAssertNil(later.shownWords)
        XCTAssertFalse(later.everyDeviceUpdated)
    }

    func testTheSiteOfAnItem() {
        func item(_ urls: [String]) -> ItemInfo { SampleSentinel.item("i", "x", .apiKey, urls) }
        XCTAssertEqual(ProxyAccess.site(of: item([]), upstream: "https://api.github.com"), .unknown)
        XCTAssertEqual(ProxyAccess.site(of: item(["https://github.com"]), upstream: "https://api.github.com"), .matches)
        XCTAssertEqual(ProxyAccess.site(of: item(["https://api.github.com"]), upstream: "https://api.github.com"), .matches)
        XCTAssertEqual(ProxyAccess.site(of: item(["https://github.com"]), upstream: "https://github.com.attacker.example"), .other)
        XCTAssertEqual(ProxyAccess.site(of: item(["https://app.github.com"]), upstream: "https://github.com"), .other,
                       "saved for a subdomain isn't saved for its parent")
    }

    /// The warning the card says in its own words isn't said twice.
    func testTheUnknownSiteIsSaidOnce() throws {
        let c = try item
        let warning = "\"GitHub\" has no site saved, so Klav can't tell whether it is for https://api.github.com: check the address"
        XCTAssertEqual(ProxyAccess.warnings(review(c, site: .unknown, warnings: [warning, "other"])), ["other"])
        XCTAssertEqual(ProxyAccess.warnings(review(c, warnings: [warning])), [warning])
    }

    // MARK: A local agent's issuers (T399)

    func testIssuersShowTheirIDAndStartUnchecked() throws {
        let c = try local
        var draft = AccessDraft(c)
        var rows = ProxyAccess.issuerRows(c, draft)
        XCTAssertEqual(rows.map(\.name), ["t3code", "boat-runner", "t3code"])
        XCTAssertEqual(rows.map(\.idPrefix), ["a41c9e07", "5be2d1f4", "e0f3a2b1"], "two share a name")
        XCTAssertEqual(rows.map(\.spoken), ["t3code, ID a41c9e07", "boat-runner, ID 5be2d1f4", "t3code, ID e0f3a2b1"])
        XCTAssertEqual(rows.map(\.on), [false, false, false])
        XCTAssertEqual(rows.map(\.state), [.available, .available, .full])
        XCTAssertEqual(ProxyAccess.problem(c, draft), "Choose at least one issuer. Its sandboxes are the ones that will use it.")

        draft.issuers = [SandboxRequestSamples.runner, SandboxRequestSamples.writer, "someone-else"]
        XCTAssertEqual(ProxyAccess.issuers(c, draft), [SandboxRequestSamples.runner], "one with no room, or not listed, is never sent")
        let input = try XCTUnwrap(ProxyAccess.question(c, draft))
        XCTAssertEqual(input.grantToIssuers, [SandboxRequestSamples.runner])
        XCTAssertFalse(input.attachSandbox)
        XCTAssertFalse(input.futureSandboxes)

        var has = c
        has.proxyIssuers[1].profiles = ["maple"]
        rows = ProxyAccess.issuerRows(has, draft)
        XCTAssertEqual(rows[1].state, .alreadyAllowed)
        XCTAssertTrue(ProxyAccess.issuers(has, draft).isEmpty)
    }

    func testAtMostFourIssuersAtOnce() throws {
        var c = try local
        c.proxyIssuers = (0..<5).map {
            ProxyIssuerChoiceItem(agentId: "agent-\($0)", name: "ci", asking: $0 == 0, room: true, profiles: [])
        }
        var draft = AccessDraft(c)
        draft.issuers = Set(c.proxyIssuers.map(\.agentId))
        XCTAssertEqual(ProxyAccess.issuers(c, draft), ["agent-0", "agent-1", "agent-2", "agent-3"])
        XCTAssertEqual(ProxyAccess.issuerRows(c, draft)[4].state, .atShareLimit)
        XCTAssertEqual(ProxyAccess.issuerNote(ProxyAccess.issuerRows(c, draft)[0]), "It’s the one asking")
    }

    /// Typing can give the new profile to issuers too, only under the
    /// proxy's box; a sandbox's request never lists them.
    func testIssuersOfATypedSecretNeedTheProxyBox() throws {
        let c = try local
        var draft = AccessDraft(c)
        draft.choose(.typed)
        draft.issuers = [SandboxRequestSamples.t3code]
        XCTAssertTrue(ProxyAccess.issuers(c, draft, granting: false).isEmpty)
        XCTAssertEqual(ProxyAccess.issuers(c, draft, granting: true), [SandboxRequestSamples.t3code])
        XCTAssertTrue(ProxyAccess.issuerRows(try profile, AccessDraft(try profile)).isEmpty)
    }

    // MARK: Face ID

    private func output(_ card: SecretRequestItem, profile: String, attached: String? = nil, future: String? = nil,
                        issuers: [String] = []) -> SecretRequestFulfillOutput {
        SecretRequestFulfillOutput(card: card, item: SampleSentinel.vault[0], inGrant: false, proxyProfile: profile,
                                   proxyWarnings: [], attachedSandbox: attached, futureIssuer: future, issuers: issuers)
    }

    /// Always Face ID, with fixed words; refused, nothing is sent.
    func testFaceIDComesFirstWithFixedWords() async throws {
        let model = AppModel()
        var reasons: [String] = []
        var sent: [SecretRequestFulfillInput] = []
        for id in [SandboxRequestSamples.profile, SandboxRequestSamples.item] {
            let c = try card(id)
            var draft = AccessDraft(c)
            for future in [false, true] {
                draft.future = future
                let input = try XCTUnwrap(ProxyAccess.question(c, draft))
                do {
                    _ = try await model.fulfillSecretRequest(c, input: input, confirm: { reasons.append($0); return false }) { _, input in
                        sent.append(input)
                        return self.output(c, profile: "p")
                    }
                    XCTFail("not confirmed")
                } catch RequestError.notConfirmed {}
            }
        }
        XCTAssertTrue(sent.isEmpty)
        XCTAssertEqual(Set(reasons), ["Allow access through your proxy", "Allow access through your proxy, for future sandboxes too"])

        // A typed secret that goes to the proxy, too.
        var typed = try XCTUnwrap(ProxyAccess.question(try profile, AccessDraft(try profile)))
        typed.existingProfile = nil
        typed.secret = "sk-sample"
        XCTAssertEqual(SandboxRequestWords.grantReason(typed), "Save and grant to the credential proxy")
        typed.grantToIssuers = ["x"]
        XCTAssertEqual(SandboxRequestWords.grantReason(typed), SandboxRequestWords.futureReason)
    }

    func testTheToastSaysWhoCanUseIt() async throws {
        let model = AppModel()
        let c = try profile
        let input = try XCTUnwrap(ProxyAccess.question(c, AccessDraft(c)))
        _ = try await model.fulfillSecretRequest(c, input: input, confirm: { _ in true }) { _, _ in
            self.output(c, profile: "northflank", attached: SandboxRequestSamples.nightly)
        }
        XCTAssertEqual(model.toast?.text, "“nightly-deps” can use “northflank” now.")
        XCTAssertEqual(ProxyAccess.done(c, output: output(c, profile: "northflank", future: "x"), attachAsked: false),
                       "The sandboxes boat-runner starts from now on can use “northflank”.")
        XCTAssertEqual(ProxyAccess.done(c, output: output(c, profile: "northflank"), attachAsked: true),
                       "“nightly-deps” didn’t get “northflank”, because it ended meanwhile; a new sandbox can.")
        XCTAssertEqual(ProxyAccess.done(try local, output: output(try local, profile: "maple"), attachAsked: false),
                       "“maple” is on your proxy. No sandbox issuer can use it yet.")
    }
}
