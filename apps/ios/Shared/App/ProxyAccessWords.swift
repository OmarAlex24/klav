import Foundation

// Answering a request with what the person already has (ADR 0068 §8): a
// profile the credential proxy holds, or an item of the vault, with nothing
// typed. Apart from the card, so the tests read the same rules and words.
//
// `klav-client` works out what the card offers and checks the answer again
// before it signs. Here is only what the person chose, what that sends, and
// what the card says. Two rules come from ADR 0068 §8: an answer names one
// source and nothing that belongs to another (T397), and everything sent is
// worked out when it is sent, never read from a box left checked.

/// Where the answer comes from.
enum AccessSource: Hashable {
    /// A profile the proxy already has, by name. It doesn't change.
    case profile(String)
    /// An item of the vault, by ID: the proxy gets it under a new profile.
    case item(String)
    /// A secret typed on the card (ADR 0046).
    case typed
}

/// What the person chose on the card.
struct AccessDraft: Equatable {
    private(set) var source: AccessSource
    /// The item chosen in the vault's list, when `klav-client` didn't
    /// suggest it.
    private(set) var picked: ExistingVaultItem?
    /// «Also let the sandboxes <issuer> starts from now on use it».
    var future = false
    /// On a local agent's request: the issuers checked, by agent ID.
    var issuers: Set<String> = []
    /// The new profile's name, where the card lets the person change it.
    var profileName = ""
    /// The proxy has another profile with the proposed name: the card shows
    /// the name so the person can change it.
    var nameTaken = false
    /// What the person confirmed about the review on screen.
    var acceptOtherSite = false
    var wordsMatch = false
    var everyDeviceUpdated = false
    /// `klavd` refused because the value is for another site: the card asks.
    private(set) var otherSiteAsked = false

    /// The first profile that can answer, else the first item suggested,
    /// else typing. Nothing that reaches past the sandbox that asked starts
    /// checked.
    init(_ card: SecretRequestItem) {
        source = Self.start(card)
        profileName = card.proxyProfileSuggested ?? ""
    }

    private static func start(_ card: SecretRequestItem) -> AccessSource {
        if let profile = ProxyAccess.profiles(card).first(where: \.attachable) ?? ProxyAccess.profiles(card).first {
            return .profile(profile.name)
        }
        if let item = ProxyAccess.items(card).first { return .item(item.itemId) }
        return .typed
    }

    /// Another source starts over: a box checked for one is never sent with
    /// the next (T397).
    mutating func choose(_ source: AccessSource, picked: ExistingVaultItem? = nil) {
        guard source != self.source else { return }
        self.source = source
        if let picked { self.picked = picked }
        future = false
        issuers = []
        nameTaken = false
        forgetConfirmations()
    }

    /// The same request read again. A source it no longer offers starts
    /// over, and what was confirmed about an older grant is asked again.
    mutating func refresh(from old: SecretRequestItem, to new: SecretRequestItem) {
        guard ProxyAccess.offers(source, in: new, picked: picked) else {
            self = AccessDraft(new)
            return
        }
        if old.proxyBaseVersion != new.proxyBaseVersion { forgetConfirmations() }
    }

    /// Another review is on screen: what was confirmed was about the last.
    mutating func forgetConfirmations() {
        acceptOtherSite = false
        wordsMatch = false
        everyDeviceUpdated = false
        otherSiteAsked = false
    }

    /// `klavd` asks whether the value may go to another site.
    mutating func askForOtherSite() {
        acceptOtherSite = false
        otherSiteAsked = true
    }
}

/// Where the review of the chosen answer stands. One that is ready keeps
/// what it is about, so it never stands for another answer: between a tap on
/// the next choice and its own review, nothing can be allowed.
enum AccessReview: Equatable {
    case none, loading
    case ready(ProxyAccessPreview, for: SecretRequestFulfillInput)
    case failed(String)

    var shown: ProxyAccessPreview? {
        if case .ready(let preview, _) = self { return preview }
        return nil
    }

    /// The review as it stands for `question`, what the card asks now.
    func about(_ question: SecretRequestFulfillInput?) -> AccessReview {
        guard let question else { return .none }
        if case .ready(_, let asked) = self, asked != question { return .loading }
        return self
    }
}

/// One sandbox issuer on a local agent's card.
struct AccessIssuerRow: Equatable, Identifiable {
    enum State: Equatable {
        case available
        /// It has the profile already, and keeps it.
        case alreadyAllowed
        /// It carries 6 profiles, the most an issuer may.
        case full
        /// 4 others are checked, the most one answer gives it to.
        case atShareLimit
    }

    let agentId: String
    /// Its name (the agent's own words) beside the start of its ID: two
    /// agents may share a name (T399).
    let name: String
    let idPrefix: String
    /// It is the agent that asks.
    let asking: Bool
    let state: State
    let on: Bool
    var id: String { agentId }

    var canToggle: Bool { state == .available }

    /// What VoiceOver says: never the name alone.
    var spoken: String { String(localized: "\(name), ID \(idPrefix)") }
}

/// The rules and the words of an answer with something the person has.
enum ProxyAccess {
    /// Most issuers one answer gives the profile to (`MAX_GRANT_TO_ISSUERS`).
    static let issuerLimit = SandboxIssuerPicks.limit

    // MARK: What the card offers

    /// The request names a service the account's proxy can serve, so it can
    /// be answered without typing.
    static func applies(_ card: SecretRequestItem) -> Bool {
        card.mode == "create" && card.proposalError == nil && card.permissions == nil
            && card.proxyProposal != nil && card.proxyBaseVersion != nil
    }

    /// The proxy's profiles for that address that somebody can get from
    /// here: the sandbox that asked, its issuer's next ones, or the issuers
    /// the person picks.
    static func profiles(_ card: SecretRequestItem) -> [ExistingProxyProfileItem] {
        guard applies(card) else { return [] }
        return card.existingProfiles.filter { profile in
            card.fromSandbox ? profile.attachable || showsFuture(card, profile: profile) : !card.proxyIssuers.isEmpty
        }
    }

    /// Profiles that match and can't be given from here: the card says why
    /// instead of leaving them out.
    static func unusable(_ card: SecretRequestItem) -> [ExistingProxyProfileItem] {
        guard applies(card) else { return [] }
        let usable = Set(profiles(card).map(\.name))
        return card.existingProfiles.filter { !usable.contains($0.name) }
    }

    /// An item can answer: for a local agent, or for a sandbox that can
    /// still get the new profile. Without one, nobody would use it.
    static func takesItems(_ card: SecretRequestItem) -> Bool {
        applies(card) && (!card.fromSandbox || SandboxRequestWords.showsAttach(card, grantProxy: true))
    }

    /// The items `klav-client` found by the sites the person saved.
    static func items(_ card: SecretRequestItem) -> [ExistingVaultItem] {
        takesItems(card) ? card.existingItems : []
    }

    /// Whether `source` still answers `card`.
    static func offers(_ source: AccessSource, in card: SecretRequestItem, picked: ExistingVaultItem?) -> Bool {
        switch source {
        case .typed: return true
        case .profile(let name): return profiles(card).contains { $0.name == name }
        case .item(let id):
            return takesItems(card) && (picked?.itemId == id || card.existingItems.contains { $0.itemId == id })
        }
    }

    static func profile(_ card: SecretRequestItem, _ draft: AccessDraft) -> ExistingProxyProfileItem? {
        guard case .profile(let name) = draft.source else { return nil }
        return profiles(card).first { $0.name == name }
    }

    static func item(_ card: SecretRequestItem, _ draft: AccessDraft) -> ExistingVaultItem? {
        guard case .item(let id) = draft.source, takesItems(card) else { return nil }
        return card.existingItems.first { $0.itemId == id } ?? (draft.picked?.itemId == id ? draft.picked : nil)
    }

    /// The vault's items for «Another item…»: an API key or a login, whose
    /// main secret the proxy knows, without those the card already lists or
    /// the proxy already holds (their profile is the answer).
    static func pickable(_ items: [ItemInfo], for card: SecretRequestItem) -> [ItemInfo] {
        let listed = Set(card.existingItems.map(\.itemId) + card.existingProfiles.map(\.itemId))
        return items.filter { ShareDraft.hasMainSecret($0.kind) && !$0.trashed && !listed.contains($0.id) }
            .sorted { ($0.title.lowercased(), $0.id) < ($1.title.lowercased(), $1.id) }
    }

    static func choice(_ item: ItemInfo) -> ExistingVaultItem {
        ExistingVaultItem(itemId: item.id, title: item.title, place: "\(item.vault)/\(item.project)",
                          kind: item.kind == .login ? "login" : "api_key")
    }

    // MARK: Who gets it

    /// The sandbox that asked gets it with the answer: that is what it asked
    /// for, so it isn't a box. Never one that ended, nor a profile only a
    /// new sandbox can use.
    static func attaches(_ card: SecretRequestItem, _ draft: AccessDraft) -> Bool {
        guard card.fromSandbox, card.sandboxLive else { return false }
        if let profile = profile(card, draft) { return profile.attachable }
        return item(card, draft) != nil && card.attachAvailable
    }

    static func showsFuture(_ card: SecretRequestItem, _ draft: AccessDraft) -> Bool {
        if let profile = profile(card, draft) { return showsFuture(card, profile: profile) }
        return attaches(card, draft) && card.futureAvailable && SandboxRequestWords.issuer(card) != nil
    }

    private static func showsFuture(_ card: SecretRequestItem, profile: ExistingProxyProfileItem) -> Bool {
        card.fromSandbox && profile.futureAvailable && SandboxRequestWords.issuer(card) != nil
    }

    /// What is sent: never `true` unless the box shows and is checked.
    static func future(_ card: SecretRequestItem, _ draft: AccessDraft) -> Bool {
        showsFuture(card, draft) && draft.future
    }

    /// The issuers of a local agent's card, in the order `klav-client` gives
    /// them (the one that asks first). `granting`: whether the answer grants
    /// a profile at all (typing with the proxy's box unchecked doesn't).
    static func issuerRows(_ card: SecretRequestItem, _ draft: AccessDraft, granting: Bool = true) -> [AccessIssuerRow] {
        guard granting, !card.fromSandbox, card.proxyProposal != nil, card.mode == "create" else { return [] }
        let existing = profile(card, draft)?.name
        var checked = 0
        let states = card.proxyIssuers.map { issuer -> (ProxyIssuerChoiceItem, AccessIssuerRow.State, Bool) in
            if let existing, issuer.profiles.contains(existing) { return (issuer, .alreadyAllowed, true) }
            guard issuer.room else { return (issuer, .full, false) }
            let on = draft.issuers.contains(issuer.agentId) && checked < issuerLimit
            if on { checked += 1 }
            return (issuer, .available, on)
        }
        return states.map { issuer, state, on in
            let prefix = AgentText.idPrefix(issuer.agentId)
            let name = AgentText.line(issuer.name, max: 40)
            return AccessIssuerRow(agentId: issuer.agentId, name: name.isEmpty ? prefix : name, idPrefix: prefix,
                                   asking: issuer.asking,
                                   state: state == .available && !on && checked >= issuerLimit ? .atShareLimit : state,
                                   on: on)
        }
    }

    /// The issuers the answer names: checked, able to get it, 4 at most.
    static func issuers(_ card: SecretRequestItem, _ draft: AccessDraft, granting: Bool = true) -> [String] {
        issuerRows(card, draft, granting: granting).filter { $0.state == .available && $0.on }.map(\.agentId)
    }

    // MARK: The new profile's name

    /// The name can change only for an item, and only when the proposed one
    /// is taken (ADR 0053 Q7, T300).
    static func showsName(_ card: SecretRequestItem, _ draft: AccessDraft) -> Bool {
        item(card, draft) != nil && (card.proxyProfileTaken || draft.nameTaken)
    }

    /// The name the person typed, or nil for `klav-client`'s choice.
    static func chosenName(_ card: SecretRequestItem, _ draft: AccessDraft) -> String? {
        guard showsName(card, draft) else { return nil }
        let name = draft.profileName.trimmingCharacters(in: .whitespacesAndNewlines)
        return name.isEmpty || name == SandboxRequestWords.profileToGrant(card) ? nil : name
    }

    /// A free name to start the field with, past the profiles the card knows.
    static func freeName(_ card: SecretRequestItem) -> String {
        if let suggested = card.proxyProfileSuggested { return suggested }
        let wanted = card.proxyProposal?.profile ?? ""
        let known = Set(card.existingProfiles.map(\.name) + card.proxyIssuers.flatMap(\.profiles) + [wanted])
        return ShareDraft.unique(wanted, taken: known)
    }

    /// `klav-client` refused the proposed name because the proxy has it.
    static func saysNameTaken(_ error: Error) -> Bool {
        guard case KlavError.Invalid(let message) = error else { return false }
        return message.contains("already has a profile named")
    }

    // MARK: What is sent

    /// Why the answer can't go yet, before asking `klav-client` anything.
    static func problem(_ card: SecretRequestItem, _ draft: AccessDraft) -> String? {
        guard profile(card, draft) != nil else { return nil }
        if card.fromSandbox {
            guard !attaches(card, draft), !future(card, draft) else { return nil }
            return String(localized: "The sandbox that asked can’t get it. Check the box to give it to the next ones.")
        }
        guard issuers(card, draft).isEmpty else { return nil }
        return issuerRows(card, draft).contains(where: \.canToggle)
            ? String(localized: "Choose at least one issuer. Its sandboxes are the ones that will use it.")
            : String(localized: "Every issuer already has it or has no room for another profile.")
    }

    /// What previewing asks, with nothing confirmed. It changes only when
    /// the person's choice or the proxy's grant does.
    static func question(_ card: SecretRequestItem, _ draft: AccessDraft) -> SecretRequestFulfillInput? {
        guard problem(card, draft) == nil, let version = card.proxyBaseVersion else { return nil }
        var itemId: String?
        var profileName: String?
        if let item = item(card, draft) {
            itemId = item.itemId
        } else if let profile = profile(card, draft) {
            profileName = profile.name
        } else {
            return nil
        }
        return SecretRequestFulfillInput(
            digest: card.proposalDigest, secret: "", vault: nil, project: nil, title: nil, field: nil, urls: nil,
            notes: nil, allowDuplicate: false, grantProxy: true, proxyBaseVersion: version, everyDeviceUpdated: false,
            shownWords: nil, envLink: nil, proxyProfile: chosenName(card, draft),
            attachSandbox: attaches(card, draft), futureSandboxes: future(card, draft),
            existingItemId: itemId, existingProfile: profileName, acceptOtherSite: false,
            grantToIssuers: issuers(card, draft))
    }

    /// The value would go somewhere the item, or the request, isn't for.
    static func needsOtherSite(_ draft: AccessDraft, _ review: ProxyAccessPreview) -> Bool {
        review.site == .other || draft.otherSiteAsked
    }

    /// The answer to sign: what the review on screen showed, with what the
    /// person confirmed about it. Nil while something is missing.
    static func answer(_ card: SecretRequestItem, _ draft: AccessDraft,
                       review: ProxyAccessPreview?) -> SecretRequestFulfillInput? {
        guard let review, var input = question(card, draft) else { return nil }
        let otherSite = needsOtherSite(draft, review)
        guard !otherSite || draft.acceptOtherSite, !review.first || draft.wordsMatch,
              !review.needsEveryDeviceUpdated || draft.everyDeviceUpdated else { return nil }
        // The grant the review was built on, which is what was shown.
        input.proxyBaseVersion = review.baseVersion
        input.acceptOtherSite = otherSite
        input.shownWords = review.first ? review.pairingWords : nil
        input.everyDeviceUpdated = review.needsEveryDeviceUpdated
        return input
    }

    /// `klavd` refused before Touch ID: the value is for another site.
    static func asksForOtherSite(_ error: Error) -> Bool {
        guard case KlavError.Invalid(let message) = error else { return false }
        return message.contains("--accept-other-site")
    }
}

// MARK: - The Mac's review

extension ProxyAccess {
    /// What sharing `input`'s item under the proposed profile would sign, as
    /// `klavd` previews any share. The header goes as the request has it.
    static func spec(_ card: SecretRequestItem, _ input: SecretRequestFulfillInput) -> ProxyGrantSpecInput? {
        guard let asked = card.proxyProposal else { return nil }
        return ProxyGrantSpecInput(
            profile: input.proxyProfile ?? SandboxRequestWords.profileToGrant(card) ?? asked.profile,
            upstream: asked.upstream, header: asked.header, prefix: asked.prefix, field: nil,
            methods: asked.methods, askMethods: asked.askMethods, pathPrefixes: asked.pathPrefixes,
            grantToIssuers: input.futureSandboxes ? [card.sandboxIssuerId].compactMap { $0 } : input.grantToIssuers)
    }

    /// The review of a profile the proxy has, from the card `klavd` built:
    /// it only lists those for the very address asked for.
    static func review(_ card: SecretRequestItem, profile: ExistingProxyProfileItem,
                       input: SecretRequestFulfillInput) -> ProxyAccessPreview {
        ProxyAccessPreview(
            proxy: "", title: profile.title, place: "", upstream: profile.upstream, site: .matches,
            profile: profile.name, existing: true, allowedMethods: profile.allowedMethods,
            askMethods: profile.askMethods, pathPrefixes: profile.pathPrefixes,
            sandbox: input.attachSandbox ? card.sandboxLabel : nil, issuers: issuerNames(card, input),
            baseVersion: input.proxyBaseVersion ?? 0, first: false, pairingWords: "",
            needsEveryDeviceUpdated: false, warnings: [])
    }

    /// The review of an item, from what `klavd` would sign. `klavd` decides
    /// whether the item is for that address when it signs; `site` is what
    /// this Mac can already say, so the person is asked before Touch ID.
    static func review(_ card: SecretRequestItem, grant: ProxyGrantPreviewInfo, site: SiteCheckInfo,
                       input: SecretRequestFulfillInput) -> ProxyAccessPreview {
        ProxyAccessPreview(
            proxy: grant.agent, title: grant.title, place: grant.place, upstream: grant.upstream, site: site,
            profile: grant.profile, existing: false, allowedMethods: grant.allowedMethods,
            askMethods: grant.askMethods, pathPrefixes: grant.pathPrefixes,
            sandbox: input.attachSandbox ? card.sandboxLabel : nil, issuers: issuerNames(card, input),
            baseVersion: grant.baseVersion, first: grant.first, pairingWords: grant.pairingWords,
            needsEveryDeviceUpdated: grant.needsEveryDeviceUpdated, warnings: grant.warnings)
    }

    private static func issuerNames(_ card: SecretRequestItem, _ input: SecretRequestFulfillInput) -> [String] {
        if input.futureSandboxes { return [SandboxRequestWords.issuer(card)].compactMap { $0 } }
        return card.proxyIssuers.filter { input.grantToIssuers.contains($0.agentId) }.map(\.name)
    }

    /// How the sites the person confirmed on an item stand to `upstream`:
    /// the same host or a parent of it, as `klav-client` takes it.
    static func site(of item: ItemInfo, upstream: String) -> SiteCheckInfo {
        guard !item.confirmedUrls.isEmpty else { return .unknown }
        guard let host = ShareDraft.host(of: upstream) else { return .other }
        switch siteRelation(host: host, urls: item.confirmedUrls) {
        case .exact, .subdomain: return .matches
        case .parent, nil: return .other
        }
    }

    /// An item the proxy already holds: sharing it again would change it for
    /// every sandbox that uses it (ADR 0053 Q7), so nothing is offered.
    static var alreadyHeld: String {
        String(localized: "Your proxy already uses this item with another profile. Sharing it again would change it for every sandbox that uses it, so choose another one.")
    }
}

// MARK: - Words

extension ProxyAccess {
    /// «api.github.com», or `host:port`.
    static func host(_ upstream: String) -> String {
        upstream.replacingOccurrences(of: "https://", with: "")
    }

    /// The card's line in place of «Save a new item».
    static func wants(_ card: SecretRequestItem) -> String {
        String(localized: "Wants access to \(host(card.proxyProposal?.upstream ?? "")) through your proxy")
    }

    /// The line under a profile: whose value it uses, and that it stays put.
    static func profileNote(_ profile: ExistingProxyProfileItem) -> String {
        let title = AgentText.line(profile.title, max: 64)
        return title.isEmpty ? String(localized: "Already on your proxy")
                             : String(localized: "“\(title)”, already on your proxy")
    }

    static func itemNote(_ item: ExistingVaultItem) -> String {
        let place = item.place.replacingOccurrences(of: "/", with: " / ")
        return String(localized: "From your vault, \(AgentText.line(place, max: 80))")
    }

    /// Why a matching profile can't be given from this card.
    static func unusableNote(_ card: SecretRequestItem, _ profile: ExistingProxyProfileItem) -> String {
        let name = AgentText.line(profile.name, max: 32)
        if !card.fromSandbox {
            return String(localized: "Your proxy has “\(name)” for this address, but no sandbox issuer to give it to.")
        }
        if profile.issuerHas, let issuer = SandboxRequestWords.issuer(card) {
            return String(localized: "The sandboxes \(issuer) starts can already use “\(name)”. This one can’t get it now: start a new one.")
        }
        return String(localized: "Your proxy has “\(name)” for this address, but neither this sandbox nor its issuer can get it now.")
    }

    static func methods(_ list: [String]) -> String { ShareWords.methods(list) }

    /// The paths a profile lets through; «every path» is said, not «/».
    static func paths(_ prefixes: [String]) -> String {
        prefixes.isEmpty || prefixes.contains("/") ? String(localized: "Every path") : prefixes.joined(separator: ", ")
    }

    static func attachLine(_ card: SecretRequestItem) -> String {
        let label = card.sandboxLabel.map { AgentText.line($0, max: 64) } ?? String(localized: "this sandbox")
        return String(localized: "“\(label)” can use it now, until that sandbox ends.")
    }

    static func issuerNote(_ row: AccessIssuerRow) -> String? {
        switch row.state {
        case .available: return row.asking ? String(localized: "It’s the one asking") : nil
        case .alreadyAllowed: return String(localized: "Already allowed")
        case .full: return String(localized: "At the 6-profile limit")
        case .atShareLimit: return SandboxIssuerWords.atShareLimit
        }
    }

    /// Nobody gets an item's new profile yet: said, never assumed.
    static var noIssuerNote: String {
        String(localized: "No sandbox issuer can use it yet. You can allow it later from its row in Sentinel.")
    }

    /// The value is for another address: what to look at before accepting.
    static func otherSite(_ review: ProxyAccessPreview) -> String {
        let title = AgentText.line(review.title, max: 64), host = host(review.upstream)
        return review.existing
            ? String(localized: "The profile goes to \(host), which isn’t the address that was asked for.")
            : String(localized: "“\(title)” is saved for another site, not for \(host). An address that only looks like the real one would get its value, so check every letter.")
    }

    static func acceptOtherSite(_ review: ProxyAccessPreview) -> String {
        String(localized: "Send it to \(host(review.upstream)) anyway")
    }

    static func unknownSite(_ review: ProxyAccessPreview) -> String {
        String(localized: "“\(AgentText.line(review.title, max: 64))” has no site saved, so Klav can’t tell whether it’s for \(host(review.upstream)). Check the address.")
    }

    /// `klav-client`'s warnings, in English, without the one the card says
    /// in its own words (`unknownSite`).
    static func warnings(_ review: ProxyAccessPreview) -> [String] {
        review.warnings.filter { !(review.site == .unknown && $0.contains("has no site saved")) }
            .map { AgentText.line($0, max: 1000) }
    }

    /// The Face ID or Touch ID reason: fixed words, never a name from the
    /// request (T140).
    static func presenceReason(_ input: SecretRequestFulfillInput) -> String {
        input.futureSandboxes || !input.grantToIssuers.isEmpty
            ? String(localized: "Allow access through your proxy, for future sandboxes too")
            : String(localized: "Allow access through your proxy")
    }

    /// After signing: who can use what, from the signed decision.
    static func done(_ card: SecretRequestItem, output: SecretRequestFulfillOutput, attachAsked: Bool) -> String {
        let profile = AgentText.line(output.proxyProfile ?? "", max: 64)
        let label = card.sandboxLabel.map { AgentText.line($0, max: 64) } ?? String(localized: "this sandbox")
        let issuer = SandboxRequestWords.issuer(card) ?? String(localized: "this issuer")
        if output.attachedSandbox != nil {
            return output.futureIssuer == nil
                ? String(localized: "“\(label)” can use “\(profile)” now.")
                : String(localized: "“\(label)” can use “\(profile)” now, and so can the sandboxes \(issuer) starts from now on.")
        }
        if output.futureIssuer != nil {
            return String(localized: "The sandboxes \(issuer) starts from now on can use “\(profile)”.")
        }
        if attachAsked {
            return String(localized: "“\(label)” didn’t get “\(profile)”, because it ended meanwhile; a new sandbox can.")
        }
        let names = card.proxyIssuers.filter { output.issuers.contains($0.agentId) }.map(\.name)
        return names.isEmpty
            ? String(localized: "“\(profile)” is on your proxy. No sandbox issuer can use it yet.")
            : String(localized: "The sandboxes of \(SandboxIssuerWords.list(names)) can use “\(profile)” from now on.")
    }
}
