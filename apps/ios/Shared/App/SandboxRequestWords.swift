import Foundation

/// A secret request a credential proxy raised for one of its sandboxes
/// (ADR 0053 §3.3), as the iPhone's and the Mac's card tell it. Pure, so
/// the tests read the same words and rules the card shows.
///
/// On such a card `agent` is the proxy: the sandbox is named by the label
/// from this device's verified log (signed by the proxy, the issuer's text:
/// "according to the proxy", risk 123) and by the issuer that started it.
/// What `klav-ffi` decided stays decided there: whether the name is taken
/// (Q7, T300), the free `<name>-N`, and whether attaching is possible (Q6).
enum SandboxRequestWords {
    /// The badge every sandbox request carries, on every surface.
    static var badge: String { String(localized: "From a sandbox") }

    static func isFromSandbox(_ card: SecretRequestItem) -> Bool { card.fromSandbox }

    /// «t3code», or «issuer 3f2a9c01» when the server no longer lists its
    /// name, or nil when the log could not show the sandbox at all.
    static func issuer(_ card: SecretRequestItem) -> String? {
        if let name = card.sandboxIssuer.map({ AgentText.line($0, max: 64) }), !name.isEmpty { return name }
        return card.sandboxIssuerId.map { String(localized: "issuer \(AgentText.idPrefix($0))") }
    }

    /// The card's first line. The label and the issuer are the issuer's
    /// words, said as such; without them (then `proposalError` refuses the
    /// card) it still says a sandbox asks, never the proxy alone.
    static func header(_ card: SecretRequestItem) -> String {
        guard card.fromSandbox else { return String(localized: "\(card.agent) asks for a secret") }
        let label = card.sandboxLabel.map { AgentText.line($0, max: 64) }.flatMap { $0.isEmpty ? nil : $0 }
        switch (label, issuer(card)) {
        case let (label?, issuer?):
            return String(localized: "“\(label)” (a sandbox started by \(issuer), according to the proxy) asks for a secret")
        case let (label?, nil):
            return String(localized: "“\(label)” (a sandbox, according to the proxy) asks for a secret")
        case (nil, _):
            return String(localized: "A sandbox of \(card.agent) asks for a secret")
        }
    }

    /// The reason, marked as the agent's (§3.3).
    static func reason(_ card: SecretRequestItem) -> String {
        let quoted = "“\(card.reason)”"
        return card.fromSandbox ? String(localized: "\(quoted) (according to the agent)") : quoted
    }

    /// Who suggested a link or a site: on a sandbox card, the agent in the
    /// sandbox, never the proxy that only carried the request.
    static func suggester(_ card: SecretRequestItem) -> String {
        card.fromSandbox ? String(localized: "the agent in the sandbox") : card.agent
    }

    /// A proxy has no projects, so «shared with» would only ever say no:
    /// a sandbox card lists the projects without it.
    static func marksSharing(_ card: SecretRequestItem) -> Bool { !card.fromSandbox }

    /// The sandbox ended (or the log can't tell it lives): the item can
    /// still be saved, the attach toggle is gone (§7).
    static func endedNotice(_ card: SecretRequestItem) -> String? {
        guard card.fromSandbox, !card.sandboxLive, card.sandboxLabel != nil else { return nil }
        return String(localized: "This sandbox has ended. You can still save the item; it can’t use it.")
    }

    // MARK: The profile name (Q7, T300)

    /// The name the proxy grant goes under: the proposal's, or the free
    /// `<name>-N` when it is taken.
    static func profileToGrant(_ card: SecretRequestItem) -> String? {
        guard let proxy = card.proxyProposal else { return nil }
        if card.proxyProfileTaken { return card.proxyProfileSuggested ?? proxy.profile }
        return proxy.profile
    }

    /// Why the proposed name isn't used, said before the person grants.
    static func takenNotice(_ card: SecretRequestItem) -> String? {
        guard card.proxyProfileTaken, let proxy = card.proxyProposal else { return nil }
        let name = AgentText.line(proxy.profile, max: 64)
        guard let suggested = card.proxyProfileSuggested.map({ AgentText.line($0, max: 64) }) else {
            return String(localized: "Your proxy already has a profile named “\(name)”. A sandbox can’t propose a name that’s taken, because the grant would re-point every sandbox that uses it.")
        }
        return String(localized: "Your proxy already has a profile named “\(name)”. A sandbox can’t propose a name that’s taken, because the grant would re-point every sandbox that uses it. This one goes under “\(suggested)”.")
    }

    /// The issuers whose sandboxes use the taken profile (shown anyway).
    static func keepingNotice(_ card: SecretRequestItem) -> String? {
        guard card.proxyProfileTaken, let proxy = card.proxyProposal, !card.proxyIssuersKeeping.isEmpty else { return nil }
        let names = card.proxyIssuersKeeping.map { AgentText.line($0, max: 64) }.joined(separator: ", ")
        return String(localized: "Sandboxes of \(names) use the existing “\(AgentText.line(proxy.profile, max: 64))”; it doesn’t change.")
    }

    /// The name the person typed, or nil for `klav-ffi`'s choice. Only a
    /// taken name may be changed on the card; `klavd` refuses another
    /// taken one.
    static func chosenProfile(_ card: SecretRequestItem, typed: String) -> String? {
        guard card.proxyProfileTaken else { return nil }
        let name = typed.trimmingCharacters(in: .whitespacesAndNewlines)
        return name.isEmpty || name == card.proxyProfileSuggested ? nil : name
    }

    // MARK: Attaching it to the sandbox (Q6 (a))

    /// The second toggle shows only under the proxy toggle, for a live
    /// sandbox whose base-URL proposal `klav-ffi` says may attach.
    static func showsAttach(_ card: SecretRequestItem, grantProxy: Bool) -> Bool {
        grantProxy && card.fromSandbox && card.attachAvailable && card.sandboxLive && card.proxyProposal != nil
    }

    /// What the save sends: never `true` unless the toggle shows and the
    /// person checked it, whatever was left in the view's state.
    static func attach(_ card: SecretRequestItem, grantProxy: Bool, checked: Bool) -> Bool {
        showsAttach(card, grantProxy: grantProxy) && checked
    }

    static func attachLabel(_ card: SecretRequestItem) -> String {
        let label = card.sandboxLabel.map { AgentText.line($0, max: 64) } ?? String(localized: "this sandbox")
        return String(localized: "Also let “\(label)” use it now, until that sandbox ends")
    }

    // MARK: Its issuer's future sandboxes (ADR 0068 §4)

    /// The third toggle shows only once the attach is checked, and only
    /// while `klav-ffi` says the issuer can gain the profile.
    static func showsFuture(_ card: SecretRequestItem, grantProxy: Bool, attach checked: Bool) -> Bool {
        attach(card, grantProxy: grantProxy, checked: checked) && card.futureAvailable && issuer(card) != nil
    }

    /// What the save sends: never `true` unless the toggle shows and the
    /// person checked it.
    static func future(_ card: SecretRequestItem, grantProxy: Bool, attach: Bool, checked: Bool) -> Bool {
        showsFuture(card, grantProxy: grantProxy, attach: attach) && checked
    }

    static func futureLabel(_ card: SecretRequestItem) -> String {
        String(localized: "Also let the sandboxes \(issuerOrThis(card)) starts from now on use it")
    }

    /// The presence reason when the approval outlives the sandbox: fixed
    /// words, never a name the agent chose (T140).
    static var futureReason: String { String(localized: "Save, grant to the proxy and allow future sandboxes") }

    /// The presence reason of a typed secret that goes to the proxy, fixed
    /// too (T140).
    static func grantReason(_ input: SecretRequestFulfillInput) -> String {
        input.futureSandboxes || !input.grantToIssuers.isEmpty
            ? futureReason : String(localized: "Save and grant to the credential proxy")
    }

    /// After saving: what the signed decision and grant did.
    static func saved(_ card: SecretRequestItem, output: SecretRequestFulfillOutput, attachAsked: Bool) -> String {
        if output.futureIssuer != nil, let profile = output.proxyProfile {
            guard output.attachedSandbox != nil else {
                return String(localized: "Saved to Klav and granted to the proxy. That sandbox ended meanwhile, but the ones \(issuerOrThis(card)) starts from now on can use it.")
            }
            let label = card.sandboxLabel.map { AgentText.line($0, max: 64) } ?? String(localized: "this sandbox")
            return String(localized: "Saved to Klav. “\(label)” can use “\(AgentText.line(profile, max: 64))” now, and so can the sandboxes \(issuerOrThis(card)) starts from now on.")
        }
        if output.attachedSandbox != nil, let profile = output.proxyProfile {
            let label = card.sandboxLabel.map { AgentText.line($0, max: 64) } ?? String(localized: "this sandbox")
            return String(localized: "Saved to Klav. “\(label)” can use “\(AgentText.line(profile, max: 64))” now.")
        }
        // A local agent's request: the issuers the person checked.
        let names = card.proxyIssuers.filter { output.issuers.contains($0.agentId) }.map(\.name)
        if !card.fromSandbox, !names.isEmpty, let profile = output.proxyProfile {
            return String(localized: "Saved to Klav. The sandboxes of \(SandboxIssuerWords.list(names)) can use “\(AgentText.line(profile, max: 64))” from now on.")
        }
        if attachAsked {
            return String(localized: "Saved to Klav and granted to the proxy. The sandbox didn’t get it, because it ended meanwhile; a new sandbox can.")
        }
        return String(localized: "Saved to Klav.")
    }

    // MARK: The two quick actions (T297)

    /// «Stop this sandbox»: only while it lives.
    static func canStop(_ card: SecretRequestItem) -> Bool {
        card.fromSandbox && card.sandboxLive && card.sandboxId != nil
    }

    /// «Don't let <issuer>'s sandboxes ask again»: only with the issuer
    /// from the verified log.
    static func canStopIssuer(_ card: SecretRequestItem) -> Bool {
        card.fromSandbox && card.sandboxIssuerId != nil
    }

    static var stopTitle: String { String(localized: "Stop this sandbox") }

    /// The issuer, or «this issuer» when the log can't name it.
    private static func issuerOrThis(_ card: SecretRequestItem) -> String {
        issuer(card) ?? String(localized: "this issuer")
    }

    /// A button: the issuer's name cut shorter, so it wraps to two lines at most.
    static func stopIssuerTitle(_ card: SecretRequestItem) -> String {
        let who = AgentText.line(issuerOrThis(card), max: 32)
        return String(localized: "Don’t let \(who)’s sandboxes ask again")
    }

    static var stopQuestion: String {
        String(localized: "It loses every access at once, and its pending requests expire. This doesn’t ask for Face ID or Touch ID: it only takes access away.")
    }

    static func stopIssuerQuestion(_ card: SecretRequestItem) -> String {
        let who = issuerOrThis(card)
        return String(localized: "Your proxy’s grant is signed again with secret requests off for \(who). Its sandboxes keep running; they just can’t ask you for secrets. You can turn it back on with klav proxy issuer add --secret-requests.")
    }

    /// The presence reason: fixed words, never a name the agent chose (T140).
    static var stopIssuerReason: String { String(localized: "Turn off secret requests from these sandboxes") }

    static func stopped(_ outcome: SandboxRevokeInfo) -> String {
        switch outcome {
        case .revoked:
            return String(localized: "Stopped on the server: the sandbox gets no access from now on, and its requests expire.")
        case .notApplied:
            return String(localized: "Not applied: the server already has a later stop of this sandbox.")
        }
    }

    static func stoppedIssuer(_ card: SecretRequestItem, complete: Bool) -> String {
        let who = issuerOrThis(card)
        return complete
            ? String(localized: "\(who)’s sandboxes can no longer ask you for secrets.")
            : String(localized: "Not every grant was signed again, so some of \(who)’s sandboxes may still ask. Try again.")
    }
}
