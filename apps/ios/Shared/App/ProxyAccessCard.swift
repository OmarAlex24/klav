import SwiftUI

// The part of a secret request's card that answers with what the person
// already has (ADR 0068 §8), on the iPhone and the Mac: what to answer
// with, the chosen one's own rules, who gets it, and what needs a second
// look. The rules and the words are `ProxyAccess`.

/// What the card asks `klav-client` to preview, and how many times.
struct AccessQuestion: Equatable {
    let input: SecretRequestFulfillInput?
    let attempt: Int
}

/// «Answer with»: the proxy's profiles for that address, the vault's items
/// saved for it, any other item, or a new secret.
struct AccessChoices<Model: RequestsModel>: View {
    let card: SecretRequestItem
    let draft: AccessDraft
    let choose: (AccessSource, ExistingVaultItem?) -> Void
    /// «Another item from your vault…».
    let pick: () -> Void

    /// There is something to choose besides typing, or a match to explain.
    static func shows(_ card: SecretRequestItem) -> Bool {
        ProxyAccess.takesItems(card) || !ProxyAccess.profiles(card).isEmpty || !ProxyAccess.unusable(card).isEmpty
    }

    /// The suggested items, and the one the person picked in the list.
    private var items: [ExistingVaultItem] {
        let suggested = ProxyAccess.items(card)
        guard let picked = draft.picked, ProxyAccess.takesItems(card),
              !suggested.contains(where: { $0.itemId == picked.itemId }) else { return suggested }
        return suggested + [picked]
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text("Answer with")
                .font(.ui(12, .medium, relativeTo: .caption))
                .foregroundStyle(Palette.gris)
                .padding(.bottom, 6)
                .accessibilityAddTraits(.isHeader)
            Rule()
            ForEach(ProxyAccess.profiles(card), id: \.name) { profile in
                row(.profile(profile.name), title: AgentText.line(profile.name, max: 64),
                    note: ProxyAccess.profileNote(profile), mono: true)
            }
            ForEach(items, id: \.itemId) { item in
                row(.item(item.itemId), title: AgentText.line(item.title, max: 64), note: ProxyAccess.itemNote(item))
            }
            if ProxyAccess.takesItems(card) {
                ChoiceRow(on: nil, label: String(localized: "Another item from your vault…"), action: pick) {
                    Text("Another item from your vault…")
                        .font(.ui(15)).foregroundStyle(Palette.tinta)
                }
                .accessibilityIdentifier("access-pick")
                Rule()
            }
            ChoiceRow(on: draft.source == .typed, label: String(localized: "A new secret you type"),
                      action: { choose(.typed, nil) }) {
                Text("A new secret you type")
                    .font(.ui(15)).foregroundStyle(Palette.tinta)
            }
            .accessibilityIdentifier("access-type")
            Rule()
            ForEach(ProxyAccess.unusable(card), id: \.name) { profile in
                Text(verbatim: ProxyAccess.unusableNote(card, profile))
                    .font(.ui(12, relativeTo: .caption))
                    .foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, 8)
            }
        }
    }

    @ViewBuilder
    private func row(_ source: AccessSource, title: String, note: String, mono: Bool = false) -> some View {
        ChoiceRow(on: draft.source == source, label: "\(title), \(note)", action: { choose(source, nil) }) {
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: title)
                    .font(mono ? .mono(14, relativeTo: .subheadline) : .ui(15, .medium))
                    .foregroundStyle(Palette.tinta)
                Text(verbatim: note)
                    .font(.ui(13, relativeTo: .footnote))
                    .foregroundStyle(Palette.gris)
            }
            .fixedSize(horizontal: false, vertical: true)
        }
        Rule()
    }
}

/// One of several answers: a square at its start, filled when it is the
/// chosen one. `on` nil: it opens a list instead of being chosen.
struct ChoiceRow<Content: View>: View {
    let on: Bool?
    let label: String
    let action: () -> Void
    @ViewBuilder var content: Content

    var body: some View {
        Button(action: action) {
            HStack(alignment: .top, spacing: 12) {
                Group {
                    if let on {
                        ZStack {
                            Rectangle().fill(on ? Palette.tinta : Palette.papel)
                            Rectangle().strokeBorder(on ? Palette.tinta : Palette.cruz, lineWidth: 1)
                            if on { Rectangle().fill(Palette.papel).frame(width: 6, height: 6) }
                        }
                    } else {
                        IconView(icon: .search).foregroundStyle(Palette.gris)
                    }
                }
                .frame(width: 18, height: 18)
                .padding(.top, 1)
                .accessibilityHidden(true)
                content.frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(.vertical, 11)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(label)
        .accessibilityAddTraits(on == true ? .isSelected : [])
    }
}

/// The chosen answer: where the value goes and what goes through, who gets
/// it, and what the person has to confirm before Face ID or Touch ID.
struct AccessAnswer: View {
    let card: SecretRequestItem
    @Binding var draft: AccessDraft
    let review: AccessReview
    /// «Check again», after a preview that failed.
    let retry: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            facts
            if ProxyAccess.showsName(card, draft) { name }
            who
            if let problem = ProxyAccess.problem(card, draft) {
                Text(verbatim: problem)
                    .font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
            }
            switch review {
            case .none: EmptyView()
            case .loading:
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("Checking what this would sign…")
                        .font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
                }
                .accessibilityElement(children: .combine)
            case .failed(let why):
                Notice(text: why)
                Button("Check again", action: retry)
                    .buttonStyle(SecondaryButtonStyle(compact: true))
            case .ready(let preview, _): AccessConfirmations(draft: $draft, review: preview)
            }
        }
    }

    /// The chosen profile's own rules, or the ones the request proposes for
    /// a new one; what will be signed, once it's known.
    @ViewBuilder
    private var facts: some View {
        let shown = review.shown
        let profile = ProxyAccess.profile(card, draft)
        let asked = card.proxyProposal
        let allowed = shown?.allowedMethods ?? profile?.allowedMethods ?? asked?.methods ?? []
        let ask = shown?.askMethods ?? profile?.askMethods ?? asked?.askMethods ?? []
        VStack(alignment: .leading, spacing: 8) {
            // The whole address, every character of it.
            fact("Calls go to", shown?.upstream ?? profile?.upstream ?? asked?.upstream ?? "")
            fact("Go through", ProxyAccess.methods(allowed))
            if !ask.isEmpty { fact("Ask you first", ProxyAccess.methods(ask)) }
            fact("Paths", ProxyAccess.paths(shown?.pathPrefixes ?? profile?.pathPrefixes ?? asked?.pathPrefixes ?? []))
            if let shown, !shown.existing { fact("Profile", shown.profile) }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Palette.niebla)
    }

    private func fact(_ label: LocalizedStringKey, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 1) {
            Text(label).font(.ui(12, relativeTo: .caption)).foregroundStyle(Palette.gris)
            Text(verbatim: value)
                .font(.mono(13, relativeTo: .footnote)).foregroundStyle(Palette.tinta)
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
        }
        .accessibilityElement(children: .combine)
    }

    private var name: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Your proxy already has a profile with the proposed name. This one needs its own.")
                .font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.tinta)
                .fixedSize(horizontal: false, vertical: true)
            Text("Profile name")
                .font(.ui(12, .medium, relativeTo: .caption)).foregroundStyle(Palette.gris)
            TextField(String(localized: "Profile name"), text: $draft.profileName)
                .textFieldStyle(.roundedBorder)
                .autocorrectionDisabled()
                .font(.mono(13, relativeTo: .footnote))
        }
    }

    @ViewBuilder
    private var who: some View {
        if ProxyAccess.attaches(card, draft) {
            Text(verbatim: ProxyAccess.attachLine(card))
                .font(.ui(14, .medium, relativeTo: .subheadline)).foregroundStyle(Palette.tinta)
                .fixedSize(horizontal: false, vertical: true)
        }
        // ADR 0068 §4: unchecked, and never sent from a stale check.
        if ProxyAccess.showsFuture(card, draft) {
            CheckRow(state: draft.future ? .on : .off, label: SandboxRequestWords.futureLabel(card),
                     action: { draft.future.toggle() }) {
                Text(verbatim: SandboxRequestWords.futureLabel(card))
                    .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .accessibilityIdentifier("access-future")
        }
        let rows = ProxyAccess.issuerRows(card, draft)
        AccessIssuers(rows: rows, draft: $draft)
        if !card.fromSandbox, case .item = draft.source, ProxyAccess.issuers(card, draft).isEmpty {
            Text(verbatim: ProxyAccess.noIssuerNote)
                .font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// On a local agent's card: whose sandboxes get the profile. Each issuer
/// with the start of its ID, since an agent chooses its own name (T399).
struct AccessIssuers: View {
    let rows: [AccessIssuerRow]
    @Binding var draft: AccessDraft

    var body: some View {
        if !rows.isEmpty {
            VStack(alignment: .leading, spacing: 0) {
                Text("Let the sandboxes of these issuers use it")
                    .font(.ui(13, .medium, relativeTo: .footnote)).foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.bottom, 6)
                Rule()
                ForEach(rows) { row in
                    CheckRow(state: row.on ? .on : .off, enabled: row.canToggle, label: row.spoken,
                             action: { toggle(row) }) { content(row) }
                        .padding(.vertical, 9)
                        .accessibilityHint(ProxyAccess.issuerNote(row) ?? "")
                    Rule()
                }
            }
        }
    }

    private func toggle(_ row: AccessIssuerRow) {
        if row.on { draft.issuers.remove(row.agentId) } else { draft.issuers.insert(row.agentId) }
    }

    private func content(_ row: AccessIssuerRow) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            (Text(verbatim: row.name).font(.ui(15, .medium)).foregroundStyle(row.canToggle ? Palette.tinta : Palette.gris)
                + Text(verbatim: "  " + row.idPrefix).font(.mono(12)).foregroundStyle(Palette.gris))
            if let note = ProxyAccess.issuerNote(row) {
                Text(verbatim: note).font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
            }
        }
        .fixedSize(horizontal: false, vertical: true)
    }
}

/// What the person confirms about the review: another site, a proxy's six
/// words, every device updated. Nothing of it starts checked.
private struct AccessConfirmations: View {
    @Binding var draft: AccessDraft
    let review: ProxyAccessPreview

    var body: some View {
        if ProxyAccess.needsOtherSite(draft, review) {
            VStack(alignment: .leading, spacing: 10) {
                Notice(text: ProxyAccess.otherSite(review))
                check(ProxyAccess.acceptOtherSite(review), isOn: $draft.acceptOtherSite)
                    .accessibilityIdentifier("access-other-site")
            }
        } else if review.site == .unknown {
            Notice(text: ProxyAccess.unknownSite(review), tone: .info)
        }
        if review.first {
            VStack(alignment: .leading, spacing: 10) {
                Text("This proxy holds nothing yet. Compare these words with the ones klav-proxy init showed where it runs. If they differ, someone else registered it: don’t share.")
                    .font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
                WordsCard(words: review.pairingWords)
                check(String(localized: "They match"), isOn: $draft.wordsMatch)
            }
        }
        if review.needsEveryDeviceUpdated {
            VStack(alignment: .leading, spacing: 10) {
                Text("This is the first credential your account shares one by one. Devices with an older Klav then stop listing agents and loading requests, for good, and they don’t report their version, so Klav can’t check them for you.")
                    .font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
                check(String(localized: "Klav is updated on every device: apps, CLI and klavd"), isOn: $draft.everyDeviceUpdated)
            }
        }
        ForEach(ProxyAccess.warnings(review), id: \.self) { Notice(text: $0, tone: .info) }
    }

    private func check(_ text: String, isOn: Binding<Bool>) -> some View {
        CheckRow(state: isOn.wrappedValue ? .on : .off, label: text, action: { isOn.wrappedValue.toggle() }) {
            Text(verbatim: text)
                .font(.ui(14, .medium, relativeTo: .subheadline)).foregroundStyle(Palette.tinta)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// «Another item from your vault…»: the API keys and logins, by title, with
/// the site each is saved for. Names and places only, never a value.
struct AccessItemPicker<Model: RequestsModel>: View {
    @EnvironmentObject private var model: Model
    @Environment(\.dismiss) private var dismiss
    let card: SecretRequestItem
    let pick: (ExistingVaultItem) -> Void

    @State private var list = SentinelItems()
    @FocusState private var searching: Bool

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                Title("Choose an item", size: 22)
                Spacer(minLength: 8)
                Button("Cancel") { dismiss() }
                    .buttonStyle(SecondaryButtonStyle(compact: true))
            }
            .padding(.horizontal, 20)
            .frame(minHeight: 64)
            Rule()
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    Text(verbatim: String(localized: "Its value goes to \(ProxyAccess.host(card.proxyProposal?.upstream ?? "")) through your proxy. The agent never sees it."))
                        .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.gris)
                        .fixedSize(horizontal: false, vertical: true)
                    content.padding(.top, 16)
                }
                .padding(20)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .background(Palette.papel)
        #if os(macOS)
        .frame(width: 460, height: 520)
        #endif
        .task { await load() }
    }

    @ViewBuilder
    private var content: some View {
        switch list.load {
        case .reading:
            ProgressView().frame(maxWidth: .infinity).padding(.vertical, 24)
        case .failed(let why):
            Notice(text: why)
            Button("Check again") { Task { await load() } }
                .buttonStyle(SecondaryButtonStyle(compact: true))
                .padding(.top, 10)
        case .ready where list.items.isEmpty:
            Text("No API key or login left to choose.")
                .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.gris)
        case .ready:
            TextField("", text: $list.search, prompt: placeholder("Search by title, vault or project"))
                .textFieldStyle(.plain)
                .autocorrectionDisabled()
                .focused($searching)
                .inputBox(focused: searching)
                .accessibilityLabel(Text("Search by title, vault or project"))
            if list.shown.isEmpty {
                Text("No item matches.")
                    .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.gris)
                    .padding(.top, 16)
            }
            LazyVStack(spacing: 0) {
                ForEach(list.shown, id: \.id) { item in
                    row(item)
                    Rule()
                }
            }
            .padding(.top, 8)
        }
    }

    private func row(_ item: ItemInfo) -> some View {
        Button {
            pick(ProxyAccess.choice(item))
            dismiss()
        } label: {
            HStack(spacing: 12) {
                Tile(title: item.title, site: item.confirmedUrls.first)
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: item.title)
                        .font(.ui(15, .medium)).foregroundStyle(Palette.tinta).lineLimit(1)
                    Text(verbatim: "\(item.vault) / \(item.project) · \(item.kind.shortName)")
                        .font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris).lineLimit(1)
                    if let site = item.confirmedUrls.first {
                        Text(verbatim: AgentText.line(ProxyAccess.host(site), max: 80))
                            .font(.mono(12)).foregroundStyle(Palette.gris)
                            .lineLimit(1).truncationMode(.middle)
                    }
                }
                Spacer(minLength: 0)
            }
            .padding(.vertical, 10)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private func load() async {
        list.load = .reading
        do {
            list.loaded(ProxyAccess.pickable(try await model.accessItems(), for: card))
        } catch {
            list.load = .failed(describeRequest(error))
        }
    }
}
