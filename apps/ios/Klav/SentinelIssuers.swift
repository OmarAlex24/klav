import SwiftUI

/// Sentinel › Sandbox issuers on the iPhone (ADR 0036 §4, ADR 0068 §9): the
/// agents that start sandboxes, each with the profiles its sandboxes may
/// use, and «Add an issuer».
struct SentinelIssuersView: View {
    @EnvironmentObject private var model: AppModel
    @EnvironmentObject private var sentinel: SentinelModel
    @State private var adding = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                Title("Sandbox issuers")
                Text("An issuer is the agent that starts your sandboxes, on a machine of yours. You choose which of Sentinel’s profiles its sandboxes may use.")
                    .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, 6)
                if let problem = sentinel.proxyProblem { Notice(text: problem).padding(.top, 16) }
                if let proxy = sentinel.proxy {
                    content(proxy)
                } else if sentinel.proxyProblem == nil {
                    ProgressView().frame(maxWidth: .infinity).padding(.top, 40)
                }
            }
            .padding(.horizontal, 20)
            .padding(.top, 20)
            .padding(.bottom, 40)
        }
        .refreshable { await sentinel.loadProxy() }
        .task { await sentinel.loadProxy(maxAge: SentinelModel.proxyAge) }
        .sheet(isPresented: $adding) {
            AddIssuerSheet().environmentObject(model).environmentObject(sentinel)
        }
    }

    @ViewBuilder
    private func content(_ proxy: CredentialProxyInfo) -> some View {
        if proxy.issuers.isEmpty {
            Text("No issuer yet. Register the service that starts your sandboxes as an agent, then add it here.")
                .font(.ui(15)).foregroundStyle(Palette.tinta)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.top, 20)
        } else {
            FieldBlock {
                ForEach(Array(proxy.issuers.enumerated()), id: \.element.agentId) { index, row in
                    if index > 0 { Rule() }
                    NavigationLink(value: SentinelRoute.issuer(row.agentId)) { IssuerRow(row: row) }
                        .buttonStyle(RowButtonStyle())
                }
            }
            .padding(.top, 20)
        }
        if proxy.sandboxProfiles.isEmpty {
            Text("Allow a credential first: an issuer needs at least one profile.")
                .font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.top, 16)
        }
        Button("Add an issuer") { adding = true }
            .buttonStyle(PrimaryButtonStyle())
            .disabled(proxy.sandboxProfiles.isEmpty || !proxy.canShare)
            .padding(.top, 18)
            .accessibilityIdentifier("sentinel-add-issuer")
    }
}

/// An issuer's state in a word, when it isn't simply working.
enum IssuerWords {
    static func state(_ row: ProxyIssuerRowInfo) -> (text: String, color: Color)? {
        if !row.active { return (String(localized: "Not finished"), Palette.rojo) }
        return row.paused ? (String(localized: "Paused"), Palette.cobalto) : nil
    }

    static func profiles(_ list: [String]) -> String {
        list.isEmpty ? String(localized: "No profile") : list.map { AgentText.line($0, max: 32) }.joined(separator: ", ")
    }

    /// What a change of profiles adds and takes away, by name.
    static func difference(from now: [String], to next: [String]) -> (added: [String], removed: [String]) {
        (next.filter { !now.contains($0) }.sorted(), now.filter { !next.contains($0) }.sorted())
    }
}

private struct IssuerRow: View {
    let row: ProxyIssuerRowInfo

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
                NameAndID(name: SandboxIssuerWords.name(row), id: row.agentId)
                Text(verbatim: IssuerWords.profiles(row.profiles)).font(.mono(12)).foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
                Text(verbatim: IssuerDraft.limits(maxLive: row.maxLive, maxTtlSecs: row.maxTtlSecs))
                    .font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                if row.secretRequests {
                    Text("May ask you for secrets").font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
                }
            }
            Spacer(minLength: 8)
            if let state = IssuerWords.state(row) { Tag(text: state.text, color: state.color) }
            IconView(icon: .back).rotationEffect(.degrees(180)).foregroundStyle(Palette.gris)
                .padding(.top, 3)
                .accessibilityHidden(true)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 14)
        .contentShape(Rectangle())
    }
}

/// One issuer: the profiles its sandboxes may use, whether they may ask for
/// secrets, and «Remove as issuer». Its address and limits stay as signed.
struct SentinelIssuerView: View {
    @EnvironmentObject private var sentinel: SentinelModel
    @Environment(\.dismiss) private var dismiss
    let agentId: String

    /// The profiles checked; nil: those it has.
    @State private var chosen: Set<String>?
    @State private var preview: ProxyIssuerPreviewInfo?
    @State private var confirmingUpdate = false
    @State private var everyDeviceUpdated = false
    @State private var removing = false
    @State private var busy = false
    @State private var problem: String?

    private var row: ProxyIssuerRowInfo? { sentinel.proxy?.issuers.first { $0.agentId == agentId } }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                if let row {
                    header(row)
                    if let problem { Notice(text: problem).padding(.top, 16) }
                    if let preview { review(preview, row) } else { profiles(row) }
                    asking(row)
                    remove(row)
                } else if sentinel.proxy != nil {
                    Text("This agent is no longer an issuer.")
                        .font(.ui(15)).foregroundStyle(Palette.gris)
                } else {
                    ProgressView().frame(maxWidth: .infinity).padding(.top, 40)
                }
            }
            .padding(.horizontal, 20)
            .padding(.top, 20)
            .padding(.bottom, 40)
            .disabled(busy)
        }
        .refreshable { await load(maxAge: 0) }
        .task { await load(maxAge: SentinelModel.proxyAge) }
        // Its profiles changed elsewhere: what was checked was about the
        // old ones.
        .onChange(of: row?.profiles) { _, _ in
            chosen = nil
            preview = nil
        }
    }

    private func load(maxAge: TimeInterval) async {
        await sentinel.loadProxy(maxAge: maxAge)
        await sentinel.loadAsking()
    }

    private func header(_ row: ProxyIssuerRowInfo) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Title(SandboxIssuerWords.name(row))
            Text(verbatim: "ID " + AgentText.idPrefix(row.agentId)).font(.mono(12)).foregroundStyle(Palette.gris)
            if let state = IssuerWords.state(row) { Tag(text: state.text, color: state.color) }
            if !row.url.isEmpty {
                Text(verbatim: row.url).font(.mono(12)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            }
            Text(verbatim: IssuerDraft.limits(maxLive: row.maxLive, maxTtlSecs: row.maxTtlSecs))
                .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    // MARK: Profiles

    /// Sentinel's profiles, and any the issuer has that Sentinel no longer
    /// lists, so it can always be unchecked.
    private func available(_ row: ProxyIssuerRowInfo) -> [String] {
        (sentinel.proxy?.sandboxProfiles ?? []).union(row.profiles).sorted()
    }

    @ViewBuilder
    private func profiles(_ row: ProxyIssuerRowInfo) -> some View {
        let now = Set(row.profiles), next = chosen ?? now
        SectionLabel("Profiles").padding(.top, 28).padding(.bottom, 8)
        Text(verbatim: SandboxIssuerWords.count(next.count))
            .font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
            .padding(.bottom, 8)
        ProfileChecks(profiles: available(row), chosen: next, enabled: row.active) { profile in
            var draft = IssuerDraft(profiles: next, maxTtlSecs: row.maxTtlSecs, maxLive: row.maxLive)
            draft.toggle(profile)
            chosen = draft.profiles == now ? nil : draft.profiles
            problem = nil
        }
        if !row.active {
            Text("Finish adding it before changing its profiles: add it again with the same agent.")
                .font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.top, 10)
        } else if let chosen {
            if chosen.isEmpty {
                Text("Choose at least one profile. To take them all away, remove it as an issuer.")
                    .font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, 10)
            }
            Button(busy ? String(localized: "Checking…") : String(localized: "Review the change")) {
                Task { await check(chosen.sorted()) }
            }
            .buttonStyle(PrimaryButtonStyle())
            .disabled(chosen.isEmpty)
            .padding(.top, 16)
            .accessibilityIdentifier("issuer-review")
        }
    }

    @ViewBuilder
    private func review(_ shown: ProxyIssuerPreviewInfo, _ row: ProxyIssuerRowInfo) -> some View {
        let change = IssuerWords.difference(from: row.profiles, to: shown.profiles)
        SectionLabel("Review the change").padding(.top, 28).padding(.bottom, 10)
        FieldBlock {
            if !change.added.isEmpty { ReviewLine(label: "Its sandboxes gain", value: change.added.joined(separator: ", "), mono: true) }
            if !change.added.isEmpty && !change.removed.isEmpty { Rule() }
            if !change.removed.isEmpty { ReviewLine(label: "Its sandboxes lose", value: change.removed.joined(separator: ", "), mono: true) }
            Rule()
            ReviewLine(label: "In all", value: shown.profiles.joined(separator: ", "), mono: true)
        }
        Text("It counts for the sandboxes it starts from now on. Those already running keep what they have.")
            .font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.top, 10)
        ForEach(shown.warnings, id: \.self) { Notice(text: AgentText.line($0, max: 1000), tone: .info).padding(.top, 10) }
        VStack(spacing: 10) {
            Button(busy ? String(localized: "Waiting for \(Biometry.name)…") : String(localized: "Apply")) {
                Task { await apply(shown) }
            }
            .buttonStyle(PrimaryButtonStyle())
            .accessibilityIdentifier("issuer-apply")
            Button("Back") { preview = nil }
                .buttonStyle(SecondaryButtonStyle())
        }
        .padding(.top, 16)
    }

    private func check(_ profiles: [String]) async {
        await attempt { preview = try await sentinel.previewProfiles(of: agentId, profiles) }
    }

    private func apply(_ shown: ProxyIssuerPreviewInfo) async {
        await attempt {
            let report = try await sentinel.setProfiles(shown)
            preview = nil
            if report.complete { chosen = nil } else { problem = unfinished(report) }
        }
    }

    // MARK: Asking for secrets

    /// ADR 0053 Q3: off by default, with Face ID either way.
    @ViewBuilder
    private func asking(_ row: ProxyIssuerRowInfo) -> some View {
        SectionLabel("Secret requests").padding(.top, 32).padding(.bottom, 10)
        if sentinel.asking != nil, sentinel.asking?.on == nil {
            Text("This Klav server is older than secret requests from sandboxes. Update the server to use them.")
                .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
        } else {
            CheckRow(state: row.secretRequests ? .on : .off, enabled: row.active || row.secretRequests,
                     label: String(localized: "Its sandboxes may ask you for secrets"), action: { toggleAsking(row) }) {
                VStack(alignment: .leading, spacing: 3) {
                    Text("Its sandboxes may ask you for secrets").font(.ui(15, .medium)).foregroundStyle(Palette.tinta)
                    Text("An agent in them asks, and you answer here. It never sees the value.")
                        .font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
                }
                .fixedSize(horizontal: false, vertical: true)
            }
            .accessibilityIdentifier("issuer-asking")
            if confirmingUpdate {
                VStack(alignment: .leading, spacing: 12) {
                    Text("Devices and klav-proxy with a Klav older than these requests stop loading requests once this is on, and it can’t be turned off for your account. Devices don’t report their version, so Klav can’t check them for you.")
                        .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.tinta)
                        .fixedSize(horizontal: false, vertical: true)
                    ConfirmRow(text: String(localized: "Klav is updated on every device, and klav-proxy too"), on: $everyDeviceUpdated)
                    HStack(spacing: 8) {
                        Button("Turn on") { Task { await setAsking(row, on: true, updated: true) } }
                            .buttonStyle(SecondaryButtonStyle(compact: true))
                            .disabled(!everyDeviceUpdated)
                        Button("Cancel") { confirmingUpdate = false }
                            .buttonStyle(SecondaryButtonStyle(compact: true))
                    }
                }
                .padding(12)
                .background(Palette.niebla)
                .padding(.top, 12)
            }
        }
    }

    private func toggleAsking(_ row: ProxyIssuerRowInfo) {
        if !row.secretRequests, sentinel.asking?.needsUpdateWarning == true {
            everyDeviceUpdated = false
            confirmingUpdate = true
            return
        }
        Task { await setAsking(row, on: !row.secretRequests, updated: false) }
    }

    private func setAsking(_ row: ProxyIssuerRowInfo, on: Bool, updated: Bool) async {
        await attempt {
            let report = try await sentinel.setAsking(row, on: on, everyDeviceUpdated: updated)
            confirmingUpdate = false
            if !report.complete { problem = unfinished(report) }
        }
    }

    // MARK: Removing it

    private func remove(_ row: ProxyIssuerRowInfo) -> some View {
        Button("Remove as issuer…") { removing = true }
            .buttonStyle(SecondaryButtonStyle(danger: true))
            .padding(.top, 36)
            .accessibilityIdentifier("issuer-remove")
            .confirmationDialog("Remove as issuer", isPresented: $removing, titleVisibility: .visible) {
                Button("Remove as issuer", role: .destructive) { Task { await remove(row) } }
                Button("issuer.keep", role: .cancel) {}
            } message: {
                Text("Remove it as an issuer? Its live sandboxes end and it can no longer start new ones.")
            }
    }

    private func remove(_ row: ProxyIssuerRowInfo) async {
        await attempt {
            let report = try await sentinel.removeIssuer(row)
            if report.complete {
                dismiss()
            } else {
                problem = report.failed.map { AgentText.line($0, max: 300) }
                    ?? String(localized: "The removal is not finished. Run it again to finish it.")
            }
        }
    }

    private func unfinished(_ report: ProxyIssuerReportInfo) -> String {
        report.failed.map { AgentText.line($0, max: 300) }
            ?? String(localized: "The change is not finished. Apply it again to finish it.")
    }

    private func attempt(_ action: () async throws -> Void) async {
        busy = true
        problem = nil
        do {
            try await action()
        } catch {
            // Refused before signing: what was shown is no longer so.
            if GrantRefusal.reviewsAgain(error) { preview = nil }
            problem = describeRequest(error)
        }
        busy = false
    }
}

/// Sentinel's profiles with a box each, 6 at most (`IssuerDraft`).
struct ProfileChecks: View {
    @EnvironmentObject private var sentinel: SentinelModel
    let profiles: [String]
    let chosen: Set<String>
    var enabled = true
    let toggle: (String) -> Void

    var body: some View {
        FieldBlock {
            ForEach(Array(profiles.enumerated()), id: \.element) { index, profile in
                if index > 0 { Rule() }
                row(profile)
            }
        }
    }

    private func row(_ profile: String) -> some View {
        let on = chosen.contains(profile)
        let full = !on && chosen.count >= IssuerDraft.profileLimit
        let held = sentinel.proxy?.credentials.first { $0.profile == profile }
        return CheckRow(state: on ? .on : .off, enabled: enabled && !full, label: profile, action: { toggle(profile) }) {
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: AgentText.line(profile, max: 64))
                    .font(.mono(14, relativeTo: .subheadline)).foregroundStyle(full ? Palette.gris : Palette.tinta)
                if let upstream = held?.upstream {
                    Text(verbatim: ProxyAccess.host(upstream)).font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
                }
            }
            .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 11)
    }
}

/// «Add an issuer»: the agent, what its sandboxes may use and its limits,
/// then the six words while it is waiting, then Face ID.
struct AddIssuerSheet: View {
    @EnvironmentObject private var model: AppModel
    @EnvironmentObject private var sentinel: SentinelModel
    @Environment(\.dismiss) private var dismiss

    private enum Step: Equatable { case agent, limits, review }

    @State private var step = Step.agent
    @State private var agent: AgentItem?
    @State private var draft = IssuerDraft.new(url: "")
    @State private var preview: ProxyIssuerPreviewInfo?
    @State private var wordsMatch = false
    @State private var everyDeviceUpdated = false
    @State private var busy = false
    @State private var problem: String?

    private var target: IssuerTarget? { sentinel.proxy.map { IssuerTarget($0) } }

    private var candidates: [DevAgentInfo] {
        IssuerCandidates.list(model.agentList, proxy: sentinel.proxy, now: SentinelModel.now)
    }

    var body: some View {
        SheetScreen(title: "Add an issuer", close: "Cancel", back: step == .agent ? nil : back, action: { dismiss() }) {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    switch step {
                    case .agent: agents
                    case .limits: limits
                    case .review: if let preview { review(preview) }
                    }
                    if let problem { Notice(text: problem) }
                    action
                }
                .padding(20)
                .frame(maxWidth: .infinity, alignment: .leading)
                .disabled(busy)
            }
            .scrollDismissesKeyboard(.interactively)
        }
        .interactiveDismissDisabled(busy)
        .task { await model.loadRequests() }
    }

    private func back() {
        guard !busy else { return }
        problem = nil
        preview = nil
        step = step == .review ? .limits : .agent
    }

    /// One button per step, always the last thing on it.
    @ViewBuilder
    private var action: some View {
        switch step {
        case .agent: EmptyView()
        case .limits:
            Button(busy ? String(localized: "Checking…") : String(localized: "Review")) { Task { await check() } }
                .buttonStyle(PrimaryButtonStyle())
                .disabled(draft.spec() == nil)
                .accessibilityIdentifier("issuer-add-review")
        case .review:
            Button(busy ? String(localized: "Waiting for \(Biometry.name)…") : String(localized: "Let it start sandboxes")) {
                Task { await add() }
            }
            .buttonStyle(PrimaryButtonStyle())
            .disabled(!canAdd)
            .accessibilityIdentifier("issuer-add-confirm")
        }
    }

    // MARK: The agent

    @ViewBuilder
    private var agents: some View {
        Text("Choose the agent that starts your sandboxes. Names are the agents’ own: compare the ID with the one on its machine.")
            .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.gris)
            .fixedSize(horizontal: false, vertical: true)
        if candidates.isEmpty {
            VStack(alignment: .leading, spacing: 6) {
                Text("No available agent").font(.ui(16, .medium)).foregroundStyle(Palette.tinta)
                Text("Register the service that starts your sandboxes: klav agent register --name <name> on its machine. Paused agents aren’t listed.")
                    .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
            }
        } else {
            FieldBlock {
                ForEach(Array(candidates.enumerated()), id: \.element.agent.id) { index, item in
                    if index > 0 { Rule() }
                    Button { choose(item.agent) } label: {
                        HStack(alignment: .top, spacing: 12) {
                            VStack(alignment: .leading, spacing: 3) {
                                NameAndID(name: AgentText.line(item.agent.name, max: 40), id: item.agent.id)
                                Text(verbatim: AgentWords.status(item.agent.status))
                                    .font(.ui(13, relativeTo: .footnote))
                                    .foregroundStyle(item.agent.status == "pending" ? Palette.cobalto : Palette.gris)
                            }
                            Spacer(minLength: 8)
                            IconView(icon: .back).rotationEffect(.degrees(180)).foregroundStyle(Palette.gris)
                                .accessibilityHidden(true)
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 14)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(RowButtonStyle())
                }
            }
        }
    }

    private func choose(_ chosen: AgentItem) {
        if agent?.id != chosen.id {
            agent = chosen
            draft = .new(url: target?.startURL(nil) ?? "")
        }
        problem = nil
        step = .limits
    }

    // MARK: What it may use

    @ViewBuilder
    private var limits: some View {
        if let agent { NameAndID(name: AgentText.line(agent.name, max: 40), id: agent.id) }
        VStack(alignment: .leading, spacing: 8) {
            SectionLabel("Profiles")
            Text(verbatim: SandboxIssuerWords.count(draft.profiles.count))
                .font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
            ProfileChecks(profiles: (sentinel.proxy?.sandboxProfiles ?? []).sorted(), chosen: draft.profiles) { draft.toggle($0) }
        }
        VStack(alignment: .leading, spacing: 12) {
            SectionLabel("Limits")
            Text("Sandbox lifetime").font(.ui(14, .medium, relativeTo: .subheadline)).foregroundStyle(Palette.tinta)
            Flow(spacing: 8) {
                ForEach([1, 4, 8, 24] as [UInt64], id: \.self) { hours in
                    Chip(text: "\(hours) h", on: draft.maxTtlSecs == hours * 3_600) { draft.maxTtlSecs = hours * 3_600 }
                }
            }
            Stepper(value: Binding(get: { Int(draft.maxLive) }, set: { draft.maxLive = UInt32(clamping: $0) }),
                    in: Int(IssuerDraft.liveRange.lowerBound)...Int(IssuerDraft.liveRange.upperBound)) {
                Text(verbatim: String(localized: "Up to \(Int64(draft.maxLive)) live sandboxes"))
                    .font(.ui(15)).foregroundStyle(Palette.tinta)
            }
        }
        if let target {
            if target.asksForURL {
                VStack(alignment: .leading, spacing: 6) {
                    SentinelField(label: "Proxy address", text: $draft.url, prompt: "tls://host:port", keyboard: .URL)
                    Text("Where this agent’s sandboxes reach \(target.proxy), the same address as klav proxy issuer add --url.")
                        .font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
                        .fixedSize(horizontal: false, vertical: true)
                }
            } else if let url = target.hostedURL {
                FieldBlock { ReviewLine(label: "Address", value: url, mono: true) }
            }
        }
        if let why = draft.validationProblem {
            Text(verbatim: why).font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    // MARK: Review

    private var raisesPastOlder: Bool { preview.map { IssuerDraft.raisesPastOlder(from: nil, to: $0.maxLive) } ?? false }

    /// The six words while it waits, the person's word that everything is
    /// updated when older devices would break, and the same agent and proxy
    /// as chosen.
    private var canAdd: Bool {
        guard let preview, preview.issuerId == agent?.id, preview.proxyId == sentinel.proxy?.agentId else { return false }
        return AddIssuerCheck.ready(preview, wordsMatch: wordsMatch, everyDeviceUpdated: everyDeviceUpdated)
    }

    @ViewBuilder
    private func review(_ shown: ProxyIssuerPreviewInfo) -> some View {
        NameAndID(name: AgentText.line(shown.issuer, max: 40), id: shown.issuerId)
        FieldBlock {
            ReviewLine(label: "Profiles", value: shown.profiles.joined(separator: ", "), mono: true)
            Rule()
            ReviewLine(label: "Limits", value: IssuerDraft.limits(maxLive: shown.maxLive, maxTtlSecs: shown.maxTtlSecs))
            Rule()
            ReviewLine(label: "Address", value: shown.url, mono: true)
        }
        if shown.pending {
            VStack(alignment: .leading, spacing: 12) {
                SectionLabel("Pairing words")
                Text("It’s waiting to join: this approves it, with none of your projects. Compare the six words with the ones on its machine. If they differ, someone else registered it: cancel.")
                    .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
                WordsCard(words: shown.pairingWords)
                ConfirmRow(text: String(localized: "All six words match"), on: $wordsMatch)
            }
        }
        if shown.injectAsk {
            Text("This change makes the agent ask before injecting credentials. Check this permission again if you approve the agent again.")
                .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.tinta)
                .fixedSize(horizontal: false, vertical: true)
        } else if shown.injectAllowed {
            VStack(alignment: .leading, spacing: 10) {
                Text("This agent may already inject credentials into commands without asking you.")
                    .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
                Button("Make it ask first") { Task { await check(injectAsk: true) } }
                    .buttonStyle(SecondaryButtonStyle(compact: true))
            }
        }
        if shown.firstOnAccount {
            ConfirmRow(text: String(localized: "Every device and klav-proxy runs a Klav with sandbox issuers"), on: $everyDeviceUpdated)
        } else if raisesPastOlder {
            ConfirmRow(text: String(localized: "Every device and proxy is updated"), on: $everyDeviceUpdated)
        }
        ForEach(shown.warnings, id: \.self) { Notice(text: AgentText.line($0, max: 1000), tone: .info) }
    }

    private func check(injectAsk: Bool = false) async {
        guard let agent, let spec = draft.spec(injectAsk: injectAsk) else { return }
        busy = true
        problem = nil
        do {
            let shown = try await sentinel.previewIssuer(agentId: agent.id, spec: spec)
            wordsMatch = false
            everyDeviceUpdated = false
            preview = shown
            step = .review
        } catch {
            problem = describe(error)
        }
        busy = false
    }

    private func add() async {
        guard let preview, canAdd, let spec = draft.spec(injectAsk: preview.injectAsk) else { return }
        busy = true
        problem = nil
        do {
            let report = try await sentinel.addIssuer(preview, spec: spec, everyDeviceUpdated: everyDeviceUpdated)
            busy = false
            if report.complete {
                dismiss()
            } else {
                back()
                problem = report.failed.map { AgentText.line($0, max: 300) }
                    ?? String(localized: "The change is not finished. Apply it again to finish it.")
            }
        } catch {
            busy = false
            if GrantRefusal.reviewsAgain(error) { back() }
            problem = describeRequest(error)
        }
    }
}

/// What has to be confirmed before an agent becomes an issuer, apart for
/// the tests.
enum AddIssuerCheck {
    static func ready(_ p: ProxyIssuerPreviewInfo, wordsMatch: Bool, everyDeviceUpdated: Bool) -> Bool {
        let older = p.firstOnAccount || IssuerDraft.raisesPastOlder(from: nil, to: p.maxLive)
        return (!older || everyDeviceUpdated)
            && (!p.pending || (wordsMatch && p.pairingWords.split(separator: " ").count == 6))
    }
}
