import SwiftUI

/// Which issuer «Manage sandbox profiles…» edits (ADR 0036 §4). A sheet
/// request, so locking the vault closes it like the other sheets.
struct IssuerProfilesRequest: Identifiable, Equatable {
    let agentId: String
    var id: String { agentId }
}

/// The editable part of an issuer change. The proxy address stays as the
/// issuer's grant signs it; `klavd` checks every bound again.
struct IssuerDraft: Equatable {
    static let profileLimit = 6
    static let ttlRange: ClosedRange<UInt64> = 300...86_400
    static let liveRange: ClosedRange<UInt32> = 1...50

    var profiles: Set<String>
    var maxTtlSecs: UInt64
    var maxLive: UInt32

    init(row: ProxyIssuerRowInfo) {
        profiles = Set(row.profiles)
        maxTtlSecs = row.maxTtlSecs
        maxLive = row.maxLive
    }

    init(profiles: Set<String>, maxTtlSecs: UInt64, maxLive: UInt32) {
        self.profiles = profiles
        self.maxTtlSecs = maxTtlSecs
        self.maxLive = maxLive
    }

    /// The first problem with the draft, or nil. Bounds mirror ADR 0036.
    var validationProblem: String? {
        if profiles.isEmpty { return String(localized: "Choose at least one profile.") }
        if profiles.count > Self.profileLimit {
            return String(localized: "An issuer carries at most 6 profiles.")
        }
        if !Self.ttlRange.contains(maxTtlSecs) {
            return String(localized: "Sandbox lifetime must be between 5 minutes and 24 hours.")
        }
        if !Self.liveRange.contains(maxLive) {
            return String(localized: "Live sandboxes must be between 1 and 50.")
        }
        return nil
    }

    /// Toggling enforces the 6-profile cap before `klavd` sees the change.
    mutating func toggle(_ profile: String) {
        if profiles.contains(profile) {
            profiles.remove(profile)
        } else if profiles.count < Self.profileLimit {
            profiles.insert(profile)
        }
    }

    var spec: ProxyIssuerSpecInput? {
        guard validationProblem == nil else { return nil }
        return ProxyIssuerSpecInput(profiles: profiles.sorted(), url: "", maxTtlSecs: maxTtlSecs,
                                    maxLive: maxLive, injectAsk: false)
    }

    static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.profiles == rhs.profiles && lhs.maxTtlSecs == rhs.maxTtlSecs && lhs.maxLive == rhs.maxLive
    }
}

/// «Manage sandbox profiles…»: the profiles this issuer's sandboxes may
/// use, its two limits, the exact change before signing, and «Remove as
/// issuer». `klavd` prepares and signs; Touch ID or the master password is
/// the same presence gate as in the terminal.
struct IssuerProfilesSheet: View {
    @EnvironmentObject private var model: MacModel
    @Environment(\.dismiss) private var dismiss

    let agentId: String
    let row: ProxyIssuerRowInfo?

    @State private var draft: IssuerDraft
    @State private var preview: ProxyIssuerPreviewInfo?
    @State private var reviewing = false
    @State private var everyDeviceUpdated = false
    @State private var removing = false
    @State private var busy = false
    @State private var problem: String?

    init(agentId: String, row: ProxyIssuerRowInfo?) {
        self.agentId = agentId
        self.row = row
        _draft = State(initialValue: row.map(IssuerDraft.init(row:))
                       ?? IssuerDraft(profiles: [], maxTtlSecs: 8 * 3_600, maxLive: 3))
    }

    private var availableProfiles: [String] {
        Array(Set((model.credentialProxy?.credentials ?? []).compactMap(\.profile))).sorted()
    }

    private var sameAsNow: Bool {
        guard let row else { return true }
        return draft == IssuerDraft(row: row)
    }

    var body: some View {
        VStack(spacing: 0) {
            if let row {
                ScrollView {
                    VStack(alignment: .leading, spacing: 18) {
                        Title("Manage sandbox profiles", size: 22)
                        if let problem { Notice(text: problem) }
                        if let preview { reviewBlock(preview) } else { editBlock(row) }
                        removeBlock(row)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(24)
                }
                .disabled(busy)
                .overlay { if busy { ProgressView().controlSize(.small) } }
            } else {
                VStack(alignment: .leading, spacing: 12) {
                    Title("Manage sandbox profiles", size: 22)
                    Text("This agent is not an issuer of the account’s credential proxy.")
                        .font(.ui(13)).foregroundStyle(Palette.tinta)
                    SmallAction(title: "Close") { dismiss() }
                }
                .padding(24)
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            }
        }
        .background(Palette.papel)
        .sheet(item: model.passwordPromptHere(.issuerSheet)) { prompt in
            PasswordSheet(prompt: prompt).environmentObject(model)
        }
        .onDisappear { model.withdrawPrompt(over: .issuerSheet) }
    }

    @ViewBuilder
    private func editBlock(_ row: ProxyIssuerRowInfo) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(verbatim: row.name.isEmpty ? row.agentId : row.name)
                .font(.ui(16, .semibold)).foregroundStyle(Palette.tinta)
            Text(verbatim: row.url).font(.ui(12)).foregroundStyle(Palette.gris)

            VStack(alignment: .leading, spacing: 6) {
                Text("Profiles").font(.ui(13, .medium)).foregroundStyle(Palette.tinta)
                Text(verbatim: String(localized: "\(Int64(draft.profiles.count)) / 6 profiles"))
                    .font(.ui(11)).foregroundStyle(Palette.gris)
                ForEach(availableProfiles, id: \.self) { profile in
                    let chosen = draft.profiles.contains(profile)
                    let full = !chosen && draft.profiles.count >= IssuerDraft.profileLimit
                    Button {
                        draft.toggle(profile)
                        preview = nil
                    } label: {
                        HStack(spacing: 9) {
                            Image(systemName: chosen ? "checkmark.square.fill" : "square")
                                .foregroundStyle(chosen ? Palette.cobalto : Palette.gris)
                            Text(verbatim: profile).font(.ui(13)).foregroundStyle(full ? Palette.gris : Palette.tinta)
                            Spacer()
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .disabled(full)
                }
                if availableProfiles.isEmpty {
                    Text("The account’s credential proxy holds no profiles yet.")
                        .font(.ui(12)).foregroundStyle(Palette.gris)
                }
            }

            VStack(alignment: .leading, spacing: 8) {
                Text("Limits").font(.ui(13, .medium)).foregroundStyle(Palette.tinta)
                HStack(spacing: 8) {
                    Text("Sandbox lifetime").font(.ui(12)).foregroundStyle(Palette.gris)
                    ForEach([(3_600, "1 h"), (14_400, "4 h"), (28_800, "8 h"), (86_400, "24 h")], id: \.0) { secs, label in
                        SmallAction(title: LocalizedStringKey(label), filled: draft.maxTtlSecs == secs) {
                            draft.maxTtlSecs = UInt64(secs)
                            preview = nil
                        }
                    }
                }
                Stepper(value: Binding(get: { Int(draft.maxLive) }, set: {
                    draft.maxLive = UInt32(clamping: $0)
                    preview = nil
                }), in: 1...50) {
                    Text(verbatim: String(localized: "Up to \(Int64(draft.maxLive)) live sandboxes"))
                        .font(.ui(12)).foregroundStyle(Palette.tinta)
                }
                .frame(maxWidth: 280)
            }

            if let validation = draft.validationProblem {
                Notice(text: validation)
            } else if sameAsNow {
                Text("Nothing changes.").font(.ui(12)).foregroundStyle(Palette.gris)
            } else {
                SmallAction(title: "Review the change…", filled: true) { Task { await review() } }
            }
        }
    }

    @ViewBuilder
    private func reviewBlock(_ shown: ProxyIssuerPreviewInfo) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Review the change").font(.ui(14, .semibold)).foregroundStyle(Palette.tinta)
            Text(verbatim: shown.url).font(.ui(12)).foregroundStyle(Palette.gris)
            Text(verbatim: shown.profiles.joined(separator: ", ")).font(.ui(13)).foregroundStyle(Palette.tinta)
            Text(verbatim: ttlAndLive(shown)).font(.ui(12)).foregroundStyle(Palette.gris)
            if shown.pending {
                VStack(alignment: .leading, spacing: 8) {
                    Text("It is pending: this approves it, with no projects. Check its words with the agent:")
                        .font(.ui(12, .medium)).foregroundStyle(Palette.tinta)
                    Text(verbatim: shown.pairingWords).font(.system(size: 13, design: .monospaced))
                        .foregroundStyle(Palette.cobalto)
                }
                .padding(10)
                .background(Palette.niebla)
            }
            ForEach(shown.warnings, id: \.self) { Notice(text: $0, tone: .info) }
            if shown.firstOnAccount {
                CheckRow(state: everyDeviceUpdated ? .on : .off,
                         label: String(localized: "Every device and klav-proxy runs a Klav with sandbox issuers"),
                         action: { everyDeviceUpdated.toggle() }) {
                    Text("Every device and klav-proxy runs a Klav with sandbox issuers")
                        .font(.ui(13, .medium)).foregroundStyle(Palette.tinta)
                }
            }
            HStack(spacing: 10) {
                SmallAction(title: "Back") { preview = nil }
                SmallAction(title: "Apply", filled: true, disabled: busy || (shown.firstOnAccount && !everyDeviceUpdated)) {
                    Task { await apply(shown) }
                }
            }
        }
    }

    @ViewBuilder
    private func removeBlock(_ row: ProxyIssuerRowInfo) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Divider()
            if removing {
                Text("Remove it as an issuer? Its live sandboxes end and it can no longer start new ones.")
                    .font(.ui(12)).foregroundStyle(Palette.tinta)
                HStack(spacing: 10) {
                    SmallAction(title: "Keep it") { removing = false }
                    SmallAction(title: "Remove as issuer", destructive: true) { Task { await removeIssuer(row) } }
                }
            } else {
                SmallAction(title: "Remove as issuer…", destructive: true) { removing = true }
            }
        }
    }

    private func ttlAndLive(_ shown: ProxyIssuerPreviewInfo) -> String {
        let hours = shown.maxTtlSecs / 3_600
        let ttl = shown.maxTtlSecs % 3_600 == 0 ? "\(hours) h" : "\((shown.maxTtlSecs + 59) / 60) min"
        return String(localized: "Up to \(Int64(shown.maxLive)) at once, each for at most \(ttl)")
    }

    private func makeSpec(_ row: ProxyIssuerRowInfo) -> ProxyIssuerSpecInput? {
        guard draft.validationProblem == nil else { return nil }
        return ProxyIssuerSpecInput(profiles: draft.profiles.sorted(), url: row.url,
                                    maxTtlSecs: draft.maxTtlSecs, maxLive: draft.maxLive,
                                    injectAsk: false)
    }

    private func review() async {
        guard let row, let spec = makeSpec(row) else { return }
        busy = true
        problem = nil
        defer { busy = false }
        do {
            preview = try await model.run { try $0.proxyIssuerPreview(agent: agentId, spec: spec) }
        } catch {
            problem = describe(error)
        }
    }

    private func apply(_ shown: ProxyIssuerPreviewInfo) async {
        guard let row, let spec = makeSpec(row) else { return }
        busy = true
        problem = nil
        defer { busy = false }
        let everyDeviceUpdated = everyDeviceUpdated
        do {
            try await model.withPresenceResult("Confirm the sandbox issuer change", host: .issuerSheet) { engine, password in
                try engine.proxyIssuerAddWithPassword(
                    agent: agentId, spec: spec,
                    proxyBaseVersion: shown.proxyBaseVersion,
                    issuerBaseVersion: shown.issuerBaseVersion,
                    shownIssuer: shown.issuerId, shownProxy: shown.proxyId,
                    everyDeviceUpdated: everyDeviceUpdated,
                    shownWords: shown.pending ? shown.pairingWords : nil,
                    password: password)
            } done: { [weak model] report in
                guard let model else { return }
                if report.complete {
                    Task {
                        await model.loadCloudProxy()
                        await model.loadSandboxes(maxAge: 0)
                    }
                    dismiss()
                } else {
                    problem = report.failed ?? String(localized: "The change is not finished. Apply it again to finish it.")
                }
            }
        } catch is CancellationError {
        } catch {
            problem = describe(error)
        }
    }

    private func removeIssuer(_ row: ProxyIssuerRowInfo) async {
        busy = true
        problem = nil
        defer { busy = false }
        do {
            try await model.withPresenceResult("Confirm removing the sandbox issuer", host: .issuerSheet) { engine, password in
                try engine.proxyIssuerRemoveWithPassword(agent: row.agentId, password: password)
            } done: { [weak model] report in
                guard let model else { return }
                if report.complete {
                    Task {
                        await model.loadCloudProxy()
                        await model.loadSandboxes(maxAge: 0)
                    }
                    dismiss()
                } else {
                    problem = report.failed ?? String(localized: "The removal is not finished. Run it again to finish it.")
                }
            }
        } catch is CancellationError {
        } catch {
            problem = describe(error)
        }
    }
}
