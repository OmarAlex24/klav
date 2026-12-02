import SwiftUI

/// An agent's page in Development › Agents (ADR 0033, amendment of
/// 2026-11-10, F5): its state, what is left of a revocation, «Permissions»
/// with the grant in words, «Change permissions…» and «Revoke…».
struct AgentPage: View {
    @EnvironmentObject private var model: MacModel
    @EnvironmentObject private var installer: Installer
    let agentId: String
    @State private var agent: DevAgentInfo?
    @State private var isLocal = false
    @State private var grant: GrantEditorInfo?
    @State private var listed: [RevocationInfo] = []
    @State private var problem: String?
    /// The grant could not be read: «Permissions» says so, «Revoke…» stays.
    @State private var grantProblem: String?
    /// «Finish» was already pressed by itself once for a key change
    /// `klavd` finished in the background (so «Done» comes from a report).
    @State private var confirmed = false
    /// Person-owned label and machine/host editor (ADR 0047).
    @State private var editLabel = ""
    @State private var editHost = ""
    @State private var savingLabel = false
    @State private var labelProblem: String?
    @State private var labelSaved = false

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Button { model.openAgent = nil } label: {
                    HStack(spacing: 6) {
                        IconView(icon: .back, size: 14)
                        Text("Agents").font(.ui(15, .semibold))
                    }
                    .foregroundStyle(Palette.tinta)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .keyboardShortcut("[", modifiers: .command)
                Spacer()
            }
            .padding(.horizontal, 28)
            .frame(height: 52)
            .overlay(alignment: .bottom) { Rule() }
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    if let agent {
                        header(agent)
                        revocation(agent.agent)
                        if let problem { Notice(text: problem).padding(.top, 16) }
                        labelSection(agent)
                            .padding(.top, 24)
                        if agent.agent.status == "active" {
                            // Revoking never waits on reading the grant
                            // (F1 gap 4): «Revoke…» shows whatever it says.
                            if let grant {
                                PermissionsSection(grant: grant)
                                    .padding(.top, 28)
                            } else if let grantProblem {
                                Notice(text: grantProblem).padding(.top, 28)
                            }
                            actions(agent, grant: grant)
                                .padding(.top, 20)
                        }
                    } else if let problem {
                        Notice(text: problem)
                    }
                }
                .frame(maxWidth: 660, alignment: .leading)
                .padding(.horizontal, 28)
                .padding(.vertical, 24)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .task(id: model.generation) { await load() }
        .onChange(of: model.info?.revocations) { _, _ in confirmIfFinished() }
        .sheet(item: $model.managingIssuer) { request in
            // Sizes itself (the editor, or a compact notice). A change
            // there changes the agent's role and grant: read both again.
            IssuerProfilesSheet(agentId: request.agentId, plan: issuerPlan(request.agentId)) {
                Task {
                    if await readAgent() { await readGrant() }
                }
            }
            .environmentObject(model)
        }
    }

    // MARK: Parts

    private func header(_ item: DevAgentInfo) -> some View {
        let agent = item.agent
        let roleColor: Color = item.role == .proxy ? Palette.cobalto : item.role == .sandboxIssuer ? Palette.tinta : Palette.gris
        return VStack(alignment: .leading, spacing: 6) {
            // The agent chose its name: one line, quoted, and said to be
            // its own (T136).
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Title("“\(AgentText.line(agent.name, max: 64))”", size: 24)
                    .lineLimit(1)
                Text("named by the agent").font(.ui(12)).foregroundStyle(Palette.gris)
            }
            HStack(alignment: .center, spacing: 10) {
                Text(verbatim: status(agent)).font(.ui(13, .medium))
                    .foregroundStyle(agent.status == "active" ? Palette.cobalto : Palette.gris)
                Text(verbatim: ActivityWords.roleBadge(item))
                    .font(.ui(11, .medium)).foregroundStyle(roleColor)
                    .padding(.horizontal, 6).frame(height: 19)
                    .overlay(Rectangle().strokeBorder(roleColor.opacity(item.role == .standard ? 0.5 : 1), lineWidth: 1))
                if isLocal {
                    Text("On this Mac")
                        .font(.ui(11, .medium)).foregroundStyle(Palette.tinta)
                        .padding(.horizontal, 6).frame(height: 19)
                        .background(Palette.niebla)
                }
                Text(verbatim: "ID \(AgentText.idPrefix(agent.id))").font(.mono(11)).foregroundStyle(Palette.gris)
                    .textSelection(.enabled)
            }
            if let personLabel = ActivityWords.personLabelSummary(item) {
                Text(verbatim: personLabel)
                    .font(.ui(13, .medium)).foregroundStyle(Palette.cobalto)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let origin = ActivityWords.originSummary(item) {
                Text(verbatim: origin)
                    .font(.ui(13, .medium)).foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let note = agent.note {
                Text("“\(AgentText.line(note))”, according to the agent")
                    .font(.ui(12.5)).foregroundStyle(Palette.gris)
                    .lineLimit(1)
            }
        }
    }

    private func status(_ agent: AgentItem) -> String {
        switch agent.status {
        case "active": return String(localized: "Has access")
        case "denied": return String(localized: "Denied")
        case "revoked": return String(localized: "Revoked")
        default: return String(localized: "Waiting")
        }
    }

    /// «Revoked», what is left of the key change, and «Finish».
    @ViewBuilder
    private func revocation(_ agent: AgentItem) -> some View {
        let flow = model.revocationFlows[agent.id]
        let left = model.keysLeft(of: agent.id, listed: listed)
        if model.info?.revocationsUnreadable == true, agent.status == "revoked", flow == nil {
            // What is left can't be told: never nothing, never «Done».
            RevocationBand(text: model.info?.revocationsNewer == true ? RevokeWords.newerRecord : RevokeWords.unreadableRecord(agent.id),
                           flow: nil, left: nil, finish: nil)
                .padding(.top, 20)
        } else if let text = RevokeWords.state(flow, left: left) {
            RevocationBand(text: text, flow: flow, left: left,
                           finish: RevokeWords.canFinish(flow, left: left) ? { Task { await model.finishKeys(of: agent.id, left: left) } } : nil)
                .padding(.top, 20)
        }
    }

    private func labelSection(_ item: DevAgentInfo) -> some View {
        let dirty = editLabel.trimmingCharacters(in: .whitespacesAndNewlines) != (item.personLabel ?? "")
            || editHost.trimmingCharacters(in: .whitespacesAndNewlines) != (item.personHost ?? "")
        let hasExisting = (item.personLabel?.isEmpty == false) || (item.personHost?.isEmpty == false)
        return VStack(alignment: .leading, spacing: 0) {
            SectionLabel("Your label & machine").padding(.bottom, 10)
            FieldBlock {
                HStack(alignment: .center, spacing: 12) {
                    Text("Label")
                        .font(.ui(13)).foregroundStyle(Palette.gris)
                        .frame(width: 90, alignment: .leading)
                    TextField(String(localized: "e.g. Proxmox proxy, Build runner"), text: $editLabel)
                        .textFieldStyle(.plain)
                        .font(.ui(13)).foregroundStyle(Palette.tinta)
                        .onChange(of: editLabel) { _, _ in labelSaved = false }
                }
                .padding(.horizontal, 14).padding(.vertical, 10)
                Rule()
                HStack(alignment: .center, spacing: 12) {
                    Text("Machine")
                        .font(.ui(13)).foregroundStyle(Palette.gris)
                        .frame(width: 90, alignment: .leading)
                    TextField(String(localized: "e.g. pve-home, Work MacBook"), text: $editHost)
                        .textFieldStyle(.plain)
                        .font(.ui(13)).foregroundStyle(Palette.tinta)
                        .onChange(of: editHost) { _, _ in labelSaved = false }
                }
                .padding(.horizontal, 14).padding(.vertical, 10)
            }
            HStack(spacing: 10) {
                Button(savingLabel ? String(localized: "Saving…") : String(localized: "Save label")) {
                    Task { await saveLabel(clear: false) }
                }
                .buttonStyle(PrimaryButtonStyle(compact: true))
                .fixedSize()
                .disabled(savingLabel || !dirty)
                if hasExisting {
                    Button("Clear") { Task { await saveLabel(clear: true) } }
                        .buttonStyle(SecondaryButtonStyle(compact: true))
                        .fixedSize()
                        .disabled(savingLabel)
                }
                if labelSaved {
                    Text("Saved (end-to-end encrypted)")
                        .font(.ui(12)).foregroundStyle(Palette.cobalto)
                }
            }
            .padding(.top, 10)
            if let labelProblem { Notice(text: labelProblem).padding(.top, 8) }
        }
    }

    private func saveLabel(clear: Bool) async {
        savingLabel = true
        labelProblem = nil
        labelSaved = false
        let newLabel = clear ? nil : editLabel.trimmingCharacters(in: .whitespacesAndNewlines)
        let newHost = clear ? nil : editHost.trimmingCharacters(in: .whitespacesAndNewlines)
        do {
            try await model.setAgentLabel(id: agentId,
                                          label: (newLabel?.isEmpty == false) ? newLabel : nil,
                                          host: (newHost?.isEmpty == false) ? newHost : nil)
            if clear {
                editLabel = ""
                editHost = ""
            }
            labelSaved = true
        } catch {
            labelProblem = describe(error)
        }
        savingLabel = false
    }

    /// The issuer sheet for this agent and the account's proxy as last read.
    private func issuerPlan(_ id: String) -> IssuerSheetPlan {
        let issuer = agent?.role == .sandboxIssuer
        return IssuerSheetPlan(proxy: model.credentialProxy, agentId: id, wasIssuer: issuer,
                               formerProxy: issuer ? agent?.targetProxyName : nil)
    }

    @ViewBuilder
    private func actions(_ item: DevAgentInfo, grant: GrantEditorInfo?) -> some View {
        let agent = item.agent
        HStack(spacing: 10) {
            // An issuer manages its profiles, or moves to the account's
            // proxy; any other agent but a proxy may be allowed to start
            // sandboxes once the proxy has profiles (ADR 0036 §4).
            if item.role != .proxy, !agent.credentialProxy,
               let title = IssuerSheetPlan.buttonTitle(proxy: model.credentialProxy, agentId: agent.id,
                                                       wasIssuer: item.role == .sandboxIssuer) {
                Button(title) { model.managingIssuer = IssuerProfilesRequest(agentId: agent.id) }
                    .buttonStyle(SecondaryButtonStyle(compact: true))
                    .fixedSize()
            }
            if grant?.editable == true {
                Button("Change permissions…") { model.changingGrant = GrantChangeRequest(agentId: agent.id) }
                    .buttonStyle(PrimaryButtonStyle(compact: true))
                    .fixedSize()
            }
            Button("Revoke…") { model.revoking = RevokeRequest(agentId: agent.id) }
                .buttonStyle(SecondaryButtonStyle(compact: true, danger: true))
                .fixedSize()
        }
    }

    // MARK: Loading

    /// The agent, then what is left of its revocation and its grant, each
    /// on its own: neither failing hides the agent or «Revoke…».
    private func load() async {
        let id = agentId
        if installer.system.refusal(for: installer.paths) == nil {
            isLocal = LocalAgents.ids(in: installer.paths.klavHome).contains(id)
        }
        guard await readAgent(labels: true) else { return }
        if agent?.role == .sandboxIssuer {
            await model.loadCloudProxy()
        } else if agent?.role == .standard, agent?.agent.status == "active", model.credentialProxy == nil {
            // «Allow starting sandboxes…» needs the account's proxy: read
            // it once if no other pane has (the enclave limits attestations).
            await model.loadCloudProxy()
        }
        await readGrant()
        confirmIfFinished()
    }

    /// An active agent's grant; «Permissions» says when it can't be read.
    private func readGrant() async {
        let id = agentId
        if agent?.agent.status == "active" {
            do {
                grant = try await model.run { try $0.grantEditor(id: id) }
                grantProblem = nil
            } catch {
                grant = nil
                grantProblem = String(localized: "Klav couldn’t read this agent’s permissions: \(describe(error))")
            }
        } else {
            grant = nil
            grantProblem = nil
        }
    }

    /// The agent and what is left of its revocations. `labels` fills the
    /// label editor too (not after an issuer change, which keeps any edit).
    @discardableResult
    private func readAgent(labels: Bool = false) async -> Bool {
        let id = agentId
        do {
            let (agents, listed) = try await model.agentsAndRevocations()
            agent = agents.first { $0.agent.id == id }
            if labels, let agent {
                editLabel = agent.personLabel ?? ""
                editHost = agent.personHost ?? ""
            }
            self.listed = listed
            problem = agent == nil ? String(localized: "This agent isn’t in your account any more.") : nil
            return true
        } catch KlavError.Locked {
            model.refresh()
            return false
        } catch {
            problem = describe(error)
            return false
        }
    }

    /// A key change the person asked for, which `klavd` finished by itself
    /// after an unlock (P11), on an older `klavd`: one more call, which
    /// changes nothing, gives the report that says «Done». Never when the
    /// box was unchecked: that call would change keys (P7).
    private func confirmIfFinished() {
        guard !confirmed, model.confirmsByItself(agentId, listed: listed) else { return }
        confirmed = true
        Task { await model.finishKeys(of: agentId) }
    }
}

/// What a revocation is at: red on the left, the state, one block per
/// project (changed in ink), and «Finish» when something is left.
struct RevocationBand: View {
    let text: String
    let flow: RevocationFlow?
    let left: RevocationInfo?
    let finish: (() -> Void)?

    var body: some View {
        HStack(spacing: 0) {
            Rectangle().fill(flow?.stage == .done ? Palette.tinta : Palette.rojo).frame(width: 2)
            VStack(alignment: .leading, spacing: 8) {
                HStack(alignment: .firstTextBaseline, spacing: 12) {
                    Text(verbatim: text).font(.ui(14, .medium)).foregroundStyle(Palette.tinta)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 8)
                    if let finish {
                        SmallAction(title: "Finish", action: finish)
                    }
                }
                if let left, left.projects > 0 {
                    ProjectBlocks(done: Int(left.rotated), total: Int(left.projects))
                }
                if let why = left?.lastError ?? flow?.failed {
                    Text(verbatim: why).font(.ui(12)).foregroundStyle(Palette.gris)
                        .fixedSize(horizontal: false, vertical: true)
                        .textSelection(.enabled)
                }
            }
            .padding(.vertical, 10)
            .padding(.horizontal, 12)
        }
        .background(Palette.niebla)
        .accessibilityElement(children: .combine)
    }
}

/// One square per project of a key change: changed ones in ink. No
/// smooth transitions, like the code's time.
struct ProjectBlocks: View {
    let done: Int
    let total: Int

    var body: some View {
        HStack(spacing: 3) {
            ForEach(0..<max(1, total), id: \.self) { i in
                Rectangle()
                    .fill(i < done ? Palette.tinta : Palette.papel)
                    .overlay(Rectangle().strokeBorder(Palette.tinta.opacity(i < done ? 0 : 0.5), lineWidth: 1))
                    .frame(width: 12, height: 12)
            }
        }
        .transaction { $0.animation = nil }
        .accessibilityHidden(true)
    }
}

// MARK: - Permissions

/// «Permissions»: the grant in words. The editor's model when it fits;
/// else the rules as signed, and what changes them.
struct PermissionsSection: View {
    let grant: GrantEditorInfo

    /// This Mac can't tell what the grant says (an older `klavd`, or a grant
    /// it can't read): «unknown», never «none».
    private var unknown: Bool { GrantWords.grantUnknown(grant) }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            SectionLabel("Permissions").padding(.bottom, 10)
            FieldBlock {
                row(String(localized: "Projects")) {
                    if unknown {
                        Text("Unknown").font(.ui(13)).foregroundStyle(Palette.gris)
                    } else if grant.projects.isEmpty {
                        Text("None").font(.ui(13)).foregroundStyle(Palette.gris)
                    } else {
                        VStack(alignment: .trailing, spacing: 2) {
                            ForEach(grant.projects, id: \.projectId) { p in
                                Text(verbatim: place(p)).font(.ui(13)).foregroundStyle(Palette.tinta)
                            }
                        }
                    }
                }
                if let policy = grant.editor {
                    ForEach(policy.permissions, id: \.permission) { setting in
                        Rule()
                        row(GrantWords.permissionTitle(setting.permission)) {
                            if setting.permission == "fill" && !policy.fillSites.isEmpty {
                                Text("Only on \(policy.fillSites.joined(separator: ", "))")
                                    .font(.ui(13)).foregroundStyle(Palette.tinta)
                                    .multilineTextAlignment(.trailing)
                            } else {
                                EffectLadder(effect: setting.effect ?? setting.defaultEffect, isDefault: setting.effect == nil)
                            }
                        }
                    }
                    Rule()
                    row(String(localized: "Hours")) { value(GrantWords.hours(policy.hours)) }
                    Rule()
                    row(String(localized: "Expires")) { value(GrantWords.expiry(policy.expiresAtSecs)) }
                } else {
                    ForEach(Array(grant.rules.enumerated()), id: \.offset) { _, rule in
                        Rule()
                        row(GrantWords.permissionTitle(rule.permission)) {
                            VStack(alignment: .trailing, spacing: 3) {
                                EffectLadder(effect: rule.effect, isDefault: false)
                                if let only = conditions(rule) {
                                    Text(verbatim: only).font(.ui(12)).foregroundStyle(Palette.gris)
                                        .multilineTextAlignment(.trailing)
                                }
                            }
                        }
                    }
                    if grant.rules.isEmpty {
                        Rule()
                        row(String(localized: "Rules")) {
                            value(unknown ? String(localized: "Unknown") : String(localized: "Klav’s defaults"))
                        }
                    }
                    if grant.expiresAtSecs != nil {
                        Rule()
                        row(String(localized: "Expires")) { value(GrantWords.expiry(grant.expiresAtSecs)) }
                    }
                }
            }
            if let kind = grant.readOnly {
                let (text, command) = GrantWords.readOnly(kind, agent: GrantWords.commandAgent(grant.agentId))
                VStack(alignment: .leading, spacing: 6) {
                    Text(verbatim: text).font(.ui(13)).foregroundStyle(Palette.tinta)
                        .fixedSize(horizontal: false, vertical: true)
                    if let command {
                        Text(verbatim: command).font(.mono(12)).foregroundStyle(Palette.gris)
                            .textSelection(.enabled)
                    }
                }
                .padding(.top, 12)
            }
        }
    }

    private func place(_ p: GrantedProjectInfo) -> String {
        p.project.isEmpty ? AgentText.idPrefix(p.projectId) : "\(p.vault)/\(p.project)"
    }

    private func conditions(_ rule: RuleInfo) -> String? {
        var parts: [String] = []
        if !rule.sites.isEmpty { parts.append(String(localized: "on \(rule.sites.joined(separator: ", "))")) }
        if !rule.tags.isEmpty { parts.append(String(localized: "items tagged \(rule.tags.joined(separator: ", "))")) }
        if rule.places > 0 { parts.append(String(localized: "in some vaults or projects")) }
        if !rule.hours.isEmpty { parts.append(GrantWords.hours(rule.hours)) }
        if let end = rule.expiresAtSecs { parts.append(String(localized: "until \(GrantWords.expiry(end))")) }
        if rule.more { parts.append(String(localized: "and more conditions")) }
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }

    private func value(_ text: String) -> some View {
        Text(verbatim: text).font(.ui(13)).foregroundStyle(Palette.tinta).multilineTextAlignment(.trailing)
    }

    private func row<V: View>(_ title: String, @ViewBuilder _ value: () -> V) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(verbatim: title).font(.ui(13)).foregroundStyle(Palette.gris)
            Spacer(minLength: 12)
            value()
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
    }
}

/// Allow · ask · deny, as three squares: the effect in force filled. A
/// default (no rule) is filled in mist, so a rule and a default read
/// apart. With `pick`, the cells are the control.
struct EffectLadder: View {
    let effect: String
    let isDefault: Bool
    var pick: ((String) -> Void)?

    static let effects = ["allow", "ask", "deny"]

    var body: some View {
        HStack(spacing: 0) {
            ForEach(Self.effects, id: \.self) { e in
                cell(e)
                if e != Self.effects.last { Rectangle().fill(Palette.tinta.opacity(0.35)).frame(width: 1, height: 22) }
            }
        }
        .overlay(Rectangle().strokeBorder(Palette.tinta.opacity(0.35), lineWidth: 1))
        .fixedSize()
        .accessibilityElement(children: pick == nil ? .ignore : .contain)
        .accessibilityLabel(pick == nil ? Text(verbatim: GrantWords.effect(effect, isDefault: isDefault)) : Text(verbatim: ""))
    }

    @ViewBuilder
    private func cell(_ e: String) -> some View {
        let on = e == effect
        let label = Text(verbatim: GrantWords.effect(e))
            .font(.ui(11.5, on ? .medium : .regular))
            .foregroundStyle(on ? (isDefault ? Palette.tinta : Palette.botonTexto) : Palette.gris)
            .frame(width: 62, height: 22)
            .background(on ? (isDefault ? Palette.niebla : (e == "allow" ? Palette.cobalto : Palette.tinta)) : Palette.papel)
        if let pick {
            Button { pick(e) } label: { label.contentShape(Rectangle()) }
                .buttonStyle(.plain)
                .accessibilityAddTraits(on ? .isSelected : [])
        } else {
            label
        }
    }
}
