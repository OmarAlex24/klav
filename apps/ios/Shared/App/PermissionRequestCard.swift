import SwiftUI

/// An agent's request from the secret-request list: a hidden field for a
/// secret (ADR 0046), or what the agent wants to be allowed (ADR 0067).
struct AgentAskCard<Model: RequestsModel>: View {
    let card: SecretRequestItem
    var highlighted = false

    var body: some View {
        if let ask = card.permissions {
            PermissionRequestCard<Model>(card: card, ask: ask, highlighted: highlighted)
        } else {
            SecretRequestCard<Model>(card: card, highlighted: highlighted)
        }
    }
}

/// An agent asks for more access: who and why in its words, then one row
/// per thing it would get, against what it has now. What the agent keeps
/// is said too: approving only adds.
struct PermissionRequestCard<Model: RequestsModel>: View {
    @EnvironmentObject private var model: Model
    let card: SecretRequestItem
    let ask: PermissionRequestInfo
    var highlighted = false

    @State private var draft: PermissionDraft
    /// The projects created from this card: new, and empty.
    @State private var created: Set<String> = []
    @State private var busy = false
    @State private var problem: String?

    init(card: SecretRequestItem, ask: PermissionRequestInfo, highlighted: Bool = false) {
        self.card = card
        self.ask = ask
        self.highlighted = highlighted
        _draft = State(initialValue: PermissionDraft(ask))
    }

    var body: some View {
        AgentCard(highlighted: highlighted) {
            AgentMark(verbatim: PermissionWords.mark)
            sentence(String(localized: "\(Bold.mark(0)) wants more access to your Klav"), bold: [PermissionWords.who(card)])
                .foregroundStyle(Palette.tinta)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityAddTraits(.isHeader)
            Text(verbatim: "“\(AgentText.line(card.reason, max: 500))”")
                .font(.ui(15, relativeTo: .body))
                .foregroundStyle(Palette.tinta)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.top, 2)
            Text("According to the agent")
                .font(.ui(12, relativeTo: .caption))
                .foregroundStyle(Palette.gris)

            if let blocked = ask.blocked {
                Notice(text: PermissionWords.blocked(blocked)).padding(.top, 6)
            } else {
                if ask.canApprove { rows.padding(.top, 6) }
                footnotes
            }
            VStack(alignment: .leading, spacing: 3) {
                AgentKey<Model>(agentId: card.agentId)
                Expires(at: card.expiresAt)
            }
            .padding(.top, 2)

            if let problem { Notice(text: problem).padding(.top, 4) }
            buttons.padding(.top, 6)
        }
        .disabled(busy)
        .onChange(of: ask) { old, new in draft.refresh(from: old, to: new) }
        .onChange(of: draft) { _, _ in problem = nil }
    }

    // MARK: Rows

    private var rows: some View {
        VStack(alignment: .leading, spacing: 0) {
            Rule()
            ForEach(Array(ask.projects.enumerated()), id: \.offset) { index, project in
                if [.changes, .missing, .ambiguous].contains(project.state) {
                    projectRow(index, project)
                    Rule()
                }
            }
            if hasPermissionRows {
                // They are the agent's, not the new project's: giving one
                // gives it in every project it sees.
                Text("In all its projects: \(draft.places(ask).joined(separator: ", "))")
                    .font(.ui(13, .medium, relativeTo: .footnote))
                    .foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, 12)
                    .padding(.bottom, 2)
            }
            ForEach(ask.permissions.filter { $0.state == .changes }, id: \.permission) { permission in
                permissionRow(permission)
                Rule()
            }
            if let sites = ask.sites, sites.state == .changes {
                row(PermissionWords.sitesTitle(sites), PermissionWords.sitesToday(sites), isOn: $draft.sites)
                Rule()
            }
            if let hours = ask.hours, hours.state == .changes {
                row(String(localized: "Use Klav at any hour"), PermissionWords.hoursToday(hours), isOn: $draft.hours)
                Rule()
            }
            if let end = ask.end, end.state == .changes {
                row(PermissionWords.endTitle(end), PermissionWords.endNow(end), isOn: $draft.end)
                Rule()
            }
        }
    }

    private var hasPermissionRows: Bool { ask.permissions.contains { $0.state == .changes } }

    @ViewBuilder
    private func projectRow(_ index: Int, _ project: PermissionProjectAsk) -> some View {
        let wanted = AgentText.line(project.wanted, max: 64)
        let chosen = draft.chosen[index]
        VStack(alignment: .leading, spacing: 8) {
            if let chosen {
                let on = draft.projects.contains(index)
                CheckRow(state: on ? .on : .off, label: PermissionWords.projectTitle(chosen.name),
                         action: { if on { draft.projects.remove(index) } else { draft.projects.insert(index) } }) {
                    label(PermissionWords.projectTitle(chosen.name), projectDetail(project, chosen, wanted: wanted))
                }
            } else {
                label(PermissionWords.projectTitle(wanted), project.state == .ambiguous
                      ? String(localized: "Several of your projects have this name. Choose which one to share.")
                      : String(localized: "You have no project with this name. Choose where its keys are, or create an empty one."))
            }
            if project.state != .changes { projectActions(index, project) }
        }
        .padding(.vertical, 10)
    }

    private func projectDetail(_ project: PermissionProjectAsk, _ chosen: PermissionProjectChoice, wanted: String) -> String {
        if created.contains(chosen.id) {
            return String(localized: "New and still empty: save in it what the agent needs.")
        }
        if project.state == .missing { return String(localized: "In place of “\(wanted)”") }
        return String(localized: "It can’t see it today.")
    }

    /// For a name the person doesn't have, or has more than once: share
    /// another project, or create it.
    private func projectActions(_ index: Int, _ project: PermissionProjectAsk) -> some View {
        Flow(spacing: 8) {
            if !ask.choices.isEmpty {
                Menu {
                    ForEach(ask.choices, id: \.id) { choice in
                        Button { draft.choose(choice, for: index) } label: { Text(verbatim: choice.name) }
                    }
                } label: {
                    HStack(spacing: 6) {
                        Text(draft.chosen[index] == nil ? "Choose a project" : "Choose another project")
                        Text(verbatim: "▾").font(.ui(10)).accessibilityHidden(true)
                    }
                }
                .menuStyle(.button)
                .buttonStyle(SecondaryButtonStyle(compact: true))
                .menuIndicator(.hidden)
                .fixedSize()
            }
            if project.state == .missing, let vault = project.vaultId, draft.chosen[index] == nil {
                Button(String(localized: "Create “\(AgentText.line(project.name, max: 40))”")) {
                    create(project, in: vault, for: index)
                }
                .buttonStyle(SecondaryButtonStyle(compact: true))
            }
        }
    }

    private func permissionRow(_ permission: PermissionAskItem) -> some View {
        let name = permission.permission
        let on = draft.permissions.contains(name)
        return VStack(alignment: .leading, spacing: 8) {
            CheckRow(state: on ? .on : .off, label: GrantWords.permissionTitle(name),
                     action: { if on { draft.permissions.remove(name) } else { draft.permissions.insert(name) } }) {
                label(GrantWords.permissionTitle(name), PermissionWords.detail(permission))
            }
            if let warning = PermissionWords.warning(permission) { Notice(text: warning) }
            if on, PermissionDraft.canTighten(permission) {
                Flow(spacing: 8) {
                    Chip(text: String(localized: "Ask me each time"), on: draft.gentler.contains(name)) {
                        draft.gentler.insert(name)
                    }
                    Chip(text: String(localized: "Don’t ask me"), on: !draft.gentler.contains(name)) {
                        draft.gentler.remove(name)
                    }
                }
            }
        }
        .padding(.vertical, 10)
    }

    private func row(_ title: String, _ detail: String, isOn: Binding<Bool>) -> some View {
        CheckRow(state: isOn.wrappedValue ? .on : .off, label: title, action: { isOn.wrappedValue.toggle() }) {
            label(title, detail)
        }
        .padding(.vertical, 10)
    }

    private func label(_ title: String, _ detail: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(verbatim: title)
                .font(.ui(15, .medium))
                .foregroundStyle(Palette.tinta)
            Text(verbatim: detail)
                .font(.ui(13, relativeTo: .footnote))
                .foregroundStyle(Palette.gris)
        }
        .fixedSize(horizontal: false, vertical: true)
    }

    // MARK: Around them

    @ViewBuilder
    private var footnotes: some View {
        if ask.hasItAll {
            Notice(text: String(localized: "It already has everything it asks for. Let it know so it can go on."), tone: .info)
                .padding(.top, 6)
        } else {
            if let unavailable = PermissionWords.unavailable(ask) { Notice(text: unavailable, tone: .info).padding(.top, 6) }
            if !notes.isEmpty {
                VStack(alignment: .leading, spacing: 3) {
                    ForEach(notes, id: \.self) { Text(verbatim: $0) }
                }
                .font(.ui(12, relativeTo: .caption))
                .foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.top, 4)
            }
        }
    }

    /// What it asked for and has, and what it keeps. The permissions' own
    /// line lists its projects already.
    private var notes: [String] {
        let keeps = ask.currentProjects.isEmpty || hasPermissionRows
            ? nil : String(localized: "It keeps what it has now: \(ask.currentProjects.joined(separator: ", "))")
        return [PermissionWords.already(ask), keeps].compactMap { $0 }
    }

    private var buttons: some View {
        Flow(spacing: 8) {
            if ask.hasItAll {
                Button(busy ? model.waitingForPresence : String(localized: "Let it know")) { approve() }
                    .buttonStyle(PrimaryButtonStyle(compact: true))
            } else if ask.canApprove {
                Button(busy ? model.waitingForPresence : PermissionWords.approve(leavingAProjectOut: draft.leavesAProjectOut(ask))) { approve() }
                    .buttonStyle(PrimaryButtonStyle(compact: true))
                    .disabled(draft.isEmpty(ask))
            }
            Button("Deny") { deny() }
                .buttonStyle(SecondaryButtonStyle(compact: true))
        }
    }

    // MARK: Actions

    private func create(_ project: PermissionProjectAsk, in vault: String, for index: Int) {
        attempt {
            let new = try await model.createProject(vaultId: vault, name: project.name)
            created.insert(new.id)
            draft.choose(PermissionProjectChoice(id: new.id, name: "\(new.vault)/\(new.name)"), for: index)
        }
    }

    private func approve() {
        attempt { try await model.approvePermissions(card, input: draft.input(digest: card.proposalDigest, ask)) }
    }

    private func deny() {
        attempt { try await model.denySecretRequest(card) }
    }

    private func attempt(_ action: @escaping @MainActor () async throws -> Void) {
        busy = true
        problem = nil
        Task {
            do {
                try await action()
            } catch {
                problem = describeRequest(error)
            }
            busy = false
        }
    }
}
