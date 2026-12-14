import SwiftUI

/// Creates an item (⌘N) or edits one (⌘E), as the iPhone's editor does:
/// the same kinds and fields (`ItemDraft`), the generator for a login's
/// password, a one-time code from a key or an `otpauth://` link, and a
/// title the project doesn't have yet, and an expiry when the item is
/// temporary (ADR 0056). Secret values are never pre-filled:
/// an empty secret field keeps what the item has. Whatever the person typed
/// lives only in this sheet, and goes with it: on Cancel, on save, and when
/// Klav locks (`MacModel.editor` is cleared).
struct ItemEditorSheet: View {
    @EnvironmentObject private var model: MacModel
    let request: EditorRequest
    /// Sentinel reuses this editor in its sheet. Only the saved item's
    /// metadata goes back to the picker. Cancel returns nil.
    var finishKey: ((ItemInfo?) -> Void)? = nil

    @State private var detail: ItemDetail?
    @State private var kind: Kind = .login
    @State private var projects: [ProjectInfo] = []
    @State private var projectId: String?
    /// The project's items, for a title that is already taken.
    @State private var siblings: [ItemInfo] = []
    @State private var title = ""
    @State private var values: [String: String] = [:]
    @State private var visible: Set<String> = []
    @State private var url = ""
    @State private var notes = ""
    @State private var originalNotes: String?
    @State private var busy = false
    @State private var problem: String?
    @State private var prepared = false
    /// The field the generator is open for.
    @State private var generatingFor: String?
    /// What the last pasted connection URL filled (ADR 0054 §2).
    @State private var autofilled: [String: String] = [:]
    /// «New project…» and «New vault…» from «Where» (ADR 0055, layer 2).
    @State private var newProject = false
    @State private var newVault = false
    /// «Expiry» (ADR 0056): permanent, a quick lifetime or a date.
    @State private var expiry = ExpiryDraft(original: nil)
    /// A card being typed: what its fields last showed, a title the person
    /// wrote, the names on their cards (shared with the iPhone's editor).
    @State private var card = CardEditor()
    @FocusState private var focus: String?

    private var editing: Bool { if case .edit = request { return true }; return false }

    /// The site the generator follows: the URL being typed, or the item's
    /// first confirmed one.
    private var generatorSite: String? {
        let typed = url.trimmingCharacters(in: .whitespaces)
        if !typed.isEmpty { return typed }
        return detail?.info.confirmedUrls.first
    }

    private var fields: [FieldSpec] {
        let specs = detail.map(ItemDraft.editFields) ?? (editing ? [] : ItemDraft.templateFields(kind))
        return isCard ? ItemDraft.cardFields(specs, values: values) : specs
    }

    private var isLogin: Bool { detail.map { $0.info.kind == .login } ?? (!editing && kind == .login) }

    private var isDatabase: Bool { detail.map { $0.info.kind == .database } ?? (!editing && kind == .database) }

    private var isCard: Bool { detail.map { $0.info.kind == .card } ?? (!editing && kind == .card) }

    /// Another item of the project already has this title (klav-client
    /// refuses it too; this says so before saving, in the person's words).
    private var taken: Bool {
        let project = detail?.info.projectId ?? projectId
        let others = siblings.filter { $0.id != detail?.info.id }
        if let detail, title.trimmingCharacters(in: .whitespaces) == detail.info.title { return false }
        return titleTaken(title, in: project, items: others)
    }

    private var canSave: Bool {
        if finishKey != nil {
            guard kind == .apiKey, projectId != nil,
                  let key = values["api_key"], !key.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return false }
        }
        return !busy && !title.trimmingCharacters(in: .whitespaces).isEmpty && !taken && (!editing || detail != nil)
            && expiry.problem(now: ExpiryFormatting.now()) == nil
    }

    /// «Expiry» is offered where the server takes temporary items, and on
    /// an item that already is one (to change it or make it permanent).
    private var offersExpiry: Bool {
        model.temporaryItemsSupported || detail?.info.expiresAtMs != nil
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Title(finishKey != nil ? "New API key" : (editing ? "Edit" : "New item"), size: 22)
                if let detail {
                    Text(verbatim: "\(detail.info.vault) / \(detail.info.project)")
                        .font(.ui(13)).foregroundStyle(Palette.gris)
                }
                Spacer()
            }
            .padding(.horizontal, 24)
            .frame(height: 60)
            .overlay(alignment: .bottom) { Rule() }

            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    if !editing {
                        if finishKey != nil {
                            Text("This saves the key to your vault. You’ll review access separately in Sentinel.")
                                .font(.ui(13)).foregroundStyle(Palette.gris)
                                .fixedSize(horizontal: false, vertical: true)
                        } else {
                            kindPicker
                        }
                        labelled("Where") {
                            ProjectMenu(projects: projects, selection: $projectId,
                                        newProject: { newProject = true }, newVault: { newVault = true })
                        }
                    }
                    labelled("Title") {
                        TextField("", text: titleBinding, prompt: placeholder("GitHub, Bank, Test server…", font: .ui(14)))
                            .textFieldStyle(.plain)
                            .focused($focus, equals: "title")
                            .inputBox(focused: focus == "title", font: .ui(14))
                        if taken {
                            Notice(text: String(localized: "There’s already an item called “\(title.trimmingCharacters(in: .whitespaces))” there. Choose another title."))
                                .padding(.top, 6)
                        }
                    }
                    ForEach(fields) { field in
                        labelled(field.label) {
                            input(field)
                            if field.name == "url", isDatabase, ItemDraft.canBuildUrl(values, specs: fields) {
                                Button("Build the URL from the fields below") { buildUrl() }
                                    .buttonStyle(LinkButtonStyle())
                            }
                            if isCard {
                                CardFieldNote(field: field.name, values: values, focused: focus,
                                              holderNames: card.holderNames ?? [], compact: true) { values["cardholder"] = $0 }
                            }
                        }
                    }
                    if isLogin {
                        labelled(editing ? "Add a site" : "Site") {
                            TextField("", text: $url, prompt: placeholder(String("https://github.com"), font: .ui(14)))
                                .textFieldStyle(.plain)
                                .focused($focus, equals: "url")
                                .inputBox(focused: focus == "url", font: .ui(14))
                        }
                    }
                    if offersExpiry {
                        labelled("Expiry") { ExpiryPicker(draft: $expiry, compact: true) }
                    } else if !editing {
                        // Never offered where the server would refuse it.
                        labelled("Expiry") {
                            Text(verbatim: ExpiryFormatting.unsupportedNote)
                                .font(.ui(12)).foregroundStyle(Palette.gris)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    labelled("Notes") { notesInput }

                    if let pending = detail?.info.pendingUrls, !pending.isEmpty {
                        // Any version the person saves is theirs: all its
                        // sites count from then on (ADR 0030 §7).
                        Notice(text: String(localized: "Saving also confirms the sites an agent added: \(pending.joined(separator: ", ")). To drop them, use Remove on the item instead."),
                               tone: .info)
                    }
                    if let problem { Notice(text: problem) }
                }
                .padding(24)
            }

            HStack(spacing: 8) {
                Spacer()
                Button("Cancel") {
                    if let finishKey { finishKey(nil) } else { model.editor = nil }
                }
                .buttonStyle(SecondaryButtonStyle(compact: true, block: false))
                .keyboardShortcut(.cancelAction)
                .disabled(finishKey != nil && busy)
                Button(busy ? "Saving…" : (editing ? "Save the changes" : "Save to the vault")) { save() }
                    .buttonStyle(PrimaryButtonStyle(compact: true))
                    .fixedSize()
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canSave)
            }
            .padding(.horizontal, 24)
            .frame(height: 60)
            .overlay(alignment: .top) { Rule() }
        }
        .frame(width: finishKey == nil ? 560 : nil, height: finishKey == nil ? 640 : nil)
        .background(Palette.papel)
        // The master password for the notes (ADR 0041): over the editor,
        // which is itself a sheet of the window.
        .sheet(item: model.passwordPromptHere(.editor)) { prompt in
            PasswordSheet(prompt: prompt).environmentObject(model)
        }
        .onDisappear { model.withdrawPrompt(over: .editor) }
        .sheet(isPresented: Binding(get: { generatingFor != nil }, set: { if !$0 { generatingFor = nil } })) {
            GeneratorSheet(site: generatorSite) { password in
                if let name = generatingFor {
                    values[name] = password
                    visible.insert(name)
                }
            }
            .environmentObject(model)
        }
        .sheet(isPresented: $newProject) {
            NewProjectSheet(vaultId: projects.first { $0.id == projectId }?.vaultId) { project in
                Task { await reloadProjects(select: project.id) }
            }
            .environmentObject(model)
        }
        .sheet(isPresented: $newVault) {
            NewVaultSheet { vault in
                Task { await reloadProjects(inVault: vault.id) }
            }
            .environmentObject(model)
        }
        .task { await prepare() }
        .task(id: isCard) { if isCard { await loadHolderNames() } }
        .onChange(of: values) { _, new in cardTyped(new) }
        .onChange(of: projectId) { _, _ in Task { await loadSiblings() } }
        // Hidden again whenever the app goes to the background, like the
        // item's own fields.
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didResignActiveNotification)) { _ in
            visible = []
        }
        .onDisappear(perform: forget)
    }

    // MARK: Pieces

    /// The kind as square segments; the chosen one in ink.
    private var kindPicker: some View {
        HStack(spacing: -1) {
            ForEach(ItemDraft.creatable, id: \.self) { option in
                Button {
                    kind = option
                    values = [:]
                    visible = []
                    autofilled = [:]
                    // A title the editor suggested goes with the kind.
                    card.forgetTyped()
                    if !card.titleTyped { title = "" }
                } label: {
                    HStack(spacing: 6) {
                        IconView(icon: option.icon, size: 16)
                        Text(ItemDraft.shortLabel(option)).lineLimit(1)
                    }
                    .font(.ui(13, kind == option ? .medium : .regular))
                    .foregroundStyle(kind == option ? Palette.botonTexto : Palette.tinta)
                    .frame(maxWidth: .infinity, minHeight: 34)
                    .background(kind == option ? Palette.boton : Palette.papel)
                    .overlay(Rectangle().strokeBorder(kind == option ? Palette.boton : Palette.linea, lineWidth: 1))
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(kind == option ? .isSelected : [])
            }
        }
    }

    @ViewBuilder
    private func input(_ field: FieldSpec) -> some View {
        let binding = Binding(get: { values[field.name] ?? "" }, set: { set(field.name, $0) })
        let shown = visible.contains(field.name)
        HStack(spacing: 8) {
            Group {
                if field.secret && !shown {
                    SecureField("", text: binding, prompt: placeholder(field.placeholder, font: .ui(14)))
                } else {
                    TextField("", text: binding, prompt: placeholder(field.placeholder, font: .ui(14)))
                }
            }
            .textFieldStyle(.plain)
            .focused($focus, equals: field.name)
            .inputBox(focused: focus == field.name, font: field.secret ? .mono(13) : .ui(14))
            .accessibilityLabel(field.label)
            if field.secret {
                Button(shown ? "Hide" : "Show") {
                    if shown { visible.remove(field.name) } else { visible.insert(field.name) }
                }
                .buttonStyle(SecondaryButtonStyle(compact: true, block: false))
                .accessibilityLabel(shown ? Text("Hide \(field.label)") : Text("Show \(field.label)"))
            }
            if field.generate {
                Button("Generate") { generatingFor = field.name }
                    .buttonStyle(SecondaryButtonStyle(compact: true, block: false))
                    .accessibilityLabel("Generate a password")
            }
        }
    }

    @ViewBuilder
    private var notesInput: some View {
        if let detail, detail.hasNotes, originalNotes == nil {
            Button("Edit the notes") { loadNotes(detail.info.id) }
                .buttonStyle(SecondaryButtonStyle(compact: true, block: false))
        } else {
            TextEditor(text: $notes)
                .font(.ui(14))
                .foregroundStyle(Palette.tinta)
                .tint(Palette.cobalto)
                .scrollContentBackground(.hidden)
                .focused($focus, equals: "notes")
                .frame(minHeight: 90)
                .padding(.horizontal, 8)
                .padding(.vertical, 6)
                .background(Palette.papel)
                .overlay(Rectangle().strokeBorder(focus == "notes" ? Palette.cobalto : Palette.linea,
                                                  lineWidth: focus == "notes" ? 1.5 : 1))
        }
    }

    private func labelled<Content: View>(_ label: LocalizedStringKey, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            FieldLabel(label)
            content()
        }
    }

    /// A field's own name (a `String`), shown as is.
    @_disfavoredOverload
    private func labelled<Content: View>(_ label: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            FieldLabel(label)
            content()
        }
    }

    // MARK: Work

    /// The title as the person types it; once they write one, a new card's
    /// suggestion leaves it alone.
    private var titleBinding: Binding<String> {
        Binding(get: { title }, set: {
            title = $0
            card.titleChanged($0)
        })
    }

    /// A card's fields as printed (`CardEditor`), and a new card's title
    /// from its number until the person writes one.
    private func cardTyped(_ new: [String: String]) {
        guard isCard else { return }
        let change = card.typed(new, creating: !editing)
        if let shown = change.values { values = shown }
        if let suggested = change.title { title = suggested }
    }

    /// The names on the person's cards and addresses, read once.
    private func loadHolderNames() async {
        guard card.holderNames == nil else { return }
        card.holderNames = []
        card.holderNames = (try? await model.run { CardEntry.readHolderNames($0) }) ?? []
    }

    /// A typed value; a database's connection URL fills the empty fields
    /// it has a part for, and stays exactly as pasted.
    private func set(_ name: String, _ value: String) {
        values[name] = value
        guard name == "url", isDatabase else { return }
        let filled = ItemDraft.fillFromUrl(values, autofilled: autofilled)
        values = filled.values
        autofilled = filled.autofilled
    }

    /// «Build the URL»: klav-core composes it from the fields.
    private func buildUrl() {
        guard let built = ItemDraft.builtUrl(values) else {
            problem = String(localized: "These fields don’t make a connection URL. Check the engine, the host and the port.")
            return
        }
        problem = nil
        values["url"] = built
        autofilled = [:]
    }

    private func prepare() async {
        guard !prepared else { return }
        prepared = true
        do {
            switch request {
            case .edit(let id):
                let loaded = try await model.run { try $0.item(id: id) }
                detail = loaded
                title = loaded.info.title
                card.titleTyped = true
                values = ItemDraft.plainValues(loaded)
                expiry = ExpiryDraft(original: loaded.info.expiresAtMs)
                await loadSiblings()
            case .create(let chosen):
                kind = chosen
                let listed = try await model.run { try $0.projects(vaultId: nil) }
                projects = ProjectMenu.sorted(listed)
                projectId = ProjectMenu.standard(projects)?.id
                focus = "title"
                #if DEBUG
                if Snapshot.takeGenerator() { generatingFor = "password" }
                if Snapshot.takeTemporaryPreset(), model.temporaryItemsSupported {
                    expiry.choose(.eightHours, now: ExpiryFormatting.now())
                }
                if let card = Snapshot.takeCardSample() {
                    values = card
                    visible.insert("number")
                }
                #endif
            }
        } catch KlavError.Locked {
            model.refresh()
        } catch {
            problem = describe(error)
        }
    }

    /// The projects again after making one here, with the new one chosen
    /// (or a new vault's own project).
    private func reloadProjects(select id: String? = nil, inVault vaultId: String? = nil) async {
        guard let listed = try? await model.run({ try $0.projects(vaultId: nil) }) else { return }
        projects = ProjectMenu.sorted(listed)
        if let id {
            projectId = id
        } else if let vaultId, let first = ProjectMenu.first(in: vaultId, of: projects) {
            projectId = first.id
        }
    }

    private func loadSiblings() async {
        guard let project = detail?.info.projectId ?? projectId else { return }
        let query = ItemQuery(projectId: project)
        siblings = (try? await model.run { try $0.items(query: query) }) ?? []
    }

    private func loadNotes(_ id: String) {
        Task {
            do {
                let current = try await model.value(host: .editor, { try $0.notes(id: id) },
                                                    withPassword: { try $0.notesWithPassword(id: id, password: $1) }) ?? ""
                originalNotes = current
                notes = current
            } catch is CancellationError {
            } catch {
                problem = describe(error)
            }
        }
    }

    private func save() {
        guard canSave else { return }
        // The expiry counts from now, the moment the person saves.
        let now = ExpiryFormatting.now()
        if let tooSoon = expiry.problem(now: now) {
            problem = tooSoon
            return
        }
        if let card = ItemDraft.cardProblem(kind: detail?.info.kind ?? kind, values: values) {
            problem = card
            return
        }
        focus = nil
        busy = true
        problem = nil
        let specs = fields, typed = values, titleNow = title, siteNow = url, notesNow = notes
        let notesBefore = originalNotes, project = projects.first { $0.id == projectId }, kindNow = kind
        let current = detail
        let expiresAt = offersExpiry ? expiry.expiresAtMs(now: now) : nil
        let expiryChanged = offersExpiry && expiry.changes(now: now)
        Task {
            do {
                let info: ItemInfo
                if let current {
                    let edit = ItemDraft.edit(of: current, title: titleNow, specs: specs, typed: typed,
                                              site: siteNow, notes: notesNow, notesBefore: notesBefore)
                    let id = current.info.id
                    // `ItemEdit` has no expiry: its own version first, so a
                    // refused expiry changes nothing.
                    info = try await model.run { engine in
                        if expiryChanged { _ = try engine.setItemExpiry(id: id, expiresAtMs: expiresAt) }
                        return try engine.editItem(id: id, edit: edit)
                    }
                } else {
                    let input = ItemDraft.newItem(kind: kindNow, title: titleNow, project: project, specs: specs,
                                                  typed: typed, site: siteNow, notes: notesNow, expiresAtMs: expiresAt)
                    info = try await model.run { try $0.createItem(input: input) }
                }
                forget()
                if let finishKey {
                    guard model.canChangeItems else { return }
                    model.changed()
                    finishKey(info)
                } else {
                    model.saved(info, created: current == nil)
                }
            } catch KlavError.Locked {
                model.refresh()
            } catch {
                problem = describe(error)
                busy = false
            }
        }
    }

    /// Drops whatever the person typed or revealed.
    private func forget() {
        values = [:]
        card = CardEditor()
        visible = []
        notes = ""
        originalNotes = nil
        generatingFor = nil
        autofilled = [:]
    }
}

/// «Move to the trash», confirmed in a sheet rather than the system's
/// dialog: Return does nothing here, Escape cancels.
struct TrashSheet: View {
    @EnvironmentObject private var model: MacModel
    let item: ItemInfo
    @State private var busy = false
    @State private var problem: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Title("Move “\(item.title)” to the trash?", size: 20)
            Text("It stops showing on all your devices.")
                .font(.ui(14)).foregroundStyle(Palette.tinta)
                .fixedSize(horizontal: false, vertical: true)
            if let problem { Notice(text: problem) }
            HStack(spacing: 8) {
                Spacer()
                Button("Cancel") { model.trashing = nil }
                    .buttonStyle(SecondaryButtonStyle(compact: true, block: false))
                    .keyboardShortcut(.cancelAction)
                Button(busy ? "Moving…" : "Move to the trash") { Task { await trash() } }
                    .buttonStyle(SecondaryButtonStyle(compact: true, danger: true, block: false))
                    .disabled(busy)
            }
            .padding(.top, 6)
        }
        .padding(24)
        .frame(width: 400)
        .background(Palette.papel)
    }

    private func trash() async {
        busy = true
        defer { busy = false }
        problem = nil
        do {
            try await model.trash(item)
        } catch KlavError.Locked {
            model.refresh()
        } catch {
            problem = describe(error)
        }
    }
}
