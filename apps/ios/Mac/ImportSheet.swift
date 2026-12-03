import SwiftUI

/// Reading the export files for an import: the size `klavd` takes, and
/// which files are pictures whose QR codes this Mac reads (Core Image, on
/// the device, like the iPhone).
enum ImportFiles {
    /// The largest export `klavd` reads (klav-import's `MAX_FILE`).
    static let maxBytes = 256 << 20

    private static let pictures: Set<String> = ["png", "jpg", "jpeg", "heic", "heif", "gif", "tif", "tiff", "bmp", "webp"]

    static func isPicture(_ url: URL) -> Bool { pictures.contains(url.pathExtension.lowercased()) }

    /// A file's bytes, off the main thread.
    static func read(_ url: URL) async -> Result<Data, FileProblem> {
        await Task.detached(priority: .userInitiated) { () -> Result<Data, FileProblem> in
            let name = url.lastPathComponent
            let size = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
            guard size <= ImportFiles.maxBytes else {
                return .failure(FileProblem(message: String(localized: "\(name) is too large to import.")))
            }
            guard let data = try? Data(contentsOf: url) else {
                return .failure(FileProblem(message: String(localized: "Couldn’t read \(name).")))
            }
            return .success(data)
        }.value
    }
}

/// An import from another password manager on the Mac (ADR 0024, ADR 0055
/// layer 2), through `klavd`'s import session: the files, what would
/// change, the import. Nothing is written before «Import». The files'
/// bytes go to `klavd` and are not kept here; their names stay, for the
/// reminder to delete them.
@MainActor
final class ImportFlow: ObservableObject {
    enum Step: Equatable { case files, preview, done }

    @Published private(set) var step: Step = .files
    /// What `klavd` read so far: one entry per file, with its format.
    @Published private(set) var added: ImportAddedInfo?
    @Published private(set) var preview: ImportPreviewInfo?
    @Published private(set) var result: ImportResultInfo?
    @Published private(set) var busy = false
    @Published var problem: String?
    /// The export files given, by name: the reminder lists them.
    @Published private(set) var names: [String] = []
    /// Where it goes, as `ProjectMenu` lists it (read here, so a project
    /// made from the menu is in it at once).
    @Published private(set) var projects: [ProjectInfo] = []
    @Published var projectId: String?
    /// QR codes already added: the same code twice counts once.
    private var codes: Set<String> = []

    let model: MacModel

    init(model: MacModel) { self.model = model }

    var files: [ImportFileInfo] { added?.files ?? [] }
    var entries: Int { Int(added?.entries ?? 0) }
    var canReview: Bool { !busy && entries > 0 }

    /// The place as `klavd` takes it: the chosen project's vault and
    /// project IDs (klav-client finds both by ID before name), or nil for
    /// the default ones, Personal / General.
    var destination: (vault: String?, project: String?) {
        guard let id = projectId, let project = projects.first(where: { $0.id == id }) else { return (nil, nil) }
        return (project.vaultId, project.id)
    }

    /// The projects, with `select` chosen, or a new vault's own project,
    /// or Personal / General the first time.
    func loadProjects(select id: String? = nil, inVault vaultId: String? = nil) async {
        guard let listed = try? await model.run({ try $0.projects(vaultId: nil) }) else { return }
        projects = ProjectMenu.sorted(listed)
        if let id {
            projectId = id
        } else if let vaultId, let first = ProjectMenu.first(in: vaultId, of: projects) {
            projectId = first.id
        } else if projectId == nil {
            projectId = ProjectMenu.standard(projects)?.id
        }
    }

    /// Adds one file, or one QR code's text, to `klavd`'s import. `file`:
    /// the export's name on disk, for the reminder.
    @discardableResult
    func add(_ data: Data, name: String, file: String? = nil) async -> Bool {
        problem = nil
        do {
            added = try await model.run { try $0.importAdd(name: name, data: data) }
            if let file, !names.contains(file) { names.append(file) }
            // New files change the plan: it is reviewed again.
            if step == .preview { backToFiles() }
            return true
        } catch KlavError.Locked {
            model.refresh()
            return false
        } catch {
            problem = describe(error)
            return false
        }
    }

    /// The files chosen or dropped, in order; a picture's QR codes go in as
    /// their text. Stops at the first that fails, and says why.
    func addFiles(_ urls: [URL]) async {
        busy = true
        defer { busy = false }
        problem = nil
        for url in urls {
            let file = url.lastPathComponent
            let data: Data
            switch await ImportFiles.read(url) {
            case .success(let read): data = read
            case .failure(let why):
                problem = why.message
                return
            }
            guard ImportFiles.isPicture(url) else {
                guard await add(data, name: file, file: file) else { return }
                continue
            }
            let texts = await Task.detached(priority: .userInitiated) { QRReader.messages(in: data) }.value
            guard !texts.isEmpty else {
                problem = String(localized: "No QR code found in \(file). Use a screenshot with the whole QR code on screen.")
                return
            }
            for (index, text) in texts.enumerated() where codes.insert(text).inserted {
                let name = texts.count > 1 ? String(localized: "\(file), QR code \(index + 1)") : file
                guard await add(Data(text.utf8), name: name, file: file) else {
                    codes.remove(text)
                    return
                }
            }
        }
    }

    /// What importing would do, into the chosen place. Changes nothing.
    func review() async {
        guard canReview else { return }
        busy = true
        defer { busy = false }
        problem = nil
        let place = destination
        do {
            preview = try await model.run { try $0.importPreview(vault: place.vault, project: place.project) }
            step = .preview
        } catch KlavError.Locked {
            model.refresh()
        } catch {
            problem = describe(error)
        }
    }

    /// Imports what was reviewed, into the same place, and reads the vault
    /// again. `klavd` forgets the files once it is done.
    func apply() async {
        guard preview != nil, !busy else { return }
        busy = true
        defer { busy = false }
        problem = nil
        let place = destination
        do {
            result = try await model.run { try $0.importApply(vault: place.vault, project: place.project) }
            step = .done
            codes = []
            model.changed()
        } catch KlavError.Locked {
            model.refresh()
        } catch {
            problem = describe(error)
        }
    }

    func backToFiles() {
        preview = nil
        problem = nil
        step = .files
    }

    /// Forgets the files read so far, here and in `klavd`. Locked or gone,
    /// `klavd` forgets them on its own.
    func cancel() async {
        reset()
        try? await model.run { try $0.importCancel() }
    }

    /// Back to no file, without asking `klavd` (after «Import», its
    /// session is already gone).
    func reset() {
        step = .files
        added = nil
        preview = nil
        result = nil
        problem = nil
        names = []
        codes = []
    }
}

/// File › Import… (⇧⌘I): one sheet, three steps. The files (picked or
/// dropped) with the format and entries `klavd` found in each; what would
/// change, by counts and titles, never a value; then the import, and the
/// reminder to delete the export. Closing it before the end forgets the
/// files in `klavd` too.
struct ImportSheet: View {
    @EnvironmentObject private var model: MacModel
    @Environment(\.dismiss) private var dismiss
    @StateObject private var flow: ImportFlow
    @State private var dropping = false
    @State private var newProject = false
    @State private var newVault = false

    init(model: MacModel) {
        _flow = StateObject(wrappedValue: ImportFlow(model: model))
    }

    /// Rows shown in the review; the rest are counted.
    private static let shownRows = 60

    var body: some View {
        VStack(spacing: 0) {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Title("Import", size: 22)
                Text(stepName).font(.ui(13)).foregroundStyle(Palette.gris)
                Spacer()
            }
            .padding(.horizontal, 24)
            .frame(height: 60)
            .overlay(alignment: .bottom) { Rule() }

            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    switch flow.step {
                    case .files: files
                    case .preview: review
                    case .done: done
                    }
                    if let problem = flow.problem { Notice(text: problem).padding(.top, 16) }
                }
                .padding(24)
                .frame(maxWidth: .infinity, alignment: .leading)
            }

            footer
                .padding(.horizontal, 24)
                .frame(height: 60)
                .overlay(alignment: .top) { Rule() }
        }
        .frame(width: 600, height: 620)
        .background(Palette.papel)
        .task {
            await flow.loadProjects()
            #if DEBUG
            await Snapshot.feedImport(flow)
            #endif
        }
        // Closed before the end (Escape, Klav locking): `klavd` forgets the files.
        .onDisappear {
            if flow.step != .done { Task { await flow.cancel() } }
        }
        .sheet(isPresented: $newProject) {
            NewProjectSheet(vaultId: flow.destination.vault) { project in
                Task { await flow.loadProjects(select: project.id) }
            }
            .environmentObject(model)
        }
        .sheet(isPresented: $newVault) {
            NewVaultSheet { vault in
                Task { await flow.loadProjects(inVault: vault.id) }
            }
            .environmentObject(model)
        }
    }

    private var stepName: LocalizedStringKey {
        switch flow.step {
        case .files: return "Choose the files"
        case .preview: return "Review"
        case .done: return "Done"
        }
    }

    // MARK: Files

    private var files: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text("Bitwarden (.json or .csv), 1Password (.1pux), a browser’s .csv (Chrome, Brave, Edge, Firefox, Safari) or pictures of Google Authenticator’s QR codes. Nothing is imported until you review it.")
                .font(.ui(13)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
            dropZone.padding(.top, 16)
            if !flow.files.isEmpty { fileList.padding(.top, 20) }
            VStack(alignment: .leading, spacing: 6) {
                FieldLabel("Import into")
                ProjectMenu(projects: flow.projects, selection: $flow.projectId, accessibility: "Where to import",
                            newProject: { newProject = true }, newVault: { newVault = true })
            }
            .padding(.top, 20)
        }
    }

    /// Drop the files here, or choose them: a hairline box, cobalt while a
    /// file is over it (the focus colour).
    private var dropZone: some View {
        VStack(spacing: 10) {
            IconView(icon: .file, size: 20).foregroundStyle(Palette.gris)
            Text("Drop export files here").font(.ui(14, .medium)).foregroundStyle(Palette.tinta)
            Button(flow.files.isEmpty ? "Choose files…" : "Add more files…") { Task { await choose() } }
                .buttonStyle(SecondaryButtonStyle(compact: true, block: false))
                .disabled(flow.busy)
            if flow.busy && flow.step == .files {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("Reading…").font(.ui(12)).foregroundStyle(Palette.gris)
                }
            }
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 22)
        .background(dropping ? Palette.niebla : Palette.papel)
        .overlay(Rectangle().strokeBorder(dropping ? Palette.cobalto : Palette.linea, lineWidth: dropping ? 1.5 : 1))
        .contentShape(Rectangle())
        .dropDestination(for: URL.self) { urls, _ in
            let picked = urls.filter(\.isFileURL)
            guard !picked.isEmpty, !flow.busy else { return false }
            Task { await flow.addFiles(picked) }
            return true
        } isTargeted: { dropping = $0 }
    }

    private var fileList: some View {
        VStack(alignment: .leading, spacing: 0) {
            SectionLabel("Added").padding(.bottom, 4)
            ForEach(Array(flow.files.enumerated()), id: \.offset) { _, file in
                VStack(alignment: .leading, spacing: 3) {
                    HStack(alignment: .firstTextBaseline) {
                        Text(verbatim: file.name).font(.ui(14, .medium)).foregroundStyle(Palette.tinta)
                            .lineLimit(1).truncationMode(.middle)
                        Spacer(minLength: 8)
                        Text(String(localized: "\(Int(file.items)) entries"))
                            .font(.ui(12)).foregroundStyle(Palette.gris)
                    }
                    Text(verbatim: file.format).font(.mono(11.5)).foregroundStyle(Palette.gris)
                    ForEach(Array(file.skipped.enumerated()), id: \.offset) { _, r in
                        remark(String(localized: "\(r.at): not imported (\(r.reason))"))
                    }
                    ForEach(Array(file.notes.enumerated()), id: \.offset) { _, r in
                        remark("\(r.at): \(r.reason)")
                    }
                    if file.moreRemarks > 0 {
                        remark(String(localized: "\(Int(file.moreRemarks)) more rows skipped or shortened."))
                    }
                }
                .padding(.vertical, 10)
                .accessibilityElement(children: .combine)
                Rule()
            }
            if let added = flow.added {
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(added.missing, id: \.size) { batch in
                        Notice(text: missingText(batch), tone: .info)
                    }
                    if added.passkeys > 0 {
                        Notice(text: String(localized: "\(Int(added.passkeys)) passkeys won’t be imported: this file doesn’t carry their keys, or they aren’t valid."), tone: .info)
                    }
                }
                .padding(.top, 10)
            }
            Button("Start over") { Task { await flow.cancel() } }
                .buttonStyle(LinkButtonStyle())
                .disabled(flow.busy)
        }
    }

    private func remark(_ text: String) -> some View {
        Text(verbatim: text).font(.ui(12)).foregroundStyle(Palette.gris)
            .fixedSize(horizontal: false, vertical: true)
    }

    // MARK: Review

    @ViewBuilder private var review: some View {
        if let preview = flow.preview {
            VStack(alignment: .leading, spacing: 0) {
                Text(importSummary(preview))
                    .font(.ui(17, .medium)).tracking(-0.3).foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
                Text(String(localized: "Into \(preview.vault) / \(preview.project)."))
                    .font(.ui(13)).foregroundStyle(Palette.gris).padding(.top, 4)
                // The files' remarks, counted here and listed with each file.
                let remarks = flow.files.reduce(0) { $0 + $1.skipped.count + $1.notes.count + Int($1.moreRemarks) }
                if remarks > 0 {
                    Notice(text: String(localized: "\(remarks) rows of the files are skipped or shortened. They’re listed with each file."),
                           tone: .info)
                        .padding(.top, 14)
                }
                if preview.passkeys > 0 {
                    Notice(text: String(localized: "\(Int(preview.passkeys)) passkeys won’t be imported: this file doesn’t carry their keys, or they aren’t valid."), tone: .info)
                        .padding(.top, 14)
                }
                let shown = Array(preview.rows.prefix(Self.shownRows))
                group("New", rows: shown.filter { $0.action == "new" })
                group("Merged", rows: shown.filter { $0.action == "merge" })
                group("Already in Klav", rows: shown.filter { $0.action == "duplicate" })
                if Int(preview.rowsTotal) > shown.count {
                    remark(String(localized: "And \(Int(preview.rowsTotal) - shown.count) more.")).padding(.top, 8)
                }
                Text("Logins for the same site and user become one item. When their passwords differ, the newer one stays and the other goes to the item’s password history: no password is lost.")
                    .font(.ui(12)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, 18)
            }
        }
    }

    @ViewBuilder private func group(_ title: LocalizedStringKey, rows: [ImportRowInfo]) -> some View {
        if !rows.isEmpty {
            SectionLabel(title).padding(.top, 22).padding(.bottom, 2)
            ForEach(Array(rows.enumerated()), id: \.offset) { _, row in
                HStack(alignment: .top, spacing: 12) {
                    Tile(title: row.target, site: row.host.map { "https://\($0)" }, size: 30)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(verbatim: row.title).font(.ui(14, .medium)).foregroundStyle(Palette.tinta).lineLimit(1)
                        let who = [row.username, row.host].compactMap { $0 }.joined(separator: " · ")
                        if !who.isEmpty {
                            Text(verbatim: who).font(.ui(12)).foregroundStyle(Palette.gris).lineLimit(1)
                        }
                        let what = changes(row)
                        if !what.isEmpty {
                            Text(verbatim: what).font(.ui(12)).foregroundStyle(Palette.tinta)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    Spacer(minLength: 8)
                    Text(verbatim: row.kind.shortName).font(.mono(11)).foregroundStyle(Palette.gris).padding(.top, 3)
                }
                .padding(.vertical, 8)
                .accessibilityElement(children: .combine)
                Rule()
            }
        }
    }

    private func changes(_ row: ImportRowInfo) -> String {
        var parts: [String] = []
        if row.target != row.title {
            switch row.action {
            case "merge": parts.append(String(localized: "into “\(row.target)”"))
            case "duplicate": parts.append(String(localized: "same as “\(row.target)”"))
            default: parts.append(String(localized: "as “\(row.target)”"))
            }
        }
        parts += row.changes.map { change in
            // Named, so a file cannot add a site unseen (T119).
            if change == "urls_added", !row.sitesAdded.isEmpty {
                return String(localized: "sites added: \(row.sitesAdded.joined(separator: ", "))")
            }
            return importChange(change)
        }
        return parts.joined(separator: ", ")
    }

    // MARK: Done

    @ViewBuilder private var done: some View {
        if let result = flow.result {
            VStack(alignment: .leading, spacing: 0) {
                Title("Imported", size: 26)
                Text(String(localized: "Created \(Int(result.created)), updated \(Int(result.updated)), into \(result.vault) / \(result.project)."))
                    .font(.ui(14)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, 6)
                if !result.passkeysFailed.isEmpty {
                    Notice(text: ([String(localized: "Some passkeys could not be saved; their logins were imported without them:")] + result.passkeysFailed).joined(separator: "\n"), tone: .info)
                        .padding(.top, 12)
                }
                // The export holds every password in plain text.
                VStack(alignment: .leading, spacing: 8) {
                    Text("Delete your exported file and empty the Trash when you’re done.")
                        .font(.ui(15, .semibold)).foregroundStyle(Palette.tinta)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityAddTraits(.isHeader)
                    Text("It holds your passwords in plain text, and QR code pictures hold your one-time code secrets.")
                        .font(.ui(13)).foregroundStyle(Palette.tinta)
                        .fixedSize(horizontal: false, vertical: true)
                    VStack(alignment: .leading, spacing: 3) {
                        ForEach(flow.names, id: \.self) { name in
                            Text(verbatim: name).font(.mono(12)).foregroundStyle(Palette.tinta).textSelection(.enabled)
                        }
                    }
                }
                .padding(18)
                .frame(maxWidth: .infinity, alignment: .leading)
                .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
                .crossCorners()
                .padding(.top, 22)
            }
        }
    }

    // MARK: Footer

    @ViewBuilder private var footer: some View {
        HStack(spacing: 8) {
            switch flow.step {
            case .files:
                Spacer()
                Button("Cancel") { close() }
                    .buttonStyle(SecondaryButtonStyle(compact: true, block: false))
                    .keyboardShortcut(.cancelAction)
                Button(flow.entries == 0 ? String(localized: "Review") : String(localized: "Review \(flow.entries) entries")) {
                    Task { await flow.review() }
                }
                    .buttonStyle(PrimaryButtonStyle(compact: true))
                    .fixedSize()
                    .keyboardShortcut(.defaultAction)
                    .disabled(!flow.canReview)
            case .preview:
                Button("Back") { flow.backToFiles() }
                    .buttonStyle(SecondaryButtonStyle(compact: true, block: false))
                    .disabled(flow.busy)
                Spacer()
                if flow.busy {
                    ProgressView().controlSize(.small)
                }
                Button("Cancel") { close() }
                    .buttonStyle(SecondaryButtonStyle(compact: true, block: false))
                    .keyboardShortcut(.cancelAction)
                    .disabled(flow.busy)
                let count = Int((flow.preview?.new ?? 0) + (flow.preview?.merged ?? 0))
                Button(flow.busy ? String(localized: "Importing…") : String(localized: "Import \(count) items")) {
                    Task { await flow.apply() }
                }
                .buttonStyle(PrimaryButtonStyle(compact: true))
                .fixedSize()
                .keyboardShortcut(.defaultAction)
                .disabled(flow.busy || count == 0)
            case .done:
                Button("Import more") { flow.reset() }
                    .buttonStyle(SecondaryButtonStyle(compact: true, block: false))
                Spacer()
                Button("Done") { dismiss() }
                    .buttonStyle(PrimaryButtonStyle(compact: true))
                    .fixedSize()
                    .keyboardShortcut(.defaultAction)
            }
        }
    }

    private func choose() async {
        let urls = await FilePanels.choose(multiple: true, prompt: String(localized: "Add"))
        guard !urls.isEmpty else { return }
        await flow.addFiles(urls)
    }

    /// Cancel: `klavd` forgets the files, then the sheet goes.
    private func close() {
        Task {
            await flow.cancel()
            dismiss()
        }
    }
}
