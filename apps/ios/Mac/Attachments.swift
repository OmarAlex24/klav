import AppKit
import Darwin
import SwiftUI

/// The names of an item's file fields (ADR 0055, layer 2), as klav-core
/// takes them: `[a-z0-9][a-z0-9_-]{0,63}`, not shaped like an ID.
enum AttachmentNames {
    /// The most `klav-client` attaches (its `MAX_ATTACHMENT_BYTES`).
    static let maxBytes = 64 << 20

    /// A field name from a file's name, as klav-core's `slugify`: the stem
    /// in lowercase ASCII letters and digits, any other run one `_`.
    /// `Lease 2026.pdf` is `lease_2026`; a name with nothing left is `file`.
    static func fieldName(from filename: String) -> String {
        let stem = (filename as NSString).deletingPathExtension
        var out = ""
        var gap = false
        for character in stem.lowercased() {
            if character.isASCII, character.isLetter || character.isNumber {
                if gap, !out.isEmpty { out.append("_") }
                gap = false
                out.append(character)
            } else {
                gap = true
            }
            if out.count >= 64 { break }
        }
        out = String(out.prefix(64))
        while out.hasSuffix("_") { out.removeLast() }
        return isValid(out) ? out : "file"
    }

    /// klav-core's `validate_field_name`.
    static func isValid(_ name: String) -> Bool {
        let bytes = Array(name.utf8)
        guard (1...64).contains(bytes.count) else { return false }
        for (index, byte) in bytes.enumerated() {
            let lower = (0x61...0x7A).contains(byte), digit = (0x30...0x39).contains(byte)
            let joiner = index > 0 && (byte == 0x5F || byte == 0x2D)
            if !(lower || digit || joiner) { return false }
        }
        return !looksLikeId(name)
    }

    /// klav-core's `looks_like_id`: 36 characters, hex with dashes at 8,
    /// 13, 18 and 23.
    static func looksLikeId(_ text: String) -> Bool {
        let bytes = Array(text.utf8)
        guard bytes.count == 36 else { return false }
        for (index, byte) in bytes.enumerated() {
            if [8, 13, 18, 23].contains(index) {
                if byte != 0x2D { return false }
            } else if !((0x30...0x39).contains(byte) || (0x61...0x66).contains(byte) || (0x41...0x46).contains(byte)) {
                return false
            }
        }
        return true
    }
}

/// An attachment of an item: its file field and the file it points at
/// (the field's plain value is the attachment's ID).
struct ItemAttachment {
    let field: FieldInfo
    let attachment: AttachmentInfo

    /// The item's file fields that have their file, in the item's order.
    static func of(_ detail: ItemDetail) -> [ItemAttachment] {
        detail.fields.filter { $0.kind == .file }.compactMap { field in
            detail.attachments.first { $0.id == field.value }.map { ItemAttachment(field: field, attachment: $0) }
        }
    }
}

/// A file the person picked to attach: its name and bytes, held only
/// until the sheet closes.
struct PickedFile: Identifiable, Sendable {
    let id = UUID()
    let filename: String
    let data: Data

    /// Reads `url`, refusing what `klav-client` would refuse for its size.
    /// Off the main thread: a file may be large.
    static func read(_ url: URL) async -> Result<PickedFile, FileProblem> {
        await Task.detached(priority: .userInitiated) { () -> Result<PickedFile, FileProblem> in
            let name = url.lastPathComponent
            let size = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
            guard size <= AttachmentNames.maxBytes else {
                return .failure(FileProblem(message: String(localized: "\(name) is too large to attach: 64 MB at most.")))
            }
            guard let data = try? Data(contentsOf: url) else {
                return .failure(FileProblem(message: String(localized: "Couldn’t read \(name).")))
            }
            return .success(PickedFile(filename: name, data: data))
        }.value
    }
}

/// Why a file could not be used, in the person's words.
struct FileProblem: Error, Sendable {
    let message: String
}

/// Writes a value the person saved: readable by them only (0600), never
/// through a link, replacing what the save panel agreed to replace.
enum PrivateFile {
    static func save(_ data: Data, to url: URL) throws {
        let fd = open(url.path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        defer { close(fd) }
        // An existing file keeps its mode through O_TRUNC: set it again.
        guard fchmod(fd, 0o600) == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        try data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            guard let base = raw.baseAddress else { return }
            var written = 0
            while written < raw.count {
                let n = Darwin.write(fd, base + written, raw.count - written)
                if n < 0 {
                    if errno == EINTR { continue }
                    throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
                }
                written += n
            }
        }
    }
}

/// The system's open and save panels, over the window in front.
@MainActor
enum FilePanels {
    static func choose(multiple: Bool, prompt: String) async -> [URL] {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = multiple
        panel.prompt = prompt
        guard await run(panel) else { return [] }
        return panel.urls
    }

    /// One folder: «Choose local repo…» in «Link a repository».
    static func chooseFolder(prompt: String) async -> URL? {
        let panel = NSOpenPanel()
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.prompt = prompt
        guard await run(panel) else { return nil }
        return panel.url
    }

    static func saveLocation(suggesting name: String) async -> URL? {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = name
        panel.canCreateDirectories = true
        guard await run(panel) else { return nil }
        return panel.url
    }

    private static func run(_ panel: NSSavePanel) async -> Bool {
        let response: NSApplication.ModalResponse = await withCheckedContinuation { done in
            if let window = NSApp.keyWindow {
                panel.beginSheetModal(for: window) { done.resume(returning: $0) }
            } else {
                panel.begin { done.resume(returning: $0) }
            }
        }
        return response == .OK
    }
}

/// «Attach file…»: the file picked, and the field it goes in, named from
/// the file. An existing file field of that name gets the new file; a
/// field that holds something else is refused before `klavd` would.
struct AttachFileSheet: View {
    @EnvironmentObject private var model: MacModel
    @Environment(\.dismiss) private var dismiss
    let detail: ItemDetail
    let file: PickedFile

    @State private var name = ""
    @State private var busy = false
    @State private var problem: String?
    @FocusState private var focused: Bool

    private var trimmed: String { name.trimmingCharacters(in: .whitespaces) }

    /// The file this one replaces, when the field already holds one.
    private var replaces: AttachmentInfo? {
        ItemAttachment.of(detail).first { $0.field.name == trimmed }?.attachment
    }

    private var nameProblem: String? {
        guard !trimmed.isEmpty else { return nil }
        guard AttachmentNames.isValid(trimmed) else {
            return String(localized: "Use lowercase letters, digits, - and _, starting with a letter or a digit.")
        }
        if detail.fields.contains(where: { $0.name == trimmed && $0.kind != .file }) {
            return String(localized: "This item already has a field called “\(trimmed)”. Choose another name.")
        }
        return nil
    }

    private var canAttach: Bool { !busy && !trimmed.isEmpty && nameProblem == nil }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Title("Attach a file", size: 20)
            HStack(spacing: 10) {
                IconView(icon: .file, size: 16).foregroundStyle(Palette.gris)
                Text(verbatim: file.filename)
                    .font(.ui(14, .medium)).foregroundStyle(Palette.tinta)
                    .lineLimit(1).truncationMode(.middle)
                Spacer(minLength: 8)
                Text(verbatim: Int64(file.data.count).formatted(.byteCount(style: .file)))
                    .font(.ui(12)).foregroundStyle(Palette.gris)
            }
            .padding(12)
            .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
            .padding(.bottom, 8)
            FieldLabel("Field name")
            TextField("", text: $name)
                .textFieldStyle(.plain)
                .focused($focused)
                .inputBox(focused: focused, font: .mono(13))
                .onSubmit { Task { await attach() } }
                .onChange(of: name) { _, _ in problem = nil }
            // Where agents and `klav run` reach it.
            Text(verbatim: "\(detail.info.reference)/\(trimmed.isEmpty ? "…" : trimmed)")
                .font(.mono(11.5)).foregroundStyle(Palette.gris)
                .lineLimit(1).truncationMode(.middle)
            if let replaces {
                Notice(text: String(localized: "Replaces \(replaces.fileName) in this field."), tone: .info)
                    .padding(.top, 4)
            }
            if let problem = problem ?? nameProblem { Notice(text: problem).padding(.top, 4) }
            HStack(spacing: 8) {
                Spacer()
                Button("Cancel") { dismiss() }
                    .buttonStyle(SecondaryButtonStyle(compact: true, block: false))
                    .keyboardShortcut(.cancelAction)
                Button(busy ? "Attaching…" : "Attach") { Task { await attach() } }
                    .buttonStyle(PrimaryButtonStyle(compact: true))
                    .fixedSize()
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canAttach)
            }
            .padding(.top, 10)
        }
        .padding(24)
        .frame(width: 440)
        .background(Palette.papel)
        .onAppear {
            name = AttachmentNames.fieldName(from: file.filename)
            focused = true
        }
    }

    private func attach() async {
        guard canAttach else { return }
        busy = true
        defer { busy = false }
        let id = detail.info.id, field = trimmed
        do {
            try await model.attach(itemId: id, field: field, filename: file.filename, data: file.data)
            dismiss()
        } catch KlavError.Locked {
            model.refresh()
        } catch {
            problem = describe(error)
        }
    }
}
