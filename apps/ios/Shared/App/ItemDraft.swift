import Foundation

/// A field the item editor shows (the iPhone's `ItemEditor` and the Mac's
/// `ItemEditorSheet`).
struct FieldSpec: Identifiable, Equatable {
    let name: String
    let label: String
    var secret = false
    var generate = false
    var placeholder = ""
    var original: String?
    /// A secret the item already has (shown as «Unchanged»).
    var filled = false

    var id: String { name }
}

/// What the item editor does, the same on the iPhone and the Mac: the
/// fields of each kind, and what goes to `create_item` or `edit_item`.
/// Secret values are never pre-filled: an empty secret field keeps what
/// the item has.
enum ItemDraft {
    /// The kinds the apps can create (klav-core's templates).
    static let creatable: [Kind] = [.login, .apiKey, .database, .card, .note]

    /// The fields of a new item of `kind`.
    static func templateFields(_ kind: Kind) -> [FieldSpec] {
        switch kind {
        case .login:
            return [
                FieldSpec(name: "username", label: String(localized: "Username", comment: "Field name"), placeholder: String(localized: "you@example.com")),
                FieldSpec(name: "password", label: String(localized: "Password", comment: "Field name"), secret: true, generate: true),
                FieldSpec(name: "totp", label: String(localized: "One-time code secret (optional)"), secret: true,
                          placeholder: "JBSW Y3DP …"),
            ]
        case .apiKey:
            return [FieldSpec(name: "api_key", label: String(localized: "API key", comment: "Field name"), secret: true)]
        case .database:
            // klav-core's template, in its order (ADR 0054 §1.1).
            return [
                FieldSpec(name: "url", label: String(localized: "Connection URL", comment: "Field name"), secret: true,
                          placeholder: "postgres://user:password@host:5432/db"),
                FieldSpec(name: "engine", label: String(localized: "Engine", comment: "Field name"), placeholder: "postgres"),
                FieldSpec(name: "host", label: String(localized: "Host", comment: "Field name"), placeholder: "db.example.com"),
                FieldSpec(name: "port", label: String(localized: "Port", comment: "Field name"), placeholder: "5432"),
                FieldSpec(name: "database", label: String(localized: "Database", comment: "Field name")),
                FieldSpec(name: "username", label: String(localized: "Username", comment: "Field name")),
                FieldSpec(name: "password", label: String(localized: "Password", comment: "Field name"), secret: true, generate: true),
                FieldSpec(name: "ssl_mode", label: String(localized: "SSL mode", comment: "Field name"), placeholder: "require"),
            ]
        case .card:
            return [
                FieldSpec(name: "cardholder", label: String(localized: "Cardholder name", comment: "Field name")),
                FieldSpec(name: "number", label: String(localized: "Number", comment: "Field name"), secret: true),
                FieldSpec(name: "expiry", label: String(localized: "Expiry date", comment: "Field name"), placeholder: String(localized: "YYYY-MM")),
                FieldSpec(name: "cvv", label: String(localized: "Verification code", comment: "Field name"), secret: true),
            ]
        default:
            return []
        }
    }

    /// The fields of an item being edited, files aside. A filled secret
    /// says «Unchanged» until the person types a new value.
    static func editFields(_ detail: ItemDetail) -> [FieldSpec] {
        detail.fields.filter { $0.kind != .file }.map { field in
            FieldSpec(name: field.name, label: field.displayName, secret: field.secret,
                      generate: field.kind == .password,
                      placeholder: field.secret && field.filled ? String(localized: "Unchanged") : "",
                      original: field.value, filled: field.secret && field.filled)
        }
    }

    /// What the editor fills in when it opens on an item: its plain
    /// values. Secrets stay empty.
    static func plainValues(_ detail: ItemDetail) -> [String: String] {
        var values: [String: String] = [:]
        for field in detail.fields where !field.secret {
            values[field.name] = field.value ?? ""
        }
        return values
    }

    /// The kind's name on the editor's segments.
    static func shortLabel(_ kind: Kind) -> String {
        switch kind {
        case .login: return String(localized: "Login", comment: "Kind of item, short, before the vault")
        case .apiKey: return String(localized: "API key", comment: "Kind of item, short, before the vault")
        case .card: return String(localized: "Card", comment: "Kind of item, short, before the vault")
        case .note: return String(localized: "Note", comment: "Kind of item, short, before the vault")
        default: return kind.shortName
        }
    }

    /// `github.com` → `https://github.com`; empty → nil.
    static func normalizedSite(_ text: String) -> String? {
        let s = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.isEmpty { return nil }
        return s.contains("://") ? s : "https://" + s
    }

    /// A new item: the fields the person filled, its site if it is a
    /// login, its notes, and its expiry if it is temporary (ADR 0056).
    static func newItem(kind: Kind, title: String, project: ProjectInfo?, specs: [FieldSpec],
                        typed: [String: String], site: String, notes: String,
                        expiresAtMs: Int64? = nil) -> NewItemInput {
        let url = normalizedSite(site)
        return NewItemInput(
            kind: kind, title: title.trimmingCharacters(in: .whitespaces),
            vaultId: project?.vaultId, projectId: project?.id,
            fields: specs.compactMap { spec in
                let value = typed[spec.name] ?? ""
                return value.isEmpty ? nil : FieldEdit(name: spec.name, value: value)
            },
            urls: kind == .login ? (url.map { [$0] } ?? []) : [],
            notes: notes.isEmpty ? nil : notes,
            expiresAtMs: expiresAtMs)
    }

    /// What changed on an item: a secret only if the person typed one, a
    /// plain field only if it differs, the title only if it changed, the
    /// site to add, and the notes only if they were opened and changed (or
    /// written on an item without any).
    static func edit(of detail: ItemDetail, title: String, specs: [FieldSpec], typed: [String: String],
                     site: String, notes: String, notesBefore: String?) -> ItemEdit {
        let cleanTitle = title.trimmingCharacters(in: .whitespaces)
        let set = specs.compactMap { spec -> FieldEdit? in
            let value = typed[spec.name] ?? ""
            if spec.secret { return value.isEmpty ? nil : FieldEdit(name: spec.name, value: value) }
            return value == (spec.original ?? "") ? nil : FieldEdit(name: spec.name, value: value)
        }
        let newNotes: String? = notesBefore != nil
            ? (notes == notesBefore ? nil : notes)
            : (notes.isEmpty ? nil : notes)
        return ItemEdit(title: cleanTitle == detail.info.title ? nil : cleanTitle,
                        set: set, addUrls: normalizedSite(site).map { [$0] } ?? [], notes: newNotes)
    }
}

// MARK: Database items (ADR 0054 §2)

extension ItemDraft {
    /// The structured fields a pasted connection URL fills, in the
    /// template's order. `url` itself is never rewritten.
    static let databaseParts = ["engine", "host", "port", "database", "username", "password", "ssl_mode"]

    /// klav-core's parser through klav-ffi; tests pass their own.
    typealias ParseDatabaseUrl = (String) -> DatabaseUrlParts?
    typealias ComposeDatabaseUrl = (DatabaseUrlParts) -> String?

    /// What a pasted or edited connection URL fills: every structured field
    /// that is empty, or still holds what the previous URL filled (the
    /// person didn't touch it), takes the URL's part. A field the person
    /// typed is never overwritten, and `url` stays exactly as pasted (its
    /// provider-specific query parameters included). `autofilled` is what
    /// the previous call filled; the result's is what this one did.
    static func fillFromUrl(_ values: [String: String], autofilled: [String: String] = [:],
                            parse: ParseDatabaseUrl = { parseDatabaseUrl(raw: $0) })
        -> (values: [String: String], autofilled: [String: String]) {
        let raw = (values["url"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !raw.isEmpty, let parts = parse(raw) else { return (values, autofilled) }
        let parsed: [String: String] = [
            "engine": parts.engine,
            "host": parts.host,
            "port": parts.port.map(String.init) ?? "",
            "database": parts.database,
            "username": parts.username,
            "password": parts.password ?? "",
            "ssl_mode": parts.sslMode ?? "",
        ]
        var out = values
        var filled: [String: String] = [:]
        for name in databaseParts {
            let current = values[name] ?? ""
            let untouched = current.isEmpty || autofilled[name] == current
            guard untouched else { continue }
            let next = parsed[name] ?? ""
            out[name] = next
            if !next.isEmpty { filled[name] = next }
        }
        return (out, filled)
    }

    /// «Build URL» is offered while the connection URL is empty and the
    /// engine and host are filled. Not over a URL or a password the item
    /// already has: the built URL would replace the first, or leave out
    /// the second the person didn't type again.
    static func canBuildUrl(_ values: [String: String], specs: [FieldSpec]) -> Bool {
        func has(_ name: String) -> Bool { !(values[name] ?? "").trimmingCharacters(in: .whitespaces).isEmpty }
        guard specs.contains(where: { $0.name == "url" }), !has("url"), has("engine"), has("host") else { return false }
        if specs.contains(where: { $0.name == "url" && $0.filled }) { return false }
        if specs.contains(where: { $0.name == "password" && $0.filled }), !has("password") { return false }
        return true
    }

    /// The connection URL klav-core composes from the structured fields;
    /// nil when they can't form one (a port that isn't a number, say).
    static func builtUrl(_ values: [String: String],
                         compose: ComposeDatabaseUrl = { composeDatabaseUrl(parts: $0) }) -> String? {
        func value(_ name: String) -> String { (values[name] ?? "").trimmingCharacters(in: .whitespaces) }
        guard !value("engine").isEmpty, !value("host").isEmpty else { return nil }
        var port: UInt16?
        if !value("port").isEmpty {
            guard let number = UInt16(value("port")) else { return nil }
            port = number
        }
        let password = values["password"] ?? ""
        let parts = DatabaseUrlParts(engine: value("engine"), username: value("username"),
                                     password: password.isEmpty ? nil : password, host: value("host"), port: port,
                                     database: value("database"),
                                     sslMode: value("ssl_mode").isEmpty ? nil : value("ssl_mode"))
        return compose(parts)
    }
}

/// Whether a title is taken in a project, the rule klav-client uses to
/// refuse a new item (`titled`): spaces around aside, ASCII case aside.
func titleTaken(_ title: String, in projectId: String?, items: [ItemInfo]) -> Bool {
    func key(_ text: String) -> String {
        String(text.trimmingCharacters(in: .whitespacesAndNewlines).map { $0.isASCII ? Character($0.lowercased()) : $0 })
    }
    let wanted = key(title)
    guard !wanted.isEmpty, let projectId else { return false }
    return items.contains { $0.projectId == projectId && key($0.title) == wanted }
}
