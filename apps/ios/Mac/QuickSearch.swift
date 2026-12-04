import Foundation

/// The menu bar's quick search: what it matches, in what order, and what
/// each result's buttons copy. Pure, so the tests can check it without a
/// panel.
enum QuickSearch {
    /// How many results the panel shows.
    static let limit = 6

    /// Every live item, values aside: the panel searches it as the person
    /// types, without asking `klavd` again.
    static let everything = ItemQuery(vaultId: nil, projectId: nil, text: nil, kind: nil, trash: false)
    /// The live items with a one-time code (the «Codes» view's filter).
    static let withCodes = ItemQuery(vaultId: nil, projectId: nil, text: nil, kind: nil, codes: true, trash: false)
    /// The trash (ADR 0055, layer 2): read with the snapshot, never searched
    /// from the menu bar.
    static let trash = ItemQuery(vaultId: nil, projectId: nil, text: nil, kind: nil, trash: true)

    /// The items matching `query`, as `klavd`'s list matches it (title,
    /// user name, sites and tags, ignoring case), titles that start with
    /// it first, then titles that hold it, then the rest, each group in
    /// the vault's order. An empty query keeps every item, in that order.
    static func filter(_ items: [ItemInfo], query: String) -> [ItemInfo] {
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return items }
        var starts: [ItemInfo] = [], inTitle: [ItemInfo] = [], elsewhere: [ItemInfo] = []
        for item in items {
            let title = item.title.lowercased()
            if title.hasPrefix(q) {
                starts.append(item)
            } else if title.contains(q) {
                inTitle.append(item)
            } else if matches(item, lowercased: q) {
                elsewhere.append(item)
            }
        }
        return starts + inTitle + elsewhere
    }

    /// Whether `item` holds `q` (already lowercased) in its title, user
    /// name, sites or tags: klavd's own text match (`matches_query`).
    static func matches(_ item: ItemInfo, lowercased q: String) -> Bool {
        item.title.lowercased().contains(q)
            || item.username?.lowercased().contains(q) == true
            || item.urls.contains(where: { $0.lowercased().contains(q) })
            || item.tags.contains(where: { $0.lowercased().contains(q) })
    }

    /// What a result's button copies.
    enum Action: Equatable {
        case username, password, code, key
        /// A database's connection URL (ADR 0054).
        case url
    }

    /// A result's buttons: «User» when it has a user name, «Password» for
    /// a login or a database, «Code» when it has a one-time code, «Key» for
    /// an API key and «URL» for a database.
    static func actions(_ item: ItemInfo, hasCode: Bool) -> [Action] {
        var actions: [Action] = []
        if item.username != nil { actions.append(.username) }
        if item.kind == .database { actions.append(.url) }
        if item.kind == .login || item.kind == .database { actions.append(.password) }
        if item.kind == .totp || hasCode { actions.append(.code) }
        if item.kind == .apiKey { actions.append(.key) }
        return actions
    }

    /// What Return copies on the selected result: the password of a login,
    /// the code of a one-time code, the key of an API key, the connection
    /// URL of a database, otherwise the user name. `nil`: nothing to copy, so Return opens the item.
    static func primary(_ item: ItemInfo, hasCode: Bool) -> Action? {
        switch item.kind {
        case .login: return .password
        case .totp: return .code
        case .apiKey: return .key
        case .database: return .url
        default:
            let buttons = actions(item, hasCode: hasCode)
            return buttons.contains(.code) ? .code : buttons.first
        }
    }

    /// The field «Key» copies from an API key: its main secret, `api_key`
    /// (what the credential proxy injects), else its first filled secret
    /// that is not a one-time code or a file (an imported key may name it
    /// otherwise).
    static func keyField(of detail: ItemDetail) -> String? {
        let filled = detail.fields.filter { $0.filled && $0.kind != .file }
        if let main = filled.first(where: { $0.name == "api_key" }) { return main.name }
        return filled.first(where: { $0.secret && $0.kind != .totp })?.name
    }
}

extension MacModel {
    /// The window opens on `id`, in All items, whatever it showed before
    /// (the menu bar's results). The vault list drops its own search and
    /// repository filter so the item is in it.
    func openItem(_ id: String) {
        if section != .vault(.all) { section = .vault(.all) }
        selectedItem = id
        itemOpenRequests += 1
    }

    /// The value a result's button copies, through the presence gate like
    /// the window's (ADR 0041): `onAsk` runs when the master password's
    /// sheet is set up, to show the window it opens over.
    func quickValue(_ action: QuickSearch.Action, of item: ItemInfo,
                    onAsk: (@MainActor () -> Void)? = nil) async throws -> String {
        let id = item.id
        switch action {
        case .code:
            return try await value(onAsk: onAsk, { try $0.totp(id: id) },
                                   withPassword: { try $0.totpWithPassword(id: id, password: $1) }).code
        case .username, .password, .key, .url:
            let field: String
            switch action {
            case .username: field = "username"
            case .password: field = "password"
            case .url: field = "url"
            default:
                let detail = try await run { try $0.item(id: id) }
                guard let name = QuickSearch.keyField(of: detail) else { throw QuickSearchError.noKey }
                field = name
            }
            return try await value(onAsk: onAsk, { try $0.fieldValue(id: id, field: field) },
                                   withPassword: { try $0.fieldValueWithPassword(id: id, field: field, password: $1) })
        }
    }
}

enum QuickSearchError: LocalizedError {
    /// An API key with no secret to copy.
    case noKey

    var errorDescription: String? {
        String(localized: "This API key has no value to copy yet.")
    }
}
