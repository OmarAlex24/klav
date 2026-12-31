import Foundation

/// How the grant's parts read, in the words `klavd`'s Touch ID dialog uses
/// for the same permissions (F4).
enum GrantWords {
    /// The editor's permissions, in its order.
    static let permissions = ["list", "fill", "inject", "totp", "reveal", "create", "update", "delete"]

    /// A permission inside a sentence or a line of the sheet.
    static func permission(_ p: String) -> String {
        switch p {
        case "list": return String(localized: "list", comment: "A permission in an agent's grant")
        case "fill": return String(localized: "fill", comment: "A permission on a task card")
        case "inject": return String(localized: "inject", comment: "A permission on a task card")
        case "totp": return String(localized: "code", comment: "A permission in an agent's grant: one-time codes")
        case "reveal": return String(localized: "reveal", comment: "A permission in an agent's grant")
        case "create": return String(localized: "create", comment: "A permission in an agent's grant")
        case "update": return String(localized: "edit", comment: "A permission in an agent's grant: change items")
        case "delete": return String(localized: "delete", comment: "A permission in an agent's grant")
        default: return p
        }
    }

    /// A permission as a row's title in «Permissions».
    static func permissionTitle(_ p: String) -> String {
        switch p {
        case "list": return String(localized: "See the list")
        case "fill": return String(localized: "Fill in the browser")
        case "inject": return String(localized: "Inject into commands")
        case "totp": return String(localized: "One-time codes")
        case "reveal": return String(localized: "See values")
        case "create": return String(localized: "Create items")
        case "update": return String(localized: "Edit items")
        case "delete": return String(localized: "Delete items")
        default: return p
        }
    }

    static func effect(_ e: String) -> String {
        switch e {
        case "allow": return String(localized: "allow", comment: "What a permission does in a grant")
        case "ask": return String(localized: "ask", comment: "What a permission does in a grant: ask you first")
        case "deny": return String(localized: "deny", comment: "What a permission does in a grant")
        default: return e
        }
    }

    /// «ask (default)»: without a rule, the permission's default.
    static func effect(_ e: String, isDefault: Bool) -> String {
        isDefault ? String(localized: "\(effect(e)) (default)") : effect(e)
    }

    static func sites(_ list: [String]) -> String {
        list.isEmpty ? String(localized: "any site") : list.joined(separator: ", ")
    }

    static func hours(_ list: [TimeWindowInfo]) -> String {
        list.isEmpty ? String(localized: "always") : list.map(window).joined(separator: "; ")
    }

    static func expiry(_ secs: UInt64?) -> String {
        guard let secs else { return String(localized: "never") }
        return Date(timeIntervalSince1970: TimeInterval(secs)).formatted(date: .abbreviated, time: .omitted)
    }

    /// «Mon–Fri 09:00–18:00», with its UTC offset only when it is not this
    /// Mac's.
    static func window(_ w: TimeWindowInfo) -> String {
        let span = "\(clock(w.startMinutes))–\(clock(w.endMinutes))"
        var text = "\(days(w.days)) \(span)"
        if Int(w.utcOffsetMinutes) * 60 != TimeZone.current.secondsFromGMT() {
            let sign = w.utcOffsetMinutes < 0 ? "−" : "+"
            let abs = Int(w.utcOffsetMinutes.magnitude)
            text += String(format: " UTC%@%02d:%02d", sign, abs / 60, abs % 60)
        }
        return text
    }

    static let weekdays = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]

    /// The short name of `mon` … `sun`, in the interface's language.
    static func dayName(_ day: String) -> String {
        guard let index = weekdays.firstIndex(of: day) else { return day }
        // `shortWeekdaySymbols` starts on Sunday.
        return Calendar.current.shortWeekdaySymbols[(index + 1) % 7]
    }

    /// «every day», «Mon–Fri», or «Mon, Wed, Fri».
    static func days(_ list: [String]) -> String {
        guard !list.isEmpty, Set(list).count < 7 else { return String(localized: "every day") }
        let indexes = list.compactMap { weekdays.firstIndex(of: $0) }
        if indexes.count >= 3, indexes == Array(indexes[0]...indexes[0] + indexes.count - 1) {
            return "\(dayName(list.first!))–\(dayName(list.last!))"
        }
        return list.map(dayName).joined(separator: ", ")
    }

    static func clock(_ minutes: UInt16) -> String {
        String(format: "%02d:%02d", minutes / 60, minutes % 60)
    }

    /// One line of the sheet: before → after.
    static func line(_ kind: ChangeKind) -> String {
        switch kind {
        case .projectAdded(let project): return "+ \(project)"
        case .projectRemoved(let project): return "− \(project)"
        case let .permission(p, before, beforeDefault, after, afterDefault):
            return "\(permission(p)): \(effect(before, isDefault: beforeDefault)) → \(effect(after, isDefault: afterDefault))"
        case let .fillSites(before, after):
            return String(localized: "Where it fills: \(sites(before)) → \(sites(after))")
        case let .hours(before, after):
            return String(localized: "Hours: \(hours(before)) → \(hours(after))")
        case let .expires(before, after):
            return String(localized: "Expires: \(expiry(before)) → \(expiry(after))")
        case .rules:
            return String(localized: "Rules the app doesn’t edit changed")
        }
    }
}
