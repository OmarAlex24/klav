import Foundation

/// The lifetimes the New/Edit item editor and «Extend…» offer for a
/// temporary item (ADR 0056 §3): permanent, the four quick ones, or a date.
enum ExpiryPreset: String, CaseIterable, Identifiable, Sendable {
    case permanent
    case oneHour = "1h"
    case eightHours = "8h"
    case oneDay = "24h"
    case sevenDays = "7d"
    case custom

    var id: String { rawValue }

    /// The quick lifetimes, in the order the editor and «Extend…» list them.
    static let quick: [ExpiryPreset] = [.oneHour, .eightHours, .oneDay, .sevenDays]

    /// How long a quick preset lasts; nil for permanent and a custom date.
    var lifetimeMs: Int64? {
        switch self {
        case .oneHour: ExpiryFormatting.hourMs
        case .eightHours: 8 * ExpiryFormatting.hourMs
        case .oneDay: 24 * ExpiryFormatting.hourMs
        case .sevenDays: 7 * ExpiryFormatting.dayMs
        case .permanent, .custom: nil
        }
    }

    /// Its name on the editor's segments.
    var label: String {
        switch self {
        case .permanent: String(localized: "Permanent", comment: "An item that never expires (ADR 0056)")
        case .oneHour: String(localized: "1 hour")
        case .eightHours: String(localized: "8 hours")
        case .oneDay: String(localized: "24 hours")
        case .sevenDays: String(localized: "7 days")
        case .custom: String(localized: "Custom date…", comment: "Expiry: pick the date and time")
        }
    }

    /// Its line in «Extend…»: the time it adds.
    var extendLabel: String {
        switch self {
        case .oneHour: String(localized: "+1 hour")
        case .eightHours: String(localized: "+8 hours")
        case .oneDay: String(localized: "+24 hours")
        case .sevenDays: String(localized: "+7 days")
        case .permanent, .custom: label
        }
    }
}

/// What the editor's «Expiry» holds until the item is saved: a preset,
/// counted from the moment of saving, or a date. An item that already
/// expires opens on its own date, so leaving it alone keeps it.
struct ExpiryDraft: Equatable, Sendable {
    var preset: ExpiryPreset
    var customDate: Date
    /// The item's expiry when the editor opened; nil for a permanent or
    /// new item.
    let original: Int64?

    init(original: Int64?, now: Date = Date()) {
        self.original = original
        if let original {
            preset = .custom
            customDate = ExpiryFormatting.date(original)
        } else {
            preset = .permanent
            customDate = ExpiryFormatting.defaultCustomDate(now: now)
        }
    }

    /// The expiry to write at `now`; nil makes the item permanent.
    func expiresAtMs(now: Int64) -> Int64? {
        switch preset {
        case .permanent: return nil
        case .custom: return ExpiryFormatting.ms(customDate)
        default: return preset.lifetimeMs.map { now + $0 }
        }
    }

    /// Saving writes another expiry: a quick preset always does, a date
    /// left as it opened never.
    func changes(now: Int64) -> Bool { expiresAtMs(now: now) != original }

    /// Why it can't be saved at `now`, in the person's words; nil when it
    /// can (an unchanged expiry is never checked again).
    func problem(now: Int64) -> String? {
        guard changes(now: now), let expiresAt = expiresAtMs(now: now) else { return nil }
        return ExpiryFormatting.problem(expiresAt, now: now)
    }

    /// Choosing «Custom date…» starts from the date the preset shown would
    /// give, so the picker opens somewhere sensible.
    mutating func choose(_ next: ExpiryPreset, now: Int64) {
        if next == .custom, preset != .custom, let from = expiresAtMs(now: now) {
            customDate = ExpiryFormatting.date(from)
        }
        preset = next
    }
}

/// Temporary items in words and numbers, the same on the iPhone and the
/// Mac (ADR 0056): the inclusive boundary, the creation bounds, countdowns
/// and the notes that go with them. Pure, so the tests check it without a
/// window.
enum ExpiryFormatting {
    static let minuteMs: Int64 = 60_000
    static let hourMs: Int64 = 3_600_000
    static let dayMs: Int64 = 86_400_000
    /// klav-core's bounds on a new expiry (`validate_item_expiry`).
    static let minimumMs = minuteMs
    static let maximumMs = 365 * dayMs
    /// Under this, the countdown turns red.
    static let soonMs = hourMs

    static func now(_ date: Date = Date()) -> Int64 { ms(date) }
    static func ms(_ date: Date) -> Int64 { Int64((date.timeIntervalSince1970 * 1000).rounded(.down)) }
    static func date(_ ms: Int64) -> Date { Date(timeIntervalSince1970: Double(ms) / 1000) }

    // MARK: State

    enum State: Equatable, Sendable {
        case permanent
        /// More than an hour left.
        case active
        /// Less than an hour left: red.
        case soon
        /// At or past its expiry: nothing reads it any more.
        case expired
    }

    static func state(_ expiresAtMs: Int64?, now: Int64) -> State {
        guard let expiresAtMs else { return .permanent }
        if now >= expiresAtMs { return .expired }
        return expiresAtMs - now < soonMs ? .soon : .active
    }

    /// klav-core's `is_expired`: inclusive at the boundary, never for a
    /// permanent item.
    static func isExpired(_ expiresAtMs: Int64?, now: Int64) -> Bool {
        expiresAtMs.map { now >= $0 } ?? false
    }

    // MARK: Bounds (ADR 0056 §3)

    /// Why `expiresAtMs` can't be written at `now`; nil when it can: at
    /// least a minute and at most 365 days away, as klav-core checks.
    static func problem(_ expiresAtMs: Int64, now: Int64) -> String? {
        let lifetime = expiresAtMs - now
        if lifetime < minimumMs {
            return String(localized: "Choose a time at least 1 minute from now.")
        }
        if lifetime > maximumMs {
            return String(localized: "Choose a time no more than 365 days from now.")
        }
        return nil
    }

    /// «Extend…» by `lifetimeMs`: from the current expiry, or from now if
    /// it already passed, and never past the 365 days klav-core allows
    /// (one minute short, so the write isn't refused on the way).
    static func extended(_ expiresAtMs: Int64?, by lifetimeMs: Int64, now: Int64) -> Int64 {
        let from = max(expiresAtMs ?? now, now)
        return min(from + lifetimeMs, now + maximumMs - minuteMs)
    }

    /// What a custom date may be at `now`: two minutes to 365 days away (a
    /// minute of slack each side, so a write isn't refused on the way).
    /// `including`: a date the picker already shows, kept in the range so
    /// the picker never moves it on its own.
    static func customRange(including shown: Date? = nil, now: Date = Date()) -> ClosedRange<Date> {
        var lower = now.addingTimeInterval(Double(minimumMs + minuteMs) / 1000)
        var upper = now.addingTimeInterval(Double(maximumMs - minuteMs) / 1000)
        if let shown {
            lower = min(lower, shown)
            upper = max(upper, shown)
        }
        return lower...upper
    }

    /// A day from `now`, on the minute.
    static func defaultCustomDate(now: Date) -> Date {
        let next = now.addingTimeInterval(Double(dayMs) / 1000)
        return Date(timeIntervalSince1970: (next.timeIntervalSince1970 / 60).rounded(.up) * 60)
    }

    // MARK: Countdowns

    /// What a countdown counts in: one unit at a time.
    enum Unit: Equatable, Sendable { case minutes, hours, days }

    /// `ms` in one unit. Minutes round up (never «0 min» before it
    /// expires); hours and days round to the nearest, so a new 24-hour
    /// item says «24 h» and a 7-day one «7 d».
    static func count(_ ms: Int64) -> (Int64, Unit) {
        let minutes = max(1, (ms + minuteMs - 1) / minuteMs)
        if minutes < 60 { return (minutes, .minutes) }
        if ms < 48 * hourMs { return (max(1, (ms + hourMs / 2) / hourMs), .hours) }
        return ((ms + dayMs / 2) / dayMs, .days)
    }

    /// «6 d», «23 h», «42 min»: the same in English and Spanish.
    static func span(_ ms: Int64) -> String {
        let (n, unit) = count(ms)
        switch unit {
        case .minutes: return String(localized: "\(n) min")
        case .hours: return String(localized: "\(n) h")
        case .days: return String(localized: "\(n) d")
        }
    }

    /// The tag of a row: «7 h left», or «Expired».
    static func tag(_ expiresAtMs: Int64, now: Int64) -> String {
        let left = expiresAtMs - now
        guard left > 0 else { return expiredWord }
        let (n, unit) = count(left)
        switch unit {
        case .minutes: return String(localized: "\(n) min left")
        case .hours: return String(localized: "\(n) h left")
        case .days: return String(localized: "\(n) d left")
        }
    }

    /// A badge and what VoiceOver says of a row: «Expires in 7 h», or
    /// «Expired».
    static func badge(_ expiresAtMs: Int64, now: Int64) -> String {
        let left = expiresAtMs - now
        guard left > 0 else { return expiredWord }
        return String(localized: "expiry.in", defaultValue: "Expires in \(span(left))",
                      comment: "A temporary item's countdown: «Expires in 7 h», «Expires in 42 min»")
    }

    /// «Expired», of an item (not «Vencido», which a sandbox says).
    static var expiredWord: String {
        String(localized: "expiry.expired", defaultValue: "Expired", comment: "A temporary item past its expiry (ADR 0056)")
    }

    /// The moment itself, as a person reads it: «Today at 11:30 PM»,
    /// «Tomorrow at 9:00 AM», «Dec 12, 2026 at 9:00 AM». `inSentence`:
    /// lowercase where the language wants it after other words.
    static func when(_ expiresAtMs: Int64, inSentence: Bool = false, locale: Locale = .current) -> String {
        let formatter = DateFormatter()
        formatter.locale = locale
        formatter.dateStyle = .medium
        formatter.timeStyle = .short
        formatter.doesRelativeDateFormatting = true
        formatter.formattingContext = inSentence ? .middleOfSentence : .beginningOfSentence
        return formatter.string(from: date(expiresAtMs))
    }

    /// The detail's line: «Expires in 7 h · Today at 11:30 PM», or
    /// «Expired · Today at 11:30 PM».
    static func detail(_ expiresAtMs: Int64, now: Int64) -> String {
        "\(badge(expiresAtMs, now: now)) · \(when(expiresAtMs))"
    }

    /// Under the editor's choice: «Expires: today at 11:30 PM».
    static func resolved(_ expiresAtMs: Int64) -> String {
        String(localized: "Expires: \(when(expiresAtMs, inSentence: true))",
               comment: "Under the expiry picker: when the item will expire")
    }

    // MARK: Notes

    /// Expired items are hard-purged, never sent to the trash (ADR 0056 §2).
    static var deletionNote: String {
        String(localized: "When it expires, Klav deletes it for good; it doesn’t go to the trash.")
    }

    /// Older clients reject a temporary item rather than read it as
    /// permanent (ADR 0056 §1, layer 4's warning).
    static var olderDevicesNote: String {
        String(localized: "Klav apps older than this version need an update to read temporary items.")
    }

    /// The editor's note once an expiry is chosen.
    static var editorNote: String { "\(deletionNote) \(olderDevicesNote)" }

    /// The detail of an item that already expired, before the purge.
    static var expiredNote: String {
        String(localized: "Its secrets can’t be read or used anymore, and Klav deletes it for good soon. Until then, you can extend it or make it permanent.")
    }

    /// New item, on a server (or `klavd`) that can't take temporary items:
    /// said quietly instead of offering what the server would refuse.
    static var unsupportedNote: String {
        String(localized: "Temporary items aren’t available: the server doesn’t support them yet, or it can’t be reached right now.")
    }

    /// Sentinel › Credentials: a shared credential that expires.
    static var sentinelNote: String {
        String(localized: "Temporary: Sentinel’s access ends when it expires, and Klav deletes it.")
    }

    /// The toast after «Extend…» or «Make permanent».
    static func toast(_ expiresAtMs: Int64?) -> String {
        expiresAtMs == nil ? String(localized: "Item is now permanent.") : String(localized: "Expiry updated.")
    }
}
