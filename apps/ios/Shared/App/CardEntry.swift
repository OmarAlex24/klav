import Foundation

/// A card typed by hand in the item editor, the same on the iPhone and the
/// Mac: the number spaced as it is printed, its network and bank from its
/// first digits, the Luhn check, the expiry as `MM/YY` (klav-core keeps
/// `YYYY-MM`) and the verification code's length. All of it offline: the
/// networks and banks come from `assets/card-issuers/card-issuers.json`,
/// the table the browser extension reads too, and no digit of a card ever
/// leaves the device.
enum CardEntry {
    /// A card network: the prefixes of its numbers, their lengths and how
    /// they are printed.
    struct Network: Decodable, Equatable, Sendable {
        let id: String
        /// «American Express».
        let name: String
        /// «Amex»: on the tag and in the title.
        let short: String
        let prefixes: [String]
        let lengths: [Int]
        /// The verification code's digits.
        let cvv: Int
        /// Whether its numbers always pass the Luhn check (UnionPay's don't).
        let luhn: Bool
        /// How a number of a given length is spaced (`"15": [4, 6, 5]`);
        /// groups of four otherwise.
        let groups: [String: [Int]]?
    }

    /// A bank and the BINs of its cards.
    struct Issuer: Decodable, Equatable, Sendable {
        let name: String
        let prefixes: [String]
    }

    struct Table: Decodable, Sendable {
        let networks: [Network]
        let issuers: [Issuer]

        static let empty = Table(networks: [], issuers: [])
    }

    /// The table the app ships, read the first time a card is typed.
    static let bundled: Table = {
        guard let url = Bundle.main.url(forResource: "card-issuers", withExtension: "json"),
              let data = try? Data(contentsOf: url),
              let table = try? JSONDecoder().decode(Table.self, from: data)
        else {
            #if DEBUG
            assertionFailure("card-issuers.json is missing from the app or doesn't decode (apps/ios/project.yml)")
            #endif
            return .empty
        }
        return table
    }()

    /// What the first digits say.
    struct Detected: Equatable {
        var network: Network?
        var bank: String?
    }

    /// The numbers longer than 19 digits don't exist (ISO/IEC 7812).
    static let longestNumber = 19

    /// The ASCII digits of what was typed, nothing else: a keycap «4️⃣»
    /// leaves its 4, a full-width «４» nothing (as the extension's `\D`).
    static func digits(_ text: String) -> String {
        var out = String.UnicodeScalarView()
        for scalar in text.unicodeScalars where ("0"..."9").contains(scalar) {
            out.append(scalar)
        }
        return String(out)
    }

    /// Whether `digits` start with `prefix`: a run of digits («4») or a
    /// range of runs of one length («2221-2720»).
    static func matches(_ prefix: String, _ digits: String) -> Bool {
        let parts = prefix.split(separator: "-", maxSplits: 1).map(String.init)
        guard let low = parts.first, !low.isEmpty, digits.count >= low.count else { return false }
        let high = parts.count > 1 ? parts[1] : low
        let head = String(digits.prefix(low.count))
        return low <= head && head <= high
    }

    /// The prefix of `prefixes` that `digits` start with, as its length;
    /// the longest one wins (Carnet's 627535 over UnionPay's 62).
    private static func longest(_ prefixes: [String], _ digits: String) -> Int {
        prefixes.filter { matches($0, digits) }
            .map { $0.split(separator: "-").first.map(\.count) ?? 0 }
            .max() ?? 0
    }

    /// The network and the bank of a number, from its first digits.
    static func detect(_ number: String, in table: Table = bundled) -> Detected {
        let typed = Self.digits(number)
        guard !typed.isEmpty else { return Detected() }
        let network = table.networks
            .map { ($0, longest($0.prefixes, typed)) }
            .filter { $0.1 > 0 }
            .max { $0.1 < $1.1 }?.0
        let bank = table.issuers
            .map { ($0, longest($0.prefixes, typed)) }
            .filter { $0.1 > 0 }
            .max { $0.1 < $1.1 }?.0.name
        return Detected(network: network, bank: network == nil ? nil : bank)
    }

    /// «BBVA · Visa», «Amex»: the tag under the number.
    static func label(_ found: Detected) -> String? {
        guard let network = found.network else { return nil }
        return [found.bank, network.short].compactMap { $0 }.joined(separator: " · ")
    }

    // MARK: The number

    /// How a number of `count` digits is spaced: its network's spacing for
    /// that length (a 14-digit Diners Club is 4-6-4, a 16-digit one 4-4-4-4),
    /// or, for a network with a single length, that length's spacing while
    /// it is typed; empty is groups of four.
    static func groups(_ network: Network?, count: Int) -> [Int] {
        guard let network, let groups = network.groups else { return [] }
        if let exact = groups[String(count)] { return exact }
        if network.lengths.count == 1, let only = groups[String(network.lengths[0])] { return only }
        return []
    }

    /// `4242424242424242` → `4242 4242 4242 4242`; American Express as it is
    /// printed, `3782 822463 10005`. Digits past the network's longest
    /// number are dropped. Never a space after the last group, so deleting
    /// goes back over the spaces as if they weren't there.
    static func formatNumber(_ text: String, in table: Table = bundled) -> String {
        let network = detect(text, in: table).network
        let clean = digits(text).prefix(network?.lengths.max() ?? longestNumber)
        let sizes = groups(network, count: clean.count)
        var out = ""
        var group = 0, inGroup = 0
        for digit in clean {
            let size = group < sizes.count ? sizes[group] : 4
            if inGroup == size {
                out.append(" ")
                group += 1
                inGroup = 0
            }
            out.append(digit)
            inGroup += 1
        }
        return out
    }

    /// The Luhn check (ISO/IEC 7812-1) every card number but UnionPay's
    /// passes.
    static func luhn(_ digits: String) -> Bool {
        guard !digits.isEmpty else { return false }
        var sum = 0
        for (index, character) in digits.reversed().enumerated() {
            guard var digit = character.wholeNumberValue else { return false }
            if index % 2 == 1 {
                digit *= 2
                if digit > 9 { digit -= 9 }
            }
            sum += digit
        }
        return sum % 10 == 0
    }

    enum Check: Equatable {
        /// Not complete yet, or a network whose numbers may fail it.
        case none
        case valid
        /// Complete and failing the Luhn check: said, never refused.
        case failsChecksum
    }

    /// What the editor says under a number of one of its network's lengths
    /// (16 or 19 when the network is unknown): it passes the Luhn check, or
    /// it fails it once the number can't grow any more (the network's
    /// longest length) or the person left the field (`finished`). A Visa of
    /// 13 or 16 digits that fails it may still be a 19-digit one being
    /// typed, so nothing is said yet.
    static func check(_ number: String, finished: Bool = false, in table: Table = bundled) -> Check {
        let typed = Self.digits(number)
        let network = detect(typed, in: table).network
        let lengths = network?.lengths ?? [16, 19]
        guard lengths.contains(typed.count) else { return .none }
        if luhn(typed) { return .valid }
        if network?.luhn == false { return .none }
        return finished || typed.count == lengths.max() ? .failsChecksum : .none
    }

    /// «BBVA Visa •••• 4242», «Amex •••• 1005», «Visa •••• 4242»: the title
    /// a new card suggests until the person writes one; nil until the number
    /// has its network's shortest length. A title is overview metadata (the
    /// threat model's A6): any agent with `list` sees it, these four digits
    /// included. They are there for usability, approved by Omar on
    /// 2026-12-08; the threat model's residual risk 146 says so (A6, T20).
    static func suggestedTitle(_ number: String, in table: Table = bundled) -> String? {
        let typed = Self.digits(number)
        let found = detect(typed, in: table)
        guard typed.count >= (found.network?.lengths.min() ?? 12) else { return nil }
        let last = String(typed.suffix(4))
        guard let network = found.network else {
            return String(localized: "Card •••• \(last)", comment: "A new card's title when its network is unknown")
        }
        return [found.bank, network.short, "•••• \(last)"].compactMap { $0 }.joined(separator: " ")
    }

    // MARK: The expiry

    /// A month and a year as people write them: `MM/YY`, `MM/YYYY` (a year
    /// of 2000–2099, as cards print it), `M/YY` or klav-core's `YYYY-MM`
    /// (any four-digit year, as an expiry stored by an import). One
    /// separator, never two in a row.
    static func parseExpiry(_ text: String) -> (year: Int, month: Int)? {
        let trimmed = text.filter { !$0.isWhitespace }
        let parts = trimmed.split(omittingEmptySubsequences: false, whereSeparator: { "/.-".contains($0) })
            .map(String.init)
        guard parts.count == 2, parts.allSatisfy({ !$0.isEmpty && digits($0) == $0 }) else { return nil }
        let month: Int
        let year: Int
        if parts[0].count == 4, parts[1].count == 2 {
            year = Int(parts[0]) ?? 0
            month = Int(parts[1]) ?? 0
        } else if parts[0].count <= 2, parts[1].count == 2 || (parts[1].count == 4 && parts[1].hasPrefix("20")) {
            month = Int(parts[0]) ?? 0
            year = 2000 + (Int(parts[1]) ?? 0) % 100
        } else {
            return nil
        }
        guard (1...12).contains(month) else { return nil }
        return (year, month)
    }

    /// Whether the expiry field holds a year typed first (`2028-12`): no
    /// slash, and a 2 then a 0, which can't start a month.
    static func isYearFirst(_ text: String) -> Bool {
        !text.contains("/") && digits(text).hasPrefix("20")
    }

    /// What the expiry field shows as the person types. Digits only, the
    /// slash after the month (`1228` → `12/28`), a month on its own when its
    /// first digit can't start two (`4` → `04/`, `2` then `8` → `02/8`), and
    /// a four-digit year as its last two (`12/2028` → `12/28`). A year typed
    /// first shows as typed (`2028-1`) until its month is complete, then as
    /// `MM/YY`. `previous` is what the field showed before the keystroke:
    /// deleting the slash takes the month's last digit with it, and a month
    /// of one digit before the slash is padded when the text grows (`1/` →
    /// `01/`) and kept as it is otherwise, so deleting the 2 of `12/28` in
    /// place leaves `1/28` and the next 1 makes `11/28`. A pasted `12/2028`
    /// or `2028-12` becomes `12/28`.
    static func formatExpiry(_ text: String, previous: String = "") -> String {
        let trimmed = text.trimmingCharacters(in: .whitespaces)
        if trimmed.contains(where: { "/.-".contains($0) }), digits(trimmed).count > 4,
           let parsed = parseExpiry(trimmed) {
            return shown(parsed)
        }
        var typed = digits(text)
        let oneDigitMonth = trimmed.first.map { $0.isASCII && $0.isNumber && $0 != "0" } == true
            && trimmed.dropFirst().first.map({ "/.-".contains($0) }) == true
        if previous.hasSuffix("/"), text == String(previous.dropLast()) {
            typed = String(typed.dropLast())
        } else if oneDigitMonth, text.utf16.count > previous.utf16.count {
            // «1/28»: January. Lengths in UTF-16, as the extension's.
            typed = "0" + typed
        } else if oneDigitMonth {
            // Shorter, or the same: deleting the 2 of `12/28` leaves `1/28`
            // for the month's next digit.
            return "\(typed.prefix(1))/\(shortYear(typed.dropFirst()))"
        }
        // A year first: no slash yet, or one typed after the year (`2028/`).
        if typed.hasPrefix("20"), !trimmed.contains("/") || isYearFirst(previous) {
            let year = String(typed.prefix(6))
            if year.count == 6, let month = Int(year.suffix(2)), (1...12).contains(month) {
                return "\(year.suffix(2))/\(year.dropFirst(2).prefix(2))"
            }
            return year.count <= 4 ? year : "\(year.prefix(4))-\(year.dropFirst(4))"
        }
        // Only as typed: a pasted `99/99` or `2812` stays what it says.
        if let first = typed.first?.wholeNumberValue,
           (first >= 3 && typed.count == 1) || (first == 2 && typed.count == 2 && !trimmed.contains("/")) {
            typed = "0" + typed
        }
        guard typed.count >= 2 else { return typed }
        return "\(typed.prefix(2))/\(shortYear(typed.dropFirst(2)))"
    }

    /// The year after the month: two digits, or four while they start with
    /// 20 (`12/202`), shown as their last two once complete.
    private static func shortYear(_ rest: Substring) -> Substring {
        let year = rest.prefix(rest.hasPrefix("20") ? 4 : 2)
        return year.count == 4 ? year.suffix(2) : year
    }

    private static func shown(_ parsed: (year: Int, month: Int)) -> String {
        String(format: "%02ld/%02ld", parsed.month, parsed.year % 100)
    }

    /// `12/28` → `2028-12`, as klav-core keeps it; empty stays empty, and
    /// nil when it isn't a month and a year.
    static func storedExpiry(_ shown: String) -> String? {
        let trimmed = shown.trimmingCharacters(in: .whitespaces)
        if trimmed.isEmpty { return "" }
        guard let parsed = parseExpiry(trimmed) else { return nil }
        return String(format: "%04ld-%02ld", parsed.year, parsed.month)
    }

    /// `2028-12` → `12/28`, for the editor; anything else as it is. A year
    /// outside 2000–2099 shows as its last two digits too, so an edit sends
    /// the expiry only if the person changed what the editor first showed
    /// (`ItemDraft.edit`).
    static func shownExpiry(_ stored: String) -> String {
        guard let parsed = parseExpiry(stored) else { return stored }
        return shown(parsed)
    }

    enum ExpiryState: Equatable {
        /// Empty, or still being typed.
        case none
        /// A month that doesn't exist (`13/28`).
        case invalidMonth
        /// Before this month: said gently, never refused.
        case expired
        case valid
    }

    /// What the editor says under the expiry. A card is good until the end
    /// of its month.
    static func expiryState(_ shown: String, now: Date = Date()) -> ExpiryState {
        let typed = digits(shown)
        if isYearFirst(shown) {
            if typed.count >= 6, let month = Int(typed.dropFirst(4).prefix(2)), !(1...12).contains(month) {
                return .invalidMonth
            }
            return .none
        }
        if typed.count >= 2, let month = Int(typed.prefix(2)), !(1...12).contains(month) { return .invalidMonth }
        guard let parsed = parseExpiry(shown) else { return .none }
        let today = Calendar(identifier: .gregorian).dateComponents([.year, .month], from: now)
        let current = (today.year ?? 0) * 12 + (today.month ?? 0)
        return parsed.year * 12 + parsed.month < current ? .expired : .valid
    }

    // MARK: The verification code

    /// Digits only, as the code is typed: four for American Express, three
    /// for the other networks it knows, and up to four while the number
    /// doesn't say. A code already typed is never cut when the number
    /// changes (`ItemDraft.cardValues`).
    static func formatCvv(_ text: String, number: String, in table: Table = bundled) -> String {
        String(digits(text).prefix(detect(number, in: table).network?.cvv ?? 4))
    }

    /// «4 digits (front)» for American Express, «3 digits» otherwise.
    static func cvvPlaceholder(number: String, in table: Table = bundled) -> String {
        detect(number, in: table).network?.cvv == 4
            ? String(localized: "4 digits (front)", comment: "Placeholder of an American Express card's verification code")
            : String(localized: "3 digits", comment: "Placeholder of a card's verification code")
    }

    /// The network of a code longer than its codes (four digits typed while
    /// the number looked like an American Express, then a Visa): the editor
    /// says so, and leaves the code to the person.
    static func cvvTooLong(_ cvv: String, number: String, in table: Table = bundled) -> Network? {
        guard let network = detect(number, in: table).network, digits(cvv).count > network.cvv else { return nil }
        return network
    }

    // MARK: The cardholder

    /// The names already on the person's cards and addresses, for the
    /// cardholder field: plain values only, never a card's number or code.
    static func holderNames(_ details: [ItemDetail]) -> [String] {
        var seen = Set<String>()
        var names: [String] = []
        for detail in details {
            let plain = Dictionary(detail.fields.filter { !$0.secret }.map { ($0.name, $0.value ?? "") },
                                   uniquingKeysWith: { first, _ in first })
            let name: String
            switch detail.info.kind {
            case .card: name = plain["cardholder"] ?? ""
            case .identity: name = [plain["first_name"], plain["last_name"]].compactMap { $0 }.joined(separator: " ")
            default: continue
            }
            let clean = name.split(whereSeparator: \.isWhitespace).joined(separator: " ")
            guard !clean.isEmpty, seen.insert(clean.lowercased()).inserted else { continue }
            names.append(clean)
        }
        return names
    }

    /// The names on the person's cards and addresses, read through the
    /// engine (off the main thread): the plain fields of up to 30 items, as
    /// the editor reads an item it opens.
    static func readHolderNames(_ engine: VaultEngine) -> [String] {
        let items = (try? engine.items(query: ItemQuery(kinds: [.card, .identity]))) ?? []
        return holderNames(items.filter { $0.kind == .card || $0.kind == .identity }
            .prefix(30)
            .compactMap { try? engine.item(id: $0.id) })
    }

    /// The saved names that start like what was typed, up to three; none
    /// once the field holds one of them exactly.
    static func holderSuggestions(typed: String, names: [String]) -> [String] {
        let wanted = typed.trimmingCharacters(in: .whitespaces).lowercased()
        if names.contains(where: { $0.lowercased() == wanted }) { return [] }
        return Array(names.filter { wanted.isEmpty || $0.lowercased().hasPrefix(wanted) }.prefix(3))
    }
}

/// What the item editor keeps while a card is typed, the same on the
/// iPhone and the Mac: what its fields last showed, whether the person
/// wrote a title, and the names on their cards.
struct CardEditor {
    /// What the card's fields last showed, formatted: the next keystroke
    /// edits it. Never `onChange`'s old value, which is the raw text when
    /// the editor's own reformatting calls it again: after a typed slash,
    /// `12//` became `12/` and then `12/` read as the slash deleted.
    private(set) var shown: [String: String] = [:]
    /// The person wrote a title: a new card's suggestion leaves it alone.
    var titleTyped = false
    /// The names on the person's cards and addresses; nil until read.
    var holderNames: [String]?

    struct Change: Equatable {
        /// What the fields show now, when it isn't what they hold.
        var values: [String: String]?
        /// A new card's title, when its number changed.
        var title: String?
    }

    /// The card's fields after a change, formatted from what they last
    /// showed. Writing `values` back calls this again, which changes
    /// nothing.
    mutating func typed(_ values: [String: String], creating: Bool) -> Change {
        let formatted = ItemDraft.cardValues(values, previous: shown)
        let numberChanged = formatted["number"] != shown["number"]
        shown = formatted
        var change = Change()
        if formatted != values { change.values = formatted }
        if creating, !titleTyped, numberChanged {
            change.title = CardEntry.suggestedTitle(formatted["number"] ?? "") ?? ""
        }
        return change
    }

    /// The fields start over: another kind, or nothing typed yet.
    mutating func forgetTyped() {
        shown = [:]
    }

    /// The title as the person types it.
    mutating func titleChanged(_ title: String) {
        titleTyped = !title.trimmingCharacters(in: .whitespaces).isEmpty
    }
}
