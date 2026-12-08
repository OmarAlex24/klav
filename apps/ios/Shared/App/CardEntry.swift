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
        /// How the number is spaced; nil is groups of four.
        let groups: [Int]?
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
        else { return .empty }
        return table
    }()

    /// What the first digits say.
    struct Detected: Equatable {
        var network: Network?
        var bank: String?
    }

    /// The numbers longer than 19 digits don't exist (ISO/IEC 7812).
    static let longestNumber = 19

    /// The digits of what was typed, nothing else.
    static func digits(_ text: String) -> String {
        String(text.filter { ("0"..."9").contains($0) })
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

    /// `4242424242424242` → `4242 4242 4242 4242`; American Express as it is
    /// printed, `3782 822463 10005`. Digits past the network's longest
    /// number are dropped. Never a space after the last group, so deleting
    /// goes back over the spaces as if they weren't there.
    static func formatNumber(_ text: String, in table: Table = bundled) -> String {
        let network = detect(text, in: table).network
        let clean = digits(text).prefix(network?.lengths.max() ?? longestNumber)
        let sizes = network?.groups ?? []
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

    /// What the editor says under a number once it has one of its network's
    /// lengths (16 or 19 when the network is unknown).
    static func check(_ number: String, in table: Table = bundled) -> Check {
        let typed = Self.digits(number)
        let network = detect(typed, in: table).network
        guard (network?.lengths ?? [16, 19]).contains(typed.count) else { return .none }
        if luhn(typed) { return .valid }
        return network?.luhn == false ? .none : .failsChecksum
    }

    /// «BBVA Visa •••• 4242», «Amex •••• 1005», «Visa •••• 4242»: the title
    /// a new card suggests until the person writes one. The last four
    /// digits are what Klav already shows of a card without asking (the
    /// fill menu's hint); nil until the number is long enough.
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

    /// A month and a year as people write them: `MM/YY`, `MM/YYYY`, `M/YY`
    /// or klav-core's `YYYY-MM`.
    static func parseExpiry(_ text: String) -> (year: Int, month: Int)? {
        let trimmed = text.filter { !$0.isWhitespace }
        let parts = trimmed.split(whereSeparator: { "/.-".contains($0) }).map(String.init)
        guard parts.count == 2, parts.allSatisfy({ !$0.isEmpty && digits($0) == $0 }) else { return nil }
        let month: Int
        var year: Int
        if parts[0].count == 4, parts[1].count == 2 {
            year = Int(parts[0]) ?? 0
            month = Int(parts[1]) ?? 0
        } else if parts[0].count <= 2, parts[1].count == 2 || parts[1].count == 4 {
            month = Int(parts[0]) ?? 0
            year = Int(parts[1]) ?? 0
            if year < 100 { year += 2000 }
        } else {
            return nil
        }
        guard (1...12).contains(month) else { return nil }
        return (year, month)
    }

    /// What the expiry field shows as the person types: digits only, the
    /// slash after the month (`1228` → `12/28`), and a first digit that
    /// can't start a month is its second (`4` → `04/`). `previous` is what
    /// it showed before: deleting the slash takes the month's last digit
    /// with it. A pasted `12/2028` or `2028-12` becomes `12/28`.
    static func formatExpiry(_ text: String, previous: String = "") -> String {
        let trimmed = text.trimmingCharacters(in: .whitespaces)
        if trimmed.contains(where: { "/.-".contains($0) }), digits(trimmed).count > 4,
           let parsed = parseExpiry(trimmed) {
            return String(format: "%02ld/%02ld", parsed.month, parsed.year % 100)
        }
        var typed = digits(text)
        if previous.hasSuffix("/"), text == String(previous.dropLast()) {
            typed = String(typed.dropLast())
        } else if let month = trimmed.first?.wholeNumberValue, month >= 1,
                  trimmed.dropFirst().first.map({ "/.-".contains($0) }) == true {
            // «1/28»: January.
            typed = "0" + typed
        }
        if typed.count == 1, let first = typed.first?.wholeNumberValue, first > 1 { typed = "0" + typed }
        typed = String(typed.prefix(4))
        guard typed.count >= 2 else { return typed }
        return "\(typed.prefix(2))/\(typed.dropFirst(2))"
    }

    /// `12/28` → `2028-12`, as klav-core keeps it; empty stays empty, and
    /// nil when it isn't a month and a year.
    static func storedExpiry(_ shown: String) -> String? {
        let trimmed = shown.trimmingCharacters(in: .whitespaces)
        if trimmed.isEmpty { return "" }
        guard let parsed = parseExpiry(trimmed) else { return nil }
        return String(format: "%04ld-%02ld", parsed.year, parsed.month)
    }

    /// `2028-12` → `12/28`, for the editor; anything else as it is.
    static func shownExpiry(_ stored: String) -> String {
        guard let parsed = parseExpiry(stored) else { return stored }
        return String(format: "%02ld/%02ld", parsed.month, parsed.year % 100)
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
        if typed.count >= 2, let month = Int(typed.prefix(2)), !(1...12).contains(month) { return .invalidMonth }
        guard typed.count == 4, let parsed = parseExpiry(shown) else { return .none }
        let today = Calendar(identifier: .gregorian).dateComponents([.year, .month], from: now)
        let current = (today.year ?? 0) * 12 + (today.month ?? 0)
        return parsed.year * 12 + parsed.month < current ? .expired : .valid
    }

    // MARK: The verification code

    /// Digits only: four for American Express, three for the other networks
    /// it knows, and up to four while the number doesn't say.
    static func formatCvv(_ text: String, number: String, in table: Table = bundled) -> String {
        String(digits(text).prefix(detect(number, in: table).network?.cvv ?? 4))
    }

    /// «4 digits (front)» for American Express, «3 digits» otherwise.
    static func cvvPlaceholder(number: String, in table: Table = bundled) -> String {
        detect(number, in: table).network?.cvv == 4
            ? String(localized: "4 digits (front)", comment: "Placeholder of an American Express card's verification code")
            : String(localized: "3 digits", comment: "Placeholder of a card's verification code")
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

    /// The saved names that start like what was typed, up to three; none
    /// once the field holds one of them exactly.
    static func holderSuggestions(typed: String, names: [String]) -> [String] {
        let wanted = typed.trimmingCharacters(in: .whitespaces).lowercased()
        if names.contains(where: { $0.lowercased() == wanted }) { return [] }
        return Array(names.filter { wanted.isEmpty || $0.lowercased().hasPrefix(wanted) }.prefix(3))
    }
}
