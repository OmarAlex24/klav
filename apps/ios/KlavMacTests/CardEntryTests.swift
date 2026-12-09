import XCTest
@testable import Klav

/// A card typed by hand in the item editor (`CardEntry`, `CardEditor`,
/// `ItemDraft`): the number spaced as printed, its network and bank from
/// the bundled table (never the network), the Luhn check, the expiry as
/// `MM/YY` stored as `YYYY-MM`, the code's length and the names on the
/// person's cards. The same cases as the extension's
/// `test/cardentry.test.ts`. Whole numbers are published test numbers
/// (Stripe's, the networks'); a bank is checked on its BIN alone, or on a
/// test BIN mapped to a made-up bank, never on a number that could be
/// someone's card.
final class CardEntryTests: XCTestCase {
    /// The bundled networks with one made-up bank on Stripe's test BIN.
    private let testTable = CardEntry.Table(networks: CardEntry.bundled.networks,
                                            issuers: [CardEntry.Issuer(name: "Test Bank", prefixes: ["424242"])])

    /// The editor's loop as SwiftUI runs it: each key changes the field's
    /// text («⌫» deletes its last character), `onChange` formats the values,
    /// and writing the result back calls `onChange` again.
    private func keys(_ keys: String, into field: String, editor: inout CardEditor, values: inout [String: String]) {
        for key in keys {
            var text = values[field] ?? ""
            if key == "⌫" { text = String(text.dropLast()) } else { text.append(key) }
            values[field] = text
            settle(editor: &editor, values: &values)
        }
    }

    private func settle(editor: inout CardEditor, values: inout [String: String]) {
        var change = editor.typed(values, creating: true)
        var rounds = 0
        while let shown = change.values, rounds < 3 {
            values = shown
            change = editor.typed(values, creating: true)
            rounds += 1
        }
        XCTAssertNil(change.values, "writing the formatted values back changes nothing")
    }

    private func typedExpiry(_ keys: String) -> String? {
        var editor = CardEditor()
        var values: [String: String] = [:]
        self.keys(keys, into: "expiry", editor: &editor, values: &values)
        return values["expiry"]
    }

    // MARK: The table

    func testTheBundledTableHasTheNetworksAndEachBinOnce() {
        let table = CardEntry.bundled
        XCTAssertEqual(table.networks.map(\.id), ["visa", "mastercard", "amex", "discover", "diners", "jcb", "unionpay", "carnet"])
        var seen = Set<String>()
        for issuer in table.issuers {
            for bin in issuer.prefixes {
                XCTAssertEqual(bin.count, 6, "\(issuer.name) \(bin)")
                XCTAssertEqual(CardEntry.digits(bin), bin)
                XCTAssertTrue(seen.insert(bin).inserted, "\(bin) twice")
                XCTAssertNotNil(CardEntry.detect(bin, in: table).network, bin)
            }
        }
        for bank in ["BBVA", "Banamex", "Santander", "Banorte", "HSBC", "Scotiabank", "Nu", "Klar", "Stori",
                     "Mercado Pago", "Chase", "Capital One", "Citi", "Bank of America"] {
            XCTAssertTrue(table.issuers.contains { $0.name == bank }, bank)
        }
    }

    func testPrefixesAndRanges() {
        XCTAssertTrue(CardEntry.matches("4", "4242"))
        XCTAssertTrue(CardEntry.matches("2221-2720", "2500"))
        XCTAssertFalse(CardEntry.matches("2221-2720", "2721"))
        XCTAssertFalse(CardEntry.matches("2221-2720", "22"))
        XCTAssertFalse(CardEntry.matches("51-55", "5"))
    }

    func testOnlyAsciiDigitsCount() {
        XCTAssertEqual(CardEntry.digits("4️⃣2 ４2-a"), "422", "a keycap leaves its digit, a full-width one nothing")
        XCTAssertEqual(CardEntry.formatNumber("4️⃣242 4242"), "4242 4242")
    }

    // MARK: The network and the bank

    func testTheNetworkComesFromTheFirstDigits() {
        let cases: [(String, String?)] = [
            ("4242", "visa"), ("5555", "mastercard"), ("2223", "mastercard"), ("3782", "amex"), ("3412", "amex"),
            ("6011", "discover"), ("6500", "discover"), ("3056", "diners"), ("3566", "jcb"), ("6200", "unionpay"),
            ("506300", "carnet"), ("627535", "carnet"), ("3", nil), ("9999", nil), ("", nil),
        ]
        for (digits, network) in cases {
            XCTAssertEqual(CardEntry.detect(digits).network?.id, network, digits)
        }
    }

    func testTheBankComesFromTheBinAndOnlyWithANetwork() {
        XCTAssertEqual(CardEntry.label(CardEntry.detect("4555 02")), "BBVA · Visa")
        XCTAssertEqual(CardEntry.label(CardEntry.detect("526777")), "Nu · Mastercard")
        XCTAssertEqual(CardEntry.label(CardEntry.detect("4242424242424242")), "Visa")
        XCTAssertEqual(CardEntry.label(CardEntry.detect("4242424242424242", in: testTable)), "Test Bank · Visa")
        XCTAssertEqual(CardEntry.label(CardEntry.detect("378282246310005")), "Amex")
        XCTAssertEqual(CardEntry.label(CardEntry.detect("45550")), "Visa")
        XCTAssertNil(CardEntry.label(CardEntry.detect("9")))
    }

    // MARK: The number

    func testTheNumberIsSpacedAsPrinted() {
        XCTAssertEqual(CardEntry.formatNumber("4242424242424242"), "4242 4242 4242 4242")
        XCTAssertEqual(CardEntry.formatNumber("4242-4242 42a42"), "4242 4242 4242")
        XCTAssertEqual(CardEntry.formatNumber("4222222222222"), "4222 2222 2222 2", "a 13-digit Visa")
        XCTAssertEqual(CardEntry.formatNumber("378282246310005"), "3782 822463 10005")
        XCTAssertEqual(CardEntry.formatNumber("3782822463"), "3782 822463", "American Express while typed")
        XCTAssertEqual(CardEntry.formatNumber("37828224631000599"), "3782 822463 10005")
        XCTAssertEqual(CardEntry.formatNumber("36227206271667"), "3622 720627 1667", "a 14-digit Diners Club")
        XCTAssertEqual(CardEntry.formatNumber("3056930009020004"), "3056 9300 0902 0004", "a 16-digit Diners Club")
        XCTAssertEqual(CardEntry.formatNumber("4242424242424242424"), "4242 4242 4242 4242 424")
        XCTAssertEqual(CardEntry.formatNumber("42424242424242424249"), "4242 4242 4242 4242 424")
        XCTAssertEqual(CardEntry.formatNumber("4242"), "4242", "no space after the last group")
        XCTAssertEqual(CardEntry.formatNumber(""), "")
    }

    func testLuhnWaitsUntilTheNumberCantGrowOrThePersonLeavesIt() {
        XCTAssertTrue(CardEntry.luhn("4242424242424242"))
        XCTAssertFalse(CardEntry.luhn("4242424242424241"))
        XCTAssertEqual(CardEntry.check("4242 4242 4242 4242"), .valid)
        XCTAssertEqual(CardEntry.check("4222222222222"), .valid, "a 13-digit Visa")
        // A 16-digit Visa that fails may still be a 19-digit one being typed.
        XCTAssertEqual(CardEntry.check("4242 4242 4242 4241"), CardEntry.Check.none)
        XCTAssertEqual(CardEntry.check("4242 4242 4242 4241", finished: true), .failsChecksum)
        XCTAssertEqual(CardEntry.check("4242 4242 4242 4242 421"), .failsChecksum, "19 digits: it can't grow")
        XCTAssertEqual(CardEntry.check("4242 4242 4242"), CardEntry.Check.none)
        XCTAssertEqual(CardEntry.check("4242 4242 4242", finished: true), CardEntry.Check.none, "not a Visa length")
        XCTAssertEqual(CardEntry.check("378282246310005"), .valid)
        XCTAssertEqual(CardEntry.check("378282246310006"), .failsChecksum)
        // Diners Club: 14 digits may become 16; 15 is no Diners length.
        XCTAssertEqual(CardEntry.check("36227206271667"), .valid)
        XCTAssertEqual(CardEntry.check("36227206271668"), CardEntry.Check.none)
        XCTAssertEqual(CardEntry.check("362272062716671"), CardEntry.Check.none)
        XCTAssertEqual(CardEntry.check("3056930009020004"), .valid)
        XCTAssertEqual(CardEntry.check("6200000000000006"), CardEntry.Check.none, "UnionPay numbers may fail it")
        XCTAssertEqual(CardEntry.check("6200000000000006", finished: true), CardEntry.Check.none)
        XCTAssertEqual(CardEntry.check("6200000000000005"), .valid)
        XCTAssertEqual(CardEntry.check("9999999999999995"), .valid)
        XCTAssertEqual(CardEntry.check("9999999999999999"), CardEntry.Check.none)
        XCTAssertEqual(CardEntry.check("9999999999999999", finished: true), .failsChecksum)
    }

    func testANewCardSuggestsItsTitle() {
        XCTAssertEqual(CardEntry.suggestedTitle("4242424242424242", in: testTable), "Test Bank Visa •••• 4242")
        XCTAssertEqual(CardEntry.suggestedTitle("378282246310005"), "Amex •••• 0005")
        XCTAssertEqual(CardEntry.suggestedTitle("4242424242424242"), "Visa •••• 4242")
        XCTAssertEqual(CardEntry.suggestedTitle("4222222222222"), "Visa •••• 2222", "13 digits are a Visa")
        XCTAssertEqual(CardEntry.suggestedTitle("9999999999999995"), String(localized: "Card •••• \("9995")"))
        XCTAssertNil(CardEntry.suggestedTitle("4242 4242 4242"))
    }

    // MARK: The expiry

    func testTheExpiryTakesDigitsAndItsSlash() {
        XCTAssertEqual(CardEntry.formatExpiry("1228"), "12/28")
        XCTAssertEqual(CardEntry.formatExpiry("12"), "12/")
        XCTAssertEqual(CardEntry.formatExpiry("1"), "1")
        XCTAssertEqual(CardEntry.formatExpiry("4"), "04/")
        XCTAssertEqual(CardEntry.formatExpiry("2"), "2", "a 2 may start a year")
        XCTAssertEqual(CardEntry.formatExpiry("28"), "02/8")
        XCTAssertEqual(CardEntry.formatExpiry("99/99"), "99/99", "a pasted month that doesn't exist stays, and is said")
        XCTAssertEqual(CardEntry.formatExpiry("2812"), "28/12")
        XCTAssertEqual(CardEntry.formatExpiry("12", previous: "12/"), "1", "deleting the slash takes the digit before it")
        XCTAssertEqual(CardEntry.formatExpiry("12//", previous: "12/"), "12/", "a typed slash isn't a deleted one")
        XCTAssertEqual(CardEntry.formatExpiry("12/289"), "12/28")
        XCTAssertEqual(CardEntry.formatExpiry("ab"), "")
        XCTAssertEqual(CardEntry.formatExpiry("1/28"), "01/28")
        XCTAssertEqual(CardEntry.formatExpiry("12/202"), "12/202", "a four-digit year on its way")
        XCTAssertEqual(CardEntry.formatExpiry("12/2028"), "12/28")
        XCTAssertEqual(CardEntry.formatExpiry("122028"), "12/28")
        XCTAssertEqual(CardEntry.formatExpiry("2028-12"), "12/28")
        XCTAssertEqual(CardEntry.formatExpiry("2028"), "2028", "a year first")
        XCTAssertEqual(CardEntry.formatExpiry("20281"), "2028-1")
        XCTAssertEqual(CardEntry.formatExpiry("202813"), "2028-13")
    }

    /// Typed key by key through the editor's loop, slashes and all: the
    /// formatting's own write calls `onChange` again with the raw text as
    /// its old value, which once read `12/` after `12//` as a deleted slash.
    func testTheExpiryTypedKeyByKeyThroughTheEditor() {
        XCTAssertEqual(typedExpiry("12/28"), "12/28")
        XCTAssertEqual(typedExpiry("4/28"), "04/28")
        XCTAssertEqual(typedExpiry("1/28"), "01/28")
        XCTAssertEqual(typedExpiry("1228"), "12/28")
        XCTAssertEqual(typedExpiry("12/2028"), "12/28")
        XCTAssertEqual(typedExpiry("2028-12"), "12/28")
        XCTAssertEqual(typedExpiry("2028/12"), "12/28")
        XCTAssertEqual(typedExpiry("12⌫"), "1")
        XCTAssertEqual(typedExpiry("12/28⌫⌫⌫"), "1")
        XCTAssertEqual(typedExpiry("2028-1⌫"), "2028")
        // An incomplete year is never saved as another one.
        XCTAssertEqual(typedExpiry("12/202"), "12/202")
        XCTAssertNil(CardEntry.storedExpiry("12/202"))
        XCTAssertNil(CardEntry.storedExpiry("2028-1"))
    }

    /// `12/28` with the caret after the 2: Backspace leaves `1/28`, and a 1
    /// there makes `11/28`, never `01/28` and then `01/12`. Growing still
    /// pads a month of one digit, typed key by key or pasted.
    func testAMonthOfOneDigitIsPaddedOnlyAsTheFieldGrows() {
        XCTAssertEqual(CardEntry.formatExpiry("1/28", previous: "12/28"), "1/28")
        XCTAssertEqual(CardEntry.formatExpiry("1/28", previous: "11/28"), "1/28")
        XCTAssertEqual(CardEntry.formatExpiry("1/28", previous: "1/28"), "1/28")
        XCTAssertEqual(CardEntry.formatExpiry("11/28", previous: "1/28"), "11/28")
        XCTAssertEqual(CardEntry.formatExpiry("1/2", previous: "1/28"), "1/2")
        XCTAssertEqual(CardEntry.formatExpiry("1/", previous: "1/2"), "1/")
        XCTAssertEqual(CardEntry.storedExpiry("1/28"), "2028-01")
        // Through the editor's loop, as SwiftUI writes the text back.
        var editor = CardEditor()
        var values: [String: String] = [:]
        keys("1228", into: "expiry", editor: &editor, values: &values)
        XCTAssertEqual(values["expiry"], "12/28")
        values["expiry"] = "1/28"
        settle(editor: &editor, values: &values)
        XCTAssertEqual(values["expiry"], "1/28")
        values["expiry"] = "11/28"
        settle(editor: &editor, values: &values)
        XCTAssertEqual(values["expiry"], "11/28")
        XCTAssertEqual(typedExpiry("1/"), "01/")
        XCTAssertEqual(typedExpiry("4/28"), "04/28")
        XCTAssertEqual(typedExpiry("1/28"), "01/28")
        XCTAssertEqual(CardEntry.formatExpiry("1/28"), "01/28")
    }

    func testTheExpiryIsKeptAsYearAndMonth() {
        XCTAssertEqual(CardEntry.storedExpiry("12/28"), "2028-12")
        XCTAssertEqual(CardEntry.storedExpiry("7/29"), "2029-07")
        XCTAssertEqual(CardEntry.storedExpiry("07/2031"), "2031-07")
        XCTAssertEqual(CardEntry.storedExpiry("2031-07"), "2031-07")
        XCTAssertEqual(CardEntry.storedExpiry("  "), "")
        XCTAssertNil(CardEntry.storedExpiry("13/28"))
        XCTAssertNil(CardEntry.storedExpiry("12/2"))
        XCTAssertNil(CardEntry.storedExpiry("12//28"))
        XCTAssertNil(CardEntry.storedExpiry("/12/28"))
        XCTAssertNil(CardEntry.storedExpiry("12/28/"))
        XCTAssertNil(CardEntry.parseExpiry("00/28"))
        // A four-digit year as cards print it is 2000–2099; klav-core's own
        // form keeps any, in four digits as the extension does.
        XCTAssertNil(CardEntry.storedExpiry("01/0206"))
        XCTAssertNil(CardEntry.storedExpiry("12/1999"))
        XCTAssertEqual(CardEntry.storedExpiry("01/2099"), "2099-01")
        XCTAssertEqual(CardEntry.storedExpiry("0206-01"), "0206-01")
        XCTAssertEqual(CardEntry.storedExpiry("1999-12"), "1999-12")
        XCTAssertEqual(CardEntry.shownExpiry("2029-08"), "08/29")
        XCTAssertEqual(CardEntry.shownExpiry(""), "")
    }

    func testTheExpirySaysAMonthThatDoesNotExistAndACardThatExpired() throws {
        let now = try XCTUnwrap(Calendar(identifier: .gregorian).date(from: DateComponents(year: 2026, month: 12, day: 8)))
        XCTAssertEqual(CardEntry.expiryState("13", now: now), .invalidMonth)
        XCTAssertEqual(CardEntry.expiryState("00/2", now: now), .invalidMonth)
        XCTAssertEqual(CardEntry.expiryState("11/26", now: now), .expired)
        XCTAssertEqual(CardEntry.expiryState("12/26", now: now), .valid, "good until the end of its month")
        XCTAssertEqual(CardEntry.expiryState("01/27", now: now), .valid)
        XCTAssertEqual(CardEntry.expiryState("1", now: now), CardEntry.ExpiryState.none)
        XCTAssertEqual(CardEntry.expiryState("2028", now: now), CardEntry.ExpiryState.none, "a year first, on its way")
        XCTAssertEqual(CardEntry.expiryState("2028-13", now: now), .invalidMonth)
        XCTAssertEqual(CardEntry.expiryState("12/202", now: now), CardEntry.ExpiryState.none)
    }

    // MARK: The code and the cardholder

    func testTheCodeFollowsTheNetworkAsItIsTyped() {
        XCTAssertEqual(CardEntry.formatCvv("12a345", number: "3782"), "1234")
        XCTAssertEqual(CardEntry.formatCvv("1234", number: "4242"), "123")
        XCTAssertEqual(CardEntry.formatCvv("12345", number: ""), "1234")
        XCTAssertEqual(CardEntry.cvvPlaceholder(number: "3782"), String(localized: "4 digits (front)"))
        XCTAssertEqual(CardEntry.cvvPlaceholder(number: "4242"), String(localized: "3 digits"))
    }

    /// A number that turns from American Express into Visa never cuts the
    /// code already typed: the editor says so, and typing in the code again
    /// applies the Visa's length.
    func testANewNumberNeverCutsTheCode() {
        var editor = CardEditor()
        var values: [String: String] = [:]
        keys("378282246310005", into: "number", editor: &editor, values: &values)
        keys("1234", into: "cvv", editor: &editor, values: &values)
        XCTAssertEqual(values["cvv"], "1234")
        XCTAssertNil(CardEntry.cvvTooLong("1234", number: values["number"] ?? ""))
        values["number"] = "4242424242424242"
        settle(editor: &editor, values: &values)
        XCTAssertEqual(values["number"], "4242 4242 4242 4242")
        XCTAssertEqual(values["cvv"], "1234", "kept")
        XCTAssertEqual(CardEntry.cvvTooLong(values["cvv"] ?? "", number: values["number"] ?? "")?.short, "Visa")
        keys("⌫", into: "cvv", editor: &editor, values: &values)
        XCTAssertEqual(values["cvv"], "123")
        keys("4", into: "cvv", editor: &editor, values: &values)
        XCTAssertEqual(values["cvv"], "123", "a Visa's code has 3 digits")
    }

    func testANewCardsTitleFollowsItsNumberUntilThePersonWritesOne() {
        var editor = CardEditor()
        var values: [String: String] = ["number": "378282246310005"]
        XCTAssertEqual(editor.typed(values, creating: true).title, "Amex •••• 0005")
        XCTAssertNil(editor.typed(["number": "3782 822463 10005"], creating: true).title, "the same number")
        XCTAssertNil(editor.typed(["number": "4242424242424242"], creating: false).title, "an edit keeps its title")
        editor.titleChanged("Travel")
        values["number"] = "5555555555554444"
        XCTAssertNil(editor.typed(values, creating: true).title, "a title the person wrote stays")
    }

    func testTheCardholderNamesComeFromPlainFieldsOnly() {
        func field(_ name: String, _ value: String?, secret: Bool = false) -> FieldInfo {
            FieldInfo(name: name, label: name, kind: secret ? .concealed : .text, secret: secret,
                      filled: value != nil, value: value)
        }
        let names = CardEntry.holderNames([
            detail(.card, [field("cardholder", "Ana  López"), field("number", nil, secret: true)]),
            detail(.identity, [field("first_name", "Ana"), field("last_name", "López")]),
            detail(.identity, [field("first_name", "Luis")]),
            detail(.card, [field("cardholder", "hidden", secret: true)]),
            detail(.login, [field("username", "ana")]),
        ])
        XCTAssertEqual(names, ["Ana López", "Luis"])
        XCTAssertEqual(CardEntry.holderSuggestions(typed: "", names: names), ["Ana López", "Luis"])
        XCTAssertEqual(CardEntry.holderSuggestions(typed: "lu", names: names), ["Luis"])
        XCTAssertEqual(CardEntry.holderSuggestions(typed: "Ana López", names: names), [], "already chosen")
        let engine = SampleEngine(locked: false, touchID: true, signedOut: false, deletion: "")
        XCTAssertEqual(CardEntry.readHolderNames(engine), ["Ana López"], "the sample's card and its address")
    }

    private func detail(_ kind: Kind, _ fields: [FieldInfo]) -> ItemDetail {
        let info = ItemInfo(id: UUID().uuidString, reference: "klav://Personal/General/x", vaultId: "v1",
                            vault: "Personal", projectId: "p1", project: "General", kind: kind, title: "x",
                            username: nil, urls: [], tags: [], version: 1, updatedAt: 0, trashed: false)
        return ItemDetail(info: info, fields: fields, hasNotes: false, hasTotp: false, attachments: [])
    }

    // MARK: ItemDraft

    func testANewCardIsSentAsKlavCoreKeepsIt() {
        let specs = ItemDraft.templateFields(.card)
        XCTAssertEqual(specs.first { $0.name == "expiry" }?.placeholder, String(localized: "MM/YY"))
        XCTAssertEqual(ItemDraft.cardFields(specs, values: ["number": "3782"]).first { $0.name == "cvv" }?.placeholder,
                       String(localized: "4 digits (front)"))
        let shown = ItemDraft.cardValues(["number": "4242424242424241", "expiry": "1231", "cvv": "1234"], previous: [:])
        XCTAssertEqual(shown, ["number": "4242 4242 4242 4241", "expiry": "12/31", "cvv": "123"])
        XCTAssertNil(ItemDraft.cardProblem(kind: .card, values: shown), "a failing checksum is said, not refused")
        let input = ItemDraft.newItem(kind: .card, title: "Visa •••• 4241", project: nil, specs: specs,
                                      typed: shown.merging(["cardholder": "Ana López"]) { $1 }, site: "", notes: "")
        XCTAssertEqual(input.fields, [FieldEdit(name: "cardholder", value: "Ana López"),
                                      FieldEdit(name: "number", value: "4242424242424241"),
                                      FieldEdit(name: "expiry", value: "2031-12"),
                                      FieldEdit(name: "cvv", value: "123")])
        let wrong = String(localized: "Write the expiry date as it is on the card: MM/YY.")
        for expiry in ["1", "13/28", "12/202", "2028-1"] {
            XCTAssertEqual(ItemDraft.cardProblem(kind: .card, values: ["expiry": expiry]), wrong, expiry)
        }
        XCTAssertNil(ItemDraft.cardProblem(kind: .login, values: ["expiry": "1"]))
    }

    func testEditingACardShowsItsExpiryAsPrintedAndSendsOnlyWhatChanged() throws {
        let engine = SampleEngine(locked: false, touchID: true, signedOut: false, deletion: "")
        let detail = try engine.item(id: "i-visa")
        let specs = ItemDraft.editFields(detail)
        var typed = ItemDraft.plainValues(detail)
        XCTAssertEqual(typed["expiry"], "08/29")
        let same = ItemDraft.edit(of: detail, title: detail.info.title, specs: specs, typed: typed,
                                  site: "", notes: "", notesBefore: nil)
        XCTAssertEqual(same.set, [], "08/29 is the 2029-08 it has")
        typed["expiry"] = "09/30"
        typed["number"] = "4242 4242 4242 4242"
        let changed = ItemDraft.edit(of: detail, title: detail.info.title, specs: specs, typed: typed,
                                     site: "", notes: "", notesBefore: nil)
        XCTAssertEqual(changed.set, [FieldEdit(name: "number", value: "4242424242424242"),
                                     FieldEdit(name: "expiry", value: "2030-09")])
    }

    /// An expiry the editor can't show exactly (a year outside 2000–2099)
    /// is never rewritten by an edit that didn't touch it.
    func testAnUntouchedExpiryOutsideThisCenturyStaysAsItIs() {
        for stored in ["1999-12", "2100-01"] {
            let item = detail(.card, [FieldInfo(name: "expiry", label: "Expiry date", kind: .monthYear, secret: false,
                                                  filled: true, value: stored)])
            let specs = ItemDraft.editFields(item)
            var editor = CardEditor()
            var typed = ItemDraft.plainValues(item)
            settle(editor: &editor, values: &typed)
            let untouched = ItemDraft.edit(of: item, title: item.info.title, specs: specs, typed: typed,
                                           site: "", notes: "", notesBefore: nil)
            XCTAssertEqual(untouched.set, [], stored)
            typed["expiry"] = "01/30"
            let changed = ItemDraft.edit(of: item, title: item.info.title, specs: specs, typed: typed,
                                         site: "", notes: "", notesBefore: nil)
            XCTAssertEqual(changed.set, [FieldEdit(name: "expiry", value: "2030-01")], stored)
        }
    }

    func testTheCardWordsSpeakSpanish() throws {
        let es = try XCTUnwrap(Bundle(for: MacModel.self).path(forResource: "es", ofType: "lproj").flatMap(Bundle.init(path:)))
        for key in ["MM/YY", "3 digits", "4 digits (front)", "Card •••• %@", "Card: %@", "The number looks right.",
                    "This number doesn’t pass the card check: look for a typo. You can still save it.",
                    "The month goes from 01 to 12.", "This card expired in %@. You can still save it.",
                    "%@ codes have 3 digits.", "Saved names:", "Use %@ as the cardholder name",
                    "Write the expiry date as it is on the card: MM/YY."] {
            XCTAssertNotEqual(es.localizedString(forKey: key, value: "∅", table: nil), "∅", key)
        }
        XCTAssertTrue(es.localizedString(forKey: "This card expired in %@. You can still save it.", value: "∅", table: nil)
            .contains("caducó"), "the editor's word for an expiry")
    }
}
