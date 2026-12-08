import XCTest
@testable import Klav

/// A card typed by hand in the item editor (`CardEntry`, `ItemDraft`): the
/// number spaced as printed, its network and bank from the bundled table
/// (never the network), the Luhn check, the expiry as `MM/YY` stored as
/// `YYYY-MM`, the code's length and the names on the person's cards. The
/// same cases as the extension's `test/cardentry.test.ts`.
final class CardEntryTests: XCTestCase {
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
        XCTAssertEqual(CardEntry.label(CardEntry.detect("4555 0252 6018 1597")), "BBVA · Visa")
        XCTAssertEqual(CardEntry.label(CardEntry.detect("5267775260181593")), "Nu · Mastercard")
        XCTAssertEqual(CardEntry.label(CardEntry.detect("4242424242424242")), "Visa")
        XCTAssertEqual(CardEntry.label(CardEntry.detect("378282246310005")), "Amex")
        XCTAssertEqual(CardEntry.label(CardEntry.detect("45550")), "Visa")
        XCTAssertNil(CardEntry.label(CardEntry.detect("9")))
    }

    // MARK: The number

    func testTheNumberIsSpacedAsPrinted() {
        XCTAssertEqual(CardEntry.formatNumber("4242424242424242"), "4242 4242 4242 4242")
        XCTAssertEqual(CardEntry.formatNumber("4242-4242 42a42"), "4242 4242 4242")
        XCTAssertEqual(CardEntry.formatNumber("378282246310005"), "3782 822463 10005")
        XCTAssertEqual(CardEntry.formatNumber("37828224631000599"), "3782 822463 10005")
        XCTAssertEqual(CardEntry.formatNumber("4242424242424242424"), "4242 4242 4242 4242 424")
        XCTAssertEqual(CardEntry.formatNumber("42424242424242424249"), "4242 4242 4242 4242 424")
        XCTAssertEqual(CardEntry.formatNumber("4242"), "4242", "no space after the last group")
        XCTAssertEqual(CardEntry.formatNumber(""), "")
    }

    func testLuhnIsCheckedOnceCompleteAndAFailureIsOnlySaid() {
        XCTAssertTrue(CardEntry.luhn("4242424242424242"))
        XCTAssertFalse(CardEntry.luhn("4242424242424241"))
        XCTAssertEqual(CardEntry.check("4242 4242 4242 4242"), .valid)
        XCTAssertEqual(CardEntry.check("4242 4242 4242 4241"), .failsChecksum)
        XCTAssertEqual(CardEntry.check("4242 4242 4242"), CardEntry.Check.none)
        XCTAssertEqual(CardEntry.check("378282246310005"), .valid)
        XCTAssertEqual(CardEntry.check("378282246310006"), .failsChecksum)
        XCTAssertEqual(CardEntry.check("6200000000000006"), CardEntry.Check.none, "UnionPay numbers may fail it")
        XCTAssertEqual(CardEntry.check("6200000000000005"), .valid)
        XCTAssertEqual(CardEntry.check("9999999999999995"), .valid)
        XCTAssertEqual(CardEntry.check("9999999999999999"), .failsChecksum)
    }

    func testANewCardSuggestsItsTitle() {
        XCTAssertEqual(CardEntry.suggestedTitle("4555025260181597"), "BBVA Visa •••• 1597")
        XCTAssertEqual(CardEntry.suggestedTitle("378282246310005"), "Amex •••• 0005")
        XCTAssertEqual(CardEntry.suggestedTitle("4242424242424242"), "Visa •••• 4242")
        XCTAssertEqual(CardEntry.suggestedTitle("9999999999999995"), String(localized: "Card •••• \("9995")"))
        XCTAssertNil(CardEntry.suggestedTitle("4242 4242 4242"))
    }

    // MARK: The expiry

    func testTheExpiryTakesDigitsAndItsSlash() {
        XCTAssertEqual(CardEntry.formatExpiry("1228"), "12/28")
        XCTAssertEqual(CardEntry.formatExpiry("12"), "12/")
        XCTAssertEqual(CardEntry.formatExpiry("1"), "1")
        XCTAssertEqual(CardEntry.formatExpiry("4"), "04/")
        XCTAssertEqual(CardEntry.formatExpiry("12", previous: "12/"), "1", "deleting the slash takes the digit before it")
        XCTAssertEqual(CardEntry.formatExpiry("12//"), "12/")
        XCTAssertEqual(CardEntry.formatExpiry("12/289"), "12/28")
        XCTAssertEqual(CardEntry.formatExpiry("ab"), "")
        XCTAssertEqual(CardEntry.formatExpiry("1/28"), "01/28")
        XCTAssertEqual(CardEntry.formatExpiry("12/2028"), "12/28")
        XCTAssertEqual(CardEntry.formatExpiry("2028-12"), "12/28")
    }

    func testTheExpiryIsKeptAsYearAndMonth() {
        XCTAssertEqual(CardEntry.storedExpiry("12/28"), "2028-12")
        XCTAssertEqual(CardEntry.storedExpiry("7/29"), "2029-07")
        XCTAssertEqual(CardEntry.storedExpiry("07/2031"), "2031-07")
        XCTAssertEqual(CardEntry.storedExpiry("2031-07"), "2031-07")
        XCTAssertEqual(CardEntry.storedExpiry("  "), "")
        XCTAssertNil(CardEntry.storedExpiry("13/28"))
        XCTAssertNil(CardEntry.storedExpiry("12/2"))
        XCTAssertNil(CardEntry.parseExpiry("00/28"))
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
    }

    // MARK: The code and the cardholder

    func testTheCodeFollowsTheNetwork() {
        XCTAssertEqual(CardEntry.formatCvv("12a345", number: "3782"), "1234")
        XCTAssertEqual(CardEntry.formatCvv("1234", number: "4242"), "123")
        XCTAssertEqual(CardEntry.formatCvv("12345", number: ""), "1234")
        XCTAssertEqual(CardEntry.cvvPlaceholder(number: "3782"), String(localized: "4 digits (front)"))
        XCTAssertEqual(CardEntry.cvvPlaceholder(number: "4242"), String(localized: "3 digits"))
    }

    func testTheCardholderNamesComeFromPlainFieldsOnly() {
        func detail(_ kind: Kind, _ fields: [FieldInfo]) -> ItemDetail {
            let info = ItemInfo(id: UUID().uuidString, reference: "klav://Personal/General/x", vaultId: "v1",
                                vault: "Personal", projectId: "p1", project: "General", kind: kind, title: "x",
                                username: nil, urls: [], tags: [], version: 1, updatedAt: 0, trashed: false)
            return ItemDetail(info: info, fields: fields, hasNotes: false, hasTotp: false, attachments: [])
        }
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
        XCTAssertEqual(ItemDraft.cardProblem(kind: .card, values: ["expiry": "1"]),
                       String(localized: "Write the expiry date as it is on the card: MM/YY."))
        XCTAssertEqual(ItemDraft.cardProblem(kind: .card, values: ["expiry": "13/28"]),
                       String(localized: "Write the expiry date as it is on the card: MM/YY."))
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
        typed["number"] = "4111 1111 1111 1111"
        let changed = ItemDraft.edit(of: detail, title: detail.info.title, specs: specs, typed: typed,
                                     site: "", notes: "", notesBefore: nil)
        XCTAssertEqual(changed.set, [FieldEdit(name: "number", value: "4111111111111111"),
                                     FieldEdit(name: "expiry", value: "2030-09")])
    }

    func testTheCardWordsSpeakSpanish() throws {
        let es = try XCTUnwrap(Bundle(for: MacModel.self).path(forResource: "es", ofType: "lproj").flatMap(Bundle.init(path:)))
        for key in ["MM/YY", "3 digits", "4 digits (front)", "Card •••• %@", "Card: %@", "The number looks right.",
                    "This number doesn’t pass the card check: look for a typo. You can still save it.",
                    "The month goes from 01 to 12.", "This card expired in %@. You can still save it.",
                    "Saved names:", "Use %@ as the cardholder name",
                    "Write the expiry date as it is on the card: MM/YY."] {
            XCTAssertNotEqual(es.localizedString(forKey: key, value: "∅", table: nil), "∅", key)
        }
    }
}
