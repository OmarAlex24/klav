import XCTest
@testable import Klav

/// Temporary items on the iPhone (ADR 0056, layer 4): the countdowns and
/// bounds of `ExpiryFormatting`, the editor's «Expiry» (`ExpiryDraft`)
/// and what it sends with `create_item`, the expired state, and the
/// Spanish words. The same helper draws the Mac's; klav-core's own checks
/// are in Rust (`docs/vectores/temporales.json`).
final class ExpiryTests: XCTestCase {
    private let minute = ExpiryFormatting.minuteMs
    private let hour = ExpiryFormatting.hourMs
    private let day = ExpiryFormatting.dayMs
    private let now: Int64 = 1_800_000_000_000

    // MARK: Countdowns

    /// Minutes round up, so it never says «0 min» before it expires; hours
    /// and days round to the nearest, so a new 24-hour item says «24 h».
    func testSpansUseOneUnit() {
        XCTAssertEqual(ExpiryFormatting.span(1), "1 min")
        XCTAssertEqual(ExpiryFormatting.span(42 * minute), "42 min")
        XCTAssertEqual(ExpiryFormatting.span(59 * minute + 1), "1 h")
        XCTAssertEqual(ExpiryFormatting.span(8 * hour), "8 h")
        XCTAssertEqual(ExpiryFormatting.span(24 * hour - 1_000), "24 h")
        XCTAssertEqual(ExpiryFormatting.span(47 * hour + 40 * minute), "48 h")
        XCTAssertEqual(ExpiryFormatting.span(48 * hour), "2 d")
        XCTAssertEqual(ExpiryFormatting.span(7 * day - 1_000), "7 d")
    }

    func testRowsAndBadgesCountDown() {
        XCTAssertEqual(ExpiryFormatting.tag(now + 23 * hour, now: now), "23 h left")
        XCTAssertEqual(ExpiryFormatting.tag(now + 42 * minute, now: now), "42 min left")
        XCTAssertEqual(ExpiryFormatting.tag(now + 6 * day, now: now), "6 d left")
        XCTAssertEqual(ExpiryFormatting.badge(now + 23 * hour, now: now), "Expires in 23 h")
        XCTAssertEqual(ExpiryFormatting.badge(now + 42 * minute, now: now), "Expires in 42 min")
        XCTAssertEqual(ExpiryFormatting.badge(now + 6 * day, now: now), "Expires in 6 d")
        XCTAssertTrue(ExpiryFormatting.detail(now + 7 * hour, now: now).hasPrefix("Expires in 7 h · "))
    }

    /// Expired at the boundary itself (klav-core's inclusive `is_expired`):
    /// the strip says so, and the countdown turns red an hour before.
    func testTheExpiredState() {
        XCTAssertEqual(ExpiryFormatting.state(now, now: now), .expired)
        XCTAssertEqual(ExpiryFormatting.state(now - day, now: now), .expired)
        XCTAssertEqual(ExpiryFormatting.state(now + hour - 1, now: now), .soon)
        XCTAssertEqual(ExpiryFormatting.state(now + hour, now: now), .active)
        XCTAssertEqual(ExpiryFormatting.state(nil, now: now), .permanent)
        XCTAssertEqual(ExpiryFormatting.tag(now, now: now), "Expired")
        XCTAssertEqual(ExpiryFormatting.badge(now, now: now), "Expired")
        XCTAssertTrue(ExpiryFormatting.detail(now, now: now).hasPrefix("Expired · "))
    }

    // MARK: Bounds (ADR 0056 §3)

    func testTheQuickPresetsAreTheAdrs() {
        XCTAssertEqual(ExpiryPreset.allCases, [.permanent, .oneHour, .eightHours, .oneDay, .sevenDays, .custom])
        XCTAssertEqual(ExpiryPreset.quick.map(\.rawValue), ["1h", "8h", "24h", "7d"])
        XCTAssertEqual(ExpiryPreset.quick.compactMap(\.lifetimeMs), [hour, 8 * hour, 24 * hour, 7 * day])
        XCTAssertNil(ExpiryPreset.permanent.lifetimeMs)
        XCTAssertNil(ExpiryPreset.custom.lifetimeMs)
        XCTAssertEqual(ExpiryPreset.oneDay.extendLabel, "+24 hours")
    }

    func testAnExpiryIsBetweenAMinuteAndAYearAway() {
        XCTAssertNotNil(ExpiryFormatting.problem(now, now: now), "strictly after now")
        XCTAssertNotNil(ExpiryFormatting.problem(now + minute - 1, now: now))
        XCTAssertNil(ExpiryFormatting.problem(now + minute, now: now))
        XCTAssertNil(ExpiryFormatting.problem(now + 365 * day, now: now))
        XCTAssertNotNil(ExpiryFormatting.problem(now + 365 * day + 1, now: now))
        let range = ExpiryFormatting.customRange(now: ExpiryFormatting.date(now))
        XCTAssertEqual(ExpiryFormatting.ms(range.lowerBound), now + 2 * minute)
        XCTAssertEqual(ExpiryFormatting.ms(range.upperBound), now + 365 * day - minute)
        let shown = ExpiryFormatting.date(now + 20_000)
        XCTAssertTrue(ExpiryFormatting.customRange(including: shown, now: ExpiryFormatting.date(now)).contains(shown),
                      "the picker never moves a date it already shows")
    }

    /// «Extend…» adds to the expiry, or to now once it passed, and stops a
    /// minute short of 365 days.
    func testExtending() {
        XCTAssertEqual(ExpiryFormatting.extended(now + 2 * hour, by: 8 * hour, now: now), now + 10 * hour)
        XCTAssertEqual(ExpiryFormatting.extended(now - hour, by: hour, now: now), now + hour)
        XCTAssertEqual(ExpiryFormatting.extended(nil, by: 7 * day, now: now), now + 7 * day)
        XCTAssertEqual(ExpiryFormatting.extended(now + 364 * day, by: 7 * day, now: now), now + 365 * day - minute)
    }

    // MARK: The editor

    func testANewTemporaryItemSendsItsExpiry() {
        var draft = ExpiryDraft(original: nil)
        XCTAssertNil(draft.expiresAtMs(now: now), "permanent by default")
        draft.choose(.oneDay, now: now)
        let input = ItemDraft.newItem(kind: .apiKey, title: "Deploy token", project: nil,
                                      specs: ItemDraft.templateFields(.apiKey), typed: ["api_key": "sk"],
                                      site: "", notes: "", expiresAtMs: draft.expiresAtMs(now: now))
        XCTAssertEqual(input.expiresAtMs, now + 24 * hour)
        let permanent = ItemDraft.newItem(kind: .note, title: "Router", project: nil, specs: [], typed: [:],
                                          site: "", notes: "Admin page")
        XCTAssertNil(permanent.expiresAtMs)
    }

    func testEditingKeepsTheItemsOwnExpiryUntilChanged() {
        var draft = ExpiryDraft(original: now + 3 * hour, now: ExpiryFormatting.date(now))
        XCTAssertEqual(draft.preset, .custom)
        XCTAssertFalse(draft.changes(now: now))
        draft.choose(.sevenDays, now: now)
        XCTAssertTrue(draft.changes(now: now))
        XCTAssertEqual(draft.expiresAtMs(now: now), now + 7 * day)
        draft.choose(.permanent, now: now)
        XCTAssertNil(draft.expiresAtMs(now: now))
        XCTAssertTrue(draft.changes(now: now), "making it permanent is a change")
    }

    // MARK: Words

    func testItSpeaksSpanish() throws {
        let es = try XCTUnwrap(Bundle.main.path(forResource: "es", ofType: "lproj").flatMap(Bundle.init(path:)))
        func say(_ key: String) -> String { es.localizedString(forKey: key, value: "MISSING", table: nil) }
        XCTAssertEqual(say("Temporary credential"), "Credencial temporal")
        XCTAssertEqual(say("Make permanent"), "Hacer permanente")
        XCTAssertEqual(say("Extend…"), "Ampliar…")
        XCTAssertEqual(say("+7 days"), "+7 días")
        XCTAssertEqual(say("Expiry"), "Caducidad")
        XCTAssertEqual(say("expiry.in"), "Caduca en %@")
        XCTAssertEqual(say("expiry.expired"), "Caducado")
        XCTAssertEqual(say("Expires: %@"), "Caduca: %@")
        XCTAssertEqual(say("When it expires, Klav deletes it for good; it doesn’t go to the trash."),
                       "Cuando caduca, se borra para siempre: no pasa por la papelera.")
    }
}
