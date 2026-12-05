import XCTest
@testable import Klav

/// The sample's temporary API key, Northflank, which Sentinel holds.
private let northflank = "i-nf"

/// Temporary items on the Mac (ADR 0056, layer 4): `ExpiryFormatting`'s
/// boundary, bounds and countdowns; the editor's `ExpiryDraft`; and
/// creating, extending, making permanent and an expired item over the
/// sample engine, which refuses what klavd refuses. No klavd: its own
/// checks are tested in Rust (`crates/klav-ffi/tests/daemon.rs`).
@MainActor
final class TemporaryItemTests: XCTestCase {
    private let minute = ExpiryFormatting.minuteMs
    private let hour = ExpiryFormatting.hourMs
    private let day = ExpiryFormatting.dayMs
    private let now: Int64 = 1_800_000_000_000

    private func settle(until done: @escaping @MainActor () -> Bool) async throws {
        for _ in 0..<100 where !done() {
            try await Task.sleep(for: .milliseconds(30))
        }
        XCTAssertTrue(done(), "timed out")
    }

    /// Unlocked, with the vault's snapshot read.
    private func loaded() async throws -> (MacModel, SampleEngine) {
        let engine = SampleEngine(locked: false, touchID: true, signedOut: false, deletion: "")
        let model = MacModel.sample(engine)
        model.refresh()
        try await settle { model.phase == .unlocked && model.vaultCurrent }
        return (model, engine)
    }

    private func apiKey(_ title: String, expiresAtMs: Int64?) -> NewItemInput {
        ItemDraft.newItem(kind: .apiKey, title: title, project: nil, specs: ItemDraft.templateFields(.apiKey),
                          typed: ["api_key": "sk-sample"], site: "", notes: "", expiresAtMs: expiresAtMs)
    }

    // MARK: ExpiryFormatting

    /// klav-core's `is_expired`: expired at the boundary itself, never when
    /// permanent; red under an hour.
    func testTheBoundaryIsInclusive() {
        XCTAssertEqual(ExpiryFormatting.state(nil, now: now), .permanent)
        XCTAssertEqual(ExpiryFormatting.state(now, now: now), .expired)
        XCTAssertEqual(ExpiryFormatting.state(now + 1, now: now), .soon)
        XCTAssertEqual(ExpiryFormatting.state(now + hour, now: now), .active)
        XCTAssertTrue(ExpiryFormatting.isExpired(now, now: now))
        XCTAssertFalse(ExpiryFormatting.isExpired(now + 1, now: now))
        XCTAssertFalse(ExpiryFormatting.isExpired(nil, now: now))
    }

    /// A row's tag and the detail's badge, in one unit.
    func testCountdownsUseOneUnit() {
        XCTAssertEqual(ExpiryFormatting.tag(now + 7 * hour, now: now), "7 h left")
        XCTAssertEqual(ExpiryFormatting.tag(now + 42 * minute, now: now), "42 min left")
        XCTAssertEqual(ExpiryFormatting.tag(now + 6 * day, now: now), "6 d left")
        XCTAssertEqual(ExpiryFormatting.tag(now, now: now), "Expired")
        XCTAssertEqual(ExpiryFormatting.badge(now + 23 * hour, now: now), "Expires in 23 h")
        XCTAssertEqual(ExpiryFormatting.badge(now - 1, now: now), "Expired")
    }

    /// At least a minute and at most 365 days away, as klav-core checks;
    /// every quick preset fits, and «Extend…» never goes past the limit.
    func testNewExpiriesStayWithinKlavCoresBounds() {
        XCTAssertNil(ExpiryFormatting.problem(now + minute, now: now))
        XCTAssertNotNil(ExpiryFormatting.problem(now + minute - 1, now: now))
        XCTAssertNil(ExpiryFormatting.problem(now + 365 * day, now: now))
        XCTAssertNotNil(ExpiryFormatting.problem(now + 365 * day + 1, now: now))
        for preset in ExpiryPreset.quick {
            XCTAssertNil(ExpiryFormatting.problem(now + (preset.lifetimeMs ?? 0), now: now), preset.rawValue)
        }
        XCTAssertEqual(ExpiryFormatting.extended(now + 2 * hour, by: hour, now: now), now + 3 * hour)
        XCTAssertEqual(ExpiryFormatting.extended(now - 5 * hour, by: hour, now: now), now + hour, "once expired, from now")
        XCTAssertEqual(ExpiryFormatting.extended(now + 364 * day, by: 7 * day, now: now), now + 365 * day - minute)
    }

    // MARK: The editor

    /// A new item is permanent until the person picks a lifetime, which
    /// counts from the moment of saving.
    func testTheEditorStartsPermanentAndCountsFromSaving() {
        var draft = ExpiryDraft(original: nil)
        XCTAssertEqual(draft.preset, .permanent)
        XCTAssertNil(draft.expiresAtMs(now: now))
        XCTAssertFalse(draft.changes(now: now))
        draft.choose(.eightHours, now: now)
        XCTAssertEqual(draft.expiresAtMs(now: now), now + 8 * hour)
        XCTAssertEqual(draft.expiresAtMs(now: now + minute), now + minute + 8 * hour)
        XCTAssertNil(draft.problem(now: now))
        draft.choose(.custom, now: now)
        XCTAssertEqual(draft.expiresAtMs(now: now), now + 8 * hour, "the date picker opens where the preset was")
        draft.customDate = ExpiryFormatting.date(now + 30_000)
        XCTAssertNotNil(draft.problem(now: now), "under a minute")
        XCTAssertEqual(apiKey("Linear", expiresAtMs: now + hour).expiresAtMs, now + hour)
        XCTAssertNil(apiKey("Linear", expiresAtMs: nil).expiresAtMs)
    }

    /// Editing a temporary item opens on its own date: left alone it isn't
    /// written again, even with less than a minute to go.
    func testAnItemsOwnExpiryIsKeptWhenLeftAlone() {
        let draft = ExpiryDraft(original: now + 20_000, now: ExpiryFormatting.date(now))
        XCTAssertEqual(draft.preset, .custom)
        XCTAssertFalse(draft.changes(now: now))
        XCTAssertNil(draft.problem(now: now))
        var permanent = draft
        permanent.choose(.permanent, now: now)
        XCTAssertTrue(permanent.changes(now: now))
        XCTAssertNil(permanent.expiresAtMs(now: now))
    }

    // MARK: Over the sample engine

    /// `-KlavSample YES` shows one out of the box: a temporary API key,
    /// about 7 h left, that Sentinel holds, on a server that takes them.
    func testTheSampleHasATemporaryKeySentinelHolds() async throws {
        let (model, engine) = try await loaded()
        XCTAssertTrue(engine.status().temporaryItemsSupported)
        XCTAssertTrue(model.temporaryItemsSupported)
        let item = try XCTUnwrap(model.vaultItems?.first { $0.id == northflank })
        let expiresAt = try XCTUnwrap(item.expiresAtMs)
        XCTAssertEqual(ExpiryFormatting.state(expiresAt, now: ExpiryFormatting.now()), .active)
        XCTAssertEqual(model.itemExpiries[northflank], expiresAt)
        XCTAssertEqual(model.itemExpiries.count, 1, "the other items are permanent")
        await model.loadCredentialProxy()
        XCTAssertTrue(model.credentialProxy?.credentials.contains { $0.itemId == northflank } ?? false)
    }

    /// New item with «8 hours»: the expiry goes with `create_item`; one
    /// under a minute is refused, as klav-core refuses it.
    func testCreatingATemporaryItem() async throws {
        let (model, engine) = try await loaded()
        let expiresAt = ExpiryFormatting.now() + 8 * hour
        let input = apiKey("Linear deploy", expiresAtMs: expiresAt)
        let info = try await model.run { try $0.createItem(input: input) }
        XCTAssertEqual(info.expiresAtMs, expiresAt)
        model.saved(info, created: true)
        try await settle { model.vaultCurrent && model.itemExpiries[info.id] == expiresAt }
        XCTAssertEqual(model.selectedItem, info.id)

        XCTAssertThrowsError(try engine.createItem(input: apiKey("Too soon", expiresAtMs: ExpiryFormatting.now() + 30_000))) {
            guard case KlavError.Invalid = $0 else { return XCTFail("\($0)") }
        }
    }

    /// «Extend… › +1 hour»: from the current expiry, a new version, the
    /// toast, and the vault read again.
    func testExtendingAnItemReadsTheVaultAgain() async throws {
        let (model, _) = try await loaded()
        let before = try XCTUnwrap(model.vaultItems?.first { $0.id == northflank })
        let current = try XCTUnwrap(before.expiresAtMs)
        let target = ExpiryFormatting.extended(current, by: hour, now: ExpiryFormatting.now())
        XCTAssertEqual(target, current + hour)
        let info = try await model.setItemExpiry(northflank, expiresAtMs: target)
        XCTAssertEqual(info.expiresAtMs, target)
        XCTAssertEqual(info.version, before.version + 1)
        XCTAssertEqual(model.toast?.text, String(localized: "Expiry updated."))
        try await settle { model.vaultCurrent && model.itemExpiries[northflank] == target }
    }

    /// «Make permanent»: the expiry goes from both sections, the countdown
    /// with it.
    func testMakingAnItemPermanent() async throws {
        let (model, engine) = try await loaded()
        let info = try await model.setItemExpiry(northflank, expiresAtMs: nil)
        XCTAssertNil(info.expiresAtMs)
        XCTAssertEqual(model.toast?.text, String(localized: "Item is now permanent."))
        try await settle { model.vaultCurrent && model.itemExpiries[northflank] == nil }
        XCTAssertNil(try engine.item(id: northflank).info.expiresAtMs)
        XCTAssertNil(model.vaultItems?.first { $0.id == northflank }?.expiresAtMs)
    }

    /// Past its expiry nothing reads it, offline and before any purge: the
    /// list drops it, its details and values are not found, and its detail
    /// shows «Expired». Extending it before the purge brings it back.
    func testAnExpiredItemIsUnreadableUntilExtended() async throws {
        let (model, engine) = try await loaded()
        engine.expireNow(northflank)
        XCTAssertFalse(try engine.items(query: ItemQuery()).contains { $0.id == northflank })
        XCTAssertThrowsError(try engine.item(id: northflank)) {
            guard case KlavError.NotFound = $0 else { return XCTFail("\($0)") }
        }
        XCTAssertThrowsError(try engine.fieldValue(id: northflank, field: "api_key")) {
            guard case KlavError.NotFound = $0 else { return XCTFail("\($0)") }
        }
        let stale = try XCTUnwrap(model.vaultItems?.first { $0.id == northflank }?.expiresAtMs)
        let atMs = ExpiryFormatting.now() - 1
        XCTAssertNotEqual(ExpiryFormatting.state(stale, now: ExpiryFormatting.now()), .expired, "the snapshot is older")
        XCTAssertEqual(ExpiryFormatting.state(atMs, now: ExpiryFormatting.now()), .expired)
        XCTAssertEqual(ExpiryFormatting.tag(atMs, now: ExpiryFormatting.now()), "Expired")

        model.changed()
        try await settle { model.vaultCurrent && model.itemExpiries[northflank] == nil }
        XCTAssertNil(model.vaultItems?.first { $0.id == northflank }, "the list drops it")

        let back = ExpiryFormatting.extended(atMs, by: hour, now: ExpiryFormatting.now())
        let info = try await model.setItemExpiry(northflank, expiresAtMs: back)
        XCTAssertEqual(info.expiresAtMs, back)
        XCTAssertNoThrow(try engine.item(id: northflank))
        try await settle { model.vaultCurrent && model.itemExpiries[northflank] == back }
    }

    /// A server without temporary items: the editor doesn't offer them and
    /// the engine refuses one; an item that already is one can still be
    /// made permanent.
    func testAServerWithoutTemporaryItemsIsNeverOffered() async throws {
        let (model, engine) = try await loaded()
        engine.temporaryItems = false
        model.refresh()
        try await settle { model.info?.temporaryItemsSupported == false }
        XCTAssertFalse(model.temporaryItemsSupported)
        XCTAssertThrowsError(try engine.createItem(input: apiKey("Linear deploy", expiresAtMs: ExpiryFormatting.now() + hour)))
        XCTAssertNoThrow(try engine.createItem(input: apiKey("Linear deploy", expiresAtMs: nil)))
        let info = try await model.setItemExpiry(northflank, expiresAtMs: nil)
        XCTAssertNil(info.expiresAtMs)
    }

    // MARK: Words

    /// Spanish says «caduca», as the glossary does, and never «vencido»
    /// (a sandbox's word) for an item.
    func testSpanishSaysCaduca() throws {
        let es = try XCTUnwrap(Bundle(for: MacModel.self).path(forResource: "es", ofType: "lproj").flatMap(Bundle.init(path:)))
        func say(_ key: String) -> String { es.localizedString(forKey: key, value: "∅", table: nil) }
        XCTAssertEqual(say("Temporary credential"), "Credencial temporal")
        XCTAssertEqual(say("This credential expired"), "Esta credencial caducó")
        XCTAssertEqual(say("Make permanent"), "Hacer permanente")
        XCTAssertEqual(say("Extend…"), "Ampliar…")
        XCTAssertEqual(say("Expiry"), "Caducidad")
        XCTAssertEqual(say("expiry.in"), "Caduca en %@")
        XCTAssertEqual(say("expiry.expired"), "Caducado")
        XCTAssertEqual(say("Permanent"), "Permanente")
        XCTAssertEqual(say("Custom date…"), "Otra fecha…")
    }
}
