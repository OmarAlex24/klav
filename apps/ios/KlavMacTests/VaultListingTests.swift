import XCTest
@testable import Klav

/// The vault list (`VaultListing`), worked out once per change instead of
/// on every redraw: it shows exactly what the list showed before, the
/// filter, klavd's text match, the trash and a repository's chip, in the
/// snapshot's order.
final class VaultListingTests: XCTestCase {
    private func item(_ id: String, _ title: String, kind: Kind = .login, user: String? = nil,
                      urls: [String] = [], tags: [String] = [], vaultId: String = "v", projectId: String = "p",
                      trashed: Bool = false) -> ItemInfo {
        ItemInfo(id: id, reference: "klav://V/P/\(title)", vaultId: vaultId, vault: "V", projectId: projectId,
                 project: "P", kind: kind, title: title, username: user, urls: urls, tags: tags, version: 1,
                 updatedAt: 0, trashed: trashed)
    }

    /// The live snapshot, in klavd's order.
    private var live: [ItemInfo] {
        [
            item("1", "GitHub", user: "ana", urls: ["https://github.com"], tags: ["work"]),
            item("2", "École", user: "Élise"),
            item("3", "Stripe key", kind: .apiKey, urls: ["https://dashboard.STRIPE.com"], projectId: "shop"),
            item("4", "Shop DB", kind: .database, projectId: "shop"),
            item("5", "shop .env", kind: .environment, projectId: "shop"),
            item("6", "Deploy key", kind: .sshKey, tags: ["GitHub"], projectId: "infra"),
            item("7", "Bank", kind: .totp, vaultId: "family"),
        ]
    }

    private var trash: [ItemInfo] {
        [item("8", "Old GitHub", user: "ana", trashed: true), item("9", "Old key", kind: .apiKey, trashed: true)]
    }

    private func ids(_ snapshot: [ItemInfo], _ filter: VaultFilter, _ query: String = "",
                     chip: String? = nil) -> [String] {
        VaultListing(snapshot, filter: filter, query: query, projectId: chip).visible.map(\.id)
    }

    /// What `VaultPane` worked out on every redraw before: the reference
    /// the listing has to match.
    private func before(_ snapshot: [ItemInfo], _ filter: VaultFilter, _ query: String,
                        _ chip: String?) -> (items: [ItemInfo], visible: [ItemInfo]) {
        let text = query.trimmingCharacters(in: .whitespaces).lowercased()
        let items = snapshot.filter {
            filter.includes($0) && (text.isEmpty || QuickSearch.matches($0, lowercased: text))
        }
        guard let chip else { return (items, items) }
        return (items, items.filter { $0.projectId == chip })
    }

    func testNothingTypedKeepsTheFilterAndTheOrder() {
        XCTAssertEqual(ids(live, .all), ["1", "2", "3", "4", "5", "6", "7"])
        XCTAssertEqual(ids(live, .all, "   "), ["1", "2", "3", "4", "5", "6", "7"], "spaces alone search nothing")
        XCTAssertEqual(ids(live, .vault("family")), ["7"])
        XCTAssertEqual(ids(live, .kind(.totp)), ["7"])
        XCTAssertEqual(ids(live, .project("shop")), ["3", "4", "5"])
        XCTAssertEqual(ids([], .all, "git"), [])
    }

    /// klavd's text match: title, user name, sites and tags, in any case,
    /// the spaces around it aside; the snapshot's order, never re-sorted.
    func testTheSearchIsKlavdsTextMatch() {
        XCTAssertEqual(ids(live, .all, "  github "), ["1", "6"], "the title, then a tag")
        XCTAssertEqual(ids(live, .all, "ANA"), ["1"], "the user name")
        XCTAssertEqual(ids(live, .all, "stripe.com"), ["3"], "a site, in any case")
        XCTAssertEqual(ids(live, .all, "work"), ["1"], "a tag")
        XCTAssertEqual(ids(live, .all, "key"), ["3", "6"])
        XCTAssertEqual(ids(live, .all, "zzz"), [])
    }

    /// Accents count, in any case, as in klavd: «ecole» doesn't find «École».
    func testAccentsMatchInAnyCaseButNotWithout() {
        XCTAssertEqual(ids(live, .all, "ÉCOLE"), ["2"])
        XCTAssertEqual(ids(live, .all, "élise"), ["2"])
        XCTAssertEqual(ids(live, .all, "ecole"), [])
    }

    /// The trash lists its own items, and only trashed ones.
    func testTheTrashListsOnlyTrashedItems() {
        XCTAssertEqual(ids(trash, .trash), ["8", "9"])
        XCTAssertEqual(ids(trash, .trash, "GITHUB"), ["8"])
        XCTAssertEqual(ids(trash, .trash, "bank"), [])
        XCTAssertEqual(ids(live + trash, .trash), ["8", "9"])
        XCTAssertEqual(ids(live, .trash), [])
    }

    /// «Keys & environments» and its tabs: the developer kinds only.
    func testTheDeveloperTabs() {
        XCTAssertEqual(ids(live, .developer), ["3", "4", "5", "6"])
        XCTAssertEqual(ids(live, .developer, "key"), ["3", "6"])
        XCTAssertEqual(ids(live, .kind(.apiKey)), ["3"])
        XCTAssertEqual(ids(live, .kind(.database)), ["4"])
        XCTAssertEqual(ids(live, .kind(.environment)), ["5"])
        XCTAssertEqual(ids(live, .kind(.sshKey)), ["6"])
    }

    /// A repository's chip narrows what shows, not what the list holds:
    /// the open item stays found, and environments are still counted.
    func testTheRepositoryChipNarrowsWhatShowsOnly() {
        let shop = VaultListing(live, filter: .developer, query: "", projectId: "shop")
        XCTAssertEqual(shop.items.map(\.id), ["3", "4", "5", "6"])
        XCTAssertEqual(shop.visible.map(\.id), ["3", "4", "5"])
        XCTAssertTrue(shop.hasEnvironments)
        XCTAssertEqual(ids(live, .developer, "key", chip: "shop"), ["3"])
        XCTAssertEqual(ids(live, .developer, chip: "nobody"), [])
        let keys = VaultListing(live, filter: .kind(.apiKey), query: "", projectId: nil)
        XCTAssertFalse(keys.hasEnvironments)
        XCTAssertTrue(VaultListing().visible.isEmpty)
    }

    /// Over a large vault, every filter, search and chip gives what the
    /// list gave when it worked it out on every redraw.
    func testALargeVaultListsWhatItListedBefore() {
        let words = ["GitHub", "École", "shop", "Stripe", "ÉLAN", "key", "Bank", "deploy", "Ana", "zeta"]
        let kinds: [Kind] = [.login, .totp, .apiKey, .database, .environment, .sshKey]
        let vault = (0..<2_000).map { n in
            item("i\(n)", "\(words[n % words.count]) \(n)", kind: kinds[n % kinds.count],
                 user: n % 3 == 0 ? nil : words[(n / 3) % words.count].lowercased(),
                 urls: n % 4 == 0 ? [] : ["https://\(words[(n / 4) % words.count]).example"],
                 tags: n % 5 == 0 ? [words[(n / 5) % words.count].uppercased()] : [],
                 vaultId: "v\(n % 3)", projectId: "p\(n % 7)")
        }
        let filters: [VaultFilter] = [.all, .developer, .vault("v1"), .project("p2"), .trash]
            + kinds.map { .kind($0) }
        for filter in filters {
            for query in ["", "  ", "a", "GIT", " shop ", "é", "école", "elan", "zz", "key 1", "p3", "EXAMPLE"] {
                for chip in [nil, "p1", "p4"] {
                    let listing = VaultListing(vault, filter: filter, query: query, projectId: chip)
                    let reference = before(vault, filter, query, chip)
                    let what = "\(filter) «\(query)» \(chip ?? "-")"
                    XCTAssertEqual(listing.items.map(\.id), reference.items.map(\.id), what)
                    XCTAssertEqual(listing.visible.map(\.id), reference.visible.map(\.id), what)
                    XCTAssertEqual(listing.hasEnvironments, reference.items.contains { $0.kind == .environment }, what)
                }
            }
        }
    }

    /// Over the sample engine's snapshot, the list finds what the engine's
    /// own search finds.
    @MainActor
    func testTheListFindsWhatTheEngineFinds() async throws {
        let model = MacModel.sample(SampleEngine(locked: false, touchID: true))
        model.refresh()
        for _ in 0..<100 where !(model.phase == .unlocked && model.vaultItems != nil) {
            try await Task.sleep(for: .milliseconds(30))
        }
        let all = try XCTUnwrap(model.vaultItems)
        XCTAssertFalse(all.isEmpty)
        for text in ["git", "ana", "AWS", "stripe.com", "x"] {
            let engine = try await model.run {
                try $0.items(query: ItemQuery(vaultId: nil, projectId: nil, text: text, kind: nil, trash: false))
            }
            let listed = VaultListing(all, filter: .all, query: text, projectId: nil).items
            XCTAssertEqual(Set(listed.map(\.id)), Set(engine.map(\.id)), text)
        }
    }
}
