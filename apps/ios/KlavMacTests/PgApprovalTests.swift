import XCTest
@testable import Klav

/// The Postgres SQL card on the Mac (ADR 0052, layer 16): the class label,
/// the buttons per state (shown, too large, tampered, admin and unknown
/// without a lease), the presence reason without SQL (T294), the decision
/// guard, Activity's rows and the sample's cards, in English and Spanish.
final class PgApprovalTests: XCTestCase {
    private func es() throws -> Bundle {
        try XCTUnwrap(Bundle(for: MacModel.self).path(forResource: "es", ofType: "lproj").flatMap(Bundle.init(path:)))
    }

    private func say(_ bundle: Bundle, _ key: String, _ args: CVarArg...) -> String {
        String(format: bundle.localizedString(forKey: key, value: "∅", table: nil), arguments: args)
    }

    private static let sql = "DELETE FROM sessions WHERE note = '⟨U+202E⟩gnp.exe'"

    private func pg(_ state: String = "shown", sqlClass: String? = "write", verbs: [String] = ["DELETE"],
                    canApprove: Bool? = nil, canLease: Bool? = nil) -> PgApprovalItem {
        let shown = state == "shown"
        let approvable = canApprove ?? (shown || state == "session")
        let leasable = canLease ?? (approvable && sqlClass != "admin" && sqlClass != "unknown")
        return PgApprovalItem(database: "horizon", sqlClass: sqlClass, verbs: verbs, state: state,
                              sql: shown ? Self.sql : nil, params: shown ? ["'42'", "NULL"] : [],
                              paramCount: shown ? 2 : 0, statementLen: shown ? 54 : 0,
                              canApprove: approvable, canLease: leasable)
    }

    private func card(_ pg: PgApprovalItem?, status: String = "pending", security: Bool = false) -> ApprovalItem {
        ApprovalItem(id: "ap", status: status, agentId: "0192f3a4-5b6c-7d8e-9f00-112233445566", agent: "klav-proxy",
                     permission: "proxy", target: "klav://Trabajo/Infra/Horizon Postgres", reason: "Clean up",
                     domain: "db.example.com", createdAt: 0, expiresAt: 0, task: nil, requestDigest: "d",
                     sandboxId: "0193aaaa-bbbb-7ccc-8ddd-eeeeffff0000", security: security, pg: pg)
    }

    private func entry(db: String?, sqlClass: String?, verbs: [String]) -> LogEntryInfo {
        LogEntryInfo(seq: 1, atMs: 0, actor: "klav-proxy", byAgent: true, agentId: "0192f3a4-0000", action: "agent.access",
                     permission: "proxy", outcome: "allow", item: nil, itemId: "i", vault: nil, reason: nil,
                     domain: "db.example.com", taskId: nil, approvalId: nil, untilMs: nil, attachments: 0, alerts: [],
                     verified: true, sandboxId: "0193aaaa-bbbb", pgDatabase: db, pgClass: sqlClass, pgVerbs: verbs)
    }

    // MARK: The card

    func testTheClassLabelNamesClassAndVerb() {
        XCTAssertEqual(PgWords.classLabel(pg()), "Write · DELETE")
        XCTAssertEqual(PgWords.classLabel(pg(sqlClass: "ddl", verbs: ["DROP TABLE"])), "DDL · DROP TABLE")
        XCTAssertEqual(PgWords.classLabel(pg(sqlClass: "admin", verbs: ["GRANT", "DO"])), "Admin · GRANT +1")
        XCTAssertEqual(PgWords.classLabel(pg(sqlClass: "unknown", verbs: [])), "Unknown")
        XCTAssertEqual(PgWords.classLabel(pg("session", sqlClass: nil, verbs: [])), "Read session")
        XCTAssertTrue(PgWords.isRisky(pg(sqlClass: "admin")))
        XCTAssertTrue(PgWords.isRisky(pg(sqlClass: "unknown")))
        XCTAssertFalse(PgWords.isRisky(pg()))
    }

    func testAShownStatementOffersOnceAndLease() {
        let a = card(pg())
        XCTAssertTrue(PgWords.isPg(a))
        XCTAssertEqual(PgWords.state(a.pg!), .shown)
        XCTAssertEqual(PgWords.actions(a), .onceAndLease)
        XCTAssertNil(PgWords.denyOnlyText(a.pg!))
        XCTAssertEqual(PgWords.sizeLine(a.pg!), "2 parameters · 54 bytes")
        XCTAssertEqual(PgWords.callerLine(a), "From sandbox 0193aaaa (according to the proxy)")
        XCTAssertTrue(PgWords.leaseNote(a.pg!).contains("any DELETE statement on this database"))
        XCTAssertNoThrow(try PgWords.check(a, approve: true, lease: true))
    }

    /// §13 #11: admin and unknown never lease, whatever the item says.
    func testAdminAndUnknownNeverLease() {
        for cls in ["admin", "unknown"] {
            let a = card(pg(sqlClass: cls, verbs: ["GRANT"]))
            XCTAssertEqual(PgWords.actions(a), .once, cls)
            XCTAssertNoThrow(try PgWords.check(a, approve: true, lease: false))
            XCTAssertThrowsError(try PgWords.check(a, approve: true, lease: true))
        }
        // Even if a broken core said it could lease, the client refuses;
        // the card follows the item and klav-client checks again.
        XCTAssertEqual(PgWords.actions(card(pg(sqlClass: "ddl", verbs: ["DROP TABLE"]))), .onceAndLease)
    }

    /// Risk 119 and T292: too large or tampered offers only «Deny», says
    /// why, and the model refuses to approve before any prompt.
    @MainActor
    func testTooLargeAndTamperedAreDenyOnly() async throws {
        let large = card(pg("too_large"))
        let bad = card(pg("tampered"))
        let unknownState = card(pg("something-new", canApprove: true, canLease: true))
        for a in [large, bad, unknownState] {
            XCTAssertEqual(PgWords.actions(a), .denyOnly, a.pg!.state)
            XCTAssertNotNil(PgWords.denyOnlyText(a.pg!))
            XCTAssertNil(a.pg!.sql)
            XCTAssertThrowsError(try PgWords.check(a, approve: true, lease: false))
            XCTAssertNoThrow(try PgWords.check(a, approve: false, lease: false))
        }
        XCTAssertTrue(PgWords.denyOnlyText(large.pg!)!.contains("over 64 KiB"))
        XCTAssertTrue(PgWords.denyOnlyText(bad.pg!)!.contains("isn’t the statement this request names"))
        let model = MacModel.sample(SampleEngine(locked: false, touchID: true))
        do {
            try await model.decide(bad, approve: true, leaseMinutes: 0)
            XCTFail("a tampered statement was approved")
        } catch RequestError.notApprovable {}
        do {
            try await model.decide(card(pg(sqlClass: "admin")), approve: true, leaseMinutes: 15)
            XCTFail("an admin statement was leased")
        } catch RequestError.notApprovable {}
        // A decided approval has nothing to decide; a security card isn't
        // a SQL card at all.
        XCTAssertEqual(PgWords.actions(card(pg("closed"), status: "approved")), .none)
        XCTAssertFalse(PgWords.isPg(card(pg(), security: true)))
    }

    /// T294: the reason, the notification and the menu bar never carry the
    /// SQL or its parameters.
    func testTheReasonAndTheSummaryNeverShowTheSql() {
        let a = card(pg())
        XCTAssertEqual(PgWords.presenceReason(a, lease: false), "Approve one DELETE statement on horizon")
        XCTAssertEqual(PgWords.presenceReason(a, lease: true), "Let DELETE statements run on horizon for 15 minutes")
        XCTAssertEqual(PgWords.presenceReason(card(pg("session", sqlClass: nil, verbs: [])), lease: false),
                       "Open one read session on horizon")
        XCTAssertEqual(PgWords.summary(a)?.what, "Postgres · horizon · DELETE")
        XCTAssertEqual(PgWords.summary(a)?.who, "sandbox 0193aaaa")
        for text in [PgWords.presenceReason(a, lease: false), PgWords.presenceReason(a, lease: true),
                     PgWords.summary(a)!.what] {
            XCTAssertFalse(text.contains("sessions"), text)
            XCTAssertFalse(text.contains("42"), text)
            XCTAssertFalse(text.contains("Clean up"), text)
        }
    }

    /// The SQL block draws escapes in red, and a literal `⟨` can't open one
    /// (klav-client escapes it as `⟨U+27E8⟩`).
    func testEscapesAreMarked() {
        let marked = PgStatementBlock.marked("a ⟨U+202E⟩ b")
        let red = marked.runs.filter { $0.foregroundColor != nil }.map { String(marked[$0.range].characters) }
        XCTAssertEqual(red, ["⟨U+202E⟩"])
        XCTAssertEqual(String(PgStatementBlock.marked("x ⟨ unclosed").characters), "x ⟨ unclosed")
    }

    // MARK: Activity

    func testActivityNamesDatabaseAndVerbOnly() {
        XCTAssertEqual(ActivityWords.did(entry(db: "horizon", sqlClass: "write", verbs: ["DELETE"])),
                       "ran Postgres · horizon · DELETE")
        XCTAssertEqual(ActivityWords.did(entry(db: "horizon", sqlClass: nil, verbs: [])),
                       "opened a session on Postgres · horizon")
        XCTAssertNil(PgWords.did(entry(db: nil, sqlClass: nil, verbs: [])))
    }

    // MARK: Spanish

    func testSpanishIsNative() throws {
        let es = try es()
        XCTAssertEqual(say(es, "Approve one %@ statement on %@", "DELETE", "horizon"),
                       "Aprobar una sentencia DELETE en horizon")
        XCTAssertEqual(say(es, "Read session"), "Sesión de lectura")
        XCTAssertEqual(say(es, "ran %@", "Postgres · horizon · DELETE"), "ejecutó Postgres · horizon · DELETE")
        XCTAssertTrue(say(es, "This statement is over 64 KiB, too large to show whole, so it can’t be approved. Deny it, and ask the agent to split it.").contains("64 KiB"))
    }

    // MARK: Sample

    func testTheSampleHasSqlCards() throws {
        let defaults = UserDefaults.standard
        defer { defaults.removeObject(forKey: "KlavSampleMcp") }
        for (kind, actions) in [("sql", PgWords.Actions.onceAndLease), ("sql-admin", .once),
                                ("sql-large", .denyOnly), ("sql-tampered", .denyOnly)] {
            defaults.set(kind, forKey: "KlavSampleMcp")
            let engine = SampleEngine(locked: false, touchID: true)
            let a = try XCTUnwrap(try engine.approvals().first { $0.pg != nil }, kind)
            XCTAssertEqual(PgWords.actions(a), actions, kind)
        }
    }
}
