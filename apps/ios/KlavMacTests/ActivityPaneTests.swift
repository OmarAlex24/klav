import XCTest
@testable import Klav

/// Development › Activity (ADR 0033 §8.1): one page of events at a time,
/// and the sandbox, proxy and secret-request events in words, never the
/// action's raw name.
@MainActor
final class ActivityPaneTests: XCTestCase {
    private func line(_ action: String, permission: String? = nil, outcome: String? = nil, byAgent: Bool = true,
                      seq: UInt64 = 1, folded: UInt32 = 0) -> LogEntryInfo {
        LogEntryInfo(seq: seq, atMs: 0, actor: byAgent ? "klav-proxy" : "you", byAgent: byAgent,
                     agentId: "0192f3a4-0000", action: action, permission: permission, outcome: outcome,
                     item: nil, itemId: nil, vault: nil, reason: nil, domain: nil, taskId: nil, approvalId: nil,
                     untilMs: nil, attachments: 0, alerts: [], verified: true, folded: folded)
    }

    private func es() throws -> Bundle {
        try XCTUnwrap(Bundle(for: MacModel.self).path(forResource: "es", ofType: "lproj").flatMap(Bundle.init(path:)))
    }

    // MARK: Pages

    func testAPageIsFiftyEvents() {
        XCTAssertEqual(ActivityPane.pageSize, 50)
        XCTAssertEqual(ActivityPane.nextLimit(50), 100)
        XCTAssertEqual(ActivityPane.nextLimit(100, pages: 2), 200)
        XCTAssertEqual(ActivityPane.nextLimit(.max - 10), .max, "never wraps around")
    }

    /// A folded row stands for the session messages klavd counted against
    /// the limit: «Load more» shows once the log answered a full page.
    func testMoreWhenTheLogAnsweredAFullPage() {
        let full = (1...50).map { line("agent.access", permission: "fill", seq: UInt64($0)) }
        XCTAssertTrue(ActivityPane.hasMore(full, limit: 50))
        XCTAssertFalse(ActivityPane.hasMore(Array(full.prefix(49)), limit: 50))
        let folded = (1...40).map { line("agent.access", permission: "proxy", seq: UInt64($0)) }
            + [line("agent.access", permission: "proxy", seq: 41, folded: 9)]
        XCTAssertEqual(ActivityPane.events(in: folded), 50)
        XCTAssertTrue(ActivityPane.hasMore(folded, limit: 50))
        XCTAssertFalse(ActivityPane.hasMore([], limit: 50))
    }

    // MARK: Words

    func testSandboxEventsAreWords() {
        XCTAssertEqual(ActivityWords.did(line("sandbox.issued")), "started a sandbox")
        XCTAssertEqual(ActivityWords.did(line("sandbox.claimed")), "activated a sandbox")
        XCTAssertEqual(ActivityWords.did(line("sandbox.store_reset")), "started a new sandbox store")
        let ends = [("stop", "ended a sandbox its issuer stopped"),
                    ("ttl", "ended a sandbox whose time ran out"),
                    ("inactivity", "ended an idle sandbox"),
                    ("theft", "ended a sandbox after a theft signal"),
                    ("released", "ended a sandbox that shut down"),
                    ("issuer_removed", "ended a sandbox whose issuer you removed"),
                    ("person", "ended a sandbox you revoked"),
                    ("person_local", "ended a sandbox you revoked"),
                    ("later-reason", "ended a sandbox")]
        for (reason, words) in ends {
            XCTAssertEqual(ActivityWords.did(line("sandbox.revoked", outcome: reason)), words, reason)
        }
        XCTAssertEqual(ActivityWords.outcome(line("sandbox.revoked", outcome: "theft"))?.0, "Theft signal")
        XCTAssertNil(ActivityWords.outcome(line("sandbox.revoked", outcome: "ttl")))
    }

    func testProxyAndSecretRequestEventsAreWords() {
        XCTAssertEqual(ActivityWords.did(line("agent.access", permission: "proxy")), "used it through the proxy")
        XCTAssertEqual(ActivityWords.did(line("secret_request.created")), "asked you for a secret or permissions")
        XCTAssertEqual(ActivityWords.permissionName("proxy"), "Proxy")
        // The person's own.
        var saved = line("secret_request.decided", outcome: "fulfilled", byAgent: false)
        saved.itemId = "i1"
        XCTAssertEqual(ActivityWords.yours(saved), "You saved a secret an agent asked for")
        // Permissions travel as the same request, and name no item (ADR 0067).
        saved.itemId = nil
        XCTAssertEqual(ActivityWords.yours(saved), "You gave an agent the permissions it asked for")
        XCTAssertEqual(ActivityWords.yours(line("secret_request.decided", outcome: "denied", byAgent: false)),
                       "You denied an agent’s request")
        XCTAssertEqual(ActivityWords.yours(line("sandbox.revoke_requested", byAgent: false)), "You revoked sandbox access")
        XCTAssertEqual(ActivityWords.yours(line("agent.egress_pinned", byAgent: false)),
                       "You pinned where an agent may connect")
        XCTAssertEqual(ActivityWords.yours(line("item.restored", byAgent: false)), "You restored it from the trash")
        XCTAssertEqual(ActivityWords.yours(line("item.purged", byAgent: false)), "You deleted it for good")
        XCTAssertEqual(ActivityWords.yours(line("item.versions_purged", byAgent: false)), "You deleted its old versions")
    }

    /// Every action klav-server and klav-client write is said in words:
    /// none falls through to its raw name.
    func testNoKnownActionShowsItsRawName() {
        let actions = ["agent.access", "agent.create", "agent.update", "agent.trash", "agent.ask", "rotate.started",
                       "rotate.confirmed", "rotate.cancelled", "agent.registered", "task.requested", "task.ended",
                       "approval.decided", "task.decided", "agent.granted", "agent.denied", "agent.revoked",
                       "agents.paused", "agents.resumed", "item.created", "item.updated", "item.trashed",
                       "item.restored", "item.purged", "item.versions_purged", "project.rotated", "passkey.used",
                       "agent.egress_pinned", "sandbox.issued", "sandbox.claimed", "sandbox.revoked",
                       "sandbox.store_reset", "sandbox.revoke_requested", "secret_request.created",
                       "secret_request.decided"]
        for action in actions {
            for byAgent in [true, false] {
                let e = line(action, permission: action == "agent.access" ? "proxy" : nil, byAgent: byAgent)
                XCTAssertFalse(ActivityWords.did(e).contains(action), action)
                XCTAssertFalse(ActivityWords.yours(e).contains(action), action)
            }
        }
    }

    func testTheNewWordsAreInSpanish() throws {
        let es = try es()
        let pairs = [("started a sandbox", "inició un sandbox"),
                     ("activated a sandbox", "activó un sandbox"),
                     ("ended a sandbox after a theft signal", "terminó un sandbox tras una señal de robo"),
                     ("used it through the proxy", "lo usó a través del proxy"),
                     ("asked you for a secret or permissions", "te pidió un secreto o permisos"),
                     ("You gave an agent the permissions it asked for", "Le diste a un agente los permisos que pidió"),
                     ("You revoked sandbox access", "Revocaste el acceso de sandboxes"),
                     ("Load more", "Cargar más")]
        for (key, spanish) in pairs {
            XCTAssertEqual(es.localizedString(forKey: key, value: "∅", table: nil), spanish, key)
        }
    }
}
