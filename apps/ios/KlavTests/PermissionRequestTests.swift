import XCTest
@testable import Klav

/// An agent's permission request on the card (ADR 0067), shared by the
/// iPhone and the Mac: what starts checked, what the approval sends, the
/// same request read again, and the words, in English and Spanish. Over
/// `PermissionRequestSamples`.
final class PermissionRequestTests: XCTestCase {
    private let now = Int64(Date().timeIntervalSince1970 * 1000)

    private func card(_ id: String) throws -> SecretRequestItem {
        try XCTUnwrap(PermissionRequestSamples.cards("YES", now: now).first { $0.id == id }, id)
    }

    private func ask(_ id: String) throws -> PermissionRequestInfo { try XCTUnwrap(card(id).permissions) }

    // MARK: What is checked

    func testWhatIsWorthASecondLookStartsUnchecked() throws {
        let missing = try ask(PermissionRequestSamples.missing)
        let draft = PermissionDraft(missing)
        XCTAssertEqual(draft.permissions, ["update"], "reveal waits for the person")
        XCTAssertTrue(draft.projects.isEmpty, "a name the person doesn't have shares nothing by itself")

        let input = draft.input(digest: "d", missing)
        XCTAssertEqual(input.permissions, [PermissionSettingInput(permission: "update", effect: "allow")])
        XCTAssertTrue(input.projectIds.isEmpty)
        XCTAssertEqual(input.grantVersion, 3)
    }

    func testAKnownRequestStartsWhole() throws {
        let known = try ask(PermissionRequestSamples.known)
        let input = PermissionDraft(known).input(digest: "d", known)
        XCTAssertEqual(input.projectIds, ["p2"])
        XCTAssertEqual(input.fillSites, ["staging.example.com"])
        XCTAssertTrue(input.anyHour)
        XCTAssertEqual(input.expiresAtSecs, known.end?.afterSecs)

        // Everything unchecked sends nothing, and the button is off.
        var none = PermissionDraft(known)
        none.projects = []
        none.sites = false
        none.hours = false
        none.end = false
        XCTAssertTrue(none.isEmpty(known))
    }

    /// Checking a sensitive permission gives it asking each time: «don't
    /// ask me» takes a second tap.
    func testRevealIsGivenAskingEachTimeUnlessThePersonSaysOtherwise() throws {
        let missing = try ask(PermissionRequestSamples.missing)
        let reveal = try XCTUnwrap(missing.permissions.first { $0.permission == "reveal" })
        let update = try XCTUnwrap(missing.permissions.first { $0.permission == "update" })
        XCTAssertTrue(PermissionDraft.canTighten(reveal))
        XCTAssertFalse(PermissionDraft.canTighten(update), "it asks each time already")

        var draft = PermissionDraft(missing)
        draft.permissions.insert("reveal")
        XCTAssertTrue(draft.input(digest: "d", missing).permissions
            .contains(PermissionSettingInput(permission: "reveal", effect: "ask")))
        draft.gentler.remove("reveal")
        XCTAssertTrue(draft.input(digest: "d", missing).permissions
            .contains(PermissionSettingInput(permission: "reveal", effect: "allow")))
    }

    // MARK: A project the person doesn't have

    func testAMissingProjectIsChosen() throws {
        let missing = try ask(PermissionRequestSamples.missing)
        var draft = PermissionDraft(missing)
        draft.choose(missing.choices[1], for: 0)
        XCTAssertEqual(draft.input(digest: "d", missing).projectIds, ["p2"])
        draft.projects.remove(0)
        XCTAssertTrue(draft.input(digest: "d", missing).projectIds.isEmpty, "unchecked, it isn't shared")
    }

    // MARK: Read again

    func testReadingItAgainKeepsWhatThePersonChose() throws {
        let missing = try ask(PermissionRequestSamples.missing)
        var draft = PermissionDraft(missing)
        draft.permissions = ["reveal"]
        draft.gentler = ["reveal"]
        draft.choose(missing.choices[0], for: 0)
        let mine = draft
        draft.refresh(from: missing, to: missing)
        XCTAssertEqual(draft, mine)

        // «Edit items» was given from Agents meanwhile: only that row changes.
        var later = missing
        later.grantVersion = 4
        let index = try XCTUnwrap(later.permissions.firstIndex { $0.permission == "reveal" })
        later.permissions[index].before = "ask"
        draft.refresh(from: missing, to: later)
        XCTAssertFalse(draft.permissions.contains("reveal"), "what it has changed: look at it again")
        XCTAssertEqual(draft.input(digest: "d", later).projectIds, ["p1"])
        XCTAssertEqual(draft.input(digest: "d", later).grantVersion, 4)
    }

    // MARK: Words

    /// Permissions are the agent's, not the new project's: the card says
    /// where they count, with what is checked now.
    func testPermissionsCountInEveryProject() throws {
        let missing = try ask(PermissionRequestSamples.missing)
        var draft = PermissionDraft(missing)
        XCTAssertEqual(draft.places(missing), ["Trabajo/Infra"])
        draft.choose(missing.choices[0], for: 0)
        XCTAssertEqual(draft.places(missing), ["Trabajo/Infra", "Personal/General"])
        draft.projects.remove(0)
        XCTAssertEqual(draft.places(missing), ["Trabajo/Infra"])
    }

    /// Approving with the project still unanswered gives the rest: the
    /// button and the toast say so.
    func testLeavingTheProjectOutIsSaid() throws {
        let card = try card(PermissionRequestSamples.missing), missing = try ask(PermissionRequestSamples.missing)
        var draft = PermissionDraft(missing)
        XCTAssertTrue(draft.leavesAProjectOut(missing))
        XCTAssertEqual(PermissionWords.approve(leavingAProjectOut: true), "Approve without the project")
        let report = PermissionApprovalReport(card: card, lines: [ChangeLineInfo(kind: .rules, widens: true)])
        XCTAssertEqual(PermissionWords.approved(card, draft.input(digest: "d", missing), report),
                       "claude-code has what you chose, without the project Atlas.")
        draft.permissions = []
        XCTAssertFalse(draft.leavesAProjectOut(missing), "nothing is checked: the button is off")

        draft.choose(missing.choices[0], for: 0)
        XCTAssertFalse(draft.leavesAProjectOut(missing))
        XCTAssertEqual(PermissionWords.approved(card, draft.input(digest: "d", missing), report),
                       "claude-code has the permissions you chose.")
    }

    // MARK: Words

    func testTheCardSaysWhatItWantsAndWhatItHas() throws {
        let missing = try ask(PermissionRequestSamples.missing), known = try ask(PermissionRequestSamples.known)
        XCTAssertEqual(missing.permissions.map(PermissionWords.detail),
                       ["Wants to do it without asking you. Today it asks you each time.",
                        "Wants to do it without asking you. Today it can’t.",
                        "Wants to do it without asking you. Today, only on the sites you chose."])
        XCTAssertEqual(PermissionWords.already(missing), "It already has: Inject into commands")
        XCTAssertNil(PermissionWords.already(known))
        XCTAssertNil(PermissionWords.unavailable(known))
        XCTAssertEqual(PermissionWords.sitesToday(try XCTUnwrap(known.sites)), "Today, only on signin.aws.amazon.com.")
        for permission in missing.permissions {
            XCTAssertEqual(PermissionWords.warning(permission) != nil, permission.sensitive, permission.permission)
        }
        for kind in [ReadOnlyKind.notActive, .noGrant, .unreadable, .proxy, .issuer, .rules, .olderKlavd] {
            XCTAssertFalse(PermissionWords.blocked(kind).isEmpty)
        }
    }

    func testSpanishSaysItNatively() throws {
        let es = try XCTUnwrap(Bundle.main.path(forResource: "es", ofType: "lproj").flatMap(Bundle.init(path:)))
        for (key, spanish) in [("%@ wants more access to your Klav", "%@ quiere más acceso a tu Klav"),
                               ("In all its projects: %@", "En todos sus proyectos: %@"),
                               ("Approve without the project", "Aprobar sin el proyecto"),
                               ("It keeps what it has now: %@", "Conserva lo que ya tiene: %@"),
                               ("Let it know", "Avisarle")] {
            XCTAssertEqual(es.localizedString(forKey: key, value: "∅", table: nil), spanish, key)
        }
    }
}
