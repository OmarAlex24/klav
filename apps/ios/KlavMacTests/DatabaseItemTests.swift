import XCTest
@testable import Klav

/// Database items on the Mac (ADR 0054, layer 4): the editor's template,
/// the paste-a-URL fill that keeps the URL verbatim, «Build the URL», no
/// sites (T313), and the secret request card's environment link with its
/// security invariant (T314): checked for an unprotected `development`,
/// unchecked with a warning for a protected `production`, started over on
/// another project, and nothing sent when unchecked. Over the sample engine
/// and `DatabaseRequestSamples`, in English and in Spanish.
@MainActor
final class DatabaseItemTests: XCTestCase {
    private let now = Int64(Date().timeIntervalSince1970 * 1000)

    private func es() throws -> Bundle {
        try XCTUnwrap(Bundle(for: MacModel.self).path(forResource: "es", ofType: "lproj").flatMap(Bundle.init(path:)))
    }

    private func say(_ bundle: Bundle, _ key: String, _ args: CVarArg...) -> String {
        String(format: bundle.localizedString(forKey: key, value: "∅", table: nil), arguments: args)
    }

    /// A parser that reads one URL, so the fill rules are tested apart
    /// from klav-core's grammar.
    private func fake(_ parts: DatabaseUrlParts) -> ItemDraft.ParseDatabaseUrl {
        { raw in raw.hasPrefix("postgres://") ? parts : nil }
    }

    private let parts = DatabaseUrlParts(engine: "postgres", username: "ana", password: "s3cret", host: "db.example.com",
                                         port: 5433, database: "app", sslMode: "require")

    // MARK: The template and the editor

    func testTheTemplateIsKlavCoresInOrderWithTheUrlAndPasswordHidden() {
        XCTAssertTrue(ItemDraft.creatable.contains(.database))
        let specs = ItemDraft.templateFields(.database)
        XCTAssertEqual(specs.map(\.name), ["url", "engine", "host", "port", "database", "username", "password", "ssl_mode"])
        XCTAssertEqual(specs.filter(\.secret).map(\.name), ["url", "password"])
        XCTAssertEqual(specs.filter(\.generate).map(\.name), ["password"])
        XCTAssertEqual(specs.first?.label, "Connection URL")
    }

    /// T313: a database never has a site, whatever was typed.
    func testADatabaseHasNoSites() {
        let input = ItemDraft.newItem(kind: .database, title: "Postgres", project: nil,
                                      specs: ItemDraft.templateFields(.database),
                                      typed: ["url": "postgres://ana@db.example.com/app"],
                                      site: "db.example.com", notes: "")
        XCTAssertEqual(input.urls, [])
        XCTAssertEqual(input.kind, .database)
        XCTAssertEqual(input.fields, [FieldEdit(name: "url", value: "postgres://ana@db.example.com/app")])
    }

    // MARK: Paste a URL

    func testAPastedUrlFillsTheEmptyFieldsAndStaysAsPasted() {
        let pasted = "postgres://ana:s3cret@db.example.com:5433/app?sslmode=require&pgbouncer=true&connection_limit=5"
        let filled = ItemDraft.fillFromUrl(["url": pasted], parse: fake(parts))
        XCTAssertEqual(filled.values["url"], pasted, "the URL keeps every query parameter")
        XCTAssertEqual(filled.values["engine"], "postgres")
        XCTAssertEqual(filled.values["host"], "db.example.com")
        XCTAssertEqual(filled.values["port"], "5433")
        XCTAssertEqual(filled.values["database"], "app")
        XCTAssertEqual(filled.values["username"], "ana")
        XCTAssertEqual(filled.values["password"], "s3cret")
        XCTAssertEqual(filled.values["ssl_mode"], "require")
        XCTAssertEqual(Set(filled.autofilled.keys), Set(ItemDraft.databaseParts))
    }

    func testWhatThePersonTypedIsNeverOverwritten() {
        let typed = ["url": "postgres://x", "host": "replica.example.com", "username": "admin"]
        let filled = ItemDraft.fillFromUrl(typed, parse: fake(parts))
        XCTAssertEqual(filled.values["host"], "replica.example.com")
        XCTAssertEqual(filled.values["username"], "admin")
        XCTAssertEqual(filled.values["database"], "app")
        XCTAssertNil(filled.autofilled["host"])
        XCTAssertNil(filled.autofilled["username"])
    }

    /// Typing the URL a character at a time: a field the last URL filled
    /// follows the next one; one the person changed doesn't.
    func testAFieldTheLastUrlFilledFollowsTheNextOne() {
        let first = DatabaseUrlParts(engine: "postgres", username: "", password: nil, host: "d", port: nil,
                                     database: "", sslMode: nil)
        var step = ItemDraft.fillFromUrl(["url": "postgres://d"], parse: fake(first))
        XCTAssertEqual(step.values["host"], "d")
        var values = step.values
        values["url"] = "postgres://ana:s3cret@db.example.com:5433/app"
        values["database"] = "mine"
        step = ItemDraft.fillFromUrl(values, autofilled: step.autofilled, parse: fake(parts))
        XCTAssertEqual(step.values["host"], "db.example.com")
        XCTAssertEqual(step.values["database"], "mine")
    }

    func testAnUnreadableUrlChangesNothing() {
        let values = ["url": "not a url", "host": ""]
        let filled = ItemDraft.fillFromUrl(values, autofilled: ["host": "x"], parse: fake(parts))
        XCTAssertEqual(filled.values, values)
        XCTAssertEqual(filled.autofilled, ["host": "x"])
    }

    /// klav-core's own parser through klav-ffi (`parseDatabaseUrl`).
    func testKlavCoreReadsAPastedUrl() {
        let pasted = "postgresql://user%40corp:p%40ss@db.example.com:5432/app?sslmode=verify-full&application_name=klav"
        let filled = ItemDraft.fillFromUrl(["url": pasted])
        XCTAssertEqual(filled.values["url"], pasted)
        XCTAssertEqual(filled.values["engine"], "postgres")
        XCTAssertEqual(filled.values["username"], "user@corp")
        XCTAssertEqual(filled.values["password"], "p@ss")
        XCTAssertEqual(filled.values["host"], "db.example.com")
        XCTAssertEqual(filled.values["port"], "5432")
        XCTAssertEqual(filled.values["database"], "app")
        XCTAssertEqual(filled.values["ssl_mode"], "verify-full")
        XCTAssertNil(ItemDraft.fillFromUrl(["url": "https://example.com"]).autofilled["host"])
    }

    // MARK: Build the URL

    func testBuildTheUrlIsOfferedOnlyWithoutAUrlAndWithEngineAndHost() {
        let specs = ItemDraft.templateFields(.database)
        XCTAssertFalse(ItemDraft.canBuildUrl([:], specs: specs))
        XCTAssertFalse(ItemDraft.canBuildUrl(["engine": "postgres"], specs: specs))
        XCTAssertTrue(ItemDraft.canBuildUrl(["engine": "postgres", "host": "h"], specs: specs))
        XCTAssertFalse(ItemDraft.canBuildUrl(["engine": "postgres", "host": "h", "url": "postgres://h"], specs: specs))
        XCTAssertFalse(ItemDraft.canBuildUrl(["engine": "postgres", "host": "h"], specs: ItemDraft.templateFields(.apiKey)))
    }

    /// Editing: never over a URL the item has, nor leaving out a password
    /// it has and the person didn't type again.
    func testBuildTheUrlLeavesAnItemsOwnUrlAndPasswordAlone() throws {
        let engine = SampleEngine(locked: false, touchID: true, signedOut: false, deletion: "")
        let detail = try engine.item(id: "i-db")
        XCTAssertEqual(detail.info.kind, .database)
        XCTAssertEqual(detail.info.urls, [])
        let specs = ItemDraft.editFields(detail)
        let values = ItemDraft.plainValues(detail)
        XCTAssertNil(values["url"], "a secret is never pre-filled")
        XCTAssertEqual(values["host"], "db.internal.example")
        XCTAssertFalse(ItemDraft.canBuildUrl(values, specs: specs))
    }

    func testBuildTheUrlComposesTheFields() {
        var seen: DatabaseUrlParts?
        let built = ItemDraft.builtUrl(["engine": "postgres", "host": " db.example.com ", "port": "5433",
                                        "database": "app", "username": "ana", "password": "", "ssl_mode": "require"]) {
            seen = $0
            return "composed"
        }
        XCTAssertEqual(built, "composed")
        XCTAssertEqual(seen?.host, "db.example.com")
        XCTAssertEqual(seen?.port, 5433)
        XCTAssertNil(seen?.password, "an empty password isn't sent")
        XCTAssertEqual(seen?.sslMode, "require")
        XCTAssertNil(ItemDraft.builtUrl(["engine": "postgres", "host": "h", "port": "54x"]), "a port is a number")
        // klav-core composes it, percent-encoding the user.
        XCTAssertEqual(ItemDraft.builtUrl(["engine": "postgres", "host": "h", "username": "u@corp", "password": "p",
                                           "database": "db"]),
                       "postgres://u%40corp:p@h/db")
    }

    // MARK: The secret request card (ADR 0054 §3)

    private func card(_ id: String) throws -> SecretRequestItem {
        try XCTUnwrap(DatabaseRequestSamples.cards(now: now).first { $0.id == id }, id)
    }

    private func environments(_ engine: SampleEngine = SampleEngine(locked: false, touchID: true, signedOut: false,
                                                                    deletion: "")) throws -> [EnvironmentInfo] {
        try engine.environments(projectId: "p2")
    }

    func testADatabaseCardSaysSoAndPreviewsAPastedUrlWithoutItsSecrets() throws {
        let c = try card(DatabaseRequestSamples.development)
        XCTAssertTrue(DatabaseRequestWords.isDatabase(c))
        XCTAssertEqual(Kind.database.label, "Database")
        let preview = try XCTUnwrap(DatabaseRequestWords.preview("postgres://ana:s3cret@db.example.com:5433/app",
                                                                 parse: fake(parts)))
        XCTAssertEqual(preview, "postgres · db.example.com:5433 / app")
        XCTAssertFalse(preview.contains("s3cret"))
        XCTAssertFalse(preview.contains("ana"))
        XCTAssertNil(DatabaseRequestWords.preview("sk-live", parse: fake(parts)))
    }

    /// An unprotected `development` of the proposed project starts checked.
    func testAnUnprotectedDevelopmentStartsChecked() throws {
        let c = try card(DatabaseRequestSamples.development)
        let draft = try XCTUnwrap(EnvLinkDraft.start(c, projectId: "p2", environments: try environments()))
        XCTAssertTrue(draft.on)
        XCTAssertEqual(draft.environment, "development")
        XCTAssertEqual(draft.variable, "REDIS_URL")
        XCTAssertFalse(EnvLinkDraft.isProtected("development", card: c, projectId: "p2", environments: try environments()))
        XCTAssertEqual(draft.input, SecretRequestEnvLinkInput(environment: "development", variable: "REDIS_URL"))
        XCTAssertEqual(DatabaseRequestWords.linkTitle(draft), "Also link as REDIS_URL in development")
    }

    /// T314: a protected `production` starts unchecked, with the warning.
    func testAProtectedProductionStartsUncheckedWithTheWarning() throws {
        let c = try card(DatabaseRequestSamples.production)
        let draft = try XCTUnwrap(EnvLinkDraft.start(c, projectId: "p2", environments: try environments()))
        XCTAssertFalse(draft.on)
        XCTAssertNil(draft.input, "unchecked: no link is sent")
        XCTAssertTrue(EnvLinkDraft.isProtected("production", card: c, projectId: "p2", environments: try environments()))
        XCTAssertEqual(DatabaseRequestWords.protectedWarning,
                       "Protected environment — linking this item makes it require Touch ID every time.")
        // Named so, it is protected even before it exists, in any project.
        XCTAssertTrue(EnvLinkDraft.isProtected("prod", card: c, projectId: "p3", environments: []))
        // Fails closed when klav-ffi says so, whatever the list says.
        var flagged = try card(DatabaseRequestSamples.development)
        flagged.envLink?.protected = true
        XCTAssertFalse(try XCTUnwrap(EnvLinkDraft.start(flagged, projectId: "p2", environments: try environments())).on)
    }

    /// Picking a protected environment unchecks the link; another doesn't
    /// check it again by itself.
    func testPickingAProtectedEnvironmentUnchecksIt() throws {
        let c = try card(DatabaseRequestSamples.development)
        let list = try environments()
        var draft = try XCTUnwrap(EnvLinkDraft.start(c, projectId: "p2", environments: list))
        draft.retarget("production", protected: EnvLinkDraft.isProtected("production", card: c, projectId: "p2",
                                                                         environments: list))
        XCTAssertFalse(draft.on)
        draft.retarget("development", protected: false)
        XCTAssertFalse(draft.on)
        XCTAssertEqual(draft.environment, "development")
    }

    /// Another project starts over: never checked outside the proposed
    /// project, nor before its environments are read.
    func testAnotherProjectStartsTheLinkOverUnchecked() throws {
        let c = try card(DatabaseRequestSamples.development)
        let other = try XCTUnwrap(EnvLinkDraft.start(c, projectId: "p3", environments: []))
        XCTAssertFalse(other.on)
        XCTAssertEqual(other.environment, "development")
        XCTAssertEqual(other.variable, "REDIS_URL")
        XCTAssertFalse(try XCTUnwrap(EnvLinkDraft.start(c, projectId: "p2", environments: nil)).on, "not read yet")
        // The proposal names no project: never checked by itself.
        var unnamed = c
        unnamed.projectId = nil
        XCTAssertFalse(try XCTUnwrap(EnvLinkDraft.start(unnamed, projectId: "p2", environments: try environments())).on)
    }

    /// T315: never on a sandbox's request; nothing without a proposal.
    func testNoLinkForASandboxOrWithoutAProposal() throws {
        var sandbox = try card(DatabaseRequestSamples.development)
        sandbox.fromSandbox = true
        XCTAssertNil(EnvLinkDraft.start(sandbox, projectId: "p2", environments: []))
        var none = try card(DatabaseRequestSamples.development)
        none.envLink = nil
        XCTAssertNil(EnvLinkDraft.start(none, projectId: "p2", environments: []))
    }

    func testABadNameKeepsItFromSaving() throws {
        var draft = EnvLinkDraft(on: true, environment: "Development", variable: "REDIS_URL")
        XCTAssertNotNil(draft.problem)
        XCTAssertNil(draft.input)
        draft.environment = "staging"
        draft.variable = "1BAD"
        XCTAssertNotNil(draft.problem)
        draft.variable = " CACHE_URL "
        XCTAssertNil(draft.problem)
        XCTAssertEqual(draft.input, SecretRequestEnvLinkInput(environment: "staging", variable: "CACHE_URL"))
        draft.on = false
        XCTAssertNil(draft.problem, "unchecked, nothing to check")
    }

    // MARK: Fulfilling

    private func unlockedModel(_ engine: SampleEngine) async throws -> MacModel {
        let model = MacModel.sample(engine)
        model.refresh()
        for _ in 0..<100 where model.phase != .unlocked { try await Task.sleep(for: .milliseconds(30)) }
        XCTAssertEqual(model.phase, .unlocked)
        return model
    }

    private func input(_ c: SecretRequestItem, link: SecretRequestEnvLinkInput?) -> SecretRequestFulfillInput {
        SecretRequestFulfillInput(digest: c.proposalDigest, secret: "redis://:s3cret@cache.example.com:6379/0",
                                  vault: "v2", project: "p2", title: nil, field: c.field, urls: nil, notes: nil,
                                  allowDuplicate: false, grantProxy: false, proxyBaseVersion: nil,
                                  everyDeviceUpdated: false, shownWords: nil, envLink: link)
    }

    func testSavingWithTheLinkLinksTheVariableToTheUrl() async throws {
        let engine = SampleEngine(locked: false, touchID: true, signedOut: false, deletion: "")
        engine.showDatabaseRequests()
        let model = try await unlockedModel(engine)
        let c = try card(DatabaseRequestSamples.development)
        let output = try await model.fulfillSecretRequest(
            c, input: input(c, link: SecretRequestEnvLinkInput(environment: "development", variable: "REDIS_URL")))
        XCTAssertEqual(output.item.kind, .database)
        XCTAssertEqual(output.item.urls, [])
        XCTAssertEqual(engine.envLinkCalls, [SecretRequestEnvLinkInput(environment: "development", variable: "REDIS_URL")])
        let dev = try XCTUnwrap(try engine.environment(projectId: "p2", name: "development"))
        XCTAssertEqual(dev.variables.first { $0.name == "REDIS_URL" }?.reference,
                       "klav://Trabajo/Backend/Redis (cache)/url")
    }

    func testSavingUncheckedLinksNothing() async throws {
        let engine = SampleEngine(locked: false, touchID: true, signedOut: false, deletion: "")
        engine.showDatabaseRequests()
        let model = try await unlockedModel(engine)
        let c = try card(DatabaseRequestSamples.production)
        let draft = try XCTUnwrap(EnvLinkDraft.start(c, projectId: "p2", environments: try environments(engine)))
        _ = try await model.fulfillSecretRequest(c, input: input(c, link: draft.input))
        XCTAssertEqual(engine.envLinkCalls, [])
        let prod = try XCTUnwrap(try engine.environment(projectId: "p2", name: "production"))
        XCTAssertNil(prod.variables.first { $0.reference?.contains("Postgres (production)") == true })
    }

    /// Linking asks for presence like a proxy grant: without Touch ID the
    /// master password sheet opens first.
    func testLinkingAsksForPresence() async throws {
        let engine = SampleEngine(locked: false, touchID: false, signedOut: false, deletion: "")
        engine.showDatabaseRequests()
        XCTAssertThrowsError(try engine.fulfillSecretRequest(
            id: DatabaseRequestSamples.development,
            input: input(try card(DatabaseRequestSamples.development),
                         link: SecretRequestEnvLinkInput(environment: "development", variable: "REDIS_URL"))))
        // Without a link, nothing to confirm.
        XCTAssertNoThrow(try engine.fulfillSecretRequest(id: DatabaseRequestSamples.production,
                                                         input: input(try card(DatabaseRequestSamples.production),
                                                                      link: nil)))
    }

    // MARK: Words

    func testTheWordsInSpanish() throws {
        let es = try es()
        XCTAssertEqual(say(es, "Database"), "Base de datos")
        XCTAssertEqual(say(es, "Databases"), "Bases de datos")
        XCTAssertEqual(say(es, "filter.database"), "Bases de datos")
        XCTAssertEqual(say(es, "Connection URL"), "URL de conexión")
        XCTAssertEqual(say(es, "Also link as %@ in %@", "REDIS_URL", "development"),
                       "Vincular también como REDIS_URL en development")
        XCTAssertEqual(say(es, "Protected environment — linking this item makes it require Touch ID every time."),
                       "Entorno protegido: si lo vinculas, este elemento pedirá Touch ID cada vez que se use.")
        XCTAssertEqual(say(es, "Build the URL from the fields below"), "Armar la URL con los campos de abajo")
    }
}
