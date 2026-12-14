import AppKit
import XCTest
@testable import Klav

/// Sentinel's five tabs (ADR 0055 §3.2): Sandboxes (what runs),
/// Credentials (what it may use), MCP servers, Setup (where it runs, with
/// the issuers) and Map, under one sidebar row; Setup's two steps, with
/// Klav Cloud Sentinel offered only to an entitled account; the agent's
/// setup prompt while there is no Sentinel, and in Setup until there is a
/// sandbox issuer; and the account's proxy read once for a while,
/// whichever tab or item asks, until an action changes it. Over the sample
/// engine.
@MainActor
final class SentinelTabsTests: XCTestCase {
    private func es() throws -> Bundle {
        try XCTUnwrap(Bundle(for: MacModel.self).path(forResource: "es", ofType: "lproj").flatMap(Bundle.init(path:)))
    }

    private func unlocked() async throws -> MacModel {
        let model = MacModel.sample(SampleEngine(locked: false, touchID: true, signedOut: false, deletion: ""))
        model.refresh()
        for _ in 0..<100 where model.phase != .unlocked {
            try await Task.sleep(for: .milliseconds(30))
        }
        XCTAssertEqual(model.phase, .unlocked)
        return model
    }

    // MARK: Tabs

    func testFiveTabsUnderOneRow() {
        XCTAssertEqual(Section.sentinelTabs, [.sandboxes, .sentinelCredentials, .mcpServers, .proxies, .map])
        for tab in Section.sentinelTabs {
            XCTAssertEqual(tab.sidebarRow, .sandboxes, "\(tab) chooses the Sentinel row")
            let shows = SidebarDisclosure(section: tab)
            XCTAssertTrue(shows.agentsGroup, "\(tab) shows the Agents group")
            XCTAssertFalse(shows.development, "\(tab)")
        }
        XCTAssertEqual(Section(launchName: "credentials"), .sentinelCredentials)
        XCTAssertEqual(Section(launchName: "setup"), .proxies)
        XCTAssertEqual(Section(launchName: "proxies"), .proxies, "the old name still lands")
    }

    /// What a read of the account's proxy would land.
    private func show(_ proxy: CredentialProxyInfo, in model: MacModel) {
        model.credentialProxyCache.land(proxy, mark: model.credentialProxyCache.mark, at: Date())
    }

    private var noSentinel: CredentialProxyInfo {
        CredentialProxyInfo(mode: .none, agentId: nil, agentName: nil, pending: false, canShare: false,
                            credentials: [], issuers: [], hosted: SampleCloud.notUsed())
    }

    // MARK: No Sentinel yet

    func testNoSentinelIsWhatTheAccountSays() async throws {
        let model = MacModel.sample(SampleEngine(locked: true))
        XCTAssertFalse(model.sentinelNotSetUp, "nothing read: no prompt")
        show(noSentinel, in: model)
        XCTAssertTrue(model.sentinelNotSetUp)
        show(try SampleEngine(locked: false, touchID: true).credentialProxy(), in: model)
        XCTAssertFalse(model.sentinelNotSetUp, "the account's own klav-proxy")
    }

    // MARK: Setup's two steps

    /// Setup keeps the agent's prompt until both steps are done: Sentinel,
    /// then a self-hosted sandbox issuer. Never while the proxy loads.
    func testSetupStaysUnfinishedUntilThereIsAnIssuer() throws {
        let model = MacModel.sample(SampleEngine(locked: true))
        XCTAssertFalse(model.sentinelSetupUnfinished, "nothing read: no prompt while it loads")
        show(noSentinel, in: model)
        XCTAssertTrue(model.sentinelSetupUnfinished, "no Sentinel")

        let engine = SampleEngine(locked: false, touchID: true)
        show(try engine.credentialProxy(), in: model)
        XCTAssertEqual(model.credentialProxy?.mode, .own)
        XCTAssertFalse(model.credentialProxy?.issuers.isEmpty ?? true)
        XCTAssertFalse(model.sentinelSetupUnfinished, "Sentinel and an issuer: done")

        engine.sampleIssuers = []
        show(try engine.credentialProxy(), in: model)
        XCTAssertFalse(model.sentinelNotSetUp, "Sentinel is set up")
        XCTAssertTrue(model.sentinelSetupUnfinished, "but no sandbox issuer yet: Setup keeps the prompt")
    }

    /// An invitation requires a confirmed lack of access. An older
    /// answer cannot enable Cloud while a new one is pending or failed.
    func testStepOneOffersKlavCloudOnlyWhenEntitled() {
        var cache = PaneCache<CredentialProxyInfo>()
        var proxy = noSentinel
        func offer(_ hosted: HostedProxyInfo) -> CloudOffer {
            proxy.hosted = hosted
            cache.land(proxy, mark: cache.mark, at: Date())
            return CloudOffer(cache)
        }
        XCTAssertEqual(CloudOffer(cache), .reading)
        cache.fail("offline", mark: cache.mark, at: Date())
        XCTAssertEqual(CloudOffer(cache), .retry)
        XCTAssertEqual(offer(SampleCloud.notUsed(entitled: true)), .use)
        cache.invalidate()
        XCTAssertEqual(CloudOffer(cache), .reading)
        cache.fail("offline", mark: cache.mark, at: Date())
        XCTAssertEqual(CloudOffer(cache), .retry)
        XCTAssertEqual(offer(SampleCloud.notUsed(entitled: false)), .inviteOnly)
        XCTAssertEqual(offer(SampleCloud.notUsed(entitled: nil)), .retry)
        XCTAssertEqual(offer(SampleCloud.failing(.unreachable, reason: "unreachable")), .retry)
        XCTAssertEqual(offer(SampleCloud.notUsed(entitled: true)), .use)

        XCTAssertNil(CloudProxyWords.headline(SampleCloud.notUsed(entitled: false)))
        XCTAssertNil(CloudProxyWords.headline(SampleCloud.notUsed(entitled: nil)))
        XCTAssertEqual(CloudProxyWords.inviteOnlyNote,
                       "Invite-only beta — request access at klav.dev as new spots open, or self-host klav-proxy below for free.")
        XCTAssertEqual(SentinelWords.betaInvite.absoluteString, "https://klav.dev/#beta")
        XCTAssertEqual(SentinelWords.selfHostedCommands, "klav-proxy init\nklav proxy use own <name>")
        XCTAssertTrue(SentinelWords.issuersNote.contains("always run on your own infrastructure"), SentinelWords.issuersNote)
    }

    /// `-KlavSampleCloud invite` with `-KlavSampleSandboxes none`: the
    /// screenshot of Setup for an account that isn't entitled; and
    /// `-KlavSampleIssuers none`, a Sentinel without an issuer.
    func testTheSampleHasEachSetupState() throws {
        let defaults = UserDefaults.standard
        defer {
            for key in ["KlavSampleCloud", "KlavSampleSandboxes", "KlavSampleIssuers"] { defaults.removeObject(forKey: key) }
        }
        defaults.set("invite", forKey: "KlavSampleCloud")
        defaults.set("none", forKey: "KlavSampleSandboxes")
        let invite = try SampleEngine(locked: false, touchID: true).credentialProxy()
        XCTAssertEqual(invite.mode, .none)
        var cache = PaneCache<CredentialProxyInfo>()
        cache.land(invite, mark: cache.mark, at: Date())
        XCTAssertEqual(CloudOffer(cache), .inviteOnly)

        defaults.removeObject(forKey: "KlavSampleCloud")
        let entitled = try SampleEngine(locked: false, touchID: true).credentialProxy()
        cache.land(entitled, mark: cache.mark, at: Date())
        XCTAssertEqual(CloudOffer(cache), .use)

        defaults.removeObject(forKey: "KlavSampleSandboxes")
        defaults.set("none", forKey: "KlavSampleIssuers")
        let noIssuer = try SampleEngine(locked: false, touchID: true).credentialProxy()
        XCTAssertEqual(noIssuer.mode, .own)
        XCTAssertTrue(noIssuer.issuers.isEmpty)
    }

    // MARK: The agent's setup prompt

    func testThePromptFollowsTheGuideAndKeepsSecretsOutOfTheChat() throws {
        let prompt = SentinelWords.setupPrompt
        XCTAssertFalse(prompt.isEmpty)
        XCTAssertTrue(prompt.contains(SentinelWords.setupGuide), prompt)
        XCTAssertEqual(SentinelWords.setupGuide, "https://klav.dev/setup.md")
        XCTAssertTrue(prompt.contains("klav proxy status"), prompt)
        XCTAssertTrue(prompt.contains("Never ask me for passwords or keys in chat"), prompt)
        XCTAssertTrue(prompt.contains("in my own terminal"), prompt)
        XCTAssertTrue(prompt.contains("home network"), prompt)
        XCTAssertTrue(prompt.contains("my self-hosted sandbox issuer"), prompt)
        XCTAssertTrue(prompt.contains("if my account has beta access"), prompt)
        XCTAssertTrue(prompt.contains("give me the environment URL"), prompt)
        XCTAssertTrue(prompt.contains("T3 Code (Settings → Linked environments)"), prompt)
        XCTAssertTrue(prompt.contains("Environments settings"), prompt)
        for step in 1...5 { XCTAssertTrue(prompt.contains("(\(step))"), "step \(step): \(prompt)") }

        let spanish = try es().localizedString(forKey: "sentinel.setupPrompt", value: "∅", table: nil)
        XCTAssertTrue(spanish.hasPrefix("Ayúdame a configurar Klav Sentinel"), spanish)
        XCTAssertTrue(spanish.contains(SentinelWords.setupGuide), spanish)
        XCTAssertTrue(spanish.contains("Nunca me pidas contraseñas ni llaves en el chat"), spanish)
        XCTAssertTrue(spanish.contains("klav proxy status"), spanish)
        XCTAssertTrue(spanish.contains("red doméstica"), spanish)
        XCTAssertTrue(spanish.contains("mi emisor de sandboxes self-hosted"), spanish)
        XCTAssertTrue(spanish.contains("dame la URL del entorno"), spanish)
        XCTAssertTrue(spanish.contains("T3 Code (Settings → Linked environments)"), spanish)
        XCTAssertTrue(spanish.contains("Environments de mi ADE"), spanish)
        for step in 1...5 { XCTAssertTrue(spanish.contains("(\(step))"), "paso \(step): \(spanish)") }
    }

    /// «Copy prompt»: plain text on the clipboard. Not a secret, so not
    /// marked concealed and never cleared.
    func testCopyPromptPutsItOnTheClipboard() {
        let board = NSPasteboard(name: NSPasteboard.Name("dev.klav.tests.\(UUID().uuidString)"))
        addTeardownBlock { board.releaseGlobally() }
        board.setString("old", forType: .string)
        SentinelWords.copySetupPrompt(to: board)
        XCTAssertEqual(board.string(forType: .string), SentinelWords.setupPrompt)
        XCTAssertNil(board.string(forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")))
    }

    // MARK: Reads

    /// The account's proxy is read once for a while, whichever tab or item
    /// asks first (with Klav Cloud, each read is an attestation, which the
    /// enclave limits): an item or an edit asks nothing, and an action on
    /// the proxy reads it again.
    func testTheProxyIsReadOnceForAWhile() async throws {
        let engine = SampleEngine(locked: false, touchID: true, signedOut: false, deletion: "")
        let model = MacModel.sample(engine)
        model.refresh()
        for _ in 0..<100 where model.phase != .unlocked {
            try await Task.sleep(for: .milliseconds(30))
        }
        model.prefetch?.cancel()
        await model.loadCredentialProxy()
        XCTAssertNotNil(model.credentialProxy)
        XCTAssertNotNil(model.credentialProxyCache.fetchedAt)
        XCTAssertEqual(engine.reads(.credentialProxy), 1)

        await model.loadCredentialProxy()
        XCTAssertEqual(engine.reads(.credentialProxy), 1, "a fresh read doesn't ask again")
        await model.loadCredentialProxy(ifMissing: true)
        XCTAssertEqual(engine.reads(.credentialProxy), 1, "nor does an item")
        model.changed()
        await model.loadCredentialProxy()
        XCTAssertEqual(engine.reads(.credentialProxy), 1, "nor a change that isn't the proxy's")

        await model.loadMcpServers()
        XCTAssertTrue(model.mcpServersCache.current)
        await model.loadCloudProxy()
        XCTAssertEqual(engine.reads(.credentialProxy), 2, "an action on the proxy reads it again")
        XCTAssertFalse(model.mcpServersCache.current, "and the MCP servers, from the same status, go stale")
    }

    // MARK: Words

    func testSpanishIsWrittenNatively() throws {
        let es = try es()
        func say(_ key: String) -> String { es.localizedString(forKey: key, value: "∅", table: nil) }
        XCTAssertEqual(say("Set up Sentinel with your agent"), "Configura Sentinel con tu agente")
        XCTAssertEqual(say("Paste this into Claude Code, Cursor, Codex, or your agent to walk through Sentinel setup step by step."),
                       "Pega esto en Claude Code, Cursor, Codex o tu agente para configurar Sentinel paso a paso.")
        XCTAssertEqual(say("Copy prompt"), "Copiar prompt")
        XCTAssertEqual(say("Copied"), "Copiado")
        XCTAssertEqual(say("Open setup"), "Abrir configuración")
        XCTAssertEqual(say("View in Sentinel"), "Ver en Sentinel")
        XCTAssertEqual(say("Set up Sentinel"), "Configurar Sentinel")
        XCTAssertNotEqual(say(SentinelWords.credentialsNote), "∅")
        XCTAssertTrue(say(SentinelWords.credentialsNote).contains("Sentinel"))
        XCTAssertNotEqual(say(SentinelWords.note), "∅")
        XCTAssertEqual(say("1. Where Sentinel runs"), "1. Dónde corre Sentinel")
        XCTAssertEqual(say("2. Sandbox issuers"), "2. Emisores de sandboxes")
        XCTAssertEqual(say("Invite-only beta"), "Beta por invitación")
        XCTAssertEqual(say(CloudProxyWords.inviteOnlyNote),
                       "Beta por invitación — solicita acceso en klav.dev cuando abran nuevos cupos, o corre tu propio klav-proxy abajo gratis.")
        XCTAssertEqual(say(SentinelWords.issuersNote),
                       "Los emisores de sandboxes siempre corren en tu propia infraestructura — por ejemplo, una mini PC siempre encendida en tu red doméstica (como un orquestador) o un runner de CI. Arrancan los sandboxes y los conectan a Sentinel.")
        for key in [SentinelWords.chooseOne, SentinelWords.cloudManaged, SentinelWords.selfHosted,
                    SentinelWords.noIssuers, "Self-hosted (klav-proxy)", "Managed", "Or test locally on this Mac:",
                    "Request access at klav.dev"] {
            XCTAssertNotEqual(say(key), "∅", key)
        }
    }
}
