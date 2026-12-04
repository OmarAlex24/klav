import AppKit
import XCTest
@testable import Klav

/// Sentinel's five tabs (ADR 0055 §3.2): Sandboxes (what runs),
/// Credentials (what it may use), MCP servers, Setup (where it runs, with
/// the issuers) and Map, under one sidebar row; the agent's setup prompt
/// while there is no Sentinel; and the account's proxy read once per
/// generation, whichever tab or item asks. Over the sample engine.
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

    // MARK: No Sentinel yet

    func testNoSentinelIsWhatTheAccountSays() async throws {
        let model = MacModel.sample(SampleEngine(locked: true))
        XCTAssertFalse(model.sentinelNotSetUp, "nothing read: no prompt")
        model.credentialProxy = CredentialProxyInfo(mode: .none, agentId: nil, agentName: nil, pending: false,
                                                    canShare: false, credentials: [], issuers: [],
                                                    hosted: SampleCloud.notUsed())
        XCTAssertTrue(model.sentinelNotSetUp)
        model.credentialProxy = try SampleEngine(locked: false, touchID: true).credentialProxy()
        XCTAssertFalse(model.sentinelNotSetUp, "the account's own klav-proxy")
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

        let spanish = try es().localizedString(forKey: "sentinel.setupPrompt", value: "∅", table: nil)
        XCTAssertTrue(spanish.hasPrefix("Ayúdame a configurar Klav Sentinel"), spanish)
        XCTAssertTrue(spanish.contains(SentinelWords.setupGuide), spanish)
        XCTAssertTrue(spanish.contains("Nunca me pidas contraseñas ni llaves en el chat"), spanish)
        XCTAssertTrue(spanish.contains("klav proxy status"), spanish)
        XCTAssertTrue(spanish.contains("red doméstica"), spanish)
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

    /// The account's proxy is read once per generation, whichever tab or
    /// item asks first, and once more after the next change.
    func testTheProxyIsReadOncePerGeneration() async throws {
        let model = try await unlocked()
        await model.loadCredentialProxy()
        XCTAssertNotNil(model.credentialProxy)
        XCTAssertEqual(model.credentialProxyGeneration, model.generation)

        model.credentialProxy = nil
        await model.loadCredentialProxy()
        XCTAssertNil(model.credentialProxy, "the same generation doesn't ask again")
        await model.loadCredentialProxy(ifMissing: true)
        XCTAssertNil(model.credentialProxy, "nor does an item")

        model.changed()
        await model.loadCredentialProxy(ifMissing: true)
        XCTAssertNotNil(model.credentialProxy, "a new generation reads it again")
        let generation = model.credentialProxyGeneration
        await model.loadCredentialProxy(ifMissing: true)
        XCTAssertEqual(model.credentialProxyGeneration, generation, "an item with it read asks nothing")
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
    }
}
