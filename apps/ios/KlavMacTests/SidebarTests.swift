import XCTest
@testable import Klav

/// The window's sidebar (ADR 0055 §3): the personal vault first, the
/// Development and Agents groups only once there is something in them or
/// with «Show developer & agent sections» on, «Keys & environments» for
/// every developer kind, and the panes with tabs that the shortcuts and
/// `-KlavSection` open on the right tab. Over the sample engine: no klavd.
@MainActor
final class SidebarTests: XCTestCase {
    private func settle(until done: @escaping @MainActor () -> Bool) async throws {
        for _ in 0..<100 where !done() {
            try await Task.sleep(for: .milliseconds(30))
        }
        XCTAssertTrue(done(), "timed out")
    }

    /// Unlocked, with the vault's snapshot and the account's agents read.
    private func loaded() async throws -> MacModel {
        let model = MacModel.sample(SampleEngine(locked: false, touchID: true, signedOut: false, deletion: ""))
        model.refresh()
        try await settle { model.phase == .unlocked && model.vaultCurrent }
        model.loadRequests()
        try await settle { !model.knownAgents.isEmpty }
        return model
    }

    // MARK: Progressive disclosure

    /// A new, personal vault: only the personal rows and Requests.
    func testAnEmptyPersonalVaultShowsNeitherGroup() {
        let shows = SidebarDisclosure()
        XCTAssertFalse(shows.development)
        XCTAssertFalse(shows.agentsGroup)
    }

    func testAnAPIKeyOrARepositoryShowsDevelopment() {
        let key = SidebarDisclosure(developerItems: true)
        XCTAssertTrue(key.development)
        XCTAssertFalse(key.agentsGroup, "an API key is not an agent")
        XCTAssertTrue(SidebarDisclosure(repositories: true).development)
    }

    func testAnAgentOrSentinelShowsTheAgentsGroup() {
        let agent = SidebarDisclosure(agents: true)
        XCTAssertTrue(agent.agentsGroup)
        XCTAssertFalse(agent.development, "an agent is not a developer item")
        XCTAssertTrue(SidebarDisclosure(sentinel: true).agentsGroup)
    }

    func testDeveloperModeShowsBothOnAnEmptyVault() {
        let shows = SidebarDisclosure(developerMode: true)
        XCTAssertTrue(shows.development)
        XCTAssertTrue(shows.agentsGroup)
    }

    /// A shortcut or a link into a hidden group shows that group while one
    /// of its rows is chosen, and only that group.
    func testAChosenRowShowsItsGroup() {
        for section: Section in [.agents, .clients, .sandboxes, .sentinelCredentials, .mcpServers, .proxies, .map,
                                 .activity] {
            let shows = SidebarDisclosure(section: section)
            XCTAssertTrue(shows.agentsGroup, "\(section)")
            XCTAssertFalse(shows.development, "\(section)")
        }
        for section: Section in [.vault(.developer), .vault(.kind(.apiKey)), .vault(.kind(.database)),
                                 .vault(.kind(.environment)), .vault(.kind(.sshKey)), .vault(.project("p2"))] {
            let shows = SidebarDisclosure(section: section)
            XCTAssertTrue(shows.development, "\(section)")
            XCTAssertFalse(shows.agentsGroup, "\(section)")
        }
        for section: Section in [.vault(.all), .vault(.kind(.login)), .vault(.kind(.totp)), .vault(.kind(.card)),
                                 .vault(.vault("v1")), .requests, .health] {
            let shows = SidebarDisclosure(section: section)
            XCTAssertFalse(shows.development, "\(section)")
            XCTAssertFalse(shows.agentsGroup, "\(section)")
        }
    }

    /// Nothing read yet (locked): no group, unless the switch is on.
    func testAModelThatReadNothingShowsNoGroup() {
        let model = MacModel.sample(SampleEngine(locked: true))
        let shows = model.sidebarDisclosure(developerMode: false)
        XCTAssertFalse(shows.development)
        XCTAssertFalse(shows.agentsGroup)
        let on = model.sidebarDisclosure(developerMode: true)
        XCTAssertTrue(on.development)
        XCTAssertTrue(on.agentsGroup)
    }

    /// The sample vault keeps API keys, a linked repository and agents:
    /// both groups show from what the model read, without the switch.
    func testTheSampleVaultShowsBothGroupsFromWhatItRead() async throws {
        let model = try await loaded()
        let shows = model.sidebarDisclosure(developerMode: false)
        XCTAssertTrue(shows.developerItems)
        XCTAssertTrue(shows.repositories)
        XCTAssertTrue(shows.agents)
        XCTAssertFalse(shows.developerMode)
        XCTAssertTrue(shows.development)
        XCTAssertTrue(shows.agentsGroup)
    }

    // MARK: Keys & environments

    func testTheDeveloperKindsAreKeysAndEnvironments() {
        XCTAssertEqual(Kind.developer, [.apiKey, .database, .environment, .sshKey])
        for kind in Kind.developer {
            XCTAssertEqual(Section.vault(.kind(kind)).sidebarRow, .vault(.developer), "\(kind): its tab chooses the row")
        }
        for kind: Kind in [.login, .totp, .card, .note, .identity, .file] {
            XCTAssertEqual(Section.vault(.kind(kind)).sidebarRow, .vault(.kind(kind)), "\(kind) keeps its own row")
        }
    }

    /// One row lists every developer kind and nothing else, as many as the
    /// kinds' counts add up to.
    func testKeysAndEnvironmentsListsEveryDeveloperItem() async throws {
        let model = try await loaded()
        let items = try XCTUnwrap(model.vaultItems)
        let shown = items.filter { VaultFilter.developer.includes($0) }
        XCTAssertEqual(Set(shown.map(\.kind)), Set(Kind.developer), "the sample has each developer kind")
        XCTAssertEqual(shown.count, Kind.developer.reduce(0) { $0 + (model.kindCounts[$1] ?? 0) })
        XCTAssertFalse(shown.contains { $0.kind == .login || $0.kind == .totp })
        for kind in Kind.developer {
            let tab = items.filter { VaultFilter.kind(kind).includes($0) }
            XCTAssertFalse(tab.isEmpty, "\(kind)")
            XCTAssertTrue(tab.allSatisfy { VaultFilter.developer.includes($0) }, "\(kind) is inside «All»")
        }
    }

    /// «New item» there makes an API key and stays on the row.
    func testNewItemInKeysAndEnvironmentsIsAnAPIKey() async throws {
        let model = try await loaded()
        model.section = .vault(.developer)
        model.newItem()
        XCTAssertEqual(model.editor, .create(.apiKey))
        XCTAssertEqual(model.section, .vault(.developer))
    }

    // MARK: Tabs, shortcuts and `-KlavSection`

    /// ⌘1–⌘9 never moved: each opens its pane on the right tab, and the
    /// sidebar row of that pane shows as chosen.
    func testEveryShortcutLandsOnItsPaneAndTab() {
        let shortcuts: [(String, Section, Section)] = [
            ("⌘1", .vault(.all), .vault(.all)),
            ("⌘2", .requests, .requests),
            ("⌘3", .agents, .agents),
            ("⌘4", .health, .health),
            ("⌘5", .activity, .activity),
            ("⌘6", .clients, .agents),
            ("⌘7", .sandboxes, .sandboxes),
            ("⌘8", .mcpServers, .sandboxes),
            ("⌘9", .map, .sandboxes),
        ]
        for (key, section, row) in shortcuts {
            XCTAssertEqual(section.sidebarRow, row, key)
        }
        XCTAssertTrue(Section.agentsTabs.contains(.clients), "⌘6 is Agents › Connect apps")
        XCTAssertEqual(Section.sentinelTabs.first, .sandboxes, "⌘7, Sentinel, opens on Sandboxes")
    }

    func testLaunchNamesOpenTheRightTab() {
        let names: [String: Section] = [
            "vault": .vault(.all), "keys": .vault(.developer), "requests": .requests,
            "agents": .agents, "clients": .clients,
            "sentinel": .sandboxes, "sandboxes": .sandboxes, "credentials": .sentinelCredentials, "mcp": .mcpServers,
            "setup": .proxies, "proxies": .proxies, "map": .map,
            "activity": .activity, "health": .health,
        ]
        for (name, section) in names {
            XCTAssertEqual(Section(launchName: name), section, name)
        }
        XCTAssertNil(Section(launchName: "development"))
        XCTAssertEqual(Section(launchName: "clients")?.sidebarRow, .agents, "Agents, on Connect apps")
        for name in ["sandboxes", "credentials", "mcp", "setup", "proxies", "map"] {
            XCTAssertEqual(Section(launchName: name)?.sidebarRow, .sandboxes, "Sentinel, on \(name)")
        }
    }

    /// A proxy node on the map opens Setup, where the proxies are.
    func testAProxyOnTheMapOpensSetup() {
        let hosted = SampleCloud.verified(agent: "a-hosted-agent", credentials: 1)
        let graph = TopologyBuilder.graph(.overview, TopologyInput(proxy: nil, hosted: hosted))
        XCTAssertEqual(graph.node("proxy.cloud")?.opens, .proxies)
        XCTAssertEqual(graph.node("proxy.cloud")?.title, "Klav Cloud Sentinel")
    }

    // MARK: Words

    func testSpanishIsWrittenNatively() throws {
        let es = try XCTUnwrap(Bundle(for: MacModel.self).path(forResource: "es", ofType: "lproj").flatMap(Bundle.init(path:)))
        func say(_ key: String) -> String { es.localizedString(forKey: key, value: "∅", table: nil) }
        XCTAssertEqual(say("Keys & environments"), "Llaves y entornos")
        XCTAssertEqual(say("Connect apps"), "Conectar apps")
        XCTAssertEqual(say("Setup"), "Configuración")
        XCTAssertEqual(say("Credentials"), "Credenciales")
        XCTAssertEqual(say("Sentinel"), "Sentinel")
        XCTAssertEqual(say("Show developer & agent sections"), "Mostrar las secciones de desarrollo y de agentes")
        XCTAssertNotEqual(say(SentinelWords.note), "∅")
        XCTAssertTrue(say(SentinelWords.note).contains("Sentinel"))
    }
}
