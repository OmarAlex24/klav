#if DEBUG
import AppKit

/// Launch arguments for screenshots (debug builds only), with the sample
/// vault (`-KlavSample YES`):
///
///   -KlavAppearance light|dark    the app's appearance
///   -KlavOpen main,menu           windows to open at launch
///   -KlavSection requests|agents|clients|sentinel|sandboxes|credentials|mcp|setup|map|activity|health|keys|vault|trash|start
///                                 the window's section (`Section(launchName:)`):
///                                 start is «Get started»;
///                                 clients is Agents › Connect apps; sandboxes
///                                 (or sentinel), credentials, mcp, setup (or
///                                 proxies) and map are Sentinel's tabs; keys is
///                                 «Keys & environments»; trash is More › Trash
///                                 (ADR 0055, layer 2)
///   -KlavDeveloperMode YES        «Show developer & agent sections» on
///   -KlavSandboxesView map        Sentinel › Sandboxes on its map
///   -KlavMcpView map              Sentinel › MCP servers on its map
///   -KlavItem <id>                the item open in the vault
///   -KlavSheet uninstall|signIn|signUp   a sheet open in the window
///   -KlavSheet signInQr           «Sign in with another device» (ADR 0029) in
///                                 «Set up this Mac», this Mac's code (mode A)
///                                 shown (with `-KlavSampleSignedOut YES`)
///   -KlavSampleRegistration invite|closed   how the sample's server takes
///                                 accounts in «Create your account» (ADR 0048);
///                                 its only good invite is KLAV-SAMPLE
///   -KlavSampleInvite <code>      that code typed in the «Invite code» field,
///                                 and the e-mail ana@example.com
///   -KlavSampleInviteChecked YES  «Continue» pressed on it
///   -KlavSheet connect-<client>   the summary of «Connect» in Agents › Connect apps
///   -KlavAdvanced YES             «Advanced options» open in «Set up this Mac»
///   -KlavSetupAgents YES          the window stays on «Set up this Mac» for
///                                 its «Agents» step
///   -KlavSamplePaused YES         every agent paused (the sample engine)
///   -KlavSampleDeletion pending|deleted|unsupported   the account's
///                                 deletion (ADR 0037)
///   -KlavOpen settings            Settings, on `-KlavSettingsTab account`
///   -KlavSettingsBottom YES       Settings › This Mac scrolled to the end
///                                 («Open Klav at login», «Uninstall…»)
///   -KlavSheet deleteAccount      the deletion's sheet, in Settings › Account
///   -KlavSheet addDevice          «Add a device…» in Settings › Account, its
///                                 code shown for a new iPhone (mode B)
///   -KlavSampleDeviceOffer YES|NO with addDevice, the new device's offer comes
///                                 at the first read (the review) or never; with
///                                 signInQr, the sample approves after 1 s
///   -KlavSheet newItem            the editor on a new login
///   -KlavSheet newItemTemp        the editor on a new API key with «8 hours»
///                                 chosen in «Expiry» (ADR 0056)
///   -KlavSheet newCard            the editor on a new card typed in (its number
///                                 shown): Stripe's published test Visa
///                                 4242 4242 4242 4242 unless
///   -KlavSampleCardNumber <digits> types another; a bank's six-digit BIN
///                                 alone (455502) shows its tag. Never a whole
///                                 number that could be someone's card
///   -KlavSheet editItem           the editor on `-KlavItem` (i-nf, Northflank,
///                                 is temporary: «Expiry» on its own date)
///   -KlavItem i-nf                the temporary item's strip, «Extend…» and
///                                 «Make permanent»; with
///   -KlavSampleExpiresIn <s>      the seconds it has left (1800: red; 20:
///                                 expired while the window is open)
///   -KlavSampleNoTemporary YES    a server without temporary items: the
///                                 editor's quiet note instead of «Expiry»
///   -KlavSheet trash              «Move to the trash» for `-KlavItem`
///   -KlavSheet moveItem           «Move…» for `-KlavItem` (a live item that isn't
///                                 an environment), once the snapshot lands
///   -KlavSheet purge              «Delete forever» for `-KlavItem`, a trashed
///                                 item (with `-KlavSection trash`; the sample's
///                                 trash has t-dropbox, t-heroku and t-wifi)
///   -KlavSheet import             File › Import… (ADR 0055, layer 2); with
///   -KlavImportStep files|preview|done   the sample's Chrome export added,
///                                 reviewed, or imported
///   -KlavSheet newVault           File › New Vault…
///   -KlavSheet newProject         File › New Project…
///   -KlavSheet attachFile         «Attach file…» on `-KlavItem` with a made-up
///                                 file picked (i-aws has an attachment already)
///   -KlavGenerator YES            the generator open over the editor
///   -KlavSheet fixReused          «Fix my reused passwords» for release-agent,
///                                 in Vault health
///   -KlavSampleFix YES            that task running (the sample engine)
///   -KlavAgent <id>               that agent's page in Agents
///   -KlavSheet revoke             «Revoke…» on `-KlavAgent`
///   -KlavSheet changeGrant        «Change permissions…» on `-KlavAgent`
///   -KlavSheet reviewGrant        its review sheet, with a sample change
///   -KlavSign YES                 with reviewGrant, presses «Sign» (the password
///                                 prompt shows over the sheet without Touch ID)
///   -KlavSampleKeysLeft YES       old-scraper revoked with keys left
///   -KlavSampleSandboxes none|empty|quiet|rollback|flagged|paused   the
///                                 sandboxes' list (without it, every state and
///                                 a theft signal); integrity: every read fails
///                                 its security checks; unregistered: every
///                                 state and a revocation the log didn't show;
///                                 providers: 11 Boat and 3 InstaBox sandboxes
///                                 of one issuer and a theft signal (the map
///                                 groups them)
///   -KlavSheet revokeAllSandboxes «Revoke all» in Sentinel › Sandboxes
///   -KlavSheet shareCredential    «Allow credential…» there, with an item chosen
///   -KlavSheet revokeCredential   «Revoke…» on Sentinel › Credentials' first
///                                 credential (or `-KlavItem`'s)
///   -KlavSheet reviewShare        its review, for that item and the way Klav
///                                 suggests for it
///   -KlavShareCustom YES          with either, «Custom» filled in instead
///   -KlavShareTunnels YES         with either, WebSocket tunnels on with an
///                                 exact host and a wildcard (ADR 0052)
///   -KlavSheet addMcpServer       «Add MCP server…» in Sentinel › MCP servers,
///                                 with an API key and Zenith's URL filled in
///   -KlavSheet reviewMcpServer    its review, every tool asking
///   -KlavMcpReadsThrough YES      with either, «Reads go through, writes ask»
///   -KlavSampleFirstShare YES     the next share is the account's first one by
///                                 one: the review asks that every device is updated
///   -KlavSampleCloud pending      Klav Cloud's proxy just used, waiting for
///                                 its first credential; invite: an account
///                                 not entitled to it (Sentinel › Setup's
///                                 invite-only beta, with
///                                 `-KlavSampleSandboxes none`)
///   -KlavSampleIssuers none       the account's proxy has no sandbox issuer
///   -KlavSampleGitHub granted|ungranted|api
///                                 «GitHub in sandboxes» (Get started and
///                                 Sentinel › Sandboxes): granted, a github.com
///                                 profile t3code may use, a paused namesake and
///                                 an api.github.com profile; ungranted, two
///                                 github.com profiles no issuer has yet, two
///                                 issuers named t3code and a paused one, each
///                                 with «Allow…» or «Open»; api, only the GitHub
///                                 API's profile (no Git over HTTPS)
///   -KlavSampleBridges none       no private bridge (Sentinel › Setup, step 3);
///                                 by default this Mac's, a paused one on the
///                                 home network and a revoked one (ADR 0058)
///   -KlavSampleOwnProxy pending   the own proxy waiting for its first one
///   -KlavSheet presenceValue      with `-KlavSamplePresence YES`
///                                 `-KlavSampleNoTouchID YES`, the master
///                                 password's sheet for `-KlavItem`'s password
///                                 (ADR 0041); Settings › Presence is
///                                 `-KlavSettingsTab presence`
enum Snapshot {
    static func configure() {
        switch UserDefaults.standard.string(forKey: "KlavAppearance") {
        case "dark": NSApp.appearance = NSAppearance(named: .darkAqua)
        case "light": NSApp.appearance = NSAppearance(named: .aqua)
        default: break
        }
    }

    /// Opens what `-KlavOpen` names, once.
    @MainActor
    static func openWindows(_ open: (String) -> Void, settings: () -> Void = {}) {
        guard !opened else { return }
        opened = true
        let names = (UserDefaults.standard.string(forKey: "KlavOpen") ?? "").split(separator: ",")
        if names.contains("main") { open(WindowID.main) }
        if names.contains("menu") { open(WindowID.menuPreview) }
        if names.contains("settings") { settings() }
    }

    /// `-KlavSheet reviewGrant`: the editor goes straight to its review
    /// sheet with a sample change (one project more, `inject` on «deny»).
    static var reviewGrant: Bool { UserDefaults.standard.string(forKey: "KlavSheet") == "reviewGrant" }

    /// `-KlavSheet shareCredential` or `reviewShare`: «Allow credential…»
    /// with the first login or API key chosen, and with `reviewShare` its
    /// review.
    static var shareCredential: Bool { ["shareCredential", "reviewShare"].contains(UserDefaults.standard.string(forKey: "KlavSheet")) }
    static var reviewShare: Bool { UserDefaults.standard.string(forKey: "KlavSheet") == "reviewShare" }
    /// `-KlavShareCustom YES`: the sheet on «Custom», filled in.
    static var shareCustom: Bool { UserDefaults.standard.bool(forKey: "KlavShareCustom") }
    /// `-KlavShareTunnels YES`: with WebSocket tunnels on, an exact host
    /// and a wildcard (ADR 0052 §2, T287).
    static var shareTunnels: Bool { UserDefaults.standard.bool(forKey: "KlavShareTunnels") }

    /// `-KlavSheet addMcpServer` or `reviewMcpServer`: «Add MCP server…»
    /// with an API key and Zenith's URL, and with `reviewMcpServer` its
    /// review (ADR 0049 §2.2).
    static var addMcpServer: Bool { ["addMcpServer", "reviewMcpServer"].contains(UserDefaults.standard.string(forKey: "KlavSheet")) }
    static var reviewMcpServer: Bool { UserDefaults.standard.string(forKey: "KlavSheet") == "reviewMcpServer" }
    /// `-KlavMcpReadsThrough YES`: the tool rules on «Reads go through,
    /// writes ask».
    static var mcpReadsThrough: Bool { UserDefaults.standard.bool(forKey: "KlavMcpReadsThrough") }

    /// The Settings tab `-KlavSettingsTab` names (`mac` or `account`).
    static var settingsTab: String? { UserDefaults.standard.string(forKey: "KlavSettingsTab") }

    /// `-KlavSettingsBottom YES`: Settings › This Mac opens at its end.
    static var settingsBottom: Bool { UserDefaults.standard.bool(forKey: "KlavSettingsBottom") }

    @MainActor
    static func apply(to model: MacModel) {
        let defaults = UserDefaults.standard
        if let section = defaults.string(forKey: "KlavSection").flatMap(Section.init(launchName:)) {
            model.section = section
        }
        if let item = defaults.string(forKey: "KlavItem") { model.selectedItem = item }
        let agent = defaults.string(forKey: "KlavAgent")
        if let agent { model.openAgent = agent }
        switch defaults.string(forKey: "KlavSheet") {
        case "revoke": if let agent { model.revoking = RevokeRequest(agentId: agent) }
        case "changeGrant", "reviewGrant": if let agent { model.changingGrant = GrantChangeRequest(agentId: agent) }
        case "uninstall": model.uninstalling = true
        case "revokeAllSandboxes": model.revokingAllSandboxes = true
        case "shareCredential", "reviewShare":
            Task {
                await model.loadCloudProxy()
                model.sharingCredential = true
            }
        case "mcpGatewayOn": model.turningOnMcpGateway = true
        case "addMcpServer", "reviewMcpServer":
            model.section = .mcpServers
            Task {
                await model.loadCloudProxy()
                model.addingMcpServer = true
            }
        case "newItem": model.editor = .create(.login)
        case "newItemTemp": model.editor = .create(.apiKey)
        case "newCard": model.editor = .create(.card)
        case "import": model.importing = true
        case "newVault": model.creatingVault = true
        case "newProject": model.creatingProject = true
        case "purge":
            // The trash is read with the snapshot: once it lands.
            if let item = defaults.string(forKey: "KlavItem") {
                Task {
                    for _ in 0..<100 where model.trashItems == nil { try? await Task.sleep(for: .milliseconds(50)) }
                    model.purging = model.trashItems?.first { $0.id == item }
                }
            }
        case "editItem": if let item = defaults.string(forKey: "KlavItem") { model.editor = .edit(item) }
        case "moveItem":
            // The item and the projects come with the snapshot: once it lands.
            if let item = defaults.string(forKey: "KlavItem") {
                Task {
                    for _ in 0..<100 where model.vaultItems == nil { try? await Task.sleep(for: .milliseconds(50)) }
                    model.moving = model.vaultItems?.first { $0.id == item }
                }
            }
        case "revokeCredential":
            model.section = .sentinelCredentials
            let item = defaults.string(forKey: "KlavItem")
            Task {
                for _ in 0..<100 where model.credentialProxy == nil { try? await Task.sleep(for: .milliseconds(50)) }
                let rows = model.credentialProxy?.credentials ?? []
                model.revokingCredential = rows.first { $0.itemId == item } ?? rows.first
            }
        case "presenceValue":
            if let item = defaults.string(forKey: "KlavItem") {
                Task {
                    _ = try? await model.value({ try $0.fieldValue(id: item, field: "password") },
                                               withPassword: { try $0.fieldValueWithPassword(id: item, field: "password", password: $1) })
                }
            }
        default: break
        }
        if defaults.bool(forKey: "KlavSetupAgents") { model.agentsStepPending = true }
        if defaults.string(forKey: "KlavSampleSandboxes") == "unregistered" {
            let now = Int64(Date().timeIntervalSince1970 * 1000)
            model.revocationChecks = [SandboxSamples.unregistered(now: now)]
        }
    }

    /// The client whose «Connect» summary `-KlavSheet connect-<client>` opens.
    static var connectSheet: String? {
        guard let sheet = UserDefaults.standard.string(forKey: "KlavSheet"), sheet.hasPrefix("connect-") else { return nil }
        return String(sheet.dropFirst("connect-".count))
    }

    /// The account sheet `-KlavSheet` names, in «Set up this Mac».
    static var accountSheet: AccountSheet.Mode? {
        UserDefaults.standard.string(forKey: "KlavSheet").flatMap(AccountSheet.Mode.init(rawValue:))
    }

    /// `-KlavSampleInvite <code>`: typed in «Invite code» (with `-KlavSheet
    /// signUp` on an invite server); with `-KlavSampleInviteChecked YES`,
    /// «Continue» runs on its own, so the next step or the refusal shows.
    static var sampleInvite: String? { UserDefaults.standard.string(forKey: "KlavSampleInvite") }
    static var sampleInviteChecked: Bool { UserDefaults.standard.bool(forKey: "KlavSampleInviteChecked") }

    /// `-KlavSheet trash`: the item view asks once it has the item.
    @MainActor static func takeTrashSheet() -> Bool {
        guard !trashTaken, UserDefaults.standard.string(forKey: "KlavSheet") == "trash" else { return false }
        trashTaken = true
        return true
    }

    /// `-KlavSheet attachFile`: the item view opens «Attach file…» once,
    /// with `sampleAttachment` picked.
    @MainActor static func takeAttachSheet() -> Bool {
        guard !attachTaken, UserDefaults.standard.string(forKey: "KlavSheet") == "attachFile" else { return false }
        attachTaken = true
        return true
    }

    /// A made-up file, never read from disk.
    static var sampleAttachment: PickedFile {
        PickedFile(filename: "Lease 2026.pdf", data: Data(repeating: 0x20, count: 182_340))
    }

    /// `-KlavImportStep files|preview|done`: the import's sheet gets the
    /// sample's Chrome export, then reviews it, then imports it.
    @MainActor static func feedImport(_ flow: ImportFlow) async {
        guard !importFed, let step = UserDefaults.standard.string(forKey: "KlavImportStep") else { return }
        importFed = true
        let export = ImportSamples.chrome
        guard await flow.add(export.data, name: export.name, file: export.name), step != "files" else { return }
        await flow.review()
        if step == "done" { await flow.apply() }
    }

    /// `-KlavGenerator YES`: the editor opens the generator once.
    @MainActor static func takeGenerator() -> Bool {
        guard !generatorTaken, UserDefaults.standard.bool(forKey: "KlavGenerator") else { return false }
        generatorTaken = true
        return true
    }

    /// `-KlavSheet newItemTemp`: the editor chooses «8 hours» once.
    @MainActor static func takeTemporaryPreset() -> Bool {
        guard !temporaryTaken, UserDefaults.standard.string(forKey: "KlavSheet") == "newItemTemp" else { return false }
        temporaryTaken = true
        return true
    }

    /// `-KlavSheet newCard`: the editor types a card once, Stripe's published
    /// test Visa unless `-KlavSampleCardNumber` names other digits.
    @MainActor static func takeCardSample() -> [String: String]? {
        guard !cardTaken, UserDefaults.standard.string(forKey: "KlavSheet") == "newCard" else { return nil }
        cardTaken = true
        let number = UserDefaults.standard.string(forKey: "KlavSampleCardNumber") ?? "4242424242424242"
        return ["cardholder": "Ana López", "number": number, "expiry": "0829", "cvv": "123"]
    }

    /// `-KlavSheet fixReused`: the health pane opens the offer once.
    @MainActor static func takeFixOffer() -> Bool {
        guard !fixTaken, UserDefaults.standard.string(forKey: "KlavSheet") == "fixReused" else { return false }
        fixTaken = true
        return true
    }

    @MainActor private static var opened = false
    @MainActor private static var fixTaken = false
    @MainActor private static var trashTaken = false
    @MainActor private static var generatorTaken = false
    @MainActor private static var temporaryTaken = false
    @MainActor private static var cardTaken = false
    @MainActor private static var attachTaken = false
    @MainActor private static var importFed = false
}
#endif
