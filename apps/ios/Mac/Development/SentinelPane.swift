import SwiftUI

/// Sentinel (ADR 0055 §3.2, ⌘7): the one layer outside the person's
/// devices that uses a credential they allowed, Klav Cloud Sentinel or
/// their own `klav-proxy`, and what it serves. Five tabs, each a pane of
/// its own, so nothing stacks: what runs (the sandboxes), what it may use
/// (the credentials), what it serves (the MCP servers), where it runs (its
/// setup, with the issuers) and the map. Each tab is a `Section`, so
/// ⌘7–⌘9, the menu bar and every link land on the right one. «Allow
/// credential…» is the window's sheet (`MacModel.allowInSentinel`).
struct SentinelPane: View {
    @EnvironmentObject private var model: MacModel

    var body: some View {
        Group {
            switch model.section {
            case .sentinelCredentials: SentinelCredentialsPane()
            case .mcpServers: McpServersPane()
            case .proxies: ProxiesPane()
            case .map: TopologyPane()
            default: SandboxesPane()
            }
        }
        .paneTabs("Sentinel", tabs, selected: model.section) { model.section = $0 }
    }

    private var tabs: [PaneTab<Section>] {
        [
            PaneTab(value: .sandboxes, title: Text("Sandboxes"), count: model.sandboxBoard?.live.count,
                    alert: model.sandboxesNeedYou),
            PaneTab(value: .sentinelCredentials, title: Text("Credentials"),
                    count: model.credentialProxy?.credentials.count),
            PaneTab(value: .mcpServers, title: Text("MCP servers")),
            PaneTab(value: .proxies, title: Text("Setup"), alert: model.sentinelSetupNeedsYou),
            PaneTab(value: .map, title: Text("Map")),
        ]
    }
}

extension MacModel {
    /// Sandboxes carries its red square: a read that failed its checks, a
    /// theft signal, or a revocation the server didn't log.
    var sandboxesNeedYou: Bool {
        sandboxIntegrity != nil || !(sandboxBoard?.thefts.isEmpty ?? true) || !unregisteredRevocations.isEmpty
    }

    /// Setup carries its red square: Klav Cloud Sentinel failing its check,
    /// or a heartbeat the server held back.
    var sentinelSetupNeedsYou: Bool {
        cloudProxy?.needsAttention == true || sandboxBoard?.proxy?.noSigns == .rollback
    }

    /// Setup and its selection handler must agree, even if the account
    /// changes between showing the list and choosing an agent.
    enum FirstIssuerStep { case setup, check, alerts, credential, choose }

    var firstIssuerStep: FirstIssuerStep {
        if credentialProxyCache.current && !credentialProxyCache.landed { return .check }
        guard paneReadsAllowed, let proxy = credentialProxy, proxy.issuers.isEmpty,
              startGuide.sentinel.status == .done else { return .setup }
        if sandboxesNeedYou { return .alerts }
        if proxy.sandboxProfiles.isEmpty { return .credential }
        guard proxy.agentId != nil, proxy.mode != .klav || IssuerTarget(proxy).hostedURL != nil else { return .check }
        return .choose
    }

    /// Reset clears the issuer's signed proxy but keeps its role. Either
    /// a host or a target name still ties it to a proxy (ADR 0051 Q5).
    var firstIssuerCandidates: [DevAgentInfo] {
        guard firstIssuerStep == .choose, everyonePaused == nil,
              agentsCache.landed, let read = agentsCache.value else { return [] }
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        let board = AgentsBoard(read.agents)
        let detached = board.infrastructure.filter {
            $0.role == .sandboxIssuer && $0.proxyHost == nil && $0.targetProxyName == nil
        }
        let registrations = board.waiting.filter { $0.role == .standard }
        return (registrations + board.agents + detached).filter { item in
            let agent = item.agent
            return !agent.credentialProxy && agent.id != credentialProxy?.agentId
                && item.itemCount == 0 && item.paused == nil && pause(ofAgent: agent.id) == nil
                && (agent.status == "active" || agent.expiresAt > now)
        }
    }

    func chooseFirstIssuer(_ id: String) {
        guard section == .proxies, canChangeItems, !sheetOpen,
              let candidate = firstIssuerCandidates.first(where: { $0.agent.id == id }) else { return }
        managingIssuer = IssuerProfilesRequest(agent: candidate)
    }
}

/// The words of Sentinel, apart for the tests.
enum SentinelWords {
    /// Why a person's own passwords never need Sentinel, and what it is
    /// for (ADR 0055 §2), in one sentence above the setup.
    static let note = String(localized: "Your vault stays end-to-end encrypted on your devices; Sentinel, Klav Cloud’s attested enclave or your own klav-proxy, uses only the credentials you allow in it, so sandboxes and remote MCP servers never hold them.")

    /// Why a credential has to be allowed one by one, above the list.
    static let credentialsNote = String(localized: "Your vault stays end-to-end encrypted on your devices. Sentinel only sees credentials you explicitly allow here, and injects them on the wire so sandboxes and remote MCP servers never hold the raw secret.")

    /// The guide «Copy prompt» copies: an agent walks the person through
    /// both steps of Setup, from klav.dev/setup.md, with nothing secret in
    /// the chat, and ends with the environment URL for their ADE. Not a
    /// secret itself, so it isn't cleared from the clipboard.
    static let setupPrompt = String(localized: "sentinel.setupPrompt", defaultValue: "Help me set up Klav Sentinel and my self-hosted sandbox issuer so my sandboxes and remote MCP servers can call APIs and databases without ever seeing the raw credentials. Follow https://klav.dev/setup.md and guide me one step at a time: (1) check klav status and klav proxy status; (2) help me either enable Klav Cloud Sentinel (if my account has beta access) or set up my own klav-proxy — preferably on an always-on mini PC or server on my home network, never inside an agent sandbox; (3) help me allow the credentials my projects need; (4) help me set up my self-hosted sandbox issuer (also preferably on my home-network mini PC) and grant it the right profiles; and (5) once everything is verified, give me the environment URL to add in T3 Code (Settings → Linked environments) or my ADE's Environments settings. Never ask me for passwords or keys in chat, and give me any klav proxy command to run in my own terminal.", comment: "Sentinel's setup prompt, pasted into a coding agent (Claude Code, Cursor, Codex). Keep the URL, the commands, the five numbered steps, “T3 Code (Settings → Linked environments)” and the rule against secrets in chat")

    /// Where the agent reads the steps.
    static let setupGuide = "https://klav.dev/setup.md"

    /// Setup, step 1, while there is no Sentinel: one of the two.
    static let chooseOne = String(localized: "Pick one of the two. You can switch later.")

    /// The Klav Cloud option, for an entitled account.
    static let cloudManaged = String(localized: "Managed in an attested AWS Nitro Enclave. Zero servers to run; sandboxes keep working while your Mac is off.")

    /// The self-hosted option: where `klav-proxy` should live.
    static let selfHosted = String(localized: "Run Sentinel on a machine you control — best on an always-on mini PC or server on your home network (never inside an agent sandbox).")

    /// Where an account asks for Klav Cloud's invite-only beta.
    static let betaInvite = URL(string: "https://klav.dev/#beta")!

    /// The self-hosted option's commands, in order, for the terminal.
    static let selfHostedCommands = "klav-proxy init\nklav proxy use own <name>"

    /// Setup, step 2: what a sandbox issuer is, and that it is always the
    /// person's own.
    static let issuersNote = String(localized: "Sandbox issuers always run on your own infrastructure — for example, an always-on mini PC on your home network (like an orchestrator) or a CI runner. They start sandboxes and connect them to Sentinel.")

    /// Setup, step 2, without one.
    static let noIssuers = String(localized: "No sandbox issuer configured yet. Register the machine or orchestrator that starts sandboxes as an agent, then grant it the profiles it may use.")

    /// Puts the prompt on the clipboard as plain text.
    static func copySetupPrompt(to board: NSPasteboard = .general) {
        board.clearContents()
        board.setString(setupPrompt, forType: .string)
    }
}

/// «Set up Sentinel with your agent» (Sentinel › Setup until it has a
/// sandbox issuer, and Sandboxes and Credentials while there is no
/// Sentinel): the prompt to paste into a coding agent, in a block with
/// cross corners like the pairing words, with «Copy prompt». Cobalt,
/// because an agent does the walking.
struct SentinelAgentPromptCard: View {
    /// «Open setup», from the tabs that aren't Setup.
    var openSetup: (() -> Void)?
    @State private var copied = false

    var body: some View {
        HStack(alignment: .top, spacing: 14) {
            IconView(icon: .robot, size: 16)
                .foregroundStyle(Palette.tinta)
                .frame(width: 28, height: 28)
                .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
            VStack(alignment: .leading, spacing: 8) {
                Text("Set up Sentinel with your agent")
                    .font(.ui(15, .semibold)).foregroundStyle(Palette.tinta)
                Text("Paste this into Claude Code, Cursor, Codex, or your agent to walk through Sentinel setup step by step.")
                    .font(.ui(12.5)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                Text(verbatim: SentinelWords.setupPrompt)
                    .font(.mono(12)).foregroundStyle(Palette.tinta)
                    .lineSpacing(2)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, 14).padding(.vertical, 12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Palette.niebla)
                    .crossCorners()
                    .padding(.top, 4)
                HStack(spacing: 8) {
                    SmallAction(title: copied ? "Copied" : "Copy prompt") { copy() }
                        .fixedSize()
                    if let openSetup {
                        SmallAction(title: "Open setup", action: openSetup).fixedSize()
                    }
                }
                .padding(.top, 4)
            }
            Spacer(minLength: 0)
        }
        .padding(16)
        .overlay(Rectangle().strokeBorder(Palette.cobalto, lineWidth: 1))
        .accessibilityElement(children: .contain)
    }

    /// Copies it, and says «Copied» for 1.5 s.
    private func copy() {
        SentinelWords.copySetupPrompt()
        copied = true
        Task {
            try? await Task.sleep(for: .seconds(1.5))
            copied = false
        }
    }
}

/// Sentinel › Credentials (ADR 0055 §3.2): why a credential is allowed
/// here one by one, what Sentinel holds (each with its profile, its host,
/// its tunnel hosts, the issuers whose sandboxes may use it and, for a
/// temporary credential, when Sentinel's access ends) and «Allow
/// credential…». Without Sentinel, the way to set it up. Names and hosts
/// only, never a value.
struct SentinelCredentialsPane: View {
    @EnvironmentObject private var model: MacModel

    var body: some View {
        VStack(spacing: 0) {
            PaneHeader(title: "Credentials")
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    Text(verbatim: SentinelWords.credentialsNote)
                        .font(.ui(12.5)).foregroundStyle(Palette.gris)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.bottom, 20)
                    if let problem = model.cloudProxyProblem {
                        Notice(text: problem).padding(.bottom, 16)
                    }
                    if let proxy = model.credentialProxy {
                        if proxy.mode == .none {
                            Text("Sentinel isn’t set up yet. Set it up first, then allow the credentials your sandboxes and MCP servers need.")
                                .font(.ui(13)).foregroundStyle(Palette.tinta)
                                .fixedSize(horizontal: false, vertical: true)
                                .padding(.bottom, 16)
                            SentinelAgentPromptCard(openSetup: { model.section = .proxies })
                        } else {
                            AllowedCredentialsBlock(proxy: proxy)
                        }
                    } else if model.cloudProxyProblem == nil {
                        ProgressView().controlSize(.small).padding(.vertical, 20).frame(maxWidth: .infinity)
                    }
                }
                .frame(maxWidth: 740, alignment: .leading)
                .padding(.horizontal, 28)
                .padding(.vertical, 24)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .task(id: model.paneReadKey(.credentialProxy)) { await model.loadCredentialProxy() }
    }
}

/// Sentinel › Setup (ADR 0055 §3.2): what is set up once or rarely, in
/// its steps. 1, where Sentinel runs: the account's proxy with its
/// heartbeat, Klav Cloud Sentinel's row and the proxy on this Mac (folded
/// behind «Run a local proxy on this Mac…» while the account uses Klav
/// Cloud Sentinel and none is set up here); while there is none, the
/// choice between Klav Cloud Sentinel and a self-hosted klav-proxy. 2, the
/// sandbox issuers, always the person's own, with the profiles each may
/// use. 3, once there is a Sentinel, the private bridges (ADR 0058 §5.1):
/// this Mac's local services and every bridge of the account. The
/// onboarding paragraphs and the agent's setup prompt only until 1 and 2
/// are done. What Sentinel holds is in Credentials. Names and hosts only,
/// never a value.
struct ProxiesPane: View {
    @EnvironmentObject private var model: MacModel

    var body: some View {
        // The heartbeat's age grows while the pane is open, without reading.
        TimelineView(.periodic(from: .now, by: 30)) { context in
            let now = Int64(context.date.timeIntervalSince1970 * 1000)
            let board = model.sandboxBoard(now: now)
            VStack(spacing: 0) {
                PaneHeader(title: "Setup")
                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        if model.sentinelSetupUnfinished {
                            Text(verbatim: SentinelWords.note)
                                .font(.ui(12.5)).foregroundStyle(Palette.gris)
                                .fixedSize(horizontal: false, vertical: true)
                                .padding(.bottom, 20)
                        }
                        if let integrity = model.sandboxIntegrity {
                            // Sandboxes has the whole block, with «Read again».
                            Notice(text: integrity.text).padding(.bottom, 16)
                        }
                        SectionLabel("1. Where Sentinel runs").padding(.bottom, 12)
                        if let board, !board.noProxy {
                            ProxyBlock(board: board, onThisMac: model.localProxyBoard.onThisMac)
                                .padding(.bottom, model.sentinelNotSetUp ? 12 : 0)
                        } else if board == nil, let problem = model.sandboxProblem {
                            Notice(text: problem).padding(.bottom, model.sentinelNotSetUp ? 12 : 0)
                        } else if board == nil, model.sandboxIntegrity == nil, !model.sentinelNotSetUp {
                            ProgressView().controlSize(.small).padding(.vertical, 20).frame(maxWidth: .infinity)
                        }
                        if model.sentinelNotSetUp {
                            SentinelChoice()
                        } else {
                            CloudProxyRow()
                            if model.localProxyBoard.cloudWithoutLocal {
                                LocalProxyDisclosure().padding(.top, 20)
                            } else {
                                LocalProxyRow().padding(.top, 20)
                            }
                        }
                        IssuersBlock()
                        if !model.sentinelNotSetUp {
                            BridgesBlock()
                        }
                        if model.sentinelSetupUnfinished {
                            SentinelAgentPromptCard().padding(.top, 28)
                        }
                    }
                    .frame(maxWidth: 740, alignment: .leading)
                    .padding(.horizontal, 28)
                    .padding(.vertical, 24)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
        }
        .sandboxReads()
    }
}

/// Step 1 while the account has no Sentinel: one of two, in one block.
/// Klav Cloud Sentinel, with «Use Klav Cloud Sentinel» for an entitled
/// account and the invite-only beta for the rest; or a self-hosted
/// klav-proxy, with its two commands, and the proxy on this Mac below it
/// when there is one (else one quiet line on trying it here).
private struct SentinelChoice: View {
    @EnvironmentObject private var model: MacModel

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(verbatim: SentinelWords.chooseOne)
                .font(.ui(12.5)).foregroundStyle(Palette.gris)
            FieldBlock {
                cloud
                Rule()
                selfHosted
            }
        }
        // Reads the account's proxy as Klav Cloud's row does, once it is
        // older than its age: a klav-proxy set up in the terminal shows
        // here (its agent moves the requests' list, which invalidates it).
        .task(id: model.paneReadKey(.credentialProxy)) { await model.loadCredentialProxy() }
    }

    // MARK: Klav Cloud Sentinel

    @ViewBuilder
    private var cloud: some View {
        let offer = CloudOffer(model.credentialProxyCache)
        option(icon: .server) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text("Klav Cloud Sentinel").font(.ui(15, .semibold)).foregroundStyle(Palette.tinta)
                switch offer {
                case .use: Tag(text: String(localized: "Managed"), color: Palette.gris)
                case .inviteOnly: Tag(text: String(localized: "Invite-only beta"), color: Palette.gris)
                case .reading, .retry, .other: EmptyView()
                }
                Spacer(minLength: 8)
                switch offer {
                case .reading:
                    ProgressView().controlSize(.small)
                case .retry:
                    SmallAction(title: "Check again") { Task { await model.loadCloudProxy() } }
                        .fixedSize()
                case .use:
                    SmallAction(title: "Use Klav Cloud Sentinel") { Task { await model.actOnCloudProxy(.use) } }
                        .disabled(model.cloudProxyBusy).fixedSize()
                case .inviteOnly:
                    SmallAction(title: "klav.dev", label: String(localized: "Request access at klav.dev")) {
                        NSWorkspace.shared.open(SentinelWords.betaInvite)
                    }
                    .fixedSize()
                case .other:
                    EmptyView()
                }
            }
            CloudProxyProgress(action: model.cloudProxyBusyAction)
            switch offer {
            case .reading:
                paragraph(SentinelWords.cloudManaged)
            case .retry:
                paragraph(String(localized: "Klav couldn’t check your access to Klav Cloud Sentinel. Check your connection and try again."))
            case .use:
                paragraph(SentinelWords.cloudManaged)
                Text(verbatim: CloudProxyWords.useNote(replacesOwn: false))
                    .font(.ui(12)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
            case .inviteOnly:
                paragraph(CloudProxyWords.inviteOnlyNote)
            case .other(let line):
                if let line { paragraph(line) }
            }
            ForEach(model.cloudProxyNotes, id: \.self) { note in
                Notice(text: note, tone: .info)
            }
            if let problem = model.cloudProxyProblem { Notice(text: problem) }
        }
    }

    // MARK: Self-hosted

    @ViewBuilder
    private var selfHosted: some View {
        let local = model.localProxyBoard
        option(icon: .cube) {
            Text("Self-hosted (klav-proxy)").font(.ui(15, .semibold)).foregroundStyle(Palette.tinta)
            paragraph(SentinelWords.selfHosted)
            Text(verbatim: SentinelWords.selfHostedCommands)
                .font(.mono(12)).foregroundStyle(Palette.tinta)
                .lineSpacing(3)
                .textSelection(.enabled)
                .padding(.horizontal, 12).padding(.vertical, 10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Palette.niebla)
                .padding(.top, 2)
            if local.registered || local.info != nil {
                LocalProxyRow().padding(.top, 6)
            } else {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Text("Or test locally on this Mac:")
                        .font(.ui(12)).foregroundStyle(Palette.gris)
                    Text(verbatim: LocalProxyWords.setUp)
                        .font(.mono(11.5)).foregroundStyle(Palette.gris)
                        .textSelection(.enabled)
                }
                .padding(.top, 2)
            }
        }
    }

    // MARK: Parts

    /// One option: its icon in a 28 pt square, then its lines.
    private func option<Content: View>(icon: Icon, @ViewBuilder _ content: () -> Content) -> some View {
        HStack(alignment: .top, spacing: 14) {
            IconView(icon: icon, size: 16)
                .foregroundStyle(Palette.tinta)
                .frame(width: 28, height: 28)
                .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
            VStack(alignment: .leading, spacing: 6) { content() }
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(16)
    }

    private func paragraph(_ text: String) -> some View {
        Text(verbatim: text)
            .font(.ui(12.5)).foregroundStyle(Palette.tinta)
            .fixedSize(horizontal: false, vertical: true)
    }
}

/// The proxy on this Mac while the account uses Klav Cloud Sentinel and
/// none is set up here: its setup folded behind «Run a local proxy on this
/// Mac…», for local agents that call through one (ADR 0051 Q5 (a)).
private struct LocalProxyDisclosure: View {
    @State private var open = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Button { open.toggle() } label: {
                HStack(spacing: 8) {
                    IconView(icon: .back, size: 10)
                        .rotationEffect(.degrees(open ? -90 : 180))
                        .foregroundStyle(Palette.gris)
                    Text("Run a local proxy on this Mac…")
                        .font(.ui(12.5)).foregroundStyle(Palette.tinta)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityValue(open ? Text("Shown") : Text("Hidden"))
            if open { LocalProxyRow() }
        }
    }
}

/// What step 1 offers for Klav Cloud Sentinel while the account has no
/// Sentinel, apart for the tests.
enum CloudOffer: Equatable {
    /// Not read yet.
    case reading
    /// «Use Klav Cloud Sentinel»: the account is entitled to it.
    case use
    /// A failed check says nothing about eligibility.
    case retry
    /// The account is known to have no beta access.
    case inviteOnly
    /// Not used, yet in another state (it can't be checked, an older
    /// Klav): its own line, and no action.
    case other(String?)

    init(_ cache: PaneCache<CredentialProxyInfo>) {
        guard cache.landed, let info = cache.value?.hosted else {
            self = cache.current ? .retry : .reading
            return
        }
        guard info.state == .notUsed else {
            self = info.state == .unreachable ? .retry : .other(CloudProxyWords.headline(info))
            return
        }
        switch info.entitled {
        case true: self = .use
        case false: self = .inviteOnly
        case nil: self = .retry
        }
    }
}

/// Step 2, the sandbox issuers of the account's proxy (ADR 0036 §4): what
/// one is, until the setup is done, and each with the profiles its
/// sandboxes may use and its limits. Setup uses the same editor as Agents.
private struct IssuersBlock: View {
    @EnvironmentObject private var model: MacModel
    @State private var choosing = false

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionLabel("2. Sandbox issuers")
            // What an issuer is, only until the account has one.
            if model.sentinelSetupUnfinished {
                Text(verbatim: SentinelWords.issuersNote)
                    .font(.ui(12.5)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let issuers = model.credentialProxy?.issuers, !issuers.isEmpty {
                FieldBlock {
                    ForEach(Array(issuers.enumerated()), id: \.element.agentId) { index, row in
                        if index > 0 { Rule() }
                        IssuerRow(row: row)
                    }
                }
                .padding(.top, 4)
            } else {
                switch model.firstIssuerStep {
                case .alerts:
                    SmallAction(title: "Open sandboxes") { model.section = .sandboxes }
                case .credential:
                    SmallAction(title: "Allow credential…", filled: true) { model.allowInSentinel() }
                        .disabled(!model.canChangeItems || model.sheetOpen)
                case .check:
                    Text(verbatim: StartWords.sentinelUnread).font(.ui(12.5)).foregroundStyle(Palette.gris)
                    SmallAction(title: "Check again") { Task { await model.loadCloudProxy() } }
                case .choose where choosing:
                    candidates.task(id: model.paneReadKey(.agents)) { await model.loadAgents() }
                case .choose:
                    Button { choosing = true } label: {
                        Text("Choose the agent that starts your sandboxes")
                    }
                    .buttonStyle(PrimaryButtonStyle(compact: true))
                case .setup:
                    if model.credentialProxy != nil || model.sentinelNotSetUp {
                        Text(verbatim: SentinelWords.noIssuers)
                            .font(.ui(13)).foregroundStyle(Palette.tinta)
                            .fixedSize(horizontal: false, vertical: true)
                            .padding(.top, 4)
                    }
                }
            }
        }
        .padding(.top, 28)
        .proxyIssuerSheet($model.managingIssuer)
    }

    private var candidates: some View {
        let choices = model.firstIssuerCandidates
        return VStack(alignment: .leading, spacing: 10) {
            if !model.agentsCache.current {
                ProgressView().controlSize(.small)
            } else {
                if !model.agentsCache.landed {
                    Notice(text: model.agentsCache.problem ?? String(localized: "Klav couldn’t load the agents."))
                } else if choices.isEmpty {
                    Text("No available agent. Register the service that starts your sandboxes, or check paused agents in Agents.")
                        .font(.ui(12.5)).foregroundStyle(Palette.gris)
                        .fixedSize(horizontal: false, vertical: true)
                } else {
                    FieldBlock {
                        ForEach(Array(choices.enumerated()), id: \.element.agent.id) { index, item in
                            if index > 0 { Rule() }
                            candidate(item)
                        }
                    }
                }
                HStack(spacing: 8) {
                    SmallAction(title: "Check again") { Task { await model.loadAgents(force: true) } }
                    SmallAction(title: "Open agents") { model.openAgent = nil; model.section = .agents }
                    SmallAction(title: "Cancel") { choosing = false }
                }
            }
        }
        .padding(.top, 6)
    }

    private func candidate(_ item: DevAgentInfo) -> some View {
        let agent = item.agent
        return HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 3) {
                Text(verbatim: "“\(AgentText.line(agent.name, max: 64))”")
                    .font(.ui(13, .medium)).lineLimit(1)
                HStack {
                    Text(verbatim: AgentText.idPrefix(agent.id)).font(.mono(11))
                    if item.role == .sandboxIssuer {
                        Text(verbatim: ActivityWords.roleBadge(item))
                    } else {
                        Text(agent.status == "pending" ? "Pending approval" : "Active")
                    }
                }.font(.ui(12)).foregroundStyle(Palette.gris)
            }
            Spacer(minLength: 4)
            SmallAction(title: "Choose profiles…",
                        label: String(localized: "Choose profiles for agent \(AgentText.idPrefix(agent.id))")) {
                model.chooseFirstIssuer(agent.id)
            }.fixedSize()
        }
        .padding(.horizontal, 12).padding(.vertical, 9)
    }
}

/// One issuer: its name (its own words, on one line), the profiles it may
/// use and its limits, and «Open», which opens its page in Agents.
private struct IssuerRow: View {
    @EnvironmentObject private var model: MacModel
    let row: ProxyIssuerRowInfo

    private var name: String {
        let line = AgentText.line(row.name, max: 40)
        return line.isEmpty ? String(localized: "Issuer \(AgentText.idPrefix(row.agentId))") : line
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            VStack(alignment: .leading, spacing: 3) {
                Text(verbatim: name).font(.ui(13, .medium)).foregroundStyle(Palette.tinta).lineLimit(1)
                Text(verbatim: IssuerDraft.limits(maxLive: row.maxLive, maxTtlSecs: row.maxTtlSecs))
                    .font(.ui(12)).foregroundStyle(Palette.gris)
                if !row.profiles.isEmpty {
                    Text(verbatim: row.profiles.map { AgentText.line($0, max: 24) }.joined(separator: ", "))
                        .font(.mono(11)).foregroundStyle(Palette.gris)
                        .lineLimit(1).truncationMode(.tail)
                }
            }
            Spacer(minLength: 8)
            SmallAction(title: "Open", label: String(localized: "Open \(name)")) {
                model.openAgent = row.agentId
                model.section = .agents
            }
            .fixedSize()
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
    }
}
