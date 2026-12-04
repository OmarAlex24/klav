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
        let board = model.sandboxBoard
        return [
            PaneTab(value: .sandboxes, title: Text("Sandboxes"), count: board?.live.count,
                    alert: model.sandboxIntegrity != nil || !(board?.thefts.isEmpty ?? true)
                        || !model.unregisteredRevocations.isEmpty),
            PaneTab(value: .sentinelCredentials, title: Text("Credentials"),
                    count: model.credentialProxy?.credentials.count),
            PaneTab(value: .mcpServers, title: Text("MCP servers")),
            PaneTab(value: .proxies, title: Text("Setup"),
                    alert: model.cloudProxy?.needsAttention == true || board?.proxy?.noSigns == .rollback),
            PaneTab(value: .map, title: Text("Map")),
        ]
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
    /// setting Sentinel up, from klav.dev/setup.md, with nothing secret in
    /// the chat. Not a secret itself, so it isn't cleared from the
    /// clipboard.
    static let setupPrompt = String(localized: "sentinel.setupPrompt", defaultValue: "Help me set up Klav Sentinel so my sandboxes and remote MCP servers can call APIs and databases without ever seeing the raw credentials. Follow https://klav.dev/setup.md and guide me one step at a time: first check klav status and klav proxy status, help me either enable Klav Cloud Sentinel or set up my own klav-proxy (preferably on an always-on mini PC or server on my home network, never inside an agent sandbox), then help me allow the credentials my projects need and configure my sandbox issuer. Never ask me for passwords or keys in chat, and give me any klav proxy command to run in my own terminal.", comment: "Sentinel's setup prompt, pasted into a coding agent (Claude Code, Cursor, Codex). Keep the URL, the commands and the rule against secrets in chat")

    /// Where the agent reads the steps.
    static let setupGuide = "https://klav.dev/setup.md"

    /// Puts the prompt on the clipboard as plain text.
    static func copySetupPrompt(to board: NSPasteboard = .general) {
        board.clearContents()
        board.setString(setupPrompt, forType: .string)
    }
}

/// «Set up Sentinel with your agent» (Sentinel › Setup, and Sandboxes and
/// Credentials while there is no Sentinel): the prompt to paste into a
/// coding agent, in a block with cross corners like the pairing words,
/// with «Copy prompt». Cobalt, because an agent does the walking.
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
/// its tunnel hosts and the issuers whose sandboxes may use it) and «Allow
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
        .task(id: model.generation) { await model.loadCredentialProxy() }
    }
}

/// Sentinel › Setup (ADR 0055 §3.2): what is set up once or rarely. The
/// account's credential proxy with its heartbeat or what is lost without
/// one, Klav Cloud Sentinel, the proxy on this Mac, the agent's setup
/// prompt while there is no Sentinel, and the sandbox issuers with the
/// profiles each may use. What Sentinel holds is in Credentials. Names and
/// hosts only, never a value.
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
                        Text(verbatim: SentinelWords.note)
                            .font(.ui(12.5)).foregroundStyle(Palette.gris)
                            .fixedSize(horizontal: false, vertical: true)
                            .padding(.bottom, 20)
                        if let integrity = model.sandboxIntegrity {
                            // Sandboxes has the whole block, with «Read again».
                            Notice(text: integrity.text).padding(.bottom, 16)
                        }
                        if let board {
                            ProxyBlock(board: board, onThisMac: model.localProxyBoard.onThisMac)
                        } else if let problem = model.sandboxProblem {
                            Notice(text: problem)
                        } else if model.sandboxIntegrity == nil {
                            ProgressView().controlSize(.small).padding(.vertical, 20).frame(maxWidth: .infinity)
                        }
                        CloudProxyRow()
                        LocalProxyRow().padding(.top, 20)
                        if model.sentinelNotSetUp {
                            SentinelAgentPromptCard().padding(.top, 24)
                        }
                        IssuersBlock()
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

/// The sandbox issuers of the account's proxy (ADR 0036 §4): each with the
/// profiles its sandboxes may use and its limits. Its page changes them
/// («Manage sandbox profiles…»), with the exact change before signing.
private struct IssuersBlock: View {
    @EnvironmentObject private var model: MacModel

    var body: some View {
        if let proxy = model.credentialProxy, proxy.mode != .none {
            VStack(alignment: .leading, spacing: 8) {
                SectionLabel("Sandbox issuers")
                if proxy.issuers.isEmpty {
                    Text("No agent may start sandboxes through this proxy yet. An agent’s page lets one, once the proxy holds a profile.")
                        .font(.ui(12.5)).foregroundStyle(Palette.gris)
                        .fixedSize(horizontal: false, vertical: true)
                } else {
                    FieldBlock {
                        ForEach(Array(proxy.issuers.enumerated()), id: \.element.agentId) { index, row in
                            if index > 0 { Rule() }
                            IssuerRow(row: row)
                        }
                    }
                }
            }
            .padding(.top, 28)
        }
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
