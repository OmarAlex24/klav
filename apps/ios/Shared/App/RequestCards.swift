import SwiftUI

/// What the request cards need from the app: the iPhone's `AppModel` and
/// the Mac's `MacModel`. Each confirms with its own Face ID or Touch ID.
@MainActor
protocol RequestsModel: ObservableObject {
    /// What the person changed on each pending task card, by task ID.
    var taskEdits: [String: TaskEdits] { get }
    /// The task decisions under way on this device, by task ID.
    var taskDecisions: [String: TaskDecision] { get }
    /// "Waiting for Face ID…" or "Waiting for Touch ID…".
    var waitingForPresence: String { get }
    func decide(_ approval: ApprovalItem, approve: Bool, leaseMinutes: UInt32) async throws
    func addToTask(_ approval: ApprovalItem) async throws
    func editTask(_ card: TaskItem, _ change: (inout TaskEdits) -> Void)
    func decideTask(_ card: TaskItem, approve: Bool) async throws
    func endTask(_ card: TaskItem) async throws
    func fulfillSecretRequest(_ card: SecretRequestItem, input: SecretRequestFulfillInput) async throws -> SecretRequestFulfillOutput
    /// What answering with an item or a profile the person has would sign
    /// (ADR 0068 §8): where the value goes, whether the item is for it, and
    /// who gets it. Signs nothing and asks for nothing.
    func previewAccess(_ card: SecretRequestItem, input: SecretRequestFulfillInput) async throws -> ProxyAccessPreview
    /// The vault's items, for «Another item from your vault…».
    func accessItems() async throws -> [ItemInfo]
    func denySecretRequest(_ card: SecretRequestItem) async throws
    /// Gives an agent what the person left checked on its permission
    /// request (ADR 0067), always with presence.
    func approvePermissions(_ card: SecretRequestItem, input: PermissionApprovalInput) async throws
    /// Creates the project an agent asked for and the person doesn't have.
    func createProject(vaultId: String, name: String) async throws -> ProjectInfo
    /// «Stop this sandbox» on a sandbox's secret request (ADR 0053 §3.3):
    /// revokes it without presence; says what the server answered.
    func stopSandbox(_ card: SecretRequestItem) async throws -> String
    /// «Don't let <issuer>'s sandboxes ask again» (T297), with presence.
    func stopIssuerSecretRequests(_ card: SecretRequestItem) async throws
    func approve(_ agent: AgentItem, projects: [String], expiresInDays: UInt32?) async throws
    func deny(_ agent: AgentItem) async throws
    /// Saves or clears a person-owned label and/or machine host (ADR 0047).
    func setAgentLabel(id: String, label: String?, host: String?) async throws
    /// The projects an agent can be given.
    func agentProjects() async throws -> [ProjectInfo]
    /// The environments a secret request may link into (ADR 0054 §3): of
    /// `projectId`, or of the project of the item `itemId` (`update`).
    func linkEnvironments(projectId: String?, itemId: String?) async throws -> [EnvironmentInfo]
    /// The pairing words of an agent this account approved: the grant it
    /// signed ties them to the agent's key, unlike the name, which the
    /// agent chose. Nil for any other agent.
    func pairingWords(ofAgent id: String) -> String?
}

// Task requests (ADR 0021) as the extension's popup tells them: one card
// for a whole job, completed by this device from the vault, and the
// running task with what is left of it and «End task».

/// An agent asks to do something its policy says to ask about.
struct ApprovalCard<Model: RequestsModel>: View {
    @EnvironmentObject private var model: Model
    let approval: ApprovalItem
    var highlighted = false

    @State private var busy = false
    @State private var problem: String?

    var body: some View {
        if approval.security {
            securityCard
        } else if McpWords.isToolCall(approval) {
            mcpCard
        } else if PgWords.isPg(approval), let pg = approval.pg {
            pgCard(pg)
        } else {
            standardCard
        }
    }

    /// A request whose MCP fields break their grammars (ADR 0049 §5.4,
    /// T260): the fixed text and whose key it came through, nothing of what
    /// the server sent, and nothing to decide.
    private var securityCard: some View {
        AgentCard(highlighted: highlighted) {
            AgentMark(text: "Security problem")
                .accessibilityAddTraits(.isHeader)
            AgentKey<Model>(agentId: approval.agentId)
            Notice(text: McpWords.securityText)
                .padding(.top, 4)
            Expires(at: approval.expiresAt)
        }
    }

    /// An MCP tool call through the credential proxy (ADR 0049 §5.4): the
    /// caller, the profile and the tool, and what each approval covers.
    private var mcpCard: some View {
        let caller = McpWords.caller(approval)
        return AgentCard(highlighted: highlighted) {
            AgentMark(text: "MCP tool call")
                .accessibilityAddTraits(.isHeader)
            AgentKey<Model>(agentId: approval.agentId)
            if let task = approval.task {
                Text("Outside the task “\(task.task)”")
                    .font(.ui(13, .medium, relativeTo: .footnote))
                    .foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
            }
            sentence(McpWords.wants(hasCaller: caller != nil), bold: [caller ?? "", McpWords.target(approval)])
                .foregroundStyle(Palette.tinta)
                .fixedSize(horizontal: false, vertical: true)
            Text(caller == nil ? String(localized: "The tool is the MCP server’s word, through your proxy.")
                               : String(localized: "The caller is your proxy’s word, and the tool the MCP server’s."))
                .font(.ui(12, relativeTo: .caption))
                .foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
            Text(McpWords.argumentsNote)
                .font(.ui(13, relativeTo: .footnote))
                .foregroundStyle(Palette.tinta)
                .fixedSize(horizontal: false, vertical: true)
            Expires(at: approval.expiresAt)
            if let problem { Notice(text: problem).padding(.top, 4) }
            VStack(alignment: .leading, spacing: 3) {
                Text(McpWords.onceNote)
                if approval.task == nil { Text(McpWords.leaseNote) }
            }
            .font(.ui(12, relativeTo: .caption))
            .foregroundStyle(Palette.gris)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.top, 4)
            Flow(spacing: 8) {
                Button(busy ? model.waitingForPresence : String(localized: "Approve once")) { decide(approve: true, lease: 0) }
                    .buttonStyle(PrimaryButtonStyle(compact: true))
                    .accessibilityHint(McpWords.onceNote)
                if McpWords.actions(approval) == .onceAndLease {
                    Button("Approve 15 min") { decide(approve: true, lease: 15) }
                        .buttonStyle(SecondaryButtonStyle(compact: true))
                        .accessibilityHint(McpWords.leaseNote)
                }
                Button("Deny") { decide(approve: false, lease: 0) }
                    .buttonStyle(SecondaryButtonStyle(compact: true))
            }
            .padding(.top, 6)
        }
        .disabled(busy)
    }

    /// A Postgres statement or session through the credential proxy (ADR
    /// 0052 §9.6): the class and verb, the database, who asked, and the
    /// exact SQL from the sealed blob, escaped (T294) and never cut. Too
    /// large or not the statement the request names (T292): only «Deny».
    private func pgCard(_ pg: PgApprovalItem) -> some View {
        let actions = PgWords.actions(approval)
        let risky = PgWords.isRisky(pg)
        return AgentCard(highlighted: highlighted) {
            AgentMark(text: "SQL statement")
                .accessibilityAddTraits(.isHeader)
            AgentKey<Model>(agentId: approval.agentId)
            Text(verbatim: PgWords.classLabel(pg))
                .font(.mono(12, relativeTo: .caption))
                .foregroundStyle(risky ? Palette.rojo : Palette.tinta)
                .padding(.horizontal, 6)
                .padding(.vertical, 3)
                .overlay(Rectangle().strokeBorder(risky ? Palette.rojo : Palette.linea, lineWidth: 1))
                .accessibilityLabel(PgWords.classLabel(pg))
            Text(verbatim: PgWords.wants(pg))
                .font(.ui(15, .medium, relativeTo: .body))
                .foregroundStyle(Palette.tinta)
                .fixedSize(horizontal: false, vertical: true)
            Text(verbatim: RequestWords.target(approval.target).title)
                .font(.ui(13, relativeTo: .footnote))
                .foregroundStyle(Palette.gris)
            if let caller = PgWords.callerLine(approval) {
                Text(verbatim: caller)
                    .font(.ui(13, relativeTo: .footnote))
                    .foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let deny = PgWords.denyOnlyText(pg) {
                Notice(text: deny).padding(.top, 4)
            } else if let sql = pg.sql {
                PgStatementBlock(sql: sql, params: pg.params)
                    .padding(.top, 2)
                Text(verbatim: PgWords.sizeLine(pg))
                    .font(.mono(11))
                    .foregroundStyle(Palette.gris)
                Text("The SQL is the agent’s word, through your proxy, checked against what you sign.")
                    .font(.ui(12, relativeTo: .caption))
                    .foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Text("“\(approval.reason)”")
                .font(.ui(13, relativeTo: .footnote))
                .foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
            Expires(at: approval.expiresAt)
            if let problem { Notice(text: problem).padding(.top, 4) }
            if actions == .once || actions == .onceAndLease {
                VStack(alignment: .leading, spacing: 3) {
                    Text(verbatim: PgWords.onceNote(pg))
                    Text(verbatim: actions == .onceAndLease ? PgWords.leaseNote(pg) : PgWords.noLeaseNote)
                }
                .font(.ui(12, relativeTo: .caption))
                .foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.top, 4)
            }
            if actions != .none {
                Flow(spacing: 8) {
                    if actions == .once || actions == .onceAndLease {
                        Button(busy ? model.waitingForPresence : String(localized: "Approve once")) { decide(approve: true, lease: 0) }
                            .buttonStyle(PrimaryButtonStyle(compact: true))
                            .accessibilityHint(PgWords.onceNote(pg))
                    }
                    if actions == .onceAndLease {
                        Button("Approve 15 min") { decide(approve: true, lease: 15) }
                            .buttonStyle(SecondaryButtonStyle(compact: true))
                            .accessibilityHint(PgWords.leaseNote(pg))
                    }
                    if actions == .denyOnly {
                        Button("Deny") { decide(approve: false, lease: 0) }
                            .buttonStyle(PrimaryButtonStyle(compact: true))
                    } else {
                        Button("Deny") { decide(approve: false, lease: 0) }
                            .buttonStyle(SecondaryButtonStyle(compact: true))
                    }
                }
                .padding(.top, 6)
            }
        }
        .disabled(busy)
    }

    private var standardCard: some View {
        let target = RequestWords.target(approval.target)
        return AgentCard(highlighted: highlighted) {
            AgentMark(text: "\(approval.agent) is waiting for your permission")
                .accessibilityAddTraits(.isHeader)
            AgentKey<Model>(agentId: approval.agentId)
            if let task = approval.task {
                Text("Outside the task “\(task.task)”")
                    .font(.ui(13, .medium, relativeTo: .footnote))
                    .foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
            }
            sentence(wants(target.title), bold: [target.title])
                .foregroundStyle(Palette.tinta)
                .fixedSize(horizontal: false, vertical: true)
            if let place = target.where {
                Text(place)
                    .font(.ui(13, relativeTo: .footnote))
                    .foregroundStyle(Palette.gris)
            }
            if let caller = McpWords.caller(approval) {
                // A proxied call names its caller under the person's
                // signature (ADR 0049 §5.4): the proxy's word.
                Text(verbatim: McpWords.callerLine(caller))
                    .font(.ui(13, relativeTo: .footnote))
                    .foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let tunnel = TunnelWords.line(approval) {
                // A WebSocket tunnel's handshake (ADR 0052 §3): the host
                // and path, the proxy's word, and what each button covers.
                Text(verbatim: tunnel)
                    .font(.ui(13, relativeTo: .footnote))
                    .foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
                Text(verbatim: TunnelWords.onceNote)
                    .font(.ui(12, relativeTo: .caption))
                    .foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let domain = approval.domain {
                // The agent names the site; nothing checked it.
                Text("Site: \(domain) (according to the agent)")
                    .font(.ui(13, relativeTo: .footnote))
                    .foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Text("“\(approval.reason)”")
                .font(.ui(13, relativeTo: .footnote))
                .foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
            Expires(at: approval.expiresAt)
            if let problem { Notice(text: problem).padding(.top, 4) }
            if let task = approval.task {
                // Outside the task (ADR 0021 §6), in the ADR's order.
                Flow(spacing: 8) {
                    Button("Deny") { decide(approve: false, lease: 0) }
                        .buttonStyle(SecondaryButtonStyle(compact: true))
                    Button(busy ? model.waitingForPresence : String(localized: "Approve once")) { decide(approve: true, lease: 0) }
                        .buttonStyle(PrimaryButtonStyle(compact: true))
                    if task.canAdd {
                        Button("Add to the task", action: add)
                            .buttonStyle(SecondaryButtonStyle(compact: true))
                            .accessibilityHint("Adds it to the task until the task ends, without making it longer")
                    }
                }
                .padding(.top, 6)
            } else {
                Flow(spacing: 8) {
                    Button(busy ? model.waitingForPresence : String(localized: "Approve once")) { decide(approve: true, lease: 0) }
                        .buttonStyle(PrimaryButtonStyle(compact: true))
                    Button("Approve 15 min") { decide(approve: true, lease: 15) }
                        .buttonStyle(SecondaryButtonStyle(compact: true))
                        .accessibilityHint("Lets it repeat this same request without asking you for 15 minutes")
                    Button("Deny") { decide(approve: false, lease: 0) }
                        .buttonStyle(SecondaryButtonStyle(compact: true))
                }
                .padding(.top, 6)
            }
        }
        .disabled(busy)
    }

    /// "Wants to fill GitHub (password)", with the target's name where
    /// `Bold.mark(0)` is. The site the agent names goes on its own line.
    private func wants(_ title: String) -> String {
        RequestWords.wants(approval.permission, Bold.mark(0))
    }

    private func add() {
        busy = true
        problem = nil
        Task {
            do {
                try await model.addToTask(approval)
            } catch {
                problem = describeRequest(error)
            }
            busy = false
        }
    }

    private func decide(approve: Bool, lease: UInt32) {
        busy = true
        problem = nil
        Task {
            do {
                try await model.decide(approval, approve: approve, leaseMinutes: lease)
            } catch {
                problem = describeRequest(error)
            }
            busy = false
        }
    }
}

/// The exact SQL of a statement and its parameters (ADR 0052 §9.6): Geist
/// Mono on mist inside a hairline, scrolling both ways so nothing is cut,
/// selectable to read closely. The escapes `klav-client` made (`⟨U+202E⟩`)
/// are drawn in red so a hidden character can't pass for plain text.
struct PgStatementBlock: View {
    let sql: String
    let params: [String]

    var body: some View {
        ScrollView([.vertical, .horizontal]) {
            VStack(alignment: .leading, spacing: 8) {
                Text(PgStatementBlock.marked(sql))
                    .font(.mono(12, relativeTo: .footnote))
                    .foregroundStyle(Palette.tinta)
                    .textSelection(.enabled)
                if !params.isEmpty {
                    VStack(alignment: .leading, spacing: 2) {
                        ForEach(Array(params.enumerated()), id: \.offset) { i, p in
                            Text(PgStatementBlock.marked("$\(i + 1) = " + p))
                                .font(.mono(12, relativeTo: .footnote))
                                .foregroundStyle(Palette.tinta)
                                .textSelection(.enabled)
                        }
                    }
                    .padding(.top, 6)
                    .overlay(alignment: .top) { Rectangle().fill(Palette.linea).frame(height: 1) }
                }
            }
            .fixedSize(horizontal: true, vertical: true)
            .padding(12)
        }
        .frame(maxWidth: .infinity, maxHeight: 260, alignment: .leading)
        .background(Palette.niebla)
        .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
        .accessibilityLabel(Text("SQL statement"))
        .accessibilityValue(Text(verbatim: sql))
    }

    /// The text with every `⟨…⟩` escape in red.
    static func marked(_ text: String) -> AttributedString {
        var out = AttributedString()
        var rest = Substring(text)
        while let open = rest.firstIndex(of: "⟨") {
            out += AttributedString(String(rest[..<open]))
            guard let close = rest[open...].firstIndex(of: "⟩") else {
                out += AttributedString(String(rest[open...]))
                return out
            }
            var escape = AttributedString(String(rest[open...close]))
            escape.foregroundColor = Palette.rojo
            out += escape
            rest = rest[rest.index(after: close)...]
        }
        out += AttributedString(String(rest))
        return out
    }
}

/// An agent asks to join the account.
struct RegistrationCard<Model: RequestsModel>: View {
    @EnvironmentObject private var model: Model
    let agent: AgentItem
    var highlighted = false
    /// Another agent of the account has this name (ADR 0033 E2.2): said
    /// on the card, so a second registration does not pass as the first.
    var warning: String? = nil
    /// Whether this Mac launched the registration and its `klav` printed the
    /// same pairing words (ADR 0033 §3.1, P5). Nil: compare by eye.
    var matched: Bool? = nil
    var review: () -> Void

    @State private var busy = false
    @State private var problem: String?

    var body: some View {
        AgentCard(highlighted: highlighted) {
            AgentMark(text: "New agent")
                .accessibilityAddTraits(.isHeader)
            sentence(String(localized: "\(Bold.mark(0)) wants to join your account"), bold: [agent.name])
                .foregroundStyle(Palette.tinta)
                .fixedSize(horizontal: false, vertical: true)
            // The start of its ID: two agents with one name are told apart (T136).
            Text(verbatim: "ID " + AgentText.idPrefix(agent.id))
                .font(.mono(12))
                .foregroundStyle(Palette.gris)
            if matched == true {
                HStack(spacing: 6) {
                    IconView(icon: .check, size: 12)
                    Text("Started by this Mac · key verified")
                        .font(.ui(12, .medium, relativeTo: .caption))
                }
                .foregroundStyle(Palette.cobalto)
            } else if matched == false {
                Notice(text: String(localized: "These aren’t the words this Mac’s klav printed when it registered the agent. Don’t approve it: deny it and connect again."))
                    .padding(.top, 2)
            }
            if let note = agent.note, !note.isEmpty {
                // The agent wrote it (T136): one line, without controls.
                Text("\("“\(AgentText.line(note, max: 200))”") (according to the agent)")
                    .font(.ui(13, relativeTo: .footnote))
                    .foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let warning { Notice(text: warning).padding(.top, 2) }
            Expires(at: agent.expiresAt)
            if let problem { Notice(text: problem).padding(.top, 4) }
            HStack(spacing: 8) {
                if matched == false {
                    Button {
                        busy = true
                        Task {
                            do { try await model.deny(agent) } catch { problem = describeRequest(error) }
                            busy = false
                        }
                    } label: {
                        Text("Deny")
                    }
                    .buttonStyle(SecondaryButtonStyle(compact: true, danger: true))
                    Button(AgentApproval.cardAction(matched: matched), action: review)
                        .buttonStyle(SecondaryButtonStyle(compact: true))
                } else {
                    Button(AgentApproval.cardAction(matched: matched), action: review)
                        .buttonStyle(PrimaryButtonStyle(compact: true))
                    Button {
                        busy = true
                        Task {
                            do { try await model.deny(agent) } catch { problem = describeRequest(error) }
                            busy = false
                        }
                    } label: {
                        Text("Deny")
                    }
                    .buttonStyle(SecondaryButtonStyle(compact: true))
                }
            }
            .padding(.top, 6)
        }
        .disabled(busy)
    }
}

/// When approving can be pressed: not while it works, with a project chosen,
/// and never when this Mac launched the registration and the words are not
/// the ones its `klav` printed (ADR 0033 §3.1, P5). Also holds the copy that
/// separates local-Mac registrations (already verified by this Mac) from
/// remote or terminal registrations (compared by eye).
enum AgentApproval {
    static func allowed(busy: Bool, chosen: Int, matched: Bool?) -> Bool {
        !busy && chosen > 0 && matched != false
    }

    static func cardAction(matched: Bool?) -> String {
        switch matched {
        case true: return String(localized: "Choose projects & approve")
        case false: return String(localized: "Inspect words")
        case nil: return String(localized: "Compare words")
        }
    }

    static func reviewSubtitle(matched: Bool?) -> String {
        switch matched {
        case true: return String(localized: "This Mac started this registration and verified its key. Choose which projects to share.")
        case false: return String(localized: "This Mac registered the agent and compared the words for you.")
        case nil: return String(localized: "Compare these words with the ones in your terminal.")
        }
    }

    static func approveLabel(matched: Bool?) -> String {
        matched == true ? String(localized: "Approve") : String(localized: "They match: approve")
    }

    static func denyLabel(matched: Bool?) -> String {
        matched == nil ? String(localized: "They don’t match") : String(localized: "Deny")
    }

    /// The 6-word grid starts expanded only when the person needs to compare
    /// by eye (`nil`) or inspect a mismatch (`false`). For a local Mac match
    /// (`true`) it starts collapsed behind a disclosure.
    static func wordsExpandedByDefault(matched: Bool?) -> Bool {
        matched != true
    }
}

/// Approving an agent, as in the mockup: the six words numbered in a 2 × 3
/// grid (the order matters when comparing them), the projects it gets and
/// for how long (ADR 0018 §6). The policy is the CLI's default. When this Mac
/// launched the registration and verified the words (`matched == true`), the
/// words are tucked behind a disclosure and the flow focuses on choosing
/// projects and approving.
struct AgentReviewView<Model: RequestsModel>: View {
    @EnvironmentObject private var model: Model
    @Environment(\.dismiss) private var dismiss
    @Environment(\.controlsOnSide) private var side
    let agent: AgentItem
    /// Another agent of the account has this name (ADR 0033 E2.2).
    var warning: String? = nil
    /// This Mac launched the registration and holds the words its own
    /// `klav` printed (ADR 0033 §3.1, P5): true, they match; false, they
    /// do not, and approving is off. Nil: the person compares by eye.
    var matched: Bool? = nil

    enum Expiry: UInt32, CaseIterable, Identifiable {
        case day = 1, week = 7, month = 30, never = 0
        var id: UInt32 { rawValue }
        var label: String {
            switch self {
            case .day: return String(localized: "1 day")
            case .week: return String(localized: "7 days")
            case .month: return String(localized: "30 days")
            case .never: return String(localized: "No end")
            }
        }
        var days: UInt32? { self == .never ? nil : rawValue }
    }

    @State private var projects: [ProjectInfo] = []
    @State private var loaded = false
    @State private var chosen: Set<String> = []
    @State private var expiry: Expiry = .never
    @State private var showWords = false
    /// Optional machine/host label stored E2E-encrypted in the vault (ADR 0047).
    /// On macOS, pre-filled with this Mac's name when `matched == true` (Q3).
    @State private var hostText = ""
    @State private var busy = false
    @State private var problem: String?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                HStack(alignment: .center) {
                    AgentMark(text: "New agent")
                    Spacer()
                    if !side {
                        Button("Cancel") { dismiss() }
                            .buttonStyle(SecondaryButtonStyle(compact: true))
                    }
                }
                Title("\(agent.name) wants to join", size: 24)
                    .padding(.top, 14)
                Text(verbatim: "ID " + AgentText.idPrefix(agent.id))
                    .font(.mono(12))
                    .foregroundStyle(Palette.gris)
                    .padding(.top, 4)
                Text(verbatim: AgentApproval.reviewSubtitle(matched: matched))
                    .font(.ui(14, relativeTo: .subheadline))
                    .foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, 6)
                if let note = agent.note, !note.isEmpty {
                    Text("\("“\(AgentText.line(note, max: 200))”") (according to the agent)")
                        .font(.ui(14, relativeTo: .subheadline))
                        .foregroundStyle(Palette.gris)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.top, 4)
                }
                if let warning { Notice(text: warning).padding(.top, 14) }

                if matched == true {
                    HStack(spacing: 8) {
                        IconView(icon: .check, size: 14)
                        Text("Key verified by this Mac")
                            .font(.ui(13, .medium, relativeTo: .footnote))
                        Spacer(minLength: 8)
                        Button(showWords ? String(localized: "Hide verification words") : String(localized: "Show verification words")) {
                            showWords.toggle()
                        }
                        .buttonStyle(LinkButtonStyle())
                    }
                    .foregroundStyle(Palette.cobalto)
                    .padding(.top, 16)
                    if showWords {
                        words.padding(.top, 12)
                    }
                } else {
                    words.padding(.top, 22)
                    if matched == false {
                        Notice(text: String(localized: "These aren’t the words this Mac’s klav printed when it registered the agent. Don’t approve it: deny it and connect again."))
                            .padding(.top, 10)
                    }
                }

                FieldLabel("You give it access to").padding(.top, 24).padding(.bottom, 10)
                projectChips

                FieldLabel("Machine or host (optional)").padding(.top, 20).padding(.bottom, 8)
                TextField(String(localized: "e.g. Work MacBook, pve-home"), text: $hostText)
                    .textFieldStyle(.plain)
                    .font(.ui(14, relativeTo: .subheadline))
                    .foregroundStyle(Palette.tinta)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 9)
                    .background(Palette.papel)
                    .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
                Text("Saved end-to-end encrypted in your vault so you can tell which computer or server this agent runs on.")
                    .font(.ui(12, relativeTo: .caption))
                    .foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, 6)

                FieldLabel("For how long").padding(.top, 20).padding(.bottom, 10)
                Flow(spacing: 8) {
                    ForEach(Expiry.allCases) { option in
                        Chip(text: option.label, on: expiry == option) { expiry = option }
                    }
                }
                Text("Whatever its policy asks to confirm will come to you here. To fine-tune permissions, domains or hours, use “klav agent approve” in the terminal.")
                    .font(.ui(12, relativeTo: .caption))
                    .foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, 12)

                if let problem { Notice(text: problem).padding(.top, 16) }
            }
            .padding(.horizontal, 20)
            .padding(.top, 22)
            .padding(.bottom, 20)
        }
        .safeAreaInset(edge: .bottom, spacing: 0) {
            VStack(spacing: 10) {
                Button(action: approve) {
                    Text(busy ? model.waitingForPresence : AgentApproval.approveLabel(matched: matched))
                }
                .buttonStyle(PrimaryButtonStyle())
                .disabled(!AgentApproval.allowed(busy: busy, chosen: chosen.count, matched: matched))
                Button(AgentApproval.denyLabel(matched: matched), action: deny)
                    .buttonStyle(SecondaryButtonStyle(danger: true))
                    .disabled(busy)
                    .accessibilityHint("Denies the agent")
            }
            .padding(.horizontal, 20)
            .padding(.top, 12)
            .padding(.bottom, 8)
            .background(Palette.papel)
        }
        .background(Palette.papel)
        .task { await loadProjects() }
    }

    private var words: some View {
        WordsCard(words: agent.pairingWords)
    }

    @ViewBuilder
    private var projectChips: some View {
        if !loaded {
            Text("Loading projects…")
                .font(.ui(14, relativeTo: .subheadline))
                .foregroundStyle(Palette.gris)
        } else {
            Flow(spacing: 8) {
                ForEach(projects, id: \.id) { project in
                    Chip(text: project.displayWithRepo, on: chosen.contains(project.id)) {
                        if chosen.contains(project.id) { chosen.remove(project.id) } else { chosen.insert(project.id) }
                    }
                }
            }
        }
    }

    private func loadProjects() async {
        #if os(macOS)
        if matched == true && hostText.isEmpty,
           let localName = Host.current().localizedName?.trimmingCharacters(in: .whitespacesAndNewlines),
           !localName.isEmpty {
            hostText = localName
        }
        #endif
        do {
            let list = try await model.agentProjects()
            projects = list.sorted { ($0.vault, $0.name) < ($1.vault, $1.name) }
        } catch {
            problem = describeRequest(error)
        }
        loaded = true
    }

    private func approve() {
        busy = true
        problem = nil
        let ids = projects.filter { chosen.contains($0.id) }.map(\.id)
        let host = hostText.trimmingCharacters(in: .whitespacesAndNewlines)
        Task {
            do {
                try await model.approve(agent, projects: ids, expiresInDays: expiry.days)
                if !host.isEmpty {
                    // Best-effort: never roll back an approved grant if saving the label fails.
                    try? await model.setAgentLabel(id: agent.id, label: nil, host: host)
                }
                dismiss()
            } catch {
                problem = describeRequest(error)
            }
            busy = false
        }
    }

    private func deny() {
        busy = true
        Task {
            do {
                try await model.deny(agent)
                dismiss()
            } catch {
                problem = describeRequest(error)
            }
            busy = false
        }
    }
}

/// An agent asks for a task: who and what in its words, then one row per
/// item from the vault, the duration and Approve / Deny.
struct PendingTaskCard<Model: RequestsModel>: View {
    @EnvironmentObject private var model: Model
    let card: TaskItem
    var highlighted = false

    @State private var problem: String?

    var body: some View {
        let edits = model.taskEdits[card.id] ?? TaskEdits()
        let decision = model.taskDecisions[card.id]
        AgentCard(highlighted: highlighted) {
            AgentMark(text: "\(card.agent) asks for a task")
                .accessibilityAddTraits(.isHeader)
            AgentKey<Model>(agentId: card.agentId)
            Text(card.task)
                .font(.ui(16, .semibold, relativeTo: .headline))
                .foregroundStyle(Palette.tinta)
                .fixedSize(horizontal: false, vertical: true)
            Text("“\(card.reason)”")
                .font(.ui(13, relativeTo: .footnote))
                .foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
            Text("According to the agent")
                .font(.ui(12, relativeTo: .caption))
                .foregroundStyle(Palette.gris)

            VStack(alignment: .leading, spacing: 0) {
                Rule()
                ForEach(card.rows, id: \.itemId) { row in
                    TaskRowView<Model>(card: card, row: row, edits: edits)
                    Rule()
                }
            }
            .padding(.top, 6)

            FieldLabel("Duration").padding(.top, 8)
            Flow(spacing: 8) {
                ForEach(TaskWords.durations(requested: card.durationSecs), id: \.self) { secs in
                    Chip(text: TaskWords.duration(secs), on: edits.duration(for: card) == secs) {
                        model.editTask(card) { $0.forSecs = secs }
                    }
                }
            }
            TimelineView(.periodic(from: .now, by: 30)) { context in
                Text(TaskWords.lasts(edits.duration(for: card), now: context.date))
                    .font(.ui(12, relativeTo: .caption))
                    .foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
            }

            if let problem { Notice(text: problem).padding(.top, 4) }
            Flow(spacing: 8) {
                Button(label(String(localized: "Approve"), approve: true, decision)) { decide(approve: true) }
                    .buttonStyle(PrimaryButtonStyle(compact: true))
                Button(label(String(localized: "Deny"), approve: false, decision)) { decide(approve: false) }
                    .buttonStyle(SecondaryButtonStyle(compact: true))
            }
            .padding(.top, 6)
        }
        .disabled(decision != nil)
        // A box ticked again answers "check at least one permission".
        .onChange(of: model.taskEdits[card.id]) { _, _ in problem = nil }
    }

    /// The pressed button says what its decision is waiting for.
    private func label(_ idle: String, approve: Bool, _ decision: TaskDecision?) -> String {
        guard let decision, decision.approve == approve else { return idle }
        return TaskWords.progress(decision, presence: model.waitingForPresence)
    }

    private func decide(approve: Bool) {
        problem = nil
        if approve, !(model.taskEdits[card.id] ?? TaskEdits()).anyChecked(card) {
            problem = RequestError.nothingChecked.userMessage
            return
        }
        Task {
            do {
                try await model.decideTask(card, approve: approve)
            } catch {
                problem = describeRequest(error)
            }
        }
    }
}

/// One item of a pending task: its box, title, user and sites from the
/// vault, what is wrong with it, and a box per permission.
struct TaskRowView<Model: RequestsModel>: View {
    @EnvironmentObject private var model: Model
    let card: TaskItem
    let row: TaskRowItem
    let edits: TaskEdits

    var body: some View {
        let title = row.title ?? row.reference
        let usable = row.permissions.contains { !TaskEdits.blocked(row, $0) }
        let state = edits.state(of: row)
        VStack(alignment: .leading, spacing: 4) {
            CheckRow(state: state, enabled: usable, label: [title, row.username].compactMap { $0 }.joined(separator: ", "),
                     action: { model.editTask(card) { $0.set(row, state != .on) } }) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.ui(15, .medium))
                        .foregroundStyle(Palette.tinta)
                        .fixedSize(horizontal: false, vertical: true)
                    if let user = row.username, !user.isEmpty {
                        Text(user)
                            .font(.ui(13, relativeTo: .footnote))
                            .foregroundStyle(Palette.gris)
                    }
                    if !row.domains.isEmpty {
                        Text(row.domainClaimed
                             ? String(localized: "\(row.domains.joined(separator: ", ")) (according to the agent)")
                             : row.domains.joined(separator: ", "))
                            .font(.ui(13, relativeTo: .footnote))
                            .foregroundStyle(Palette.gris)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
            if row.missing {
                flag(String(localized: "Not in your vault or outside the agent’s projects"))
            }
            if row.domainMismatch {
                flag(String(localized: "The site does not match the item (\(row.askedDomain ?? "?"))"))
            }
            if row.noSite {
                flag(String(localized: "No site: the item has no URL, so it cannot be filled in a task"))
            }
            VStack(alignment: .leading, spacing: 6) {
                ForEach(row.permissions, id: \.permission) { permission in
                    line(permission, title: title)
                }
            }
            .padding(.leading, 14)
            .padding(.top, 2)
        }
        .padding(.vertical, 10)
    }

    /// "one-time code for Invoices, Added by Klav": the item's name makes
    /// two `fill` boxes sound different.
    static func spoken(_ permission: TaskPermissionItem, name: String, title: String) -> String {
        var parts = [String(localized: "\(name) for \(title)")]
        if permission.addedByKlav { parts.append(String(localized: "Added by Klav")) }
        if permission.deniedByPolicy { parts.append(String(localized: "Your policy denies it")) }
        if permission.noSite { parts.append(String(localized: "No site")) }
        return parts.joined(separator: ", ")
    }

        private func flag(_ text: String) -> some View {
        Text(text)
            .font(.ui(12, relativeTo: .caption))
            .foregroundStyle(Palette.rojo)
            .fixedSize(horizontal: false, vertical: true)
    }

    @ViewBuilder
    private func line(_ permission: TaskPermissionItem, title: String) -> some View {
        let blocked = TaskEdits.blocked(row, permission)
        let name = TaskWords.permission(permission.permission)
        let on = edits.isChecked(row, permission)
        let label = Self.spoken(permission, name: name, title: title)
        VStack(alignment: .leading, spacing: 2) {
            CheckRow(state: on ? .on : .off, enabled: !blocked, label: label,
                     action: { model.editTask(card) { $0.set(row, permission, !on) } }) {
                Flow(spacing: 8) {
                    Text(name)
                        .font(.ui(14, relativeTo: .subheadline))
                        .foregroundStyle(blocked ? Palette.cruz : Palette.tinta)
                        .strikethrough(blocked, color: Palette.cruz)
                    if permission.addedByKlav {
                        Text("Added by Klav")
                            .font(.ui(12, relativeTo: .caption))
                            .foregroundStyle(Palette.cobalto)
                    }
                    if permission.deniedByPolicy {
                        Text("Your policy denies it")
                            .font(.ui(12, relativeTo: .caption))
                            .foregroundStyle(Palette.gris)
                    } else if permission.noSite {
                        Text("No site")
                            .font(.ui(12, relativeTo: .caption))
                            .foregroundStyle(Palette.gris)
                    }
                }
            }
            if !blocked, let warning = TaskWords.warning(permission.permission) {
                Text(warning)
                    .font(.ui(12, relativeTo: .caption))
                    .foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.trailing, 34)
            }
        }
    }
}

/// A running task: what it covers, what is left of it and «End task».
/// The blue band is the time: it empties from the top as the task runs.
struct LiveTaskCard<Model: RequestsModel>: View {
    @EnvironmentObject private var model: Model
    let card: TaskItem
    var highlighted = false

    @State private var busy = false
    @State private var problem: String?

    var body: some View {
        TimelineView(.periodic(from: .now, by: 5)) { context in
            AgentCard(highlighted: highlighted, spent: TaskWords.spent(card, now: context.date)) {
                AgentMark(text: "\(card.agent) is working on a task")
                    .accessibilityAddTraits(.isHeader)
                AgentKey<Model>(agentId: card.agentId)
                Text(card.task)
                    .font(.ui(16, .semibold, relativeTo: .headline))
                    .foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
                Text(TaskWords.left(until: card.expiresAt ?? 0, now: context.date))
                    .font(.ui(13, relativeTo: .footnote))
                    .foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(covered, id: \.itemId) { row in
                        VStack(alignment: .leading, spacing: 1) {
                            Text(row.title ?? row.reference)
                                .font(.ui(14, .medium, relativeTo: .subheadline))
                                .foregroundStyle(Palette.tinta)
                            Text(row.permissions.filter(\.checked).map { TaskWords.permission($0.permission) }
                                .joined(separator: ", "))
                                .font(.ui(13, relativeTo: .footnote))
                                .foregroundStyle(Palette.gris)
                        }
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityElement(children: .combine)
                    }
                }
                .padding(.top, 4)
                if let problem { Notice(text: problem).padding(.top, 4) }
                Button("End task", action: end)
                    .buttonStyle(SecondaryButtonStyle(compact: true))
                    .accessibilityHint("The agent can no longer use it")
                    .padding(.top, 6)
            }
        }
        .disabled(busy)
    }

    private var covered: [TaskRowItem] {
        card.rows.filter { $0.permissions.contains(where: \.checked) }
    }

    private func end() {
        busy = true
        problem = nil
        Task {
            do { try await model.endTask(card) } catch { problem = describeRequest(error) }
            busy = false
        }
    }
}

/// What ties a card to the agent's key, under the name the agent chose:
/// the start of its ID (as `klav approval` prints it) and, for an agent
/// this account approved, the pairing words compared back then.
struct AgentKey<Model: RequestsModel>: View {
    @EnvironmentObject private var model: Model
    let agentId: String

    var body: some View {
        Text(Self.line(id: agentId, words: model.pairingWords(ofAgent: agentId)))
            .font(.ui(12, relativeTo: .caption))
            .foregroundStyle(Palette.gris)
            .fixedSize(horizontal: false, vertical: true)
    }

    static func line(id: String, words: String?) -> String {
        let short = String(id.prefix(8))
        guard let words, !words.isEmpty else { return String(localized: "Agent \(short)…") }
        return String(localized: "Agent \(short)… · words: \(words)")
    }
}

/// A card's identity in a list: its ID and the digest of the request it
/// shows (ADR 0030 §5). A request that changes on the server gets a new
/// card instead of keeping the old text under the same ID.
extension ApprovalItem {
    var decisionKey: String { "\(id):\(requestDigest)" }
}

extension TaskItem {
    var decisionKey: String { "\(id):\(requestDigest)" }
}

extension SecretRequestItem {
    var decisionKey: String { "\(id):\(proposalDigest)" }
}

/// An agent asks the person to save a missing secret (or update a secret field
/// of an existing item) via a hidden input on their device (ADR 0046).
///
/// Security invariants enforced here:
/// - The entered secret stays only in `@State` and is cleared on save, deny,
///   or view disappear (never logged).
/// - T234: agent-suggested `login` URLs stay unchecked by default.
/// - T235: `setupUrl` is never auto-opened; displays full host + warning and
///   a punycode/IDN alert when applicable.
/// - T239: `proxyProposal` toggle is unchecked by default and requires
///   presence (Touch ID / Face ID / master password) when enabled.
/// - A database (ADR 0054 §3): its badge, and a pasted connection URL
///   previewed as engine, host and database, never its user or password.
/// - T314: «Also link as VARIABLE in environment» (`EnvLinkDraft`) starts
///   checked only for an unprotected environment of the proposed project;
///   a protected one starts unchecked with a warning, and another project
///   starts it over. Linking asks for presence like the proxy grant.
/// - From a sandbox (ADR 0053 §3.3): the badge and the sandbox's verified
///   label and issuer "according to the proxy" (risk 123); a taken profile
///   name refused and its `<name>-N` prefilled (Q7, T300); «Also let it use
///   it now» unchecked, only under the proxy toggle and only for a live
///   sandbox (Q6); under it, «Also let the sandboxes <issuer> starts from
///   now on use it», unchecked too (ADR 0068 §4); «Stop this sandbox» and
///   «Don't let <issuer>'s sandboxes ask again» (T297). The words are
///   `SandboxRequestWords`.
/// - Through the credential proxy (ADR 0068 §8): a profile the proxy has or
///   an item of the vault answers with nothing typed, always with presence;
///   typing stays one of the choices. What each sends is `ProxyAccess`.
struct SecretRequestCard<Model: RequestsModel>: View {
    @EnvironmentObject private var model: Model
    let card: SecretRequestItem
    var highlighted = false

    @State private var secret = ""
    @State private var revealSecret = false
    @State private var title = ""
    @State private var selectedProjectId = ""
    @State private var projects: [ProjectInfo] = []
    @State private var confirmedUrls: Set<String> = []
    @State private var grantProxy = false
    @State private var attachSandbox = false
    @State private var futureSandboxes = false
    @State private var proxyName = ""
    @State private var confirmStop = false
    @State private var confirmIssuer = false
    /// The proposed environment link as the person left it (ADR 0054 §3).
    @State private var envLink: EnvLinkDraft?
    /// The destination project's environments; nil until read (or unreadable).
    @State private var linkEnvironments: [EnvironmentInfo]?
    @State private var busy = false
    @State private var problem: String?
    @State private var initialized = false
    /// The answer with something the person has, or typing (ADR 0068 §8).
    @State private var access: AccessDraft
    @State private var review: AccessReview = .none
    /// Moves to preview the same answer again.
    @State private var reviewAttempt = 0
    @State private var picking = false

    init(card: SecretRequestItem, highlighted: Bool = false) {
        self.card = card
        self.highlighted = highlighted
        _access = State(initialValue: AccessDraft(card))
    }

    private var isUpdate: Bool { card.mode == "update" }
    /// The person types the secret: what the card always did.
    private var typing: Bool { access.source == .typed }
    /// The review of what is chosen now, never of the choice before.
    private var currentReview: AccessReview { review.about(ProxyAccess.question(card, access)) }
    private var canSave: Bool {
        typing && card.proposalError == nil && (!isUpdate || card.targetReference != nil)
    }
    private var fieldName: String { card.field ?? "api_key" }
    private var selectedProject: ProjectInfo? {
        projects.first(where: { $0.id == selectedProjectId })
    }
    /// Where the item lands: the chosen project, or (`update`) the item's own.
    private var destinationProjectId: String? {
        isUpdate || selectedProjectId.isEmpty ? nil : selectedProjectId
    }
    private var asksPresence: Bool { grantProxy || envLink?.on == true }

    var body: some View {
        AgentCard(highlighted: highlighted) {
            if card.fromSandbox {
                Tag(text: SandboxRequestWords.badge, color: Palette.cobalto)
                AgentMark(verbatim: SandboxRequestWords.header(card))
                    .accessibilityAddTraits(.isHeader)
            } else {
                AgentMark(text: "\(card.agent) asks for a secret")
                    .accessibilityAddTraits(.isHeader)
            }
            AgentKey<Model>(agentId: card.agentId)
            if DatabaseRequestWords.isDatabase(card) {
                Tag(text: Kind.database.label, color: Palette.tinta)
            }

            if isUpdate {
                let target = card.targetTitle ?? card.targetReference ?? "?"
                Text(String(localized: "Replace \(fieldName) on \(target)"))
                    .font(.ui(14, .semibold, relativeTo: .subheadline))
                    .foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
                if let ref = card.targetReference {
                    Text(ref)
                        .font(.ui(12, relativeTo: .caption))
                        .foregroundStyle(Palette.gris)
                } else {
                    Notice(text: String(localized: "This item is not in your vault or is in the trash."))
                }
                Text("The previous value stays in password history.")
                    .font(.ui(12, relativeTo: .caption))
                    .foregroundStyle(Palette.gris)
            } else if AccessChoices<Model>.shows(card) {
                Text(verbatim: ProxyAccess.wants(card))
                    .font(.ui(14, .semibold, relativeTo: .subheadline))
                    .foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                Text(String(localized: "Save a new item (\(card.kind ?? "api_key"))"))
                    .font(.ui(14, .semibold, relativeTo: .subheadline))
                    .foregroundStyle(Palette.tinta)
            }

            Text(verbatim: SandboxRequestWords.reason(card))
                .font(.ui(13, relativeTo: .footnote))
                .foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
            Expires(at: card.expiresAt)

            if let err = card.proposalError {
                Notice(text: err)
            }
            if let ended = SandboxRequestWords.endedNotice(card) {
                Notice(text: ended)
            }

            if AccessChoices<Model>.shows(card) {
                AccessChoices<Model>(card: card, draft: access, choose: choose) { picking = true }
                    .padding(.top, 6)
            }
            if !typing {
                AccessAnswer(card: card, draft: $access, review: currentReview) { reviewAttempt += 1 }
                    .padding(.top, 4)
            }

            if typing && !isUpdate && card.proposalError == nil {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Title")
                        .font(.ui(12, .medium, relativeTo: .caption))
                        .foregroundStyle(Palette.gris)
                    TextField(String(localized: "Title"), text: $title)
                        .textFieldStyle(.roundedBorder)
                }

                if !projects.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Project")
                            .font(.ui(12, .medium, relativeTo: .caption))
                            .foregroundStyle(Palette.gris)
                        Picker(String(localized: "Project"), selection: $selectedProjectId) {
                            ForEach(projects, id: \.id) { project in
                                Text(projectLabel(project)).tag(project.id)
                            }
                        }
                        .labelsHidden()
                    }
                }

                // T234: agent-suggested `login` URLs stay unchecked by default.
                if card.kind == "login", !card.urls.isEmpty {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(String(localized: "Sites suggested by \(SandboxRequestWords.suggester(card)) (unchecked by default):"))
                            .font(.ui(12, relativeTo: .caption))
                            .foregroundStyle(Palette.gris)
                        ForEach(card.urls, id: \.self) { url in
                            Toggle(isOn: Binding(
                                get: { confirmedUrls.contains(url) },
                                set: { checked in
                                    if checked { confirmedUrls.insert(url) } else { confirmedUrls.remove(url) }
                                }
                            )) {
                                Text(url)
                                    .font(.ui(12, relativeTo: .caption))
                                    .foregroundStyle(Palette.tinta)
                            }
                        }
                    }
                }
            }

            // T235: never auto-open setupUrl; show full domain + punycode warning.
            if typing, let setup = card.setupUrl, let url = URL(string: setup.url) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(String(localized: "Link suggested by \(SandboxRequestWords.suggester(card)) — check the domain before opening: \(setup.host)"))
                        .font(.ui(12, relativeTo: .caption))
                        .foregroundStyle(Palette.gris)
                        .fixedSize(horizontal: false, vertical: true)
                    if setup.hasPunycode {
                        Notice(text: String(localized: "This domain uses internationalized labels (punycode). Check every character carefully."))
                    }
                    Link(String(localized: "Open \(setup.host)"), destination: url)
                        .font(.ui(13, .medium, relativeTo: .footnote))
                }
            }

            if canSave {
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text(String(localized: "Secret (\(fieldName))"))
                            .font(.ui(12, .medium, relativeTo: .caption))
                            .foregroundStyle(Palette.gris)
                        Spacer()
                        Button(revealSecret ? String(localized: "Hide") : String(localized: "Show")) {
                            revealSecret.toggle()
                        }
                        .font(.ui(12, relativeTo: .caption))
                        .buttonStyle(.plain)
                    }
                    Group {
                        if revealSecret {
                            TextField(card.placeholder ?? "", text: $secret)
                        } else {
                            SecureField(card.placeholder ?? "", text: $secret)
                        }
                    }
                    .textFieldStyle(.roundedBorder)
                    // What klav-core reads in a pasted connection URL; the
                    // user and the password stay hidden.
                    if fieldName == "url", DatabaseRequestWords.isDatabase(card),
                       let preview = DatabaseRequestWords.preview(secret) {
                        Text(verbatim: preview)
                            .font(.mono(12, relativeTo: .caption))
                            .foregroundStyle(Palette.gris)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                }
            }

            if canSave, let draft = envLink {
                envLinkSection(draft)
            }

            // T239: optional proxy grant, unchecked by default, requires presence.
            if let proxy = card.proxyProposal, canSave {
                VStack(alignment: .leading, spacing: 4) {
                    // A taken name is never granted under (Q7, T300): the
                    // toggle names the one the grant goes under.
                    let typed = proxyName.trimmingCharacters(in: .whitespacesAndNewlines)
                    let profile = card.proxyProfileTaken && !typed.isEmpty
                        ? typed : (SandboxRequestWords.profileToGrant(card) ?? proxy.profile)
                    Toggle(isOn: $grantProxy) {
                        Text(String(localized: "Also grant to credential proxy (“\(profile)”)"))
                            .font(.ui(13, .medium, relativeTo: .footnote))
                            .foregroundStyle(Palette.tinta)
                    }
                    Text("\(proxy.upstream) · \(proxy.methods.joined(separator: ", ")) · \(proxy.pathPrefixes.joined(separator: ", "))")
                        .font(.ui(12, relativeTo: .caption))
                        .foregroundStyle(Palette.gris)
                        .fixedSize(horizontal: false, vertical: true)
                    if let taken = SandboxRequestWords.takenNotice(card) {
                        Notice(text: taken)
                    }
                    if let keeping = SandboxRequestWords.keepingNotice(card) {
                        Text(verbatim: keeping)
                            .font(.ui(12, relativeTo: .caption))
                            .foregroundStyle(Palette.gris)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    if card.proxyProfileTaken && grantProxy {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("Profile name")
                                .font(.ui(12, .medium, relativeTo: .caption))
                                .foregroundStyle(Palette.gris)
                            TextField(String(localized: "Profile name"), text: $proxyName)
                                .textFieldStyle(.roundedBorder)
                                .autocorrectionDisabled()
                        }
                    }
                    // Q6 (a): unchecked, only under the proxy toggle, only
                    // while the sandbox lives; covered by its presence.
                    if SandboxRequestWords.showsAttach(card, grantProxy: grantProxy) {
                        Toggle(isOn: $attachSandbox) {
                            Text(verbatim: SandboxRequestWords.attachLabel(card))
                                .font(.ui(13, .medium, relativeTo: .footnote))
                                .foregroundStyle(Palette.tinta)
                        }
                        .padding(.leading, 12)
                    }
                    // ADR 0068 §4: unchecked, only once the attach is on.
                    if SandboxRequestWords.showsFuture(card, grantProxy: grantProxy, attach: attachSandbox) {
                        Toggle(isOn: $futureSandboxes) {
                            Text(verbatim: SandboxRequestWords.futureLabel(card))
                                .font(.ui(13, .medium, relativeTo: .footnote))
                                .foregroundStyle(Palette.tinta)
                        }
                        .padding(.leading, 24)
                    }
                    // ADR 0068 §8: on a local agent's request, the issuers
                    // whose sandboxes get the profile; none checked.
                    if grantProxy {
                        AccessIssuers(rows: ProxyAccess.issuerRows(card, access), draft: $access)
                            .padding(.top, 6)
                    }
                }
                .padding(.top, 2)
                .onChange(of: grantProxy) { _, on in
                    if !on {
                        attachSandbox = false
                        access.issuers = []
                    }
                }
                .onChange(of: attachSandbox) { _, on in if !on { futureSandboxes = false } }
            }

            if let problem { Notice(text: problem).padding(.top, 4) }

            Flow(spacing: 8) {
                if typing {
                    Button(busy && asksPresence ? model.waitingForPresence : String(localized: "Save to Klav")) {
                        save()
                    }
                    .buttonStyle(PrimaryButtonStyle(compact: true))
                    .disabled(!canSave || secret.isEmpty || envLink?.problem != nil)
                } else {
                    Button(busy ? model.waitingForPresence : String(localized: "Allow access")) { allow() }
                        .buttonStyle(PrimaryButtonStyle(compact: true))
                        .disabled(ProxyAccess.answer(card, access, review: currentReview.shown) == nil)
                        .accessibilityIdentifier("access-allow")
                }

                Button("Deny") { deny() }
                    .buttonStyle(SecondaryButtonStyle(compact: true))
            }
            .padding(.top, 6)

            // T297: the two quick actions of a sandbox's card.
            if SandboxRequestWords.canStop(card) || SandboxRequestWords.canStopIssuer(card) {
                Flow(spacing: 8) {
                    if SandboxRequestWords.canStop(card) {
                        Button(SandboxRequestWords.stopTitle) { confirmStop = true }
                            .buttonStyle(SecondaryButtonStyle(compact: true))
                    }
                    if SandboxRequestWords.canStopIssuer(card) {
                        Button(SandboxRequestWords.stopIssuerTitle(card)) { confirmIssuer = true }
                            .buttonStyle(SecondaryButtonStyle(compact: true))
                    }
                }
                .padding(.top, 2)
            }
        }
        .disabled(busy)
        .confirmationDialog(SandboxRequestWords.stopTitle, isPresented: $confirmStop, titleVisibility: .visible) {
            Button(SandboxRequestWords.stopTitle, role: .destructive) { stopSandbox() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(verbatim: SandboxRequestWords.stopQuestion)
        }
        .confirmationDialog(SandboxRequestWords.stopIssuerTitle(card), isPresented: $confirmIssuer,
                            titleVisibility: .visible) {
            Button(String(localized: "Turn off"), role: .destructive) { stopIssuer() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(verbatim: SandboxRequestWords.stopIssuerQuestion(card))
        }
        .task(id: card.decisionKey) {
            if !initialized {
                initialized = true
                title = card.title ?? ""
                proxyName = card.proxyProfileSuggested ?? ""
                if let list = try? await model.agentProjects() {
                    // Prefer projects shared with the agent and linked to a repository
                    // so new API keys land in the repo's project instead of Personal / General.
                    let sorted = list.sorted { a, b in
                        let aShared = card.agentProjects.contains { $0.vaultId == a.vaultId && $0.projectId == a.id }
                        let bShared = card.agentProjects.contains { $0.vaultId == b.vaultId && $0.projectId == b.id }
                        if aShared != bShared { return aShared }
                        let aRepo = !a.repos.isEmpty
                        let bRepo = !b.repos.isEmpty
                        if aRepo != bRepo { return aRepo }
                        return (a.vault, a.name) < (b.vault, b.name)
                    }
                    projects = sorted
                    if let wantedProject = card.projectId, sorted.contains(where: { $0.id == wantedProject }) {
                        selectedProjectId = wantedProject
                    } else if let first = sorted.first {
                        selectedProjectId = first.id
                    }
                }
            }
        }
        // Another destination starts the link over (T314): checked only once
        // that project's environments are known.
        .task(id: "\(card.decisionKey)|\(selectedProjectId)") { await loadLink() }
        // What the answer signs, read again with every choice (ADR 0068 §8).
        .task(id: AccessQuestion(input: ProxyAccess.question(card, access), attempt: reviewAttempt)) { await loadReview() }
        .onChange(of: card) { old, new in access.refresh(from: old, to: new) }
        .sheet(isPresented: $picking) {
            AccessItemPicker<Model>(card: card) { choose(.item($0.itemId), picked: $0) }
                .environmentObject(model)
        }
        .onDisappear {
            secret = ""
            revealSecret = false
        }
    }

    /// «Also link as VARIABLE in environment» (ADR 0054 §3).
    private func envLinkSection(_ draft: EnvLinkDraft) -> some View {
        let guarded = EnvLinkDraft.isProtected(draft.environment, card: card, projectId: destinationProjectId,
                                               environments: linkEnvironments)
        let known = linkEnvironments?.map(\.name) ?? []
        let proposed = card.envLink?.environment
        return VStack(alignment: .leading, spacing: 6) {
            Toggle(isOn: Binding(get: { envLink?.on ?? false }, set: { envLink?.on = $0 })) {
                Text(verbatim: DatabaseRequestWords.linkTitle(draft))
                    .font(.ui(13, .medium, relativeTo: .footnote))
                    .foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if guarded {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    IconView(icon: .lock, size: 12)
                        .foregroundStyle(Palette.rojo)
                    Text(verbatim: DatabaseRequestWords.protectedWarning)
                        .font(.ui(12, .medium, relativeTo: .caption))
                        .foregroundStyle(Palette.rojo)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .accessibilityElement(children: .combine)
            }
            Flow(spacing: 8) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Environment")
                        .font(.ui(12, .medium, relativeTo: .caption))
                        .foregroundStyle(Palette.gris)
                    HStack(spacing: 4) {
                        TextField(String(localized: "Environment"), text: Binding(
                            get: { envLink?.environment ?? "" },
                            set: { retargetLink($0) }))
                            .textFieldStyle(.roundedBorder)
                            .autocorrectionDisabled()
                            .frame(minWidth: 140)
                        Menu {
                            ForEach(known, id: \.self) { name in
                                Button(name) { retargetLink(name) }
                            }
                            if let proposed, !known.contains(proposed) {
                                Button(DatabaseRequestWords.newEnvironment(proposed)) { retargetLink(proposed) }
                            }
                        } label: {
                            Text(verbatim: "▾").font(.ui(12)).foregroundStyle(Palette.gris)
                        }
                        .menuIndicator(.hidden)
                        .fixedSize()
                        .accessibilityLabel(Text("Choose an environment"))
                    }
                }
                VStack(alignment: .leading, spacing: 4) {
                    Text("Variable")
                        .font(.ui(12, .medium, relativeTo: .caption))
                        .foregroundStyle(Palette.gris)
                    TextField(String(localized: "Variable"), text: Binding(
                        get: { envLink?.variable ?? "" },
                        set: { envLink?.variable = $0 }))
                        .textFieldStyle(.roundedBorder)
                        .autocorrectionDisabled()
                        .font(.mono(13, relativeTo: .footnote))
                        .frame(minWidth: 160)
                }
            }
            if let problem = draft.problem { Notice(text: problem) }
        }
        .padding(.top, 2)
    }

    private func retargetLink(_ name: String) {
        let guarded = EnvLinkDraft.isProtected(name, card: card, projectId: destinationProjectId,
                                               environments: linkEnvironments)
        envLink?.retarget(name, protected: guarded)
    }

    /// The link for the destination: unchecked at once (so nothing is
    /// linked while it loads), then as `EnvLinkDraft.start` says once the
    /// project's environments are read.
    private func loadLink() async {
        guard card.envLink != nil, !card.fromSandbox, card.proposalError == nil else {
            envLink = nil
            return
        }
        let project = destinationProjectId
        linkEnvironments = nil
        envLink = EnvLinkDraft.start(card, projectId: project, environments: nil)
        let list = try? await model.linkEnvironments(projectId: project, itemId: isUpdate ? card.targetItemId : nil)
        guard !Task.isCancelled, project == destinationProjectId else { return }
        linkEnvironments = list
        envLink = EnvLinkDraft.start(card, projectId: project, environments: list)
    }

    /// Another answer: nothing of the last one stays, a typed secret
    /// included.
    private func choose(_ source: AccessSource, picked: ExistingVaultItem? = nil) {
        guard source != access.source else { return }
        access.choose(source, picked: picked)
        secret = ""
        revealSecret = false
        grantProxy = false
        problem = nil
    }

    /// What the chosen answer would sign, before presence.
    private func loadReview() async {
        guard let question = ProxyAccess.question(card, access) else {
            review = .none
            return
        }
        review = .loading
        access.forgetConfirmations()
        // A name being typed settles first.
        try? await Task.sleep(for: .milliseconds(access.nameTaken || card.proxyProfileTaken ? 300 : 0))
        guard !Task.isCancelled else { return }
        do {
            let shown = try await model.previewAccess(card, input: question)
            guard !Task.isCancelled else { return }
            review = .ready(shown, for: question)
        } catch {
            guard !Task.isCancelled else { return }
            if ProxyAccess.saysNameTaken(error), !ProxyAccess.showsName(card, access) {
                access.nameTaken = true
                access.profileName = ProxyAccess.freeName(card)
            }
            review = .failed(describeRequest(error))
        }
    }

    /// «Allow access»: what the review showed, with Face ID or Touch ID.
    private func allow() {
        guard let input = ProxyAccess.answer(card, access, review: currentReview.shown) else { return }
        busy = true
        problem = nil
        Task {
            do {
                _ = try await model.fulfillSecretRequest(card, input: input)
            } catch is CancellationError {
                // The master password's window went away: nothing was signed.
            } catch {
                if ProxyAccess.asksForOtherSite(error) {
                    // `klavd` asks before Touch ID: the person answers on
                    // the card and allows it again.
                    access.askForOtherSite()
                } else {
                    problem = describeRequest(error)
                    // The grant may have moved on: show what it signs now.
                    if error is KlavError { reviewAttempt += 1 }
                }
            }
            busy = false
        }
    }

    private func projectLabel(_ project: ProjectInfo) -> String {
        guard SandboxRequestWords.marksSharing(card) else { return project.displayWithRepo }
        let shared = card.agentProjects.contains { $0.vaultId == project.vaultId && $0.projectId == project.id }
        let name = project.displayWithRepo
        return shared
            ? String(localized: "\(name) (shared with \(card.agent))")
            : String(localized: "\(name) (not shared with \(card.agent))")
    }

    private func save() {
        guard typing, !secret.isEmpty else { return }
        let value = secret
        let input = SecretRequestFulfillInput(
            digest: card.proposalDigest,
            secret: value,
            vault: isUpdate ? nil : selectedProject?.vaultId,
            project: isUpdate ? nil : selectedProject?.id,
            title: isUpdate ? nil : (title.trimmingCharacters(in: .whitespaces).isEmpty ? nil : title.trimmingCharacters(in: .whitespaces)),
            field: card.field,
            urls: (!isUpdate && !confirmedUrls.isEmpty) ? Array(confirmedUrls).sorted() : nil,
            notes: nil,
            allowDuplicate: false,
            grantProxy: grantProxy,
            proxyBaseVersion: nil,
            everyDeviceUpdated: false,
            shownWords: nil,
            envLink: envLink?.input,
            proxyProfile: grantProxy ? SandboxRequestWords.chosenProfile(card, typed: proxyName) : nil,
            attachSandbox: SandboxRequestWords.attach(card, grantProxy: grantProxy, checked: attachSandbox),
            futureSandboxes: SandboxRequestWords.future(card, grantProxy: grantProxy, attach: attachSandbox,
                                                        checked: futureSandboxes),
            grantToIssuers: ProxyAccess.issuers(card, access, granting: grantProxy)
        )
        busy = true
        problem = nil
        Task {
            do {
                _ = try await model.fulfillSecretRequest(card, input: input)
                secret = ""
                revealSecret = false
            } catch is CancellationError {
                // The master password's window went away: nothing was saved.
            } catch {
                problem = describeRequest(error)
            }
            busy = false
        }
    }

    private func stopSandbox() {
        busy = true
        problem = nil
        Task {
            do {
                _ = try await model.stopSandbox(card)
                attachSandbox = false
            } catch {
                problem = describeRequest(error)
            }
            busy = false
        }
    }

    private func stopIssuer() {
        busy = true
        problem = nil
        Task {
            do {
                try await model.stopIssuerSecretRequests(card)
            } catch {
                problem = describeRequest(error)
            }
            busy = false
        }
    }

    private func deny() {
        busy = true
        problem = nil
        Task {
            do {
                try await model.denySecretRequest(card)
                secret = ""
                revealSecret = false
            } catch {
                problem = describeRequest(error)
            }
            busy = false
        }
    }
}
