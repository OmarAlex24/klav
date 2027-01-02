#if DEBUG
import Foundation

/// A made-up vault for screenshots and previews (`-KlavSample YES`, debug
/// builds only): no `klavd`, no server, no real secret. Decisions change
/// the lists so the screens can be clicked through.
///
/// `-KlavSampleLocked YES` starts it locked; `-KlavSampleNoTouchID YES`
/// is a Mac without Touch ID; `-KlavSampleSignedOut YES` has no account
/// yet (the setup screen); `-KlavSampleDeletion pending|deleted|unsupported`
/// is the account's deletion (ADR 0037) asked, done, or a server that
/// cannot; `deleted-unsent` is done with two generated passwords that never
/// went up; `-KlavSampleFix YES` has «Fix my reused passwords» running;
/// `-KlavSampleKeysLeft YES` has old-scraper revoked with keys left to
/// change (ADR 0033, amendment of 2026-11-10); `-KlavSamplePresence YES`
/// has the presence gate on (ADR 0041): with `-KlavSampleNoTouchID YES`,
/// values ask for the master password (`sample`) until its window opens.
/// `-KlavSampleMcp card|security|tunnel|off|off-alone` adds an MCP tool
/// call's card, a security card, a WebSocket tunnel's card (ADR 0052), or
/// (`sql|sql-admin|sql-large|sql-tampered`) a Postgres statement's card
/// and Activity rows (ADR 0052 §9.6), or
/// has the account's MCP gateway off with an own proxy (the warning first)
/// or with this Mac alone (no warning, ADR 0049 amendment of 2026-11-27).
/// `-KlavSampleCloud on|unverified|lost|invite|traffic|unlimited|exhausted`: Klav Cloud's proxy (ADR
/// 0051); `invite` is an account not entitled to it (the invite-only beta).
/// `-KlavSampleIssuers none`: the account's proxy has no sandbox issuer.
/// `-KlavSampleGitHub granted|ungranted|api`: the own proxy also holds
/// GitHub profiles. `granted`: `github-git` on github.com and `github` on
/// api.github.com, t3code has both, and a second, paused issuer with the
/// same name has `github-git`. `ungranted`: `github-git` and `github-acme`
/// on github.com and `github` on api.github.com; t3code has only the API's,
/// a namesake (another ID) none, and a paused `ci-runner` none, so no
/// issuer has a Git profile. `api`: only `github` on api.github.com, which
/// t3code has (no Git over HTTPS).
/// `-KlavSampleSandboxRequest YES` adds the secret requests of
/// `SandboxRequestSamples`: from sandboxes (ADR 0053 §3.3), one that may
/// attach, one whose profile name is taken and one whose sandbox ended; and
/// those answered with something the person has (ADR 0068 §8), a proxy
/// profile, an item of the vault, and a local agent's, for issuers. `<id>`
/// instead of YES shows only that one: `sr-access-profile`,
/// `sr-access-item` or `sr-access-local`.
/// `-KlavSampleDatabaseRequest YES` adds two database requests that
/// propose an environment link (ADR 0054 §3): `development`, unprotected,
/// and `production`, protected (`DatabaseRequestSamples`).
/// `-KlavSamplePermissionRequest YES` adds three permission requests (ADR
/// 0067): a project that doesn't exist with a sensitive permission, a known
/// one with sites, hours and an end, and one the agent has already
/// (`PermissionRequestSamples`); `<id>` instead of YES shows only that one.
/// `-KlavSampleStopped YES` has no `klavd` answering, as when macOS
/// enabled its LaunchAgent and never started it (with `-KlavSampleAgent
/// YES`, «Set up, but not running yet»).
/// Northflank (`i-nf`) is a temporary API key Sentinel holds (ADR 0056):
/// `-KlavSampleExpiresIn <seconds>` sets how long it has left (about 7 h
/// by default; `1800` is red, `20` expires while the window is open), and
/// `-KlavSampleNoTemporary YES` is a server without temporary items.
/// `-KlavSampleSlowServer <seconds>` is `klavd` on a slow network: each read
/// of the tasks and each task decision takes that long (a task card while
/// its decision is under way).
final class SampleEngine: MacEngine, @unchecked Sendable {
    private let mutex = NSLock()
    /// Whether `klavd` answers (`status().running`); tests start and stop it.
    private var daemonRunning = !UserDefaults.standard.bool(forKey: "KlavSampleStopped")
    func setRunning(_ running: Bool) { mutex.lock(); daemonRunning = running; mutex.unlock() }
    private var unlocked: Bool
    private var loggedIn: Bool
    private var approvalList: [ApprovalItem]
    private var taskList: [TaskItem]
    private var secretRequestList: [SecretRequestItem] =
        (UserDefaults.standard.bool(forKey: "KlavSampleDatabaseRequest")
            ? DatabaseRequestSamples.cards(now: SampleEngine.now) : [])
        + SandboxRequestSamples.cards(UserDefaults.standard.string(forKey: "KlavSampleSandboxRequest"),
                                      now: SampleEngine.now)
        + PermissionRequestSamples.cards(UserDefaults.standard.string(forKey: "KlavSamplePermissionRequest"),
                                         now: SampleEngine.now)
    /// Tests: every approval of a permission request, as the card sent it.
    private(set) var permissionApprovals: [PermissionApprovalInput] = []
    /// Tests: every environment link a fulfilled request asked for.
    private(set) var envLinkCalls: [SecretRequestEnvLinkInput] = []
    /// Tests: every answer with an item or a profile the person has, as the
    /// card sent it and after `klavd`'s checks (ADR 0068 §8).
    private(set) var accessAnswers: [SecretRequestFulfillInput] = []
    /// The issuers whose opt-in a card turned off (ADR 0053 T297).
    private(set) var issuerSecretRequestsOff: [String] = []
    /// The account's MCP gateway switch (ADR 0049 §9).
    var mcpGatewayOn = !["off", "off-alone"].contains(UserDefaults.standard.string(forKey: "KlavSampleMcp"))
    /// The account has another device or its own proxy, so turning the
    /// gateway on needs «update every device first» (ADR 0049, amendment
    /// of 2026-11-27).
    var mcpNeedsUpdateWarning = UserDefaults.standard.string(forKey: "KlavSampleMcp") != "off-alone"
    /// Klav Cloud's proxy (ADR 0051): `-KlavSampleCloud on|unverified|lost`
    /// has the account use it, verified, failing its check, or after it lost
    /// its keys; `invite`, not entitled to it; without it the account is
    /// entitled and doesn't use it.
    var cloudProxyInfo: HostedProxyInfo = {
        switch UserDefaults.standard.string(forKey: "KlavSampleCloud") {
        case "traffic", "unlimited", "exhausted":
            let sample = UserDefaults.standard.string(forKey: "KlavSampleCloud")
            let now = Int64(Date().timeIntervalSince1970 * 1000)
            let gib: UInt64 = 1 << 30
            var info = SampleCloud.verified(agent: "6f1c")
            info.traffic = HostedTrafficInfo(usedBytes: (sample == "exhausted" ? 10 : 8) * gib,
                limitBytes: sample == "unlimited" ? nil : 10 * gib,
                resetsAtMs: now + 3_600_000, reportedAtMs: now)
            return info
        case "on": return SampleCloud.verified(agent: "6f1c")
        // Just used: attested, pending until its first credential.
        case "pending": return SampleCloud.verified(agent: "6f1c", credentials: 0)
        case "unverified": return SampleCloud.failing(.unverified, reason: "image_revoked")
        case "lost": return SampleCloud.failing(.lostKeys, reason: "lost_keys")
        case "invite": return SampleCloud.notUsed(entitled: false)
        default: return SampleCloud.notUsed()
        }
    }()
    /// What the account's proxy holds (ADR 0036 §2): the own proxy's and
    /// Klav Cloud's credentials, their grant versions, and whether the next
    /// share is the account's first per-item grant. `-KlavSampleOwnProxy
    /// pending` has the own proxy wait for its first credential.
    var sampleProxy: SampleCredentialProxy
    /// A share that uploads the grant but can't re-issue another agent's.
    var shareLeavesUnfinished = false
    /// The account's server takes temporary items (ADR 0056); off with
    /// `-KlavSampleNoTemporary YES`, as an older server or offline.
    var temporaryItems = !UserDefaults.standard.bool(forKey: "KlavSampleNoTemporary")
    /// How long the sample's temporary item has left when it starts.
    static var temporaryLifetimeMs: Int64 {
        let seconds = UserDefaults.standard.integer(forKey: "KlavSampleExpiresIn")
        return seconds > 0 ? Int64(seconds) * 1000 : 7 * 3_600_000 + 12 * 60_000
    }
    /// The items shared, in order.
    private(set) var proxyGrantCalls: [String] = []
    /// The items revoked from the proxy, in order.
    private(set) var proxyRevokeCalls: [String] = []
    /// How many times the whole list (`codes` and `trash` off) was read:
    /// the tests check the app reads it once per generation.
    private(set) var itemListReads = 0
    /// MCP servers «Add MCP server…» added, after the sample's own two.
    private(set) var addedMcpServers: [McpServerInfo] = []
    /// The sandbox issuers of the account's proxy: t3code with room for
    /// another profile; none with `-KlavSampleIssuers none`. Tests change
    /// them.
    var sampleIssuers: [ProxyIssuerRowInfo]
    /// Every issuer add/remove asked, in order.
    private(set) var issuerAddCalls: [String] = []
    private(set) var issuerRemoveCalls: [String] = []
    /// The proxy on this Mac (ADR 0036 E3.5): `-KlavSampleLocalProxy on`
    /// runs one with the sample's live sandboxes; the tests set it.
    var localProxyState: LocalProxyState = UserDefaults.standard.string(forKey: "KlavSampleLocalProxy") == "on"
        ? .running(info: SandboxSamples.localProxy) : .notRunning(registered: false)
    /// What `localProxyRevoke` was asked, in order (`all` for every one).
    private(set) var localRevokeCalls: [String] = []
    /// Private bridges (ADR 0058, layer 7): this Mac's (Ollama and a
    /// Postgres), a Linux one on the home network, paused, and an old one
    /// revoked. `-KlavSampleBridges none` starts without any.
    var sampleBridges: [BridgeInfo] = UserDefaults.standard.string(forKey: "KlavSampleBridges") == "none"
        ? [] : BridgeSamples.bridges
    /// The bridges paused alone (the sample's pauses list only agents).
    var pausedBridges: Set<String> = [BridgeSamples.homeLan]
    /// What each bridge call was asked, in order: `revoke <id>`,
    /// `change <case>`, `pair <id>`, and `sign asked`, `sign asked
    /// unverified` (the file on disk didn't verify) or `sign narrowed`.
    private(set) var bridgeCalls: [String] = []
    /// The `targets.json` the sample signed last, which the app writes next
    /// to its MAC: what klavd reads from disk and verifies, never anything
    /// the app sends. `nil` before the first one.
    private var targetsOnDisk: String?
    /// Tests: the file on disk doesn't verify (edited after it was signed,
    /// another key, no MAC), so signing names every target.
    var targetsOnDiskUnverified = false
    /// Tests: Sentinel holds no profile yet (a fresh proxy), so a service
    /// with a credential can't be listed in its grant by itself.
    var proxyHoldsNoProfile = false
    /// Tests: Sentinel itself isn't approved yet (no grant at all).
    var proxyNotApproved = false
    private var agentList: [AgentItem]
    private var breachCheck = false
    private let touchID: Bool
    /// The presence gate (ADR 0041), its setting, and until when the app's
    /// window is open (`.distantFuture`: until Klav locks).
    var presenceGate: Bool
    private var presenceSetting: PresenceSetting = .fiveMinutes
    private var windowUntil: Date = .distantPast
    /// The next unlock opens no window, as the first one of a `klavd` that
    /// just started without its advisory hint (ADR 0041, decision A).
    var nextUnlockOpensNone = false
    /// «Pause agents»: `-KlavSamplePaused YES` starts with every agent paused.
    private var pauses: [PauseInfo]
    /// The last event this Mac verified (`klav log verify`).
    private var verifiedSeq: UInt64 = 209
    /// The account's deletion (ADR 0037), and whether it happened.
    private var deletion: AccountDeletionInfo?
    private var deleted = false
    private let deletionSupport: Bool
    /// Generated passwords only in this Mac's outbox (ADR 0037 Q3).
    private var unsent: [GeneratedEntryInfo] = []

    /// An agent's grant in the sample: what the editor shows.
    private struct SampleGrant {
        var projects: [GrantedProjectInfo]
        var editor: EditorPolicyInfo?
        var readOnly: ReadOnlyKind?
        var rules: [RuleInfo] = []
        var version: UInt64
    }

    private var grants: [String: SampleGrant] = [:]
    /// Revocations whose key change is not finished, by agent.
    private var keysLeft: [String: RevocationInfo] = [:]
    /// Tests: the key change waits on it, so «Revoked» shows before «Done».
    var rotationGate: DispatchSemaphore?
    /// Tests: the key change stops after the first project.
    var rotationFails = false
    /// Tests: a `klavd` older than the background key change, the editor
    /// and the revocations list.
    var olderKlavd = false
    /// Tests: `agent_revocations` fails.
    var revocationsFail = false
    /// Tests: `klavd` can't read its record of key changes (`status` says
    /// so, `agent_revocations` fails).
    var recordUnreadable = false
    /// With `recordUnreadable`: a newer Klav wrote the record.
    var recordNewer = false
    /// Tests: what a revocation report says Klav can't reach.
    var reportSkips: [String] = []
    /// Tests: pausing fails.
    var pauseFails = false
    /// `agent_exposure` fails (the server did not answer).
    var exposureFails = false
    /// Tests: agents whose grant this Mac can't read (no projects known).
    var unreadableGrants: Set<String> = []
    /// Tests: agents with an item granted one by one whose key does not
    /// change the first time.
    var itemsPendingOnce: Set<String> = []
    /// Tests: every revocation asked, as `id rotate background`.
    private(set) var revokeCalls: [String] = []
    /// `-KlavSampleSlowServer <seconds>`: how long a read of the tasks and a
    /// task decision take, as over a slow network.
    var slowServer = UserDefaults.standard.double(forKey: "KlavSampleSlowServer")
    /// Tests: a task decision waits on it after Touch ID, as `klavd` talking
    /// to a slow server.
    var decideGate: DispatchSemaphore?
    /// Tests: a read of the tasks waits on it after reading the list, as an
    /// answer on its way back from a slow server.
    var taskReadGate: DispatchSemaphore?
    /// Tests: the task decision goes through and its answer is lost.
    var decisionAnswerLost = false
    /// Tests: reading the tasks fails with it.
    var tasksFail: KlavError?
    /// Tests: the task decisions `klavd` was asked for, the reads of the
    /// tasks, and the most reads at once.
    var taskDecideCalls: Int { mutex.withLock { decisions } }
    var taskReads: Int { mutex.withLock { reads } }
    var taskReadsAtOnce: Int { mutex.withLock { concurrentReads } }
    private var decisions = 0
    private var reads = 0
    private var concurrentReads = 0
    private var taskReadsNow = 0

    private struct Sample {
        var info: ItemInfo
        var fields: [FieldInfo]
        var notes: String?
        var totp: Bool
        /// Its file fields' attachments (ADR 0055, layer 2).
        var attachments: [SampleAttachment] = []
    }

    /// An attachment: the file field that points at it, its metadata, and
    /// made-up bytes.
    private struct SampleAttachment {
        var field: String
        var info: AttachmentInfo
        var data: Data
    }

    /// The items; creating, editing and trashing change them.
    private var samples: [Sample]
    /// The trash: trashing moves an item here, restoring moves it back and
    /// deleting for good drops it.
    private var trashedSamples: [Sample]
    /// The vaults; creating one adds it (with its «General» project).
    private var sampleVaults: [(id: String, name: String)] = [("v1", "Personal"), ("v2", "Trabajo")]
    /// The import being fed (`importAdd`), as `klavd` keeps it: the files
    /// read and what they hold, never a value. Nil: no import.
    private var sampleImport: SampleImport?
    /// Tests: an import is open (between the first file and apply or cancel).
    var importOpen: Bool { mutex.lock(); defer { mutex.unlock() }; return sampleImport != nil }

    /// A variable of a sample environment: its own value, or a reference
    /// to another sample item's field (ADR 0032 §1).
    private struct SampleVariable {
        var name: String
        var value: String?
        var reference: String?
        var target: String?
    }

    /// The variables of each sample environment, by its item's ID, and
    /// which are protected. Its item, kind `.environment`, is in `samples`.
    private var environmentVariables: [String: [SampleVariable]] = [
        "e-dev": [SampleVariable(name: "DATABASE_URL", value: "postgres://localhost:5432/acme_dev"),
                  SampleVariable(name: "STRIPE_KEY", value: "sk_test_sample_4eC39HqLyjWDarjtT1zdp7dc")],
        "e-prod": [SampleVariable(name: "DATABASE_URL", value: "postgres://db.acme.internal:5432/acme"),
                   SampleVariable(name: "STRIPE_KEY", reference: "klav://Trabajo/Backend/Stripe/secret",
                                  target: "Stripe › secret")],
    ]
    private var environmentProtected: [String: Bool] = ["e-dev": false, "e-prod": true]
    /// Tests: every value of an environment handed out, by reference.
    private(set) var variableReads: [String] = []

    /// The account's devices (ADR 0029): approving a code adds one.
    private var sampleDevices: [DeviceInfo] = SampleDeviceLinks.devices(now: SampleEngine.now)
    /// Reads of this Mac's code (mode B) until the new device offers its
    /// key: `-KlavSampleDeviceOffer YES` at once, `NO` never; without it,
    /// the third read, and never under `-KlavSheet addDevice` (its
    /// screenshot is the code). Tests set it.
    var deviceOfferAfterPolls: Int = {
        switch UserDefaults.standard.string(forKey: "KlavSampleDeviceOffer") {
        case "YES": return 1
        case "NO": return .max
        default: return UserDefaults.standard.string(forKey: "KlavSheet") == "addDevice" ? .max : 3
        }
    }()
    private var deviceOfferPolls = 0
    /// The new device of a mode-B code is on another network (tests).
    var deviceOfferOtherNetwork = false
    /// Seconds until the sample approves this Mac's own code on the welcome
    /// screen (mode A) or the words of a code it read (mode B): 6, or 1
    /// with `-KlavSampleDeviceOffer YES`; never under `-KlavSheet
    /// signInQr`, whose screenshot is the code. Tests set it.
    var deviceLinkApprovedAfter: TimeInterval? = {
        if UserDefaults.standard.string(forKey: "KlavSampleDeviceOffer") == "YES" { return 1 }
        return UserDefaults.standard.string(forKey: "KlavSheet") == "signInQr" ? nil : 6
    }()
    /// Tests: every code approved, normalized, in order.
    private(set) var deviceLinkApprovals: [String] = []

    /// Without arguments, from the launch arguments.
    init(locked: Bool? = nil, touchID: Bool? = nil, signedOut: Bool? = nil, deletion: String? = nil,
         keysLeft: Bool? = nil, github: String? = nil) {
        let defaults = UserDefaults.standard
        let scenario = github ?? defaults.string(forKey: "KlavSampleGitHub")
        sampleProxy = SampleCredentialProxy(
            ownPending: defaults.string(forKey: "KlavSampleOwnProxy") == "pending",
            cloudHolds: ["on", "unverified", "lost", "traffic", "unlimited", "exhausted"].contains(defaults.string(forKey: "KlavSampleCloud")),
            firstOnAccount: defaults.bool(forKey: "KlavSampleFirstShare"), github: scenario)
        sampleIssuers = defaults.string(forKey: "KlavSampleIssuers") == "none" ? []
            : SampleCredentialProxy.issuers(github: scenario)
        loggedIn = !(signedOut ?? defaults.bool(forKey: "KlavSampleSignedOut"))
        unlocked = loggedIn && !(locked ?? defaults.bool(forKey: "KlavSampleLocked"))
        self.touchID = touchID ?? !defaults.bool(forKey: "KlavSampleNoTouchID")
        presenceGate = defaults.bool(forKey: "KlavSamplePresence")
        let now = Self.now
        let deletionState = deletion ?? defaults.string(forKey: "KlavSampleDeletion")
        deletionSupport = deletionState != "unsupported"
        switch deletionState {
        case "pending":
            // Asked from the iPhone two days ago.
            self.deletion = AccountDeletionInfo(requestedAt: now - 2 * 86_400_000, deleteAt: now + 5 * 86_400_000,
                                                deviceName: "iPhone de Ana", thisDevice: false, deleted: false)
        case "deleted", "deleted-unsent":
            self.deletion = AccountDeletionInfo(requestedAt: now - 7 * 86_400_000 - 3_600_000,
                                                deleteAt: now - 3_600_000, deviceName: "MacBook de Ana",
                                                thisDevice: true, deleted: true)
            deleted = true
            if deletionState == "deleted-unsent" {
                unsent = [
                    GeneratedEntryInfo(createdAt: now - 26 * 3_600_000, host: "app.linear.app",
                                       savedInTitle: nil, pending: true),
                    GeneratedEntryInfo(createdAt: now - 9 * 86_400_000, host: "github.com",
                                       savedInTitle: nil, pending: true),
                ]
            }
        default:
            break
        }
        samples = Self.makeSamples(now: now)
        trashedSamples = Self.makeTrash(now: now)
        pauses = defaults.bool(forKey: "KlavSamplePaused")
            ? [PauseInfo(agentId: nil, sinceMs: now - 6 * 60_000, untilMs: now + 54 * 60_000, local: false,
                         serverUnsupported: false)]
            : []
        approvalList = [
            ApprovalItem(id: "ap1", status: "pending", agentId: "ag1", agent: "deploy-bot", permission: "fill",
                         target: "klav://Trabajo/Infra/AWS console/password", reason: "Deploy the staging stack",
                         domain: "signin.aws.amazon.com", createdAt: now - 40_000, expiresAt: now + 260_000, task: nil,
                         requestDigest: "sample-ap1"),
            ApprovalItem(id: "ap2", status: "pending", agentId: "ag2", agent: "release-agent", permission: "reveal",
                         target: "klav://Trabajo/Backend/Stripe/secret", reason: "Rotate the webhook signing key",
                         domain: nil, createdAt: now - 10_000, expiresAt: now + 170_000,
                         task: OutsideTaskItem(id: "t2", task: "Ship version 0.9", expiresAt: now + 3_000_000, canAdd: true),
                         requestDigest: "sample-ap2"),
        ]
        switch defaults.string(forKey: "KlavSampleMcp") {
        case "card":
            approvalList.append(
                ApprovalItem(id: "ap3", status: "pending", agentId: "ag-proxy", agent: "klav-proxy", permission: "proxy",
                             target: "klav://Trabajo/Infra/Maple", reason: "MCP tools/call from claude-code",
                             domain: "api.maple.dev", createdAt: now - 5_000, expiresAt: now + 290_000, task: nil,
                             requestDigest: "sample-ap3", mcpTool: "delete_service", mcpProfile: "maple",
                             localClient: "claude-code"))
        case "tunnel":
            // A WebSocket tunnel's handshake (ADR 0052 §3).
            approvalList.append(
                ApprovalItem(id: "ap3", status: "pending", agentId: "ag-proxy", agent: "klav-proxy", permission: "proxy",
                             target: "klav://Trabajo/Infra/Northflank", reason: "WebSocket tunnel from a sandbox",
                             domain: "tunnel.example.net", createdAt: now - 5_000, expiresAt: now + 290_000, task: nil,
                             requestDigest: "sample-ap3", sandboxId: "0193aaaa-0000-7000-8000-000000000001",
                             tunnelHost: "tunnel.example.net", tunnelPath: "/tunnel/projects/horizon/addons/postgres"))
        case "sql", "sql-admin", "sql-large", "sql-tampered":
            // A Postgres statement through the proxy (ADR 0052 §9.6): shown
            // and checked, an admin one (no lease), too large, or tampered.
            let kind = defaults.string(forKey: "KlavSampleMcp") ?? "sql"
            let admin = kind == "sql-admin"
            let sql = admin
                ? "GRANT ALL PRIVILEGES ON TABLE orders TO reporting;"
                : "DELETE FROM sessions\nWHERE user_id = $1\n  AND note = '⟨U+202E⟩gnp.exe'\n  AND created_at < now() - interval '30 days';"
            let state = ["sql-large": "too_large", "sql-tampered": "tampered"][kind] ?? "shown"
            let shown = state == "shown"
            let pg = PgApprovalItem(database: "horizon", sqlClass: admin ? "admin" : "write",
                                    verbs: [admin ? "GRANT" : "DELETE"], state: state,
                                    sql: shown ? sql : nil, params: shown && !admin ? ["'42'"] : [],
                                    paramCount: shown && !admin ? 1 : 0,
                                    statementLen: shown ? UInt32(sql.utf8.count) : 0,
                                    canApprove: shown, canLease: shown && !admin)
            approvalList.append(
                ApprovalItem(id: "ap3", status: "pending", agentId: "ag-proxy", agent: "klav-proxy", permission: "proxy",
                             target: "klav://Trabajo/Infra/Horizon Postgres", reason: "Clean up old sessions",
                             domain: "db.horizon.example", createdAt: now - 5_000, expiresAt: now + 110_000, task: nil,
                             requestDigest: "sample-ap3", sandboxId: "0193aaaa-0000-7000-8000-000000000001", pg: pg))
        case "security":
            approvalList.append(
                ApprovalItem(id: "ap3", status: "pending", agentId: "ag-proxy", agent: "klav-proxy", permission: "proxy",
                             target: "klav://Trabajo/Infra/Maple", reason: "", domain: nil, createdAt: now - 5_000,
                             expiresAt: now + 290_000, task: nil, requestDigest: "sample-ap3", security: true))
        default:
            break
        }
        let fill = TaskPermissionItem(permission: "fill", checked: true, asked: true, addedByKlav: false, deniedByPolicy: false, noSite: false)
        let code = TaskPermissionItem(permission: "totp", checked: true, asked: false, addedByKlav: true, deniedByPolicy: false, noSite: false)
        let inject = TaskPermissionItem(permission: "inject", checked: true, asked: true, addedByKlav: false, deniedByPolicy: false, noSite: false)
        let update = TaskPermissionItem(permission: "update", checked: false, asked: true, addedByKlav: false, deniedByPolicy: true, noSite: false)
        func row(_ id: String, _ title: String, _ user: String?, _ ref: String, _ domains: [String],
                 _ permissions: [TaskPermissionItem]) -> TaskRowItem {
            TaskRowItem(vaultId: "v2", projectId: "p2", itemId: id, reference: ref, title: title, username: user,
                        missing: false, askedDomain: domains.first, domainMismatch: false, domains: domains,
                        permissions: permissions, noSite: false, domainClaimed: false)
        }
        taskList = [
            TaskItem(id: "t1", status: "pending", agentId: "ag2", agent: "release-agent", task: "Publish the docs site",
                     reason: "Upload the new build to the CDN and purge the cache", offered: false, durationSecs: 3600,
                     createdAt: now - 20_000, decideBy: now + 280_000, decidedAt: nil, revision: 0, expiresAt: nil,
                     endedAt: nil, endedBy: nil,
                     rows: [row("i-gh", "GitHub", "ana-dev", "klav://Trabajo/Backend/GitHub", ["github.com"], [fill, code]),
                            row("i-cf", "Cloudflare", "ana@example.com", "klav://Trabajo/Infra/Cloudflare",
                                ["dash.cloudflare.com"], [inject, update])],
                     requestDigest: "sample-t1"),
            TaskItem(id: "t2", status: "approved", agentId: "ag2", agent: "release-agent", task: "Ship version 0.9",
                     reason: "Tag, build and publish the release", offered: false, durationSecs: 7200,
                     createdAt: now - 4_300_000, decideBy: now - 4_000_000, decidedAt: now - 4_200_000, revision: 1,
                     expiresAt: now + 3_000_000, endedAt: nil, endedBy: nil,
                     rows: [row("i-gh", "GitHub", "ana-dev", "klav://Trabajo/Backend/GitHub", ["github.com"], [fill, code])],
                     requestDigest: "sample-t2"),
        ]
        agentList = [
            AgentItem(id: "ag3", name: "claude-code", note: "On ana’s MacBook, repo klav", status: "pending",
                      pairingWords: "anchor breeze copper dune echo falcon", createdAt: now - 30_000,
                      expiresAt: now + 570_000, projects: []),
            AgentItem(id: "ag1", name: "deploy-bot", note: nil, status: "active", pairingWords: "", createdAt: now - 86_400_000 * 40,
                      expiresAt: 0, projects: ["Trabajo/Infra"]),
            AgentItem(id: "ag2", name: "release-agent", note: nil, status: "active", pairingWords: "",
                      createdAt: now - 86_400_000 * 12, expiresAt: 0, projects: ["Trabajo/Backend", "Trabajo/Infra"]),
            AgentItem(id: "ag4", name: "old-scraper", note: nil, status: "revoked", pairingWords: "",
                      createdAt: now - 86_400_000 * 200, expiresAt: 0, projects: []),
            // A claude-code the person denied: the pending one's card says so
            // (ADR 0033 E2.2).
            AgentItem(id: "ag5", name: "claude-code", note: nil, status: "denied", pairingWords: "",
                      createdAt: now - 86_400_000 * 3, expiresAt: 0, projects: []),
        ]
        // Klav Cloud's proxy, just used: its pending agent, which Requests
        // never shows (ADR 0036 §2, ADR 0051 §6.1).
        if cloudProxyInfo.state == .verified, cloudProxyInfo.credentials == 0 {
            agentList.append(SampleCloud.pendingAgent("6f1c", now: now))
        }
        grants = Self.makeGrants(now: now)
        // GitHub opens each issuer by ID. After a Cloud reset, Setup
        // needs the same agents even though the new proxy lists none.
        if ["granted", "ungranted", "api"].contains(scenario) || cloudProxyInfo.state == .lostKeys {
            for issuer in sampleIssuers {
                agentList.append(issuerAgent(issuer.agentId, name: issuer.name))
                grants[issuer.agentId] = SampleGrant(projects: [], editor: nil, readOnly: .issuer, version: 1)
                if issuer.paused {
                    pauses.append(PauseInfo(agentId: issuer.agentId, sinceMs: now, untilMs: nil,
                                            local: false, serverUnsupported: false))
                }
            }
        }
        if keysLeft ?? defaults.bool(forKey: "KlavSampleKeysLeft") {
            self.keysLeft["ag4"] = Self.progress("ag4", name: "old-scraper",
                                                 projects: ["Trabajo/Web", "Trabajo/Backend", "Trabajo/Infra"], rotated: 1,
                                                 lastError: "rotating the key of Trabajo/Backend: the server did not answer")
        }
        // «Fix my reused passwords» running for 20 minutes (`-KlavSampleFix YES`).
        if defaults.bool(forKey: "KlavSampleFix"), let agent = agentList.first(where: { $0.id == "ag2" }) {
            let words = HealthWords.input(agent: agent.id, rows: [], unchecked: [], secs: 7200)
            taskList.append(fixTask(id: "t3", agent: agent, items: ["i-cf", "i-aws"], title: words.task ?? "",
                                    reason: words.reason ?? "", secs: 7200, startedAgo: 20 * 60_000))
        }
        // An MCP card or a security card on its own, at the top of
        // Requests, for its screenshot.
        if ["card", "security", "sql", "sql-admin", "sql-large", "sql-tampered"].contains(defaults.string(forKey: "KlavSampleMcp")) {
            approvalList.removeAll { $0.id != "ap3" }
            taskList.removeAll()
            agentList.removeAll { $0.status == "pending" }
        }
    }

    /// The sample account was made (`SampleAccounts`).
    func signedIn() { mutex.lock(); loggedIn = true; mutex.unlock() }

    private static var now: Int64 { Int64(Date().timeIntervalSince1970 * 1000) }

    /// What `klavd` says is left of a key change, as it counts it: the
    /// first `rotated` of `projects` changed, `skipped` out of reach.
    static func progress(_ id: String, name: String?, projects: [String], rotated: Int, running: Bool = false,
                         lastError: String? = nil, items: UInt32 = 0, narrowed: Bool = false,
                         skipped: [String] = [], logUnchecked: Bool = false,
                         withoutKeyChange: Bool = false) -> RevocationInfo {
        let toChange = max(projects.count - rotated - skipped.count, 0)
        return RevocationInfo(agentId: id, name: name, projects: UInt32(projects.count), rotated: UInt32(rotated),
                              regrants: 0, unknownProjects: false, narrowed: narrowed, items: items,
                              logUnchecked: logUnchecked, withoutKeyChange: withoutKeyChange,
                              skipped: UInt32(skipped.count), skippedProjects: skipped,
                              toChange: UInt32(toChange), needsWork: toChange > 0 || items > 0 || logUnchecked,
                              running: running, lastError: lastError,
                              pending: Array(projects.dropFirst(rotated).prefix(toChange)))
    }

    private func locked<T>(_ body: () throws -> T) throws -> T {
        mutex.lock()
        defer { mutex.unlock() }
        guard unlocked else { throw KlavError.Locked }
        return try body()
    }

    // MARK: klavd

    func status() -> DaemonInfo {
        mutex.lock()
        defer { mutex.unlock() }
        // What `DaemonEngine` says when nobody answers: the account from
        // its files, and nothing else.
        guard daemonRunning else {
            return DaemonInfo(running: false, version: nil, pid: nil, loggedIn: loggedIn,
                              email: loggedIn ? accountEmail : nil, unlocked: false, unlockedWith: nil,
                              idleLockSecs: 0, locksInSecs: nil, touchIdAvailable: false, touchIdEnrolled: false,
                              passwordRequired: nil, revision: 0, syncing: false, browsers: [], agentsPaused: [],
                              accountDeletion: nil, accountDeleted: false, revocations: [],
                              revocationsUnreadable: false, revocationsNewer: false)
        }
        let seen = UInt64(Self.now - 120_000)
        return DaemonInfo(running: true, version: "0.9.0", pid: 4242, loggedIn: loggedIn,
                          email: loggedIn ? accountEmail : nil,
                          unlocked: unlocked, unlockedWith: unlocked ? "touch_id" : nil, idleLockSecs: 900,
                          locksInSecs: unlocked ? 840 : nil, touchIdAvailable: touchID, touchIdEnrolled: touchID,
                          passwordRequired: nil, revision: revision, syncing: false,
                          browsers: [BrowserLink(browser: "Google Chrome", connected: true, atMs: seen)],
                          agentsPaused: pauses.filter { $0.untilMs.map { $0 > Self.now } ?? true },
                          accountDeletion: loggedIn ? deletion : nil, accountDeleted: loggedIn && deleted,
                          revocations: keysLeft.values.sorted { $0.agentId < $1.agentId }.map { left in
                              // Only counts, as klavd says them; locked, no
                              // names either.
                              var shown = left
                              shown.pending = []
                              shown.skippedProjects = []
                              if !unlocked { shown.name = nil; shown.lastError = nil; shown.running = false }
                              return shown
                          },
                          revocationsUnreadable: unlocked && recordUnreadable,
                          revocationsNewer: unlocked && recordUnreadable && recordNewer,
                          presenceGate: presenceGate, temporaryItemsSupported: temporaryItems)
    }

    func unlockQuestion() throws -> UnlockQuestionInfo {
        mutex.lock(); defer { mutex.unlock() }
        guard presenceGate else {
            return UnlockQuestionInfo(gate: false, elsewhere: false, key: .connection, declared: false, lasts: nil)
        }
        let lasts: PresenceLasts? = switch presenceSetting {
        case .always: nil
        case .fiveMinutes, .whileUnlocked: .untilLock
        }
        return UnlockQuestionInfo(gate: true, elsewhere: false, key: .connection, declared: true, lasts: lasts)
    }

    func unlock(password: String?, shown: PresenceSetting?) throws -> UnlockOutcome {
        Thread.sleep(forTimeInterval: 0.6)
        guard loggedIn else { throw KlavError.NotLoggedIn }
        if password == nil && !touchID { throw KlavError.BiometryUnavailable(message: "no Touch ID") }
        if let password, password != "sample" { throw KlavError.WrongCredentials }
        mutex.lock(); defer { mutex.unlock() }
        let already = unlocked
        unlocked = true
        // The held connection: an unlock of its own holds it until Klav
        // locks, unless the setting is Always.
        var opened: PresenceSetting?
        if presenceGate, presenceSetting != .always, !already, password == nil || shown == .whileUnlocked,
           !nextUnlockOpensNone {
            windowUntil = .distantFuture
            opened = .whileUnlocked
        }
        nextUnlockOpensNone = false
        return UnlockOutcome(alreadyUnlocked: already, passkeySettingReset: false,
                             presenceWindowOpened: opened, warnings: [])
    }

    func lock() throws { mutex.lock(); unlocked = false; windowUntil = .distantPast; mutex.unlock() }

    /// How many times the app said the person is using it, as klavd would
    /// count them: only while unlocked.
    var activityNotes: Int { mutex.lock(); defer { mutex.unlock() }; return activityCount }
    private var activityCount = 0

    func noteActivity() throws { try locked { activityCount += 1 } }

    // MARK: Presence (ADR 0041)

    func presenceWindow() throws -> PresenceSetting {
        try locked {
            guard presenceGate else { throw KlavError.NotSupported(message: "the presence gate is off") }
            return presenceSetting
        }
    }

    func setPresenceWindow(window: PresenceSetting, password: String?) throws -> PresenceSetting {
        try locked {
            guard presenceGate else { throw KlavError.NotSupported(message: "the presence gate is off") }
            if window.reach > presenceSetting.reach {
                if password == nil && !touchID { throw KlavError.BiometryUnavailable(message: "turned off") }
                if let password, password != "sample" { throw KlavError.WrongCredentials }
            }
            presenceSetting = window
            if window == .always { windowUntil = .distantPast }
            return window
        }
    }

    func presenceCancel() {}

    /// A value through the gate: with it on and no Touch ID, the master
    /// password until the window opens (inside `locked`).
    private func present(_ kind: PresenceValueKind, _ title: String?, password: String?) throws {
        guard presenceGate, !touchID, presenceSetting == .always || windowUntil < Date() else { return }
        guard let password else {
            let lasts: PresenceLasts? = switch presenceSetting {
            case .always: nil
            case .fiveMinutes, .whileUnlocked: .untilLock
            }
            throw KlavError.PresenceRequired(ask: PresenceAskInfo(
                key: .connection, window: presenceSetting, terminal: nil, declared: true, lasts: lasts,
                value: lasts == nil ? PresenceValueInfo(kind: kind, title: title, count: nil) : nil))
        }
        guard password == "sample" else { throw KlavError.WrongCredentials }
        if presenceSetting != .always { windowUntil = .distantFuture }
    }
    func shutdown() throws {}

    // MARK: Deleting the account (ADR 0037)

    func deletionSupported() throws -> Bool { deletionSupport }

    /// Touch ID first (the sample's always answers), then the sample's
    /// password, `sample`.
    func requestAccountDeletion(password: String) throws -> AccountDeletionInfo {
        Thread.sleep(forTimeInterval: 0.6)
        guard deletionSupport else { throw KlavError.DeletionUnsupported(message: "this server cannot") }
        guard password == "sample" else { throw KlavError.WrongCredentials }
        mutex.lock()
        defer { mutex.unlock() }
        // The server's 409: asked already, here or on another device.
        if deletion != nil { throw KlavError.DeletionAlreadyScheduled(message: "already scheduled") }
        let now = Self.now
        let asked = AccountDeletionInfo(requestedAt: now, deleteAt: now + 7 * 86_400_000,
                                        deviceName: "MacBook de Ana", thisDevice: true, deleted: false)
        deletion = asked
        return asked
    }

    /// As klavd: Touch ID, or the sample's password where there is none.
    func cancelAccountDeletion() throws -> Bool {
        try cancelAccountDeletionWithPassword(password: nil)
    }

    func cancelAccountDeletionWithPassword(password: String?) throws -> Bool {
        // A locked klavd says so before it asks for anything.
        try locked {}
        try presence(true, password)
        return try locked {
            if deleted { throw KlavError.AccountDeleted(deleteAt: deletion?.deleteAt, message: "deleted") }
            defer { deletion = nil }
            return deletion != nil
        }
    }

    /// As `delete_copy_check`: locked, the outbox can't be listed.
    func deleteCopyCheck() throws -> SignOutCheck {
        mutex.lock()
        defer { mutex.unlock() }
        guard !unsent.isEmpty else {
            return SignOutCheck(unsentPasskeys: 0, unsentGenerated: 0, lockedWithQueue: false)
        }
        return unlocked
            ? SignOutCheck(unsentPasskeys: 0, unsentGenerated: UInt32(unsent.count), lockedWithQueue: false)
            : SignOutCheck(unsentPasskeys: 0, unsentGenerated: 0, lockedWithQueue: true)
    }

    /// «Delete this Mac’s copy»: signed out, as klavd after
    /// `delete_this_copy`. Refused while generated passwords wait, unless
    /// `discardUnsent` («Delete anyway»).
    func deleteThisCopy(discardUnsent: Bool) throws {
        mutex.lock()
        defer { mutex.unlock() }
        if !discardUnsent && !unsent.isEmpty {
            throw KlavError.Denied(message: "generated passwords never went up")
        }
        unsent = []
        loggedIn = false
        unlocked = false
        deletion = nil
        deleted = false
    }

    // MARK: Vault

    func sync() throws -> SyncInfo {
        SyncInfo(vaultsUpdated: 0, itemsReceived: 0, passkeysWaiting: 0, passkeyQueuesSetAside: 0, passkeyQueueSetAsideIds: [])
    }

    func vaults() throws -> [VaultInfo] {
        try locked {
            sampleVaults.map { vault in
                VaultInfo(id: vault.id, name: vault.name, items: UInt32(samples.filter { $0.info.vaultId == vault.id }.count))
            }
        }
    }

    private var sampleProjects: [ProjectInfo] = [
        ProjectInfo(id: "p1", vaultId: "v1", vault: "Personal", name: "General", repos: []),
        ProjectInfo(id: "p2", vaultId: "v2", vault: "Trabajo", name: "Backend", repos: ["github.com/acme/backend"]),
        ProjectInfo(id: "p3", vaultId: "v2", vault: "Trabajo", name: "Infra", repos: []),
    ]

    func projects(vaultId: String?) throws -> [ProjectInfo] {
        try locked {
            sampleProjects.filter { vaultId == nil || $0.vaultId == vaultId }
        }
    }

    func setProjectRepos(vaultId: String, projectId: String, repos: [String]) throws -> ProjectInfo {
        try locked {
            guard let idx = sampleProjects.firstIndex(where: { $0.vaultId == vaultId && $0.id == projectId }) else {
                throw KlavError.NotFound(message: "project not found")
            }
            let normalized = repos.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }.filter { !$0.isEmpty }
            sampleProjects[idx].repos = Array(NSOrderedSet(array: normalized)) as? [String] ?? normalized
            return sampleProjects[idx]
        }
    }

    func items(query: ItemQuery) throws -> [ItemInfo] {
        try locked {
            if !query.codes && !query.trash { itemListReads += 1 }
            // Like klavd: `codes` keeps the items with a one-time code,
            // `trash` lists the trash instead of the live items, and an
            // expired item is in neither (ADR 0056 §2).
            let now = Self.now
            return (query.trash ? trashedSamples : samples).filter { !query.codes || $0.totp }.map(\.info).filter { info in
                !ExpiryFormatting.isExpired(info.expiresAtMs, now: now)
                    && (query.kind == nil || info.kind == query.kind)
                    && (query.vaultId == nil || info.vaultId == query.vaultId)
                    && (query.text.map { t in
                        info.title.localizedCaseInsensitiveContains(t)
                            || (info.username ?? "").localizedCaseInsensitiveContains(t)
                            || info.urls.contains { $0.localizedCaseInsensitiveContains(t) }
                            || info.tags.contains { $0.localizedCaseInsensitiveContains(t) }
                    } ?? true)
            }
            .sorted { $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending }
        }
    }

    /// Every read of an item. As klavd, an expired one is not found, before
    /// any purge and without the network (ADR 0056 §2).
    private func sample(_ id: String) throws -> Sample {
        guard let s = samples.first(where: { $0.info.id == id }),
              !ExpiryFormatting.isExpired(s.info.expiresAtMs, now: Self.now) else {
            throw KlavError.NotFound(message: "item \(id)")
        }
        return s
    }

    func item(id: String) throws -> ItemDetail {
        try locked {
            let s = try sample(id)
            return ItemDetail(info: s.info, fields: s.fields, hasNotes: s.notes != nil, hasTotp: s.totp,
                              attachments: s.attachments.map(\.info))
        }
    }

    func fieldValue(id: String, field: String) throws -> String {
        try fieldValue(id: id, field: field, password: nil)
    }

    func fieldValueWithPassword(id: String, field: String, password: String) throws -> String {
        try fieldValue(id: id, field: field, password: password)
    }

    private func fieldValue(id: String, field: String, password: String?) throws -> String {
        try locked {
            let s = try sample(id)
            try present(.show, s.info.title, password: password)
            if let plain = s.fields.first(where: { $0.name == field })?.value { return plain }
            switch field {
            case "password": return "sample-\(s.info.title.lowercased().filter(\.isLetter))-Vx7q-29Lm"
            case "number": return "4111 1111 1111 1111"
            case "cvv": return "123"
            case "url": return "postgres://app_user:sample-Vx7q-29Lm@db.internal.example:5432/app?sslmode=require"
            default: return "sample-secret-\(field)"
            }
        }
    }

    func notes(id: String) throws -> String? { try notes(id: id, password: nil) }
    func notesWithPassword(id: String, password: String) throws -> String? { try notes(id: id, password: password) }

    private func notes(id: String, password: String?) throws -> String? {
        try locked {
            let s = try sample(id)
            try present(.show, s.info.title, password: password)
            return s.notes
        }
    }

    func totp(id: String) throws -> TotpInfo { try totp(id: id, password: nil) }
    func totpWithPassword(id: String, password: String) throws -> TotpInfo { try totp(id: id, password: password) }

    private func totp(id: String, password: String?) throws -> TotpInfo {
        try locked {
            let s = try sample(id)
            guard s.totp else { throw KlavError.NotFound(message: "no code") }
            try present(.code, s.info.title, password: password)
            let seconds = UInt64(Date().timeIntervalSince1970)
            let step = seconds / 30
            let code = String(format: "%06d", (step &* 7919 &+ UInt64(abs(id.hashValue % 1000))) % 1_000_000)
            return TotpInfo(code: code, remaining: 30 - seconds % 30, period: 30)
        }
    }

    /// As klav-client: a title the project already has is refused.
    func createItem(input: NewItemInput) throws -> ItemInfo {
        try locked {
            if deleted { throw KlavError.AccountDeleted(deleteAt: deletion?.deleteAt, message: "deleted") }
            let project = sampleProjects.first { $0.id == input.projectId } ?? sampleProjects[0]
            let title = input.title.trimmingCharacters(in: .whitespaces)
            if titleTaken(title, in: project.id, items: samples.map(\.info)) {
                throw KlavError.Invalid(message: "klav://\(project.vault)/\(project.name)/\(title) already exists")
            }
            if let expiresAt = input.expiresAtMs { try checkExpiry(expiresAt) }
            let id = "i-new-\(samples.count)"
            let user = input.fields.first { $0.name == "username" || $0.name == "cardholder" }?.value
            let info = ItemInfo(id: id, reference: "klav://\(project.vault)/\(project.name)/\(title)",
                                vaultId: project.vaultId, vault: project.vault, projectId: project.id,
                                project: project.name, kind: input.kind, title: title, username: user,
                                urls: input.urls, tags: [], version: 1, updatedAt: Self.now, trashed: false,
                                expiresAtMs: input.expiresAtMs, confirmedUrls: input.urls)
            let fields = input.fields.map { Self.field(for: $0) }
            samples.append(Sample(info: info, fields: fields, notes: input.notes,
                                  totp: input.fields.contains { $0.name == "totp" }))
            return info
        }
    }

    /// The person's edit: their version, so every site counts (ADR 0030 §7).
    func editItem(id: String, edit: ItemEdit) throws -> ItemInfo {
        try locked {
            if deleted { throw KlavError.AccountDeleted(deleteAt: deletion?.deleteAt, message: "deleted") }
            guard let index = samples.firstIndex(where: { $0.info.id == id }) else { throw KlavError.NotFound(message: id) }
            var s = samples[index]
            if let title = edit.title {
                let others = samples.filter { $0.info.id != id }.map(\.info)
                if titleTaken(title, in: s.info.projectId, items: others) {
                    throw KlavError.Invalid(message: "\(title) already exists")
                }
                s.info.title = title
            }
            for change in edit.set {
                if let at = s.fields.firstIndex(where: { $0.name == change.name }) {
                    if !s.fields[at].secret { s.fields[at].value = change.value }
                    s.fields[at].filled = true
                } else {
                    s.fields.append(Self.field(for: change))
                }
                if change.name == "username" { s.info.username = change.value }
                if change.name == "totp" { s.totp = true }
            }
            let urls = (s.info.urls + edit.addUrls).filter { !edit.removeUrls.contains($0) }
            s.info.urls = urls
            s.info.confirmedUrls = urls
            s.info.pendingUrls = []
            s.info.authorAgentId = nil
            if let notes = edit.notes { s.notes = notes.isEmpty ? nil : notes }
            s.info.version += 1
            s.info.updatedAt = Self.now
            samples[index] = s
            return s.info
        }
    }

    /// As klav-client: a new version with only the expiry changed, also for
    /// an item that already expired and isn't purged yet (the way back);
    /// a new expiry within klav-core's bounds, on a server that takes them.
    func setItemExpiry(id: String, expiresAtMs: Int64?) throws -> ItemInfo {
        try locked {
            if deleted { throw KlavError.AccountDeleted(deleteAt: deletion?.deleteAt, message: "deleted") }
            guard let index = samples.firstIndex(where: { $0.info.id == id }) else { throw KlavError.NotFound(message: "item \(id)") }
            if let expiresAtMs { try checkExpiry(expiresAtMs) }
            samples[index].info.expiresAtMs = expiresAtMs
            samples[index].info.version += 1
            samples[index].info.updatedAt = Self.now
            samples[index].info.authorAgentId = nil
            return samples[index].info
        }
    }

    /// Tests: the item's time is up (it expired a moment ago), and it waits
    /// for its purge.
    func expireNow(_ id: String) {
        mutex.lock(); defer { mutex.unlock() }
        if let index = samples.firstIndex(where: { $0.info.id == id }) { samples[index].info.expiresAtMs = Self.now - 1 }
    }

    /// klav-core's `validate_item_expiry`, and the server's support for it.
    /// Called with the lock held.
    private func checkExpiry(_ expiresAtMs: Int64) throws {
        guard temporaryItems else {
            throw KlavError.Invalid(message: "the server doesn't support temporary items; update it first")
        }
        if ExpiryFormatting.problem(expiresAtMs, now: Self.now) != nil {
            throw KlavError.Invalid(message: "an expiry must be between 1 minute and 365 days from now")
        }
    }

    func trashItem(id: String) throws {
        try locked {
            if deleted { throw KlavError.AccountDeleted(deleteAt: deletion?.deleteAt, message: "deleted") }
            guard let index = samples.firstIndex(where: { $0.info.id == id }) else { throw KlavError.NotFound(message: id) }
            var gone = samples.remove(at: index)
            gone.info.trashed = true
            gone.info.updatedAt = Self.now
            trashedSamples.insert(gone, at: 0)
        }
    }

    /// As klav-client's `move_item`: a copy in the destination project
    /// with a new ID (its file fields point at new attachments), then the
    /// item goes to the trash. `vaultId` and `projectId` by ID or name;
    /// nil: the first vault, its General. Refuses what klavd refuses: a
    /// trashed item, an environment, the project the item is in and a
    /// title the destination already has.
    func moveItem(id: String, vaultId: String?, projectId: String?) throws -> ItemInfo {
        try locked {
            if deleted { throw KlavError.AccountDeleted(deleteAt: deletion?.deleteAt, message: "deleted") }
            guard let index = samples.firstIndex(where: { $0.info.id == id }) else {
                if trashedSamples.contains(where: { $0.info.id == id }) {
                    throw KlavError.Invalid(message: "the item is in the trash; restore it before moving it")
                }
                throw KlavError.NotFound(message: id)
            }
            let source = samples[index]
            if source.info.kind == .environment {
                throw KlavError.Invalid(message: "environments belong to their project and cannot be moved; create the environment in the destination instead")
            }
            let vaultWanted = vaultId ?? sampleVaults[0].id
            guard let vault = sampleVaults.first(where: { $0.id == vaultWanted || $0.name.lowercased() == vaultWanted.lowercased() }) else {
                throw KlavError.NotFound(message: "vault \(vaultWanted)")
            }
            let projectWanted = projectId ?? "General"
            guard let project = sampleProjects.first(where: {
                $0.vaultId == vault.id && ($0.id == projectWanted || $0.name.lowercased() == projectWanted.lowercased())
            }) else {
                throw KlavError.NotFound(message: "project \(projectWanted)")
            }
            if project.id == source.info.projectId {
                throw KlavError.Invalid(message: "the item is already in that project")
            }
            if let existing = samples.first(where: { titleTaken(source.info.title, in: project.id, items: [$0.info]) }) {
                throw KlavError.Invalid(message: "\(existing.info.reference) already exists (item \(existing.info.id)): change it with `klav item edit`, choose another title, or pass --allow-duplicate")
            }
            let newId = "i-moved-\(UUID().uuidString.prefix(8).lowercased())"
            var copy = source
            copy.info.id = newId
            copy.info.reference = "klav://\(project.vault)/\(project.name)/\(source.info.title)"
            copy.info.vaultId = project.vaultId
            copy.info.vault = project.vault
            copy.info.projectId = project.id
            copy.info.project = project.name
            copy.info.version = 1
            copy.info.updatedAt = Self.now
            // Protection follows an environment's references, which name
            // the old item's ID.
            copy.info.protectedBy = []
            for (n, attachment) in source.attachments.enumerated() {
                let moved = "att-\(newId)-\(n + 1)"
                copy.attachments[n].info.id = moved
                if let field = copy.fields.firstIndex(where: { $0.name == attachment.field }) {
                    copy.fields[field].value = moved
                }
            }
            var gone = samples.remove(at: index)
            gone.info.trashed = true
            gone.info.updatedAt = Self.now
            trashedSamples.insert(gone, at: 0)
            samples.append(copy)
            return copy.info
        }
    }

    // MARK: Vaults, projects, the trash, imports and attachments (ADR 0055, layer 2)

    /// A vault or project name as klav-core takes it: 1 to 64 characters,
    /// no `/`, no control characters, no spaces around it.
    private static func checkName(_ name: String) throws {
        guard (1...64).contains(name.count), name.trimmingCharacters(in: .whitespaces) == name,
              !name.contains("/"), !name.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) })
        else { throw KlavError.Invalid(message: "invalid name") }
    }

    /// As klav-client: a vault's name is unique, ignoring ASCII case, and a
    /// new vault comes with its «General» project.
    func createVault(name: String) throws -> VaultInfo {
        try locked {
            if deleted { throw KlavError.AccountDeleted(deleteAt: deletion?.deleteAt, message: "deleted") }
            try Self.checkName(name)
            if sampleVaults.contains(where: { $0.name.lowercased() == name.lowercased() }) {
                throw KlavError.Invalid(message: "a vault named \"\(name)\" already exists")
            }
            let id = "v\(sampleVaults.count + 1)-new"
            sampleVaults.append((id: id, name: name))
            sampleProjects.append(ProjectInfo(id: "\(id)-general", vaultId: id, vault: name, name: "General", repos: []))
            return VaultInfo(id: id, name: name, items: 0)
        }
    }

    func createProject(vaultId: String, name: String) throws -> ProjectInfo {
        try locked {
            if deleted { throw KlavError.AccountDeleted(deleteAt: deletion?.deleteAt, message: "deleted") }
            try Self.checkName(name)
            guard let vault = sampleVaults.first(where: { $0.id == vaultId }) else {
                throw KlavError.NotFound(message: "vault \(vaultId)")
            }
            if sampleProjects.contains(where: { $0.vaultId == vaultId && $0.name.lowercased() == name.lowercased() }) {
                throw KlavError.Invalid(message: "a project named \"\(name)\" already exists")
            }
            let project = ProjectInfo(id: "p\(sampleProjects.count + 1)-new", vaultId: vaultId, vault: vault.name,
                                      name: name, repos: [])
            sampleProjects.append(project)
            return project
        }
    }

    func restoreItem(id: String) throws {
        try locked {
            if deleted { throw KlavError.AccountDeleted(deleteAt: deletion?.deleteAt, message: "deleted") }
            guard let index = trashedSamples.firstIndex(where: { $0.info.id == id }) else {
                throw KlavError.NotFound(message: "item \(id) in the trash")
            }
            var back = trashedSamples.remove(at: index)
            back.info.trashed = false
            back.info.version += 1
            back.info.updatedAt = Self.now
            samples.append(back)
        }
    }

    /// Only from the trash, as klavd: a live item is never deleted for good.
    func purgeItem(id: String) throws {
        try locked {
            if deleted { throw KlavError.AccountDeleted(deleteAt: deletion?.deleteAt, message: "deleted") }
            guard trashedSamples.contains(where: { $0.info.id == id }) else {
                throw KlavError.NotFound(message: "item \(id) in the trash")
            }
            trashedSamples.removeAll { $0.info.id == id }
        }
    }

    func importAdd(name: String, data: Data) throws -> ImportAddedInfo {
        try locked {
            if deleted { throw KlavError.AccountDeleted(deleteAt: deletion?.deleteAt, message: "deleted") }
            var open = sampleImport ?? SampleImport()
            try open.add(name: name, data: data)
            sampleImport = open
            return open.added
        }
    }

    func importPreview(vault: String?, project: String?) throws -> ImportPreviewInfo {
        try locked {
            guard let open = sampleImport else { throw KlavError.Invalid(message: "there is no import in progress") }
            let place = try importDestination(vault: vault, project: project)
            let rows = open.rows(against: samples.map(\.info))
            return ImportPreviewInfo(vault: place.vault, project: place.name,
                                     new: UInt32(rows.filter { $0.action == "new" }.count),
                                     merged: UInt32(rows.filter { $0.action == "merge" }.count),
                                     duplicates: UInt32(rows.filter { $0.action == "duplicate" }.count),
                                     rows: rows, rowsTotal: UInt32(rows.count), passkeys: 0, missing: [])
        }
    }

    /// Creates the new items and changes the merged ones (no value is
    /// kept: their secrets read as made-up ones), then forgets the import.
    func importApply(vault: String?, project: String?) throws -> ImportResultInfo {
        try locked {
            if deleted { throw KlavError.AccountDeleted(deleteAt: deletion?.deleteAt, message: "deleted") }
            guard let open = sampleImport else { throw KlavError.Invalid(message: "there is no import in progress") }
            let place = try importDestination(vault: vault, project: project)
            let rows = open.rows(against: samples.map(\.info))
            var created = 0, updated = 0
            for (row, entry) in zip(rows, open.entries) {
                switch row.action {
                case "merge":
                    if let index = samples.firstIndex(where: { $0.info.title == row.target && $0.info.kind == row.kind }) {
                        samples[index].info.version += 1
                        samples[index].info.updatedAt = Self.now
                        updated += 1
                    }
                case "new":
                    let urls = entry.host.map { ["https://\($0)"] } ?? []
                    let info = ItemInfo(id: "i-import-\(samples.count)",
                                        reference: "klav://\(place.vault)/\(place.name)/\(row.target)",
                                        vaultId: place.vaultId, vault: place.vault, projectId: place.id,
                                        project: place.name, kind: entry.kind, title: row.target, username: entry.username,
                                        urls: urls, tags: [], version: 1, updatedAt: Self.now, trashed: false,
                                        confirmedUrls: urls)
                    var fields: [FieldInfo] = []
                    if let user = entry.username {
                        fields.append(FieldInfo(name: "username", label: "Username", kind: .username, secret: false,
                                                filled: true, value: user))
                    }
                    if entry.kind == .login {
                        fields.append(FieldInfo(name: "password", label: "Password", kind: .password, secret: true,
                                                filled: true, value: nil))
                    }
                    if entry.kind == .totp {
                        fields.append(FieldInfo(name: "totp", label: "One-time password", kind: .totp, secret: true,
                                                filled: true, value: nil))
                    }
                    samples.append(Sample(info: info, fields: fields, notes: nil, totp: entry.kind == .totp))
                    created += 1
                default:
                    break
                }
            }
            sampleImport = nil
            return ImportResultInfo(vault: place.vault, project: place.name, created: UInt32(created),
                                    updated: UInt32(updated),
                                    duplicates: UInt32(rows.filter { $0.action == "duplicate" }.count),
                                    passkeys: 0, passkeysFailed: [])
        }
    }

    func importCancel() throws {
        mutex.lock(); sampleImport = nil; mutex.unlock()
    }

    /// `vault` and `project` by ID or name, as klav-client finds them; the
    /// default ones (Personal / General) when absent.
    private func importDestination(vault: String?, project: String?) throws -> ProjectInfo {
        let wantedVault = vault ?? "Personal"
        guard let found = sampleVaults.first(where: { $0.id == wantedVault || $0.name.lowercased() == wantedVault.lowercased() })
        else { throw KlavError.NotFound(message: "vault \(wantedVault)") }
        let wantedProject = project ?? "General"
        guard let place = sampleProjects.first(where: {
            $0.vaultId == found.id && ($0.id == wantedProject || $0.name.lowercased() == wantedProject.lowercased())
        }) else { throw KlavError.NotFound(message: "project \(wantedProject)") }
        return place
    }

    /// As klav-client: the field name is `[a-z0-9][a-z0-9_-]{0,63}`, a
    /// field that holds something else is refused, and a file field's
    /// attachment is replaced.
    func attachFile(id: String, name: String, filename: String, data: Data) throws {
        try locked {
            if deleted { throw KlavError.AccountDeleted(deleteAt: deletion?.deleteAt, message: "deleted") }
            guard AttachmentNames.isValid(name) else { throw KlavError.Invalid(message: "invalid field name \(name)") }
            guard let index = samples.firstIndex(where: { $0.info.id == id }) else { throw KlavError.NotFound(message: id) }
            if let field = samples[index].fields.first(where: { $0.name == name }), field.kind != .file {
                throw KlavError.Invalid(message: "field \"\(name)\" is not a file field")
            }
            let attachment = AttachmentInfo(id: "att-\(id)-\(name)-\(samples[index].info.version + 1)",
                                            fileName: filename, size: UInt64(data.count), mediaType: nil)
            samples[index].attachments.removeAll { $0.field == name }
            samples[index].attachments.append(SampleAttachment(field: name, info: attachment, data: data))
            let field = FieldInfo(name: name, label: "", kind: .file, secret: false, filled: true, value: attachment.id)
            if let at = samples[index].fields.firstIndex(where: { $0.name == name }) {
                samples[index].fields[at] = field
            } else {
                samples[index].fields.append(field)
            }
            samples[index].info.version += 1
            samples[index].info.updatedAt = Self.now
        }
    }

    func attachmentBytes(id: String, field: String) throws -> Data { try attachmentBytes(id: id, field: field, password: nil) }

    func attachmentBytesWithPassword(id: String, field: String, password: String) throws -> Data {
        try attachmentBytes(id: id, field: field, password: password)
    }

    /// A value hand-out: through the presence gate, like a field's value.
    private func attachmentBytes(id: String, field: String, password: String?) throws -> Data {
        try locked {
            let s = try sample(id)
            guard let attachment = s.attachments.first(where: { $0.field == field }) else {
                throw KlavError.NotFound(message: "attachment \(field)")
            }
            try present(.show, s.info.title, password: password)
            return attachment.data
        }
    }

    /// What the sample's trash starts with: a login, a note and an API key
    /// moved there days ago.
    private static func makeTrash(now: Int64) -> [Sample] {
        let day: Int64 = 86_400_000
        func info(_ id: String, _ vault: (String, String), _ project: (String, String), _ kind: Kind, _ title: String,
                  _ user: String?, _ urls: [String], _ age: Int64) -> ItemInfo {
            ItemInfo(id: id, reference: "klav://\(vault.1)/\(project.1)/\(title)", vaultId: vault.0, vault: vault.1,
                     projectId: project.0, project: project.1, kind: kind, title: title, username: user, urls: urls,
                     tags: [], version: 4, updatedAt: now - age * day, trashed: true, confirmedUrls: urls)
        }
        let personal = ("v1", "Personal"), work = ("v2", "Trabajo")
        return [
            Sample(info: info("t-heroku", work, ("p2", "Backend"), .apiKey, "Heroku", nil, ["https://dashboard.heroku.com"], 3),
                   fields: [FieldInfo(name: "secret", label: "Secret key", kind: .concealed, secret: true, filled: true, value: nil)],
                   notes: nil, totp: false),
            Sample(info: info("t-dropbox", personal, ("p1", "General"), .login, "Dropbox", "ana@example.com",
                              ["https://www.dropbox.com"], 12),
                   fields: [FieldInfo(name: "username", label: "Username", kind: .username, secret: false, filled: true,
                                      value: "ana@example.com"),
                            FieldInfo(name: "password", label: "Password", kind: .password, secret: true, filled: true, value: nil)],
                   notes: nil, totp: false),
            Sample(info: info("t-wifi", personal, ("p1", "General"), .note, "Wi-Fi (old flat)", nil, [], 41),
                   fields: [], notes: "Network: Depa-2019.", totp: false),
        ]
    }

    // MARK: Environments (ADR 0032 §6)

    private func environmentInfo(_ s: Sample) -> EnvironmentInfo {
        EnvironmentInfo(id: s.info.id, vaultId: s.info.vaultId, vault: s.info.vault, projectId: s.info.projectId,
                        project: s.info.project, name: s.info.title,
                        variables: UInt32(environmentVariables[s.info.id]?.count ?? 0),
                        protected: environmentProtected[s.info.id] ?? false, updatedAt: s.info.updatedAt,
                        authorAgentId: nil)
    }

    private func environmentSample(_ projectId: String, _ name: String) -> Sample? {
        samples.first { $0.info.kind == .environment && $0.info.projectId == projectId && $0.info.title == name }
    }

    func environments(projectId: String?) throws -> [EnvironmentInfo] {
        try locked {
            samples.filter { $0.info.kind == .environment && (projectId == nil || $0.info.projectId == projectId) }
                .map(environmentInfo)
                .sorted { ($0.project, $0.name) < ($1.project, $1.name) }
        }
    }

    func environment(projectId: String, name: String) throws -> EnvironmentDetailInfo? {
        try locked {
            guard let s = environmentSample(projectId, name) else { return nil }
            let variables = (environmentVariables[s.info.id] ?? []).map { v in
                VariableInfo(name: v.name, reference: v.reference, target: v.target,
                             targetProtected: v.reference != nil && environmentProtected[s.info.id] == true,
                             resolve: "klav://\(s.info.vault)/\(s.info.project)/\(s.info.title)/\(v.name)")
            }
            return EnvironmentDetailInfo(info: environmentInfo(s), variables: variables, agentChanges: nil)
        }
    }

    func variableValue(reference: String) throws -> String { try variableValue(reference, password: nil) }
    func variableValueWithPassword(reference: String, password: String) throws -> String {
        try variableValue(reference, password: password)
    }

    /// A protected environment's value asks for Touch ID every time (the
    /// sample's, or its password without Touch ID); the others go through
    /// the presence gate like any value.
    private func variableValue(_ reference: String, password: String?) throws -> String {
        try locked {
            let parts = reference.dropFirst("klav://".count).split(separator: "/").map(String.init)
            guard parts.count == 4,
                  let env = samples.first(where: { $0.info.kind == .environment && $0.info.vault == parts[0]
                      && $0.info.project == parts[1] && $0.info.title == parts[2] }),
                  let variable = environmentVariables[env.info.id]?.first(where: { $0.name == parts[3] })
            else { throw KlavError.Denied(message: "only an environment's variables can be read here") }
            if environmentProtected[env.info.id] == true {
                // Every time, whatever the window: Touch ID, or without it
                // the master password klavd asks for (ADR 0032 §3).
                if touchID && password == nil {
                    Thread.sleep(forTimeInterval: 0.3)
                } else if let password {
                    guard password == "sample" else { throw KlavError.WrongCredentials }
                } else {
                    throw KlavError.PresenceRequired(ask: PresenceAskInfo(
                        key: .connection, window: presenceSetting, terminal: nil, declared: true, lasts: nil,
                        value: PresenceValueInfo(kind: .show, title: env.info.title, count: nil)))
                }
            } else {
                try present(.show, env.info.title, password: password)
            }
            variableReads.append(reference)
            return variable.value ?? "sample-\(variable.name.lowercased())-Vx7q-29Lm"
        }
    }

    func saveEnvironment(projectId: String, name: String, edit: EnvironmentEditInput) throws -> EnvironmentSavedInfo {
        try saveEnvironmentWithPassword(projectId: projectId, name: name, edit: edit, password: nil)
    }

    func saveEnvironmentWithPassword(projectId: String, name: String, edit: EnvironmentEditInput,
                                     password: String?) throws -> EnvironmentSavedInfo {
        try locked {
            if deleted { throw KlavError.AccountDeleted(deleteAt: deletion?.deleteAt, message: "deleted") }
            var created = false
            var id = environmentSample(projectId, name)?.info.id
            if id == nil {
                guard edit.create else { throw KlavError.NotFound(message: name) }
                guard let project = sampleProjects.first(where: { $0.id == projectId }) else {
                    throw KlavError.NotFound(message: projectId)
                }
                let newId = "e-new-\(samples.count)"
                let info = ItemInfo(id: newId, reference: "klav://\(project.vault)/\(project.name)/\(name)",
                                    vaultId: project.vaultId, vault: project.vault, projectId: project.id,
                                    project: project.name, kind: .environment, title: name, username: nil, urls: [],
                                    tags: [], version: 1, updatedAt: Self.now, trashed: false)
                samples.append(Sample(info: info, fields: [], notes: nil, totp: false))
                environmentVariables[newId] = []
                environmentProtected[newId] = edit.protected ?? EnvironmentRules.protectedByDefault(name)
                id = newId
                created = true
            } else if edit.mustBeNew {
                throw KlavError.Invalid(message: "\(name) already exists")
            }
            guard let id, let index = samples.firstIndex(where: { $0.info.id == id }) else {
                throw KlavError.NotFound(message: name)
            }
            let wasProtected = environmentProtected[id] ?? false
            if !created, let on = edit.protected {
                // Lowering asks first (ADR 0032 §3); raising asks nothing.
                if wasProtected && !on { try presence(true, password) }
                environmentProtected[id] = on
            }
            var variables = environmentVariables[id] ?? []
            variables.removeAll { edit.remove.contains($0.name) }
            for v in edit.set {
                let target = v.reference.map { $0.split(separator: "/").suffix(2).joined(separator: " › ") }
                let new = SampleVariable(name: v.name, value: v.value, reference: v.reference, target: target)
                if let at = variables.firstIndex(where: { $0.name == v.name }) { variables[at] = new } else { variables.append(new) }
            }
            environmentVariables[id] = variables
            let isProtected = environmentProtected[id] ?? false
            samples[index].info.protectedBy = isProtected ? [name] : []
            samples[index].info.updatedAt = Self.now
            let newlyProtected = isProtected ? edit.set.compactMap { $0.reference == nil ? nil : $0.name } : []
            return EnvironmentSavedInfo(name: name, id: id, created: created, protected: isProtected,
                                        newlyProtected: newlyProtected, unprotected: [], agents: [], warnings: [])
        }
    }

    func trashEnvironment(projectId: String, name: String) throws -> EnvironmentSavedInfo {
        try trashEnvironmentWithPassword(projectId: projectId, name: name, password: nil)
    }

    func trashEnvironmentWithPassword(projectId: String, name: String, password: String?) throws -> EnvironmentSavedInfo {
        try locked {
            if deleted { throw KlavError.AccountDeleted(deleteAt: deletion?.deleteAt, message: "deleted") }
            guard let s = environmentSample(projectId, name) else { throw KlavError.NotFound(message: name) }
            if environmentProtected[s.info.id] == true { try presence(true, password) }
            // To the trash, like klavd: it can be restored from there.
            if let index = samples.firstIndex(where: { $0.info.id == s.info.id }) {
                var gone = samples.remove(at: index)
                gone.info.trashed = true
                gone.info.updatedAt = Self.now
                trashedSamples.insert(gone, at: 0)
            }
            environmentVariables[s.info.id] = nil
            environmentProtected[s.info.id] = nil
            return EnvironmentSavedInfo(name: name, id: s.info.id, created: false, protected: false,
                                        newlyProtected: [], unprotected: [], agents: [], warnings: [])
        }
    }

    /// A field the sample keeps: plain values as typed, secrets only as
    /// filled (revealing one gives a made-up value).
    private static func field(for edit: FieldEdit) -> FieldInfo {
        let secret = ["password", "totp", "api_key", "number", "cvv", "url"].contains(edit.name)
        let kind: FieldType = switch edit.name {
        case "username": .username
        case "password": .password
        case "totp": .totp
        case "expiry": .monthYear
        default: secret ? .concealed : .text
        }
        return FieldInfo(name: edit.name, label: fieldName(name: edit.name, label: ""), kind: kind, secret: secret,
                         filled: true, value: secret ? nil : edit.value)
    }

    func passwordHistory(id: String) throws -> PasswordHistoryInfo {
        try locked {
            id == "i-gh"
                ? PasswordHistoryInfo(entries: [PreviousPasswordInfo(index: 0, field: "password", label: "Password",
                                                                     fromMs: Self.now - 86_400_000 * 400,
                                                                     toMs: Self.now - 86_400_000 * 30, unconfirmed: false)],
                                      pending: false, pendingSince: nil)
                : PasswordHistoryInfo(entries: [], pending: false, pendingSince: nil)
        }
    }

    func previousPassword(id: String, index: UInt32) throws -> String { try previous(id: id, password: nil) }

    func previousPasswordWithPassword(id: String, index: UInt32, password: String) throws -> String {
        try previous(id: id, password: password)
    }

    private func previous(id: String, password: String?) throws -> String {
        try locked {
            try present(.previous, try sample(id).info.title, password: password)
            return "sample-old-Pq83-zz1"
        }
    }

    func resolvePending(id: String, accept: Bool) throws -> PasswordHistoryInfo { try passwordHistory(id: id) }
    func recordGenerated(value: String, host: String?) throws -> Int64 { Self.now }
    func generatorHistory() throws -> [GeneratedEntryInfo] { try locked { unsent } }
    func generatedValue(createdAt: Int64) throws -> String { try generatedValue(createdAt: createdAt, password: nil) }

    func generatedValueWithPassword(createdAt: Int64, password: String) throws -> String {
        try generatedValue(createdAt: createdAt, password: password)
    }

    private func generatedValue(createdAt: Int64, password: String?) throws -> String {
        try locked {
            guard unsent.contains(where: { $0.createdAt == createdAt }) else {
                throw KlavError.NotFound(message: "none")
            }
            try present(.generated, nil, password: password)
            return "sample-generated-Tq7v-82kd"
        }
    }
    func clearGeneratorHistory() throws -> UInt32 { 0 }

    // MARK: Agents

    func approvals() throws -> [ApprovalItem] { try locked { approvalList } }

    func decideApproval(id: String, approve: Bool, leaseMinutes: UInt32, requestDigest: String) throws {
        try decideApprovalWithPassword(id: id, approve: approve, leaseMinutes: leaseMinutes,
                                       requestDigest: requestDigest, password: nil)
    }

    func decideApprovalWithPassword(id: String, approve: Bool, leaseMinutes: UInt32, requestDigest: String,
                                    password: String?) throws {
        try presence(approve, password)
        try locked { approvalList.removeAll { $0.id == id } }
    }

    func tasks() throws -> [TaskItem] {
        let (list, gate) = try locked {
            if let tasksFail { throw tasksFail }
            reads += 1
            taskReadsNow += 1
            concurrentReads = max(concurrentReads, taskReadsNow)
            return (taskList, taskReadGate)
        }
        defer { mutex.lock(); taskReadsNow -= 1; mutex.unlock() }
        gate?.wait()
        if slowServer > 0 { Thread.sleep(forTimeInterval: slowServer) }
        return list
    }

    func decideTask(id: String, approve: Bool, choice: TaskChoiceInput?, requestDigest: String) throws -> TaskItem {
        try decideTaskWithPassword(id: id, approve: approve, choice: choice, requestDigest: requestDigest, password: nil)
    }

    func decideTaskWithPassword(id: String, approve: Bool, choice: TaskChoiceInput?, requestDigest: String,
                                password: String?) throws -> TaskItem {
        mutex.withLock { decisions += 1 }
        try presence(approve, password)
        decideGate?.wait()
        if slowServer > 0 { Thread.sleep(forTimeInterval: slowServer) }
        let decided: TaskItem = try locked {
            guard let index = taskList.firstIndex(where: { $0.id == id }) else { throw KlavError.NotFound(message: id) }
            var task = taskList.remove(at: index)
            if approve {
                task.status = "approved"
                task.expiresAt = Self.now + Int64(task.durationSecs) * 1000
                taskList.append(task)
            } else {
                task.status = "denied"
            }
            return task
        }
        if decisionAnswerLost { throw KlavError.Network(message: "the answer didn't arrive") }
        return decided
    }

    func addToTask(approvalId: String, requestDigest: String) throws -> TaskItem {
        try addToTaskWithPassword(approvalId: approvalId, requestDigest: requestDigest, password: nil)
    }

    func addToTaskWithPassword(approvalId: String, requestDigest: String, password: String?) throws -> TaskItem {
        try presence(true, password)
        return try locked {
            approvalList.removeAll { $0.id == approvalId }
            guard let task = taskList.first(where: { $0.status == "approved" }) else { throw KlavError.NotFound(message: "task") }
            return task
        }
    }

    func endTask(id: String) throws -> TaskItem {
        try locked {
            guard let index = taskList.firstIndex(where: { $0.id == id }) else { throw KlavError.NotFound(message: id) }
            var task = taskList.remove(at: index)
            task.status = "ended"
            return task
        }
    }

    func secretRequests() throws -> [SecretRequestItem] { try locked { secretRequestList } }

    /// The sandbox requests of `SandboxRequestSamples`, for the tests.
    func showSandboxRequests() {
        mutex.lock()
        defer { mutex.unlock() }
        secretRequestList = SandboxRequestSamples.cards(now: Self.now)
    }

    /// The database requests of `DatabaseRequestSamples`, for the tests.
    func showDatabaseRequests() {
        mutex.lock()
        defer { mutex.unlock() }
        secretRequestList = DatabaseRequestSamples.cards(now: Self.now)
    }

    /// The permission requests of `PermissionRequestSamples`, for the tests.
    func showPermissionRequests() {
        mutex.lock()
        defer { mutex.unlock() }
        secretRequestList = PermissionRequestSamples.cards("YES", now: Self.now)
    }

    func approvePermissionRequest(id: String, input: PermissionApprovalInput) throws -> PermissionApprovalReport {
        try approvePermissionRequestWithPassword(id: id, input: input, password: nil)
    }

    func approvePermissionRequestWithPassword(id: String, input: PermissionApprovalInput,
                                              password: String?) throws -> PermissionApprovalReport {
        // Every approval lets the agent do more: klavd always asks.
        try presence(true, password)
        return try locked {
            guard let index = secretRequestList.firstIndex(where: { $0.id == id }) else {
                throw KlavError.NotFound(message: id)
            }
            var card = secretRequestList[index]
            guard card.proposalDigest == input.digest, card.permissions?.grantVersion == input.grantVersion else {
                throw KlavError.Security(message: "the permissions changed while you were looking at the request")
            }
            secretRequestList.remove(at: index)
            permissionApprovals.append(input)
            card.status = "fulfilled"
            card.decidedAt = Self.now
            var lines = input.projectIds.map { id -> ChangeLineInfo in
                let project = sampleProjects.first { $0.id == id }
                return ChangeLineInfo(kind: .projectAdded(project: "\(project?.vault ?? "")/\(project?.name ?? "")"), widens: true)
            }
            for given in input.permissions {
                let before = card.permissions?.permissions.first { $0.permission == given.permission }?.before ?? "deny"
                lines.append(ChangeLineInfo(kind: .permission(permission: given.permission, before: before, beforeDefault: false,
                                                              after: given.effect ?? before, afterDefault: false), widens: true))
            }
            if var grant = grants[card.agentId] {
                grant.projects += input.projectIds.compactMap { id in
                    sampleProjects.first { $0.id == id }.map {
                        GrantedProjectInfo(vaultId: $0.vaultId, vault: $0.vault, projectId: $0.id, project: $0.name)
                    }
                }
                grant.version += 1
                grants[card.agentId] = grant
            }
            return PermissionApprovalReport(card: card, lines: lines)
        }
    }

    func stopIssuerSecretRequestsWithPassword(id: String, password: String?) throws -> Bool {
        try presence(true, password)
        return try locked {
            guard let card = secretRequestList.first(where: { $0.id == id }), let issuer = card.sandboxIssuerId else {
                throw KlavError.NotFound(message: id)
            }
            issuerSecretRequestsOff.append(issuer)
            return true
        }
    }

    func fulfillSecretRequest(id: String, input: SecretRequestFulfillInput) throws -> SecretRequestFulfillOutput {
        try fulfillSecretRequestWithPassword(id: id, input: input, password: nil)
    }

    func fulfillSecretRequestWithPassword(id: String, input: SecretRequestFulfillInput,
                                          password: String?) throws -> SecretRequestFulfillOutput {
        if input.existingItemId != nil || input.existingProfile != nil {
            return try answerWithExisting(id: id, input: input, password: password)
        }
        guard !input.acceptOtherSite else {
            throw KlavError.Invalid(message: "`accept_other_site` only goes with an existing item or profile; nothing was shared")
        }
        // klavd asks for presence for a proxy grant or an environment link.
        try presence(input.grantProxy || input.envLink != nil, password)
        return try locked {
            guard let index = secretRequestList.firstIndex(where: { $0.id == id }) else {
                throw KlavError.NotFound(message: id)
            }
            let asked = secretRequestList[index]
            // What klav-client refuses before anything is saved (ADR 0053 Q6, Q7).
            if input.attachSandbox && !(input.grantProxy && asked.attachAvailable && asked.sandboxLive) {
                throw KlavError.Invalid(message: "this request can't attach a profile to its sandbox")
            }
            // And ADR 0068 §4: future sandboxes only on top of the attach.
            if input.futureSandboxes && !(input.attachSandbox && asked.futureAvailable) {
                throw KlavError.Invalid(message: "this sandbox's issuer can't get the profile for its future sandboxes")
            }
            if asked.proxyProfileTaken, let name = input.proxyProfile, name == asked.proxyProposal?.profile {
                throw KlavError.Invalid(message: "a sandbox can't propose a profile name the proxy already has")
            }
            if input.envLink != nil && asked.fromSandbox {
                throw KlavError.Invalid(message: "env_link is not allowed on a sandbox's secret request")
            }
            var card = secretRequestList.remove(at: index)
            card.status = "fulfilled"
            card.decidedAt = Self.now
            let title = input.title ?? card.title ?? card.targetTitle ?? "Secret"
            let kind: Kind = switch card.kind ?? card.targetKind {
            case "login": .login
            case "note": .note
            case "ssh_key": .sshKey
            case "card": .card
            case "database": .database
            default: .apiKey
            }
            let projectId = input.project ?? card.projectId ?? "p-general"
            let project = sampleProjects.first { $0.id == projectId }
            let item = ItemInfo(
                id: card.targetItemId ?? UUID().uuidString,
                reference: "klav://\(project?.vault ?? "Personal")/\(project?.name ?? "General")/\(title)",
                vaultId: input.vault ?? card.vaultId ?? "v-personal",
                vault: project?.vault ?? "Personal",
                projectId: projectId,
                project: project?.name ?? "General",
                kind: kind,
                title: title,
                username: nil,
                urls: input.urls ?? [],
                tags: [],
                version: 1,
                updatedAt: Self.now,
                trashed: false,
                confirmedUrls: input.urls ?? []
            )
            if let link = input.envLink {
                envLinkCalls.append(link)
                // The variable points at the saved field (ADR 0032 §1),
                // in the environment of the item's project.
                let field = input.field ?? card.field ?? "url"
                if let env = samples.first(where: { $0.info.kind == .environment && $0.info.projectId == item.projectId
                    && $0.info.title == link.environment }) {
                    var variables = (environmentVariables[env.info.id] ?? []).filter { $0.name != link.variable }
                    variables.append(SampleVariable(name: link.variable,
                                                    reference: "klav://\(item.vault)/\(item.project)/\(title)/\(field)",
                                                    target: "\(title) › \(field)"))
                    environmentVariables[env.info.id] = variables
                }
            }
            let profile = input.grantProxy ? (input.proxyProfile ?? SandboxRequestWords.profileToGrant(card)) : nil
            let attached = input.attachSandbox ? card.sandboxId : nil
            if let attached, let profile {
                var list = currentSandboxes()
                list.sandboxes = list.sandboxes.map { s in
                    var s = s
                    if s.sandboxId == attached { s.attachedProfiles.append(profile) }
                    return s
                }
                sandboxState = list
            }
            return SecretRequestFulfillOutput(
                card: card,
                item: item,
                inGrant: !card.fromSandbox,
                proxyProfile: profile,
                proxyWarnings: [],
                attachedSandbox: attached,
                futureIssuer: input.futureSandboxes ? card.sandboxIssuerId : nil,
                issuers: input.grantToIssuers
            )
        }
    }

    /// An answer with an item or a profile the person has (ADR 0068 §8):
    /// what `klav-client` refuses, before presence, then the decision.
    private func answerWithExisting(id: String, input: SecretRequestFulfillInput,
                                    password: String?) throws -> SecretRequestFulfillOutput {
        try locked { try checkExisting(id: id, input: input) }
        try presence(true, password)
        return try locked {
            guard let index = secretRequestList.firstIndex(where: { $0.id == id }) else {
                throw KlavError.NotFound(message: id)
            }
            var card = secretRequestList.remove(at: index)
            card.status = "fulfilled"
            card.decidedAt = Self.now
            accessAnswers.append(input)
            let existing = card.existingProfiles.first { $0.name == input.existingProfile }
            // The sample's vault doesn't have every item its proxy holds.
            let item = try existing.map { held in
                (try? sample(held.itemId).info) ?? ItemInfo(
                    id: held.itemId, reference: "klav://Trabajo/Backend/\(held.title)", vaultId: "v2", vault: "Trabajo",
                    projectId: "p2", project: "Backend", kind: .apiKey, title: held.title, username: nil, urls: [],
                    tags: [], version: 1, updatedAt: Self.now, trashed: false, confirmedUrls: [])
            } ?? sample(input.existingItemId ?? "").info
            let profile = existing?.name ?? input.proxyProfile ?? SandboxRequestWords.profileToGrant(card) ?? ""
            if existing == nil {
                let row = ProxyCredentialRowInfo(itemId: item.id, title: item.title, profile: profile,
                                                 upstream: card.proxyProposal?.upstream)
                if cloudProxyInfo.state == .notUsed {
                    sampleProxy.own.append(row)
                    sampleProxy.ownVersion += 1
                } else {
                    sampleProxy.cloud.append(row)
                    sampleProxy.cloudVersion += 1
                }
            }
            let gaining = input.futureSandboxes ? [card.sandboxIssuerId].compactMap { $0 } : input.grantToIssuers
            for i in sampleIssuers.indices where gaining.contains(sampleIssuers[i].agentId)
                && !sampleIssuers[i].profiles.contains(profile) {
                sampleIssuers[i].profiles.append(profile)
            }
            let attached = input.attachSandbox ? card.sandboxId : nil
            if let attached {
                var list = currentSandboxes()
                for i in list.sandboxes.indices where list.sandboxes[i].sandboxId == attached {
                    list.sandboxes[i].attachedProfiles.append(profile)
                }
                sandboxState = list
            }
            return SecretRequestFulfillOutput(
                card: card, item: item, inGrant: false, proxyProfile: profile, proxyWarnings: [],
                attachedSandbox: attached, futureIssuer: input.futureSandboxes ? card.sandboxIssuerId : nil,
                issuers: input.grantToIssuers)
        }
    }

    /// Called with the lock held.
    private func checkExisting(id: String, input: SecretRequestFulfillInput) throws {
        func refuse(_ what: String) -> KlavError { .Invalid(message: "\(what); nothing was shared") }
        guard let card = secretRequestList.first(where: { $0.id == id }) else { throw KlavError.NotFound(message: id) }
        guard input.existingItemId == nil || input.existingProfile == nil else {
            throw refuse("answer with an existing item or an existing profile, not both")
        }
        guard input.secret.isEmpty else { throw refuse("answer with a typed value or with something you have, not both") }
        guard input.grantProxy else { throw refuse("an existing item or profile only answers a request through the credential proxy") }
        guard input.vault == nil, input.project == nil, input.title == nil, input.urls == nil, input.notes == nil,
              !input.allowDuplicate, input.envLink == nil else {
            throw refuse("an existing item stays as it is: no title, place, sites, notes, environment or edited profile goes with it")
        }
        guard let version = input.proxyBaseVersion else { throw refuse("it needs the version of the proxy's grant the card showed") }
        let proxy = proxyNow()
        let current = proxy.mode == .own ? sampleProxy.ownVersion : sampleProxy.cloudVersion
        guard version == current else {
            throw KlavError.Invalid(message: "the grant of the proxy \"\(proxy.agentName ?? "")\" changed since it was shown (version \(current)); run it again")
        }
        if input.attachSandbox && !card.sandboxLive { throw refuse("the sandbox has ended") }
        if let name = input.existingProfile {
            guard let profile = card.existingProfiles.first(where: { $0.name == name }) else { throw KlavError.NotFound(message: name) }
            guard input.proxyProfile == nil, input.field == nil else { throw refuse("an existing profile keeps its name and its field") }
            if card.fromSandbox {
                guard input.grantToIssuers.isEmpty else { throw refuse("only the issuer that started the sandbox that asked can get the profile here") }
                guard input.attachSandbox || input.futureSandboxes else { throw refuse("choose who may use \"\(name)\"") }
                if input.attachSandbox && !profile.attachable { throw refuse("only a new sandbox can use \"\(name)\"") }
            } else if input.grantToIssuers.isEmpty {
                throw refuse("choose at least one sandbox issuer to give \"\(name)\" to")
            }
            return
        }
        let item = try sample(input.existingItemId ?? "").info
        if let held = proxy.credentials.first(where: { $0.itemId == item.id }) {
            throw KlavError.Invalid(message: "your credential proxy already has \"\(item.title)\" as the profile \"\(held.profile ?? "")\": answer with that profile")
        }
        let profile = input.proxyProfile ?? SandboxRequestWords.profileToGrant(card) ?? ""
        guard !proxy.credentials.contains(where: { $0.profile == profile }) else {
            throw KlavError.Invalid(message: "your credential proxy already has a profile named \"\(profile)\": answer with that profile, or give this one another name")
        }
        if input.futureSandboxes && !(input.attachSandbox && card.futureAvailable) {
            throw refuse("allowing future sandboxes goes with attaching the profile to the sandbox that asked")
        }
        let upstream = card.proxyProposal?.upstream ?? ""
        if ProxyAccess.site(of: item, upstream: upstream) == .other, !input.acceptOtherSite {
            throw KlavError.Invalid(message: "\"\(item.title)\" is saved for another site than \(upstream); nothing was shared. Confirm that its value may go there to share it anyway (`--accept-other-site`)")
        }
    }

    func denySecretRequest(id: String, proposalDigest: String) throws -> SecretRequestItem {
        try locked {
            guard let index = secretRequestList.firstIndex(where: { $0.id == id }) else {
                throw KlavError.NotFound(message: id)
            }
            var card = secretRequestList.remove(at: index)
            card.status = "denied"
            card.decidedAt = Self.now
            return card
        }
    }

    // MARK: Fix my reused passwords (ADR 0022 §6)

    /// The logins of the health report's reused groups, checked against
    /// the agent's projects, as `klav-client` builds the card.
    func reusedOffer(agent: String?) throws -> ReusedOfferInfo {
        let groups = try vaultHealth().reused
        return try locked {
            let agents = agentList.filter { $0.status == "active" && !$0.projects.isEmpty }
            let chosen: AgentItem?
            if let agent {
                guard let found = agents.first(where: { $0.id == agent || $0.name == agent }) else {
                    throw KlavError.NotFound(message: agent)
                }
                chosen = found
            } else {
                chosen = agents.count == 1 ? agents.first : nil
            }
            var rows: [OfferRowInfo] = []
            for (index, group) in groups.enumerated() {
                for item in group.items where !rows.contains(where: { $0.itemId == item.id }) {
                    guard let sample = samples.first(where: { $0.info.id == item.id }) else { continue }
                    let info = sample.info
                    let granted = chosen.map { $0.projects.contains("\(info.vault)/\(info.project)") } ?? true
                    rows.append(OfferRowInfo(itemId: info.id, vaultId: info.vaultId, projectId: info.projectId,
                                             reference: info.reference, title: info.title, username: info.username,
                                             hosts: Self.hosts(info), changeUrl: Self.changePages[info.id],
                                             group: UInt32(index + 1),
                                             permissions: sample.totp ? ["rotate", "totp"] : ["rotate"],
                                             blocked: granted ? nil : "not_granted"))
                }
            }
            rows.sort { ($0.blocked != nil ? 1 : 0, $0.hosts.joined(), $0.title) < ($1.blocked != nil ? 1 : 0, $1.hosts.joined(), $1.title) }
            func offerAgent(_ a: AgentItem) -> OfferAgentInfo { OfferAgentInfo(id: a.id, name: a.name) }
            return ReusedOfferInfo(agents: agents.map(offerAgent), agent: chosen.map(offerAgent), rows: rows,
                                   task: "Change passwords",
                                   reason: "Give each of these sites a new password that Klav generates and keeps",
                                   durationSecs: 7200)
        }
    }

    func offerTaskWithPassword(offer: OfferInput, password: String?) throws -> TaskItem {
        guard !offer.items.isEmpty else { throw KlavError.Invalid(message: "no logins") }
        try presence(true, password)
        return try locked {
            guard let agent = agentList.first(where: { $0.status == "active" && ($0.id == offer.agent || $0.name == offer.agent) })
            else { throw KlavError.NotFound(message: offer.agent) }
            let task = fixTask(id: "t\(taskList.count + 10)", agent: agent, items: offer.items,
                               title: offer.task ?? "Change passwords",
                               reason: offer.reason ?? "Give each of these sites a new password that Klav generates and keeps",
                               secs: offer.durationSecs ?? 7200, startedAgo: 0)
            taskList.append(task)
            return task
        }
    }

    /// The first site changed, the second in progress, the rest pending.
    func taskProgress(taskId: String) throws -> TaskProgressInfo {
        try locked {
            guard let task = taskList.first(where: { $0.id == taskId }) else { throw KlavError.NotFound(message: taskId) }
            let sites = task.rows.enumerated().map { index, row in
                SiteProgressInfo(itemId: row.itemId, reference: row.reference, title: row.title, hosts: row.domains,
                                 state: index == 0 ? "changed" : "pending", started: index == 1,
                                 at: index == 0 ? Self.now - 4 * 60_000 : nil)
            }
            return TaskProgressInfo(taskId: task.id, card: task, sites: sites)
        }
    }

    /// An approved task the person offered, with `rotate` on each login.
    private func fixTask(id: String, agent: AgentItem, items: [String], title: String, reason: String, secs: UInt64,
                         startedAgo: Int64) -> TaskItem {
        let now = Self.now - startedAgo
        let rotate = TaskPermissionItem(permission: "rotate", checked: true, asked: true, addedByKlav: false,
                                        deniedByPolicy: false, noSite: false)
        let rows = items.compactMap { id in samples.first { $0.info.id == id }?.info }.map { info in
            TaskRowItem(vaultId: info.vaultId, projectId: info.projectId, itemId: info.id, reference: info.reference,
                        title: info.title, username: info.username, missing: false, askedDomain: Self.hosts(info).first,
                        domainMismatch: false, domains: Self.hosts(info), permissions: [rotate], noSite: false,
                        domainClaimed: false)
        }
        return TaskItem(id: id, status: "approved", agentId: agent.id, agent: agent.name, task: title, reason: reason,
                        offered: true, durationSecs: secs, createdAt: now, decideBy: now, decidedAt: now, revision: 1,
                        expiresAt: now + Int64(secs) * 1000, endedAt: nil, endedBy: nil, rows: rows,
                        requestDigest: "sample-\(id)")
    }

    private static func hosts(_ info: ItemInfo) -> [String] {
        info.confirmedUrls.compactMap { URL(string: $0)?.host }
    }

    private static let changePages = [
        "i-cf": "https://dash.cloudflare.com/profile/authentication",
        "i-aws": "https://console.aws.amazon.com/iam/home#/security_credentials",
        "i-cfe": "https://www.cfe.mx/mi-cuenta/contrasena",
    ]

    func agents() throws -> [AgentItem] { try locked { agentList } }

    func approveAgent(id: String, pairingWords: String, projectIds: [String], expiresInDays: UInt32?) throws -> AgentItem {
        try approveAgentWithPassword(id: id, pairingWords: pairingWords, projectIds: projectIds,
                                     expiresInDays: expiresInDays, password: nil)
    }

    func approveAgentWithPassword(id: String, pairingWords: String, projectIds: [String],
                                  expiresInDays: UInt32?, password: String?) throws -> AgentItem {
        try presence(true, password)
        return try locked {
            guard let index = agentList.firstIndex(where: { $0.id == id }) else { throw KlavError.NotFound(message: id) }
            agentList[index].status = "active"
            agentList[index].projects = projectIds.map { $0 == "p1" ? "Personal/General" : $0 == "p2" ? "Trabajo/Backend" : "Trabajo/Infra" }
            return agentList[index]
        }
    }

    func denyAgent(id: String) throws {
        try locked {
            if let index = agentList.firstIndex(where: { $0.id == id }) { agentList[index].status = "denied" }
        }
    }

    // MARK: Revoking and changing grants

    private static let places = ["p1": ("v1", "Personal", "General"), "p2": ("v2", "Trabajo", "Backend"),
                                 "p3": ("v2", "Trabajo", "Infra")]

    private static func place(_ id: String) -> GrantedProjectInfo {
        let (vault, vaultName, name) = places[id] ?? ("v?", "", "")
        return GrantedProjectInfo(vaultId: vault, vault: vaultName, projectId: id, project: name)
    }

    private static func editorPolicy(_ effects: [String: String], sites: [String] = [], hours: [TimeWindowInfo] = [],
                                     expires: UInt64? = nil) -> EditorPolicyInfo {
        let defaults = ["list": "allow", "fill": "allow", "inject": "allow", "totp": "ask", "reveal": "deny",
                        "create": "allow", "update": "ask", "delete": "deny"]
        return EditorPolicyInfo(
            permissions: GrantWords.permissions.map {
                PermissionSettingInfo(permission: $0, effect: effects[$0], defaultEffect: defaults[$0] ?? "deny")
            },
            fillSites: sites, hours: hours, expiresAtSecs: expires)
    }

    private static func makeGrants(now: Int64) -> [String: SampleGrant] {
        let offset = Int16(TimeZone.current.secondsFromGMT() / 60)
        let weekdays = TimeWindowInfo(days: ["mon", "tue", "wed", "thu", "fri"], startMinutes: 8 * 60, endMinutes: 20 * 60,
                                      utcOffsetMinutes: offset)
        let month = UInt64(now / 1000) + 30 * 86_400
        return [
            "ag1": SampleGrant(projects: [place("p3")],
                               editor: editorPolicy(["reveal": "ask", "delete": "deny"], sites: ["signin.aws.amazon.com"],
                                                    hours: [weekdays], expires: month),
                               version: 3),
            "ag2": SampleGrant(projects: [place("p2"), place("p3")], editor: nil, readOnly: .rules,
                               rules: [RuleInfo(permission: "reveal", effect: "ask", sites: [], tags: ["release"], places: 0,
                                                hours: [], expiresAtSecs: nil, more: false),
                                       RuleInfo(permission: "fill", effect: "allow", sites: [], tags: [], places: 1,
                                                hours: [], expiresAtSecs: nil, more: false)],
                               version: 5),
        ]
    }

    private func agentItem(_ id: String) throws -> AgentItem {
        guard let agent = agentList.first(where: { $0.id == id }) else { throw KlavError.NotFound(message: id) }
        return agent
    }

    func agentExposure(id: String) throws -> ExposureInfo {
        if exposureFails { throw KlavError.Network(message: "the server did not answer") }
        return try locked {
            let agent = try agentItem(id)
            let projects = grants[id]?.projects ?? []
            let ids = Set(projects.map(\.projectId))
            let seen: [SeenItemInfo] = id == "ag1"
                ? [SeenItemInfo(itemId: "i-aws", reference: "klav://Trabajo/Infra/AWS console", permissions: ["fill"],
                                secret: true, attachments: 0, uses: 14, firstMs: Self.now - 30 * 86_400_000,
                                lastMs: Self.now - 2 * 60_000, trashed: false, deleted: false),
                   SeenItemInfo(itemId: "i-cf", reference: "klav://Trabajo/Infra/Cloudflare", permissions: ["list"],
                                secret: false, attachments: 0, uses: 3, firstMs: Self.now - 9 * 86_400_000,
                                lastMs: Self.now - 86_400_000, trashed: false, deleted: false)]
                : []
            let others = agentList.filter { other in
                other.id != id && other.status == "active"
                    && (grants[other.id]?.projects ?? []).contains { ids.contains($0.projectId) }
            }.map(\.name)
            let items = samples.filter { ids.contains($0.info.projectId) }.count
            let unreadable = unreadableGrants.contains(id)
            return ExposureInfo(agent: agent, projects: unreadable ? [] : projects, items: seen,
                                denied: id == "ag1" ? 2 : 0, logWarning: nil,
                                cost: KeyChangeCostInfo(items: unreadable ? 0 : UInt32(items), otherAgents: unreadable ? [] : others,
                                                        itemsAtLeast: false, othersAtLeast: false),
                                projectsUnknown: unreadable)
        }
    }

    /// What a revocation reports it saw: `agent_exposure`, or, when that
    /// can't be read, the agent alone (revoking never waits on it).
    private func seenForRevoke(_ id: String) throws -> ExposureInfo {
        if let seen = try? agentExposure(id: id) { return seen }
        return try locked {
            ExposureInfo(agent: try agentItem(id), projects: grants[id]?.projects ?? [], items: [], denied: 0,
                         logWarning: "the server did not answer",
                         cost: KeyChangeCostInfo(items: 0, otherAgents: [], itemsAtLeast: true, othersAtLeast: true),
                         projectsUnknown: false)
        }
    }

    func revokeAgent(id: String, rotate: Bool) throws -> RevokeReportInfo {
        try locked { revokeCalls.append("\(id) \(rotate) false") }
        let exposure = try seenForRevoke(id)
        let projects = exposure.projects.map { "\($0.vault)/\($0.project)" }
        if !rotate {
            return try locked {
                guard let index = agentList.firstIndex(where: { $0.id == id }) else { throw KlavError.NotFound(message: id) }
                agentList[index].status = "revoked"
                let itemLeft = itemsPendingOnce.remove(id) != nil
                return RevokeReportInfo(agent: agentList[index], exposure: exposure, rotated: [], alreadyRotated: [],
                                        rekeyedItems: itemLeft ? 0 : 1, itemsPending: itemLeft ? 1 : 0, regranted: [],
                                        notRegranted: [], failed: itemLeft ? "changing the key of 1 item: the server did not answer" : nil,
                                        pending: [], warnings: [], logUnchecked: false, skipped: reportSkips, complete: !itemLeft)
            }
        }
        let name = exposure.agent.name
        try locked {
            keysLeft[id] = Self.progress(id, name: name, projects: projects, rotated: 0, running: true)
        }
        rotationGate?.wait()
        return try locked {
            let agent = try agentItem(id)
            if rotationFails, projects.count > 1 {
                let why = "rotating the key of \(projects[1]): the server did not answer"
                keysLeft[id] = Self.progress(id, name: name, projects: projects, rotated: 1, lastError: why)
                return RevokeReportInfo(agent: agent, exposure: exposure, rotated: [projects[0]], alreadyRotated: [],
                                        rekeyedItems: 0, itemsPending: 0, regranted: exposure.cost.otherAgents,
                                        notRegranted: [], failed: why, pending: Array(projects.dropFirst()), warnings: [],
                                        logUnchecked: false, skipped: reportSkips, complete: false)
            }
            keysLeft[id] = nil
            return RevokeReportInfo(agent: agent, exposure: exposure, rotated: projects, alreadyRotated: [],
                                    rekeyedItems: 0, itemsPending: 0, regranted: exposure.cost.otherAgents, notRegranted: [],
                                    failed: nil, pending: [], warnings: [], logUnchecked: false, skipped: reportSkips, complete: true)
        }
    }

    /// `klavd`'s background key change: revoked and written down at once,
    /// the keys change after (behind `rotationGate`), and `status` says how
    /// it goes. An item granted one by one whose key did not change
    /// (`itemsPendingOnce`) stays in the record, so `status` keeps listing
    /// it once the projects are done.
    func revokeAgentInBackground(id: String) throws -> RevokeReportInfo? {
        try locked { revokeCalls.append("\(id) true true") }
        if olderKlavd { return nil }
        let exposure = try seenForRevoke(id)
        let projects = exposure.projects.map { "\($0.vault)/\($0.project)" }
        let name = exposure.agent.name
        let (agent, itemLeft): (AgentItem, Bool) = try locked {
            guard let index = agentList.firstIndex(where: { $0.id == id }) else { throw KlavError.NotFound(message: id) }
            agentList[index].status = "revoked"
            let itemLeft = itemsPendingOnce.remove(id) != nil
            keysLeft[id] = Self.progress(id, name: name, projects: projects, rotated: 0, running: true,
                                         items: itemLeft ? 1 : 0)
            return (agentList[index], itemLeft)
        }
        let gate = rotationGate
        let fails = rotationFails
        DispatchQueue.global(qos: .utility).async { [self] in
            gate?.wait()
            mutex.lock()
            defer { mutex.unlock() }
            if fails, projects.count > 1 {
                keysLeft[id] = Self.progress(id, name: name, projects: projects, rotated: 1,
                                             lastError: "rotating the key of \(projects[1]): the server did not answer",
                                             items: itemLeft ? 1 : 0)
            } else if itemLeft {
                keysLeft[id] = Self.progress(id, name: name, projects: projects, rotated: projects.count,
                                             lastError: "changing the key of 1 item: the server did not answer", items: 1)
            } else {
                keysLeft[id] = nil
            }
        }
        return RevokeReportInfo(agent: agent, exposure: exposure, rotated: [], alreadyRotated: [], rekeyedItems: 0,
                                itemsPending: itemLeft ? 1 : 0, regranted: [], notRegranted: [],
                                failed: nil, pending: projects, warnings: [], logUnchecked: false, skipped: reportSkips,
                                complete: projects.isEmpty && !itemLeft)
    }

    func agentRevocations() throws -> [RevocationInfo] {
        if revocationsFail { throw KlavError.Network(message: "the server did not answer") }
        if recordUnreadable { throw KlavError.Invalid(message: "revocations.bin, which holds the key changes this device owes, cannot be read") }
        if olderKlavd { return [] }
        return try locked { keysLeft.values.sorted { $0.agentId < $1.agentId } }
    }

    func grantEditor(id: String) throws -> GrantEditorInfo {
        if olderKlavd {
            // What `klav-ffi` gives for a `klavd` without the editor: no name.
            return GrantEditorInfo(agentId: id, name: "", version: 0, projects: [], editable: false,
                                   readOnly: .olderKlavd, editor: nil, rules: [], expiresAtSecs: nil)
        }
        return try locked {
            if unreadableGrants.contains(id) {
                return GrantEditorInfo(agentId: id, name: try agentItem(id).name, version: 0, projects: [], editable: false,
                                       readOnly: .unreadable, editor: nil, rules: [], expiresAtSecs: nil)
            }
            let agent = try agentItem(id)
            guard agent.status == "active", let grant = grants[id] else {
                return GrantEditorInfo(agentId: id, name: agent.name, version: 0, projects: [], editable: false,
                                       readOnly: .notActive, editor: nil, rules: [], expiresAtSecs: nil)
            }
            return GrantEditorInfo(agentId: id, name: agent.name, version: grant.version, projects: grant.projects,
                                   editable: grant.editor != nil, readOnly: grant.readOnly, editor: grant.editor,
                                   rules: grant.rules, expiresAtSecs: grant.editor?.expiresAtSecs)
        }
    }

    private static func strictness(_ effect: String) -> Int { ["allow": 0, "ask": 1, "deny": 2][effect] ?? 2 }

    /// The sheet `klavd` would give, worked out here only for the sample.
    private func sheet(_ id: String, _ change: GrantChangeInput) throws -> GrantChangePreviewInfo {
        let agent = try agentItem(id)
        guard let grant = grants[id], let old = grant.editor else {
            throw KlavError.Invalid(message: "this grant can't be changed from the app")
        }
        var lines: [ChangeLineInfo] = []
        let before = grant.projects.map(\.projectId), after = change.projectIds
        for p in after where !before.contains(p) {
            let place = Self.place(p)
            lines.append(ChangeLineInfo(kind: .projectAdded(project: "\(place.vault)/\(place.project)"), widens: true))
        }
        let removed = before.filter { !after.contains($0) }.map { Self.place($0) }.map { "\($0.vault)/\($0.project)" }
        for place in removed { lines.append(ChangeLineInfo(kind: .projectRemoved(project: place), widens: false)) }
        for setting in old.permissions {
            let next = change.permissions.first { $0.permission == setting.permission }?.effect
            let was = setting.effect ?? setting.defaultEffect, now = next ?? setting.defaultEffect
            guard was != now || (setting.effect == nil) != (next == nil) else { continue }
            lines.append(ChangeLineInfo(kind: .permission(permission: setting.permission, before: was,
                                                          beforeDefault: setting.effect == nil, after: now,
                                                          afterDefault: next == nil),
                                        widens: Self.strictness(now) < Self.strictness(was)))
        }
        func wider<T: Equatable>(_ old: [T], _ new: [T]) -> Bool {
            (!old.isEmpty && new.isEmpty) || new.contains { !old.contains($0) }
        }
        if old.fillSites != change.fillSites {
            lines.append(ChangeLineInfo(kind: .fillSites(before: old.fillSites, after: change.fillSites),
                                        widens: wider(old.fillSites, change.fillSites)))
        }
        if old.hours != change.hours {
            lines.append(ChangeLineInfo(kind: .hours(before: old.hours, after: change.hours), widens: wider(old.hours, change.hours)))
        }
        if old.expiresAtSecs != change.expiresAtSecs {
            let later = change.expiresAtSecs.map { end in old.expiresAtSecs.map { end > $0 } ?? false } ?? true
            lines.append(ChangeLineInfo(kind: .expires(beforeSecs: old.expiresAtSecs, afterSecs: change.expiresAtSecs),
                                        widens: later))
        }
        guard !lines.isEmpty else { throw KlavError.Invalid(message: "nothing changes") }
        return GrantChangePreviewInfo(agentId: id, name: agent.name, version: grant.version + 1, lines: lines,
                                      widens: lines.contains { $0.widens }, digest: "sample-\(grant.version)-\(change)",
                                      removedProjects: removed, rotateRemoved: change.rotateRemoved,
                                      warnings: [])
    }

    func grantChangePrepare(id: String, change: GrantChangeInput) throws -> GrantChangePreviewInfo {
        try locked { try sheet(id, change) }
    }

    func grantChangeApplyWithPassword(id: String, change: GrantChangeInput, digest: String,
                                      password: String?) throws -> GrantChangeReportInfo {
        let preview = try locked { try sheet(id, change) }
        guard preview.digest == digest else {
            throw KlavError.Security(message: "the grant changed while you were looking at it: nothing was signed; open it again")
        }
        try presence(preview.widens, password)
        return try locked {
            guard var grant = grants[id] else { throw KlavError.NotFound(message: id) }
            grant.projects = change.projectIds.map { Self.place($0) }
            grant.editor = Self.editorPolicy(
                Dictionary(change.permissions.compactMap { p in p.effect.map { (p.permission, $0) } },
                           uniquingKeysWith: { _, last in last }),
                sites: change.fillSites, hours: change.hours, expires: change.expiresAtSecs)
            grant.version += 1
            grants[id] = grant
            guard let index = agentList.firstIndex(where: { $0.id == id }) else { throw KlavError.NotFound(message: id) }
            agentList[index].projects = grant.projects.map { "\($0.vault)/\($0.project)" }
            return GrantChangeReportInfo(agent: agentList[index], rotated: change.rotateRemoved ? preview.removedProjects : [],
                                         regranted: [], notRegranted: [], failed: nil, pending: [], skipped: [], complete: true)
        }
    }

    // MARK: Development

    private var sampleAgentLabels: [String: (label: String?, host: String?)] = [:]

    func devAgents() throws -> [DevAgentInfo] {
        try locked {
            readCounts[.agents, default: 0] += 1
            let everyone = pauses.first { $0.agentId == nil }
            return agentList.map { agent in
                let own = pauses.first { $0.agentId == agent.id }
                let pause = (own ?? everyone).map {
                    AgentPauseInfo(everyone: $0.agentId == nil, sinceMs: $0.sinceMs, untilMs: $0.untilMs)
                }
                let seen: Int64? = switch agent.id {
                case "ag1": Self.now - 2 * 60_000
                case "ag2": Self.now - 47 * 60_000
                default: nil
                }
                let grant = grants[agent.id]
                let role: AgentRole = switch grant?.readOnly {
                case .proxy?: .proxy
                case .issuer?: .sandboxIssuer
                default: .standard
                }
                let person = sampleAgentLabels[agent.id]
                let issuer = role == .sandboxIssuer ? sampleIssuers.first { $0.agentId == agent.id } : nil
                return DevAgentInfo(agent: agent, role: role, proxyProfiles: [],
                                    proxyHost: issuer.flatMap { URLComponents(string: $0.url)?.host },
                                    targetProxyName: issuer == nil ? nil : proxyNow().agentName,
                                    issuerCount: 0, itemCount: 0,
                                    personLabel: person?.label, personHost: person?.host,
                                    lastSeenMs: seen,
                                    approvedMs: agent.status == "active" ? agent.createdAt + 60_000 : nil,
                                    paused: agent.status == "active" ? pause : nil)
            }
        }
    }

    func setAgentLabel(id: String, label: String?, host: String?) throws {
        try locked {
            let cleanLabel = label?.trimmingCharacters(in: .whitespacesAndNewlines)
            let cleanHost = host?.trimmingCharacters(in: .whitespacesAndNewlines)
            let finalLabel = (cleanLabel?.isEmpty == false) ? cleanLabel : nil
            let finalHost = (cleanHost?.isEmpty == false) ? cleanHost : nil
            if finalLabel == nil && finalHost == nil {
                sampleAgentLabels.removeValue(forKey: id)
            } else {
                sampleAgentLabels[id] = (finalLabel, finalHost)
            }
        }
    }

    func pauseAgents(agentId: String?, untilMs: Int64?) throws -> [PauseInfo] {
        if pauseFails { throw KlavError.DaemonUnavailable(message: "klavd is not running") }
        mutex.lock()
        defer { mutex.unlock() }
        if let agentId, sampleBridges.contains(where: { $0.id == agentId }) { pausedBridges.insert(agentId) }
        pauses.removeAll { $0.agentId == agentId }
        pauses.append(PauseInfo(agentId: agentId, sinceMs: Self.now, untilMs: untilMs, local: !unlocked,
                                serverUnsupported: false))
        return pauses
    }

    func resumeAgentsWithPassword(agentId: String?, password: String?) throws -> [PauseInfo] {
        try presence(true, password)
        return try locked {
            if let agentId { pausedBridges.remove(agentId) }
            pauses.removeAll { $0.agentId == agentId }
            return pauses
        }
    }

    func auditLog(filter: LogFilterInput) throws -> [LogEntryInfo] {
        try locked {
            readCounts[.activity, default: 0] += 1
            let text = filter.text?.trimmingCharacters(in: .whitespaces).lowercased() ?? ""
            let kept = sampleLog().filter { e in
                (filter.agent.map { a in e.actor == a || e.agentId == a } ?? true)
                    && (filter.item.map { i in e.itemId == i || (e.item ?? "").contains(i) } ?? true)
                    && (filter.permissions.isEmpty || filter.permissions.contains(e.permission ?? ""))
                    && (filter.outcomes.isEmpty || filter.outcomes.contains(e.outcome ?? ""))
                    && (!filter.alerts || !e.alerts.isEmpty)
                    && (filter.sinceMs.map { e.atMs >= $0 } ?? true)
                    && (text.isEmpty || [e.actor, e.item ?? "", e.reason ?? "", e.domain ?? ""]
                        .contains { $0.lowercased().contains(text) })
            }
            return filter.limit.map { Array(kept.prefix(Int($0))) } ?? kept
        }
    }

    func itemActivity(item: String) throws -> ItemActivityInfo {
        try locked {
            let info = try sample(item).info
            let uses = sampleLog().filter { $0.itemId == item && $0.agentId != nil && $0.action.hasPrefix("agent.") }
                .map { e -> ItemUseInfo in
                    let how: UseHow = e.outcome == "deny" ? .denied : e.outcome == "ask" ? .asked
                        : e.taskId != nil ? .task : e.approvalId == "ap-15" ? .approvedFor
                        : e.approvalId != nil ? .approvedOnce : .policy
                    return ItemUseInfo(entry: e, how: how,
                                       leaseUntilMs: how == .approvedFor ? e.atMs + 15 * 60_000 - 30_000 : nil,
                                       approvedAtMs: e.approvalId != nil ? e.atMs - 30_000 : nil,
                                       task: e.taskId != nil ? "Ship version 0.9" : nil)
                }
            return ItemActivityInfo(itemId: item, reference: info.reference, trashed: false, deleted: false, uses: uses)
        }
    }

    func auditStatus() throws -> AuditStatusInfo {
        try locked {
            let events = UInt64(sampleLog().first?.seq ?? 0)
            return AuditStatusInfo(events: events, verified: verifiedSeq,
                                   unverified: events > verifiedSeq ? events - verifiedSeq : 0)
        }
    }

    func verifyAudit() throws -> VerifyInfo {
        Thread.sleep(forTimeInterval: 0.7)
        return try locked {
            let events = UInt64(sampleLog().first?.seq ?? 0)
            verifiedSeq = events
            return VerifyInfo(events: events, agentSignatures: 141, accountSignatures: 38, heads: 3,
                              signedHead: events, warnings: [], unpinned: nil)
        }
    }

    /// The sample log, newest first: what the agents of the sample did
    /// with its items, and the person's decisions.
    private func sampleLog() -> [LogEntryInfo] {
        let now = Self.now, minute: Int64 = 60_000
        var seq: UInt64 = 214
        var out: [LogEntryInfo] = []
        func add(_ ago: Int64, _ actor: String, _ agentId: String?, _ action: String, _ permission: String? = nil,
                 _ outcome: String? = nil, item: String? = nil, reason: String? = nil, domain: String? = nil,
                 task: String? = nil, approval: String? = nil, alerts: [String] = [],
                 pg: (String, String?, [String])? = nil) {
            let info = item.flatMap { id in samples.first { $0.info.id == id }?.info }
            out.append(LogEntryInfo(seq: seq, atMs: now - ago * minute, actor: actor, byAgent: actor != "you",
                                    agentId: agentId,
                                    action: action, permission: permission, outcome: outcome,
                                    item: info?.reference, itemId: item, vault: info?.vault, reason: reason,
                                    domain: domain, taskId: task, approvalId: approval, untilMs: nil,
                                    attachments: 0, alerts: alerts, verified: seq <= verifiedSeq,
                                    pgDatabase: pg?.0, pgClass: pg?.1, pgVerbs: pg?.2 ?? []))
            seq -= 1
        }
        if UserDefaults.standard.string(forKey: "KlavSampleMcp")?.hasPrefix("sql") == true {
            // Postgres rows (ADR 0052 §9.6): a statement and a session,
            // database, class and verb only; the log has no SQL.
            add(1, "klav-proxy", "ag-proxy", "agent.access", "proxy", "allow", item: "i-aws",
                reason: "Clean up old sessions", domain: "db.horizon.example", approval: "ap-pg",
                pg: ("horizon", "write", ["DELETE"]))
            add(2, "klav-proxy", "ag-proxy", "agent.access", "proxy", "allow", item: "i-aws",
                reason: "psql from a sandbox", domain: "db.horizon.example", pg: ("horizon", nil, []))
        }
        add(2, "deploy-bot", "ag1", "agent.access", "fill", "allow", item: "i-aws",
            reason: "Deploy the staging stack", domain: "signin.aws.amazon.com")
        add(3, "deploy-bot", "ag1", "agent.access", "totp", "allow", item: "i-aws",
            reason: "Deploy the staging stack", domain: "signin.aws.amazon.com")
        add(9, "release-agent", "ag2", "agent.access", "inject", "allow", item: "i-stripe",
            reason: "Run the payment integration tests", task: "t2")
        add(14, "release-agent", "ag2", "agent.access", "fill", "allow", item: "i-gh",
            reason: "Open the release pull request", domain: "github.com", task: "t2")
        add(31, "release-agent", "ag2", "agent.access", "reveal", "deny", item: "i-cf",
            reason: "Read the API token", alerts: ["denied"])
        add(40, "release-agent", "ag2", "agent.access", "totp", "allow", item: "i-gh",
            reason: "Sign in to push the tag", domain: "github.com", approval: "ap-15")
        add(41, "you", nil, "approval.decided", "totp", "approve", item: "i-gh",
            reason: "Sign in to push the tag", domain: "github.com", approval: "ap-15")
        add(42, "release-agent", "ag2", "agent.access", "totp", "ask", item: "i-gh",
            reason: "Sign in to push the tag", domain: "github.com", approval: "ap-15")
        add(70, "you", nil, "task.decided", nil, "approve", task: "t2")
        add(118, "you", nil, "item.updated", item: "i-gh")
        add(180, "deploy-bot", "ag1", "agent.access", "fill", "allow", item: "i-cf",
            reason: "Purge the CDN cache", domain: "dash.cloudflare.com", approval: "ap-1",
            alerts: ["first_use"])
        add(182, "you", nil, "approval.decided", "fill", "approve", item: "i-cf",
            reason: "Purge the CDN cache", domain: "dash.cloudflare.com", approval: "ap-1")
        add(60 * 26, "you", nil, "agents.resumed")
        add(60 * 27, "you", nil, "agents.paused")
        add(60 * 30, "you", nil, "agent.granted")
        return out
    }

    /// Touch ID takes a moment; without it, the master password ("sample").
    private func presence(_ needed: Bool, _ password: String?) throws {
        guard needed else { return }
        if let password {
            if password != "sample" { throw KlavError.WrongCredentials }
        } else if touchID {
            Thread.sleep(forTimeInterval: 0.8)
        } else {
            throw KlavError.BiometryUnavailable(message: "no Touch ID")
        }
    }

    // MARK: Health

    func vaultHealth() throws -> VaultHealthInfo {
        try locked {
            readCounts[.health, default: 0] += 1
            func h(_ id: String) -> HealthItemInfo {
                let s = samples.first { $0.info.id == id }!.info
                return HealthItemInfo(id: s.id, vaultId: s.vaultId, projectId: s.projectId, reference: s.reference,
                                      kind: s.kind, title: s.title, username: s.username,
                                      hosts: Self.hosts(s), field: "password",
                                      fieldLabel: "Password")
            }
            let breaches = breachCheck
                ? BreachInfo(status: "checked", found: [BreachedPasswordInfo(item: h("i-forum"), count: 3_861)],
                             queries: 9, message: nil)
                : BreachInfo(status: "off", found: [], queries: 0, message: nil)
            return VaultHealthInfo(checkedAt: Self.now, items: UInt32(samples.count), passwords: 9, skipped: 0,
                                   reused: [ReusedGroupInfo(items: [h("i-aws"), h("i-cf")]),
                                            ReusedGroupInfo(items: [h("i-cfe"), h("i-forum")])],
                                   weak: [WeakPasswordInfo(item: h("i-forum"), score: 1, generatedBits: nil)],
                                   old: [OldPasswordInfo(item: h("i-aws"), sinceMs: Self.now - 86_400_000 * 540,
                                                         days: 540, source: "record")],
                                   breaches: breaches)
        }
    }

    func healthSettings() throws -> HealthSettingsInfo { try locked { HealthSettingsInfo(breachCheck: breachCheck) } }

    func setBreachCheck(on: Bool) throws -> HealthSettingsInfo {
        try locked {
            breachCheck = on
            return HealthSettingsInfo(breachCheck: on)
        }
    }

    // MARK: Data

    private static func makeSamples(now: Int64) -> [Sample] {
        let day: Int64 = 86_400_000
        func info(_ id: String, _ vault: (String, String), _ project: (String, String), _ kind: Kind, _ title: String,
                  _ user: String?, _ urls: [String], _ age: Int64) -> ItemInfo {
            ItemInfo(id: id, reference: "klav://\(vault.1)/\(project.1)/\(title)", vaultId: vault.0, vault: vault.1,
                     projectId: project.0, project: project.1, kind: kind, title: title, username: user, urls: urls,
                     tags: [], version: 3, updatedAt: now - age * day, trashed: false, confirmedUrls: urls)
        }
        func field(_ name: String, _ label: String, _ kind: FieldType, secret: Bool = false, _ value: String? = nil) -> FieldInfo {
            FieldInfo(name: name, label: label, kind: kind, secret: secret, filled: true, value: secret ? nil : value)
        }
        let personal = ("v1", "Personal"), work = ("v2", "Trabajo")
        let general = ("p1", "General"), backend = ("p2", "Backend"), infra = ("p3", "Infra")
        func login(_ id: String, _ v: (String, String), _ p: (String, String), _ title: String, _ user: String,
                   _ url: String, age: Int64, totp: Bool = false, notes: String? = nil) -> Sample {
            var fields = [field("username", "Username", .username, user), field("password", "Password", .password, secret: true)]
            if totp { fields.append(field("totp", "One-time password", .totp, secret: true)) }
            return Sample(info: info(id, v, p, .login, title, user, [url], age), fields: fields, notes: notes, totp: totp)
        }
        return [
            login("i-gh", work, backend, "GitHub", "ana-dev", "https://github.com", age: 30, totp: true,
                  notes: "Recovery codes are in the safe."),
            {
                // Its recovery codes as an attachment (ADR 0055, layer 2).
                var aws = login("i-aws", work, infra, "AWS console", "ana@example.com", "https://signin.aws.amazon.com",
                                age: 540, totp: true)
                let codes = Data("AWS console recovery codes (sample, not real)\nsample-7Kq2-Lx9P\nsample-3Vn8-Wd4R\n".utf8)
                aws.fields.append(field("recovery_codes", "Recovery codes", .file, "att-aws-1"))
                aws.attachments = [SampleAttachment(
                    field: "recovery_codes",
                    info: AttachmentInfo(id: "att-aws-1", fileName: "aws-recovery-codes.txt", size: UInt64(codes.count),
                                         mediaType: "text/plain"),
                    data: codes)]
                return aws
            }(),
            {
                // deploy-bot added a site nobody confirmed yet (ADR 0030 §7).
                var cf = login("i-cf", work, infra, "Cloudflare", "ana@example.com", "https://dash.cloudflare.com",
                               age: 90, totp: true)
                cf.info.urls.append("https://cloudflare-access.example.net/login")
                cf.info.pendingUrls = ["https://cloudflare-access.example.net/login"]
                cf.info.authorAgentId = "ag1"
                return cf
            }(),
            login("i-cfe", personal, general, "CFE", "ana.lopez", "https://www.cfe.mx", age: 200),
            login("i-forum", personal, general, "Photography forum", "analopez", "https://forum.example.org", age: 700),
            login("i-mail", personal, general, "Fastmail", "ana@example.com", "https://app.fastmail.com", age: 12, totp: true),
            {
                // production points to it: protected (ADR 0032 §3.1).
                var stripe = Sample(info: info("i-stripe", work, backend, .apiKey, "Stripe", nil,
                                               ["https://dashboard.stripe.com"], 4),
                                    fields: [field("secret", "Secret key", .concealed, secret: true)],
                                    notes: nil, totp: false)
                stripe.info.protectedBy = ["production"]
                return stripe
            }(),
            {
                // A temporary deploy token (ADR 0056) that Sentinel holds:
                // Klav deletes it in about 7 h (`-KlavSampleExpiresIn`).
                var northflank = Sample(info: info("i-nf", work, backend, .apiKey, "Northflank", nil, [], 0),
                                        fields: [field("api_key", "API key", .concealed, secret: true)],
                                        notes: nil, totp: false)
                northflank.info.updatedAt = now - 48 * 60_000
                northflank.info.expiresAtMs = now + SampleEngine.temporaryLifetimeMs
                return northflank
            }(),
            // A database (ADR 0054): no site, the user name in the list.
            Sample(info: info("i-db", work, backend, .database, "Postgres (staging)", "app_user", [], 9),
                   fields: [field("url", "Connection URL", .concealed, secret: true),
                            field("engine", "Engine", .text, "postgres"),
                            field("host", "Host", .text, "db.internal.example"),
                            field("port", "Port", .text, "5432"),
                            field("database", "Database", .text, "app"),
                            field("username", "Username", .username, "app_user"),
                            field("password", "Password", .password, secret: true),
                            field("ssl_mode", "SSL mode", .text, "require")],
                   notes: nil, totp: false),
            Sample(info: info("e-dev", work, backend, .environment, "development", nil, [], 2),
                   fields: [], notes: nil, totp: false),
            {
                var prod = Sample(info: info("e-prod", work, backend, .environment, "production", nil, [], 6),
                                  fields: [], notes: nil, totp: false)
                prod.info.protectedBy = ["production"]
                return prod
            }(),
            Sample(info: info("i-visa", personal, general, .card, "Visa", "Ana López", [], 60),
                   fields: [field("cardholder", "Cardholder name", .text, "Ana López"),
                            field("number", "Number", .concealed, secret: true),
                            field("expiry", "Expiry date", .monthYear, "2029-08"),
                            field("cvv", "Verification code", .concealed, secret: true)],
                   notes: nil, totp: false),
            Sample(info: info("i-ssh", work, infra, .sshKey, "deploy@staging", nil, [], 33),
                   fields: [field("public_key", "Public key", .text, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKs…q8 deploy"),
                            field("private_key", "Private key", .concealed, secret: true)],
                   notes: nil, totp: false),
            Sample(info: info("i-note", personal, general, .note, "Router", nil, [], 300),
                   fields: [], notes: "Admin page at 192.168.1.1. Guest network: Casa-Invitados.", totp: false),
            Sample(info: info("i-home", personal, general, .identity, "Casa", nil, [], 400),
                   fields: [field("first_name", "First name", .text, "Ana"),
                            field("last_name", "Last name", .text, "López"),
                            field("address", "Address", .text, "Av. Reforma 1"),
                            field("city", "City", .text, "Ciudad de México")],
                   notes: nil, totp: false),
            Sample(info: info("i-discord", personal, general, .totp, "Discord", "analopez", [], 150),
                   fields: [field("totp", "One-time password", .totp, secret: true)],
                   notes: nil, totp: true),
        ]
    }

    // MARK: Sandboxes (ADR 0036 E2)

    /// The list `sandbox_list_checked` gives; nil builds `sandboxScenario`.
    private var sandboxState: SandboxListInfo?
    /// `-KlavSampleSandboxes none|empty|quiet|rollback|flagged|paused`;
    /// without it, a proxy with a sandbox in each state and a theft signal.
    /// `providers`: Boat and InstaBox sandboxes, as their labels say.
    /// `integrity`: every read fails its security checks. `unregistered`:
    /// every state, and a revocation the log didn't show (`Snapshot`).
    var sandboxScenario = UserDefaults.standard.string(forKey: "KlavSampleSandboxes") ?? "all"
    /// Tests: reading the list fails with this.
    var sandboxListFails: KlavError?
    /// Tests: the next reads fail this check (`sandbox_list_checked`).
    var sandboxListRefused: SandboxCheckInfo?
    /// Tests: the server answers that a later revocation exists.
    var revokeNotApplied = false
    /// Tests: every revocation asked, as `proxy scope`.
    private(set) var sandboxRevokeCalls: [String] = []
    /// Tests: the server answers «revoked» but doesn't log it, so the next
    /// lists don't show it (ADR 0036 E3.3).
    var revokeUnlogged = false
    /// Tests: the account's deletion runs out now (ADR 0037).
    func finishDeletion() {
        mutex.lock(); deleted = true; mutex.unlock()
    }

    /// Tests: lists read so far.
    private(set) var sandboxListCalls = 0

    /// Tests: `status`'s revision, moved by `bumpRevision` (a change from
    /// the CLI or another device), and the account's email.
    private var revision: UInt64 = 7
    private var accountEmail = "ana@example.com"

    func bumpRevision() {
        mutex.lock(); revision += 1; mutex.unlock()
    }

    /// Tests: another account, signed in between two polls.
    func switchAccount(email: String) {
        mutex.lock(); accountEmail = email; mutex.unlock()
    }

    /// Tests: an account with no agent at all (a personal vault).
    func forgetAgents() {
        mutex.lock(); agentList = []; mutex.unlock()
    }

    /// Tests: how many times each pane's read reached the engine
    /// (docs/macos.md §14); `.clients` runs `klav`, never the engine.
    private var readCounts: [PaneRead: Int] = [:]

    /// Tests: reading the MCP servers fails with this.
    var mcpServersFail: KlavError?

    func reads(_ read: PaneRead) -> Int {
        mutex.lock(); defer { mutex.unlock() }
        return readCounts[read] ?? 0
    }

    /// Tests: the next lists are this one.
    func setSandboxes(_ list: SandboxListInfo) {
        mutex.lock(); sandboxState = list; mutex.unlock()
    }

    func sandboxListChecked(allProxies: Bool) throws -> SandboxListCheckedInfo {
        try locked {
            if let error = sandboxListFails { throw error }
            if let check = sandboxListRefused { return .refused(check: check, message: "the check's words") }
            if sandboxScenario == "integrity" { return SandboxSamples.integrityRefusal }
            sandboxListCalls += 1
            return .listed(list: currentSandboxes())
        }
    }

    func revokeSandbox(proxyId: String, sandboxId: String) throws -> SandboxRevokeInfo {
        try locked {
            sandboxRevokeCalls.append("\(proxyId) \(sandboxId)")
            let at = Self.now
            if revokeNotApplied { return .notApplied(scope: sandboxId, laterMs: at + 4 * 60_000) }
            let ids = markRevoking(at: at) { $0.proxyId == proxyId && $0.sandboxId == sandboxId }
            guard !ids.isEmpty else { throw KlavError.NotFound(message: "sandbox") }
            // The server expires its pending requests in the same
            // transaction (ADR 0053 §3.2): their cards leave the list.
            secretRequestList.removeAll { $0.sandboxId == sandboxId }
            return .revoked(scope: sandboxId, atMs: at, sandboxIds: ids)
        }
    }

    func revokeAllSandboxes(proxyId: String) throws -> SandboxRevokeInfo {
        try locked {
            sandboxRevokeCalls.append("\(proxyId) all")
            let at = Self.now
            if revokeNotApplied { return .notApplied(scope: "all", laterMs: at + 4 * 60_000) }
            let ids = markRevoking(at: at) { $0.proxyId == proxyId && SandboxBoard.revocable($0) }
            return .revoked(scope: "all", atMs: at, sandboxIds: ids)
        }
    }

    /// Under the mutex.
    private func currentSandboxes() -> SandboxListInfo {
        if let sandboxState { return sandboxState }
        let list = SandboxSamples.list(sandboxScenario, now: Self.now)
        sandboxState = list
        return list
    }

    /// Under the mutex: the server took the revocation, so the rows say
    /// «Revoking…» until the proxy logs their end, with its signed time.
    /// With `revokeUnlogged` the log doesn't get it: the rows don't change.
    private func markRevoking(at: Int64, _ covers: (SandboxInfo) -> Bool) -> [String] {
        var list = currentSandboxes()
        var ids: [String] = []
        for i in list.sandboxes.indices where covers(list.sandboxes[i]) && SandboxBoard.revocable(list.sandboxes[i]) {
            if !revokeUnlogged {
                list.sandboxes[i].status = .revoking
                list.sandboxes[i].revokedByPersonMs = at
            }
            ids.append(list.sandboxes[i].sandboxId)
        }
        sandboxState = list
        return ids
    }
}

/// The sample's sandboxes, also the tests' fixtures: made-up IDs, labels
/// and issuers, no proxy anywhere.
enum SandboxSamples {
    /// What `klav-client` says when the proxy setting names an agent the
    /// server doesn't list: how a `klavd` older than `sandbox_list_checked`
    /// reports it.
    static let integrityFailure = KlavError.Security(message: integrityMessage)
    static let integrityMessage = "the account's proxy setting names agent \(proxy), which the server does not list among the account's agents, so its sandboxes cannot be shown: the server may be hiding it, or a device of the account named an agent the server does not have. Check `klav proxy status`, or set the proxy again with `klav proxy use`"

    /// The same check, named (`-KlavSampleSandboxes integrity`).
    static let integrityRefusal = SandboxListCheckedInfo.refused(check: .unlistedProxy(agentId: proxy), message: integrityMessage)

    /// `-KlavSampleSandboxes unregistered`: «Revoke» on chat-123 three
    /// minutes ago, which the log still doesn't show.
    static func unregistered(now: Int64) -> RevocationCheck {
        var check = RevocationCheck(proxyId: proxy, scope: "ad1e2f3a-4b5c-4d6e-7f8a-9b0c1d2e3f4a", label: "chat-123",
                                    atMs: now - 3 * 60_000, sandboxIds: ["ad1e2f3a-4b5c-4d6e-7f8a-9b0c1d2e3f4a"],
                                    afterRead: 0)
        check.missed = true
        return check
    }

    static let proxy = SandboxRequestSamples.proxy
    static let oldProxy = "2d9b6c14-0e5f-4c7a-8b31-6f4e2a1d9c07"
    static let t3code = SandboxRequestSamples.t3code
    static let runner = SandboxRequestSamples.runner
    static let writer = SandboxRequestSamples.writer

    static func row(_ id: String, _ label: String, proxy: String = proxy, issuer: String = t3code,
                    issuerName: String? = "t3code", profiles: [String] = ["northflank"],
                    issued: Int64, expires: Int64, claimed: Int64? = nil,
                    status: SandboxStatusInfo, end: SandboxEndInfo? = nil, ended: Int64? = nil,
                    revoked: Int64? = nil, connected: Bool? = nil, seen: Int64? = nil,
                    attached: [String] = []) -> SandboxInfo {
        SandboxInfo(sandboxId: id, proxyId: proxy, issuerId: issuer, issuerName: issuerName, label: label,
                    profiles: profiles, issuedMs: issued, expiresMs: expires, claimedMs: claimed, status: status,
                    endReason: end, endedMs: ended, revokedByPersonMs: revoked, connected: connected,
                    lastSeenMs: seen, attachedProfiles: attached)
    }

    static func proxyInfo(now: Int64, paused: Bool = false, sentAgo: Int64? = 2 * 60_000, quiet: Bool = false,
                          noSigns: ProxyNoSigns? = nil) -> SandboxProxyInfo {
        SandboxProxyInfo(agentId: proxy, name: "proxy-fly", paused: paused,
                         heartbeatSentMs: sentAgo.map { now - $0 }, heartbeatAgeMs: sentAgo,
                         quiet: quiet, noSigns: noSigns)
    }

    /// One sandbox in each state, a theft signal and those that ended,
    /// oldest first, as the log has them.
    static func rows(now: Int64) -> [SandboxInfo] {
        let m: Int64 = 60_000, h: Int64 = 3_600_000
        let runner = (issuer: Self.runner, name: "boat-runner")
        return [
            row("0f4b5c6d-7e8f-4a1b-9c2d-3e4f5a6b7c8d", "chat-101", issued: now - 36 * h, expires: now - 30 * h,
                claimed: now - 36 * h + m, status: .ended, end: .ttl, ended: now - 30 * h),
            row("1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d", "old-runner", issuer: runner.issuer, issuerName: runner.name,
                profiles: ["railway"], issued: now - 23 * h, expires: now - 17 * h, claimed: now - 23 * h + m,
                status: .ended, end: .issuerRemoved, ended: now - 20 * h),
            row("2b3c4d5e-6f7a-4b8c-9d0e-1f2a3b4c5d6e", "chat-110", issued: now - 13 * h, expires: now - 7 * h,
                claimed: now - 13 * h + m, status: .ended, end: .released, ended: now - 11 * h),
            row("3c4d5e6f-7a8b-4c9d-0e1f-2a3b4c5d6e7f", "lint-bot", issuer: runner.issuer, issuerName: runner.name,
                profiles: ["railway"], issued: now - 12 * h, expires: now - 6 * h, claimed: now - 12 * h + m,
                status: .ended, end: .inactivity, ended: now - 9 * h),
            row("4d5e6f7a-8b9c-4d0e-1f2a-3b4c5d6e7f8a", "chat-105", profiles: ["maple"], issued: now - 6 * h - 30 * m,
                expires: now - 30 * m, claimed: now - 6 * h, status: .expired),
            row("5e6f7a8b-9c0d-4e1f-2a3b-4c5d6e7f8a9b", "chat-109", profiles: ["northflank", "maple"],
                issued: now - 6 * h, expires: now, claimed: now - 6 * h + m, status: .ended, end: .person,
                ended: now - 5 * h),
            row("6f7a8b9c-0d1e-4f2a-3b4c-5d6e7f8a9b0c", "chat-118", issued: now - 3 * h, expires: now + 3 * h,
                claimed: now - 3 * h + m, status: .ended, end: .theft, ended: now - 22 * m),
            row("7a8b9c0d-1e2f-4a3b-4c5d-6e7f8a9b0c1d", "chat-112", issued: now - 2 * h - 30 * m, expires: now + 3 * h,
                claimed: now - 2 * h - 29 * m, status: .ended, end: .stop, ended: now - 2 * h),
            row("8b9c0d1e-2f3a-4b4c-5d6e-7f8a9b0c1d2e", "fix-flaky-tests", issuer: runner.issuer,
                issuerName: runner.name, profiles: ["railway"], issued: now - 2 * h, expires: now + 4 * h,
                claimed: now - 2 * h + m, status: .active, connected: false, seen: now - 20 * m,
                attached: UserDefaults.standard.string(forKey: "KlavSampleSandboxRequest") == nil ? [] : ["sentry"]),
            row("9c0d1e2f-3a4b-4c5d-6e7f-8a9b0c1d2e3f", "chat-117", profiles: ["maple"], issued: now - 90 * m,
                expires: now + 4 * h, claimed: now - 89 * m, status: .revoking, revoked: now - 4 * m),
            row("ad1e2f3a-4b5c-4d6e-7f8a-9b0c1d2e3f4a", "chat-123", profiles: ["northflank", "maple"],
                issued: now - 48 * m, expires: now + 5 * h + 12 * m, claimed: now - 47 * m, status: .active,
                connected: true, seen: now - m),
            row("be2f3a4b-5c6d-4e7f-8a9b-0c1d2e3f4a5b", "nightly-deps", issuer: runner.issuer,
                issuerName: runner.name, profiles: ["railway"], issued: now - 40 * m, expires: now + 2 * h,
                status: .waiting),
            row("cf3a4b5c-6d7e-4f8a-9b0c-1d2e3f4a5b6c", "chat-125", issued: now - 6 * m, expires: now + 6 * h,
                claimed: now - 5 * m, status: .unknown),
            row("d04b5c6d-7e8f-4a9b-0c1d-2e3f4a5b6c7d", "chat-124", issued: now - 3 * m, expires: now + 6 * h,
                status: .waiting),
        ]
    }

    /// `-KlavSampleSandboxes providers`: t3code's sandboxes as
    /// t3-boat-sentinel labels them, 11 on Boat and 3 on InstaBox, with a
    /// theft signal on Boat that the map never folds into its group.
    static func providerRows(now: Int64) -> [SandboxInfo] {
        let m: Int64 = 60_000, h: Int64 = 3_600_000
        let boat = ["7k2m9q", "p4x8vd", "r2n6wt", "c9h3ze", "m5q1ya", "t8v4kb", "x3d7nf", "h6w2pc", "z1r5gj",
                    "f4b8ks", "n7c2xm"]
        let instabox = ["q8w3ep", "k4z7ra", "d2v9hn"]
        let theft = row("b1f0e2d3-c4b5-4a69-8778-695a4b3c2d1e", "t3-bx_e5j3ru", issued: now - 2 * h,
                        expires: now + 4 * h, claimed: now - 2 * h + m, status: .ended, end: .theft,
                        ended: now - 12 * m)
        let boats = boat.enumerated().map { i, code in
            row(String(format: "b%07lx-1a2b-4c3d-8e4f-5a6b7c8d9e0f", i), "t3-bx_\(code)",
                issued: now - Int64(i + 1) * 9 * m, expires: now + 6 * h, claimed: i < 9 ? now - Int64(i + 1) * 9 * m + m : nil,
                status: i < 9 ? .active : .waiting, connected: i < 9 ? i != 4 : nil,
                seen: i < 9 ? now - Int64(i % 3 + 1) * m : nil)
        }
        let boxes = instabox.enumerated().map { i, code in
            row(String(format: "c%07lx-2b3c-4d4e-9f5a-6b7c8d9e0f1a", i), "t3-m_\(code)", profiles: ["northflank", "maple"],
                issued: now - Int64(i + 1) * 14 * m, expires: now + 6 * h, claimed: i < 2 ? now - Int64(i + 1) * 14 * m + m : nil,
                status: i < 2 ? .active : .waiting, connected: i < 2 ? true : nil, seen: i < 2 ? now - m : nil)
        }
        // Oldest first, as the log has them.
        return [theft] + (boats + boxes).sorted { $0.issuedMs < $1.issuedMs }
    }

    static func list(_ scenario: String, now: Int64) -> SandboxListInfo {
        let all = rows(now: now)
        let live = all.filter(SandboxBoard.isLive)
        func make(_ proxy: SandboxProxyInfo?, _ rows: [SandboxInfo], warnings: [String] = [],
                  security: SandboxSecurityInfo? = nil) -> SandboxListInfo {
            SandboxListInfo(proxy: proxy, sandboxes: rows, verifiedEvents: 412, warnings: warnings,
                            marksUnreadable: false, security: security)
        }
        switch scenario {
        case "none":
            return make(nil, [])
        case "empty":
            return make(proxyInfo(now: now, sentAgo: 12 * 60_000), [])
        case "quiet":
            return make(proxyInfo(now: now, sentAgo: 3 * 3_600_000, quiet: true), live)
        case "rollback":
            return make(proxyInfo(now: now, sentAgo: nil, quiet: true, noSigns: .rollback),
                        all.filter { !SandboxBoard.isTheft($0) },
                        warnings: [SandboxBoard.rollbackWarning])
        case "flagged":
            // No proxy is trusted, so no heartbeat speaks for any row.
            var rows = live
            for i in rows.indices {
                rows[i].connected = nil
                rows[i].lastSeenMs = nil
            }
            var other = rows.prefix(2).map { $0 }
            for i in other.indices {
                other[i].proxyId = oldProxy
                other[i].sandboxId = "e" + other[i].sandboxId.dropFirst()
            }
            return make(nil, rows + other,
                        security: .preferencesByAgent(agentId: writer,
                                                      message: "agent \(writer) wrote the account's preferences"))
        case "paused":
            return make(proxyInfo(now: now, paused: true, sentAgo: 25 * 60_000, quiet: true),
                        live.filter { $0.status != .unknown })
        case "providers":
            return make(proxyInfo(now: now), providerRows(now: now))
        default:
            return make(proxyInfo(now: now), all)
        }
    }
}

/// Signing in or up on the sample: no server, a made-up kit.
struct SampleAccounts: AccountMaker {
    let engine: SampleEngine

    /// `-KlavSampleRegistration invite|closed` (open without it). The
    /// sample's only good invite is `KLAV-SAMPLE`.
    func mode(of server: String) throws -> RegistrationMode {
        switch UserDefaults.standard.string(forKey: "KlavSampleRegistration") {
        case "invite": return .invite
        case "closed": return .closed
        default: return .open
        }
    }

    func check(invite: String, email: String, server: String) throws {
        guard invite.uppercased() == "KLAV-SAMPLE" else { throw KlavError.InviteInvalid }
    }

    /// The sample renders the hosted architecture: Klav Cloud Sync.
    func currentServer() -> String? { "https://api.klav.dev" }

    /// «Sign in with another device» (ADR 0029): this Mac's made-up code.
    func startDeviceLink(server: String) throws -> any DeviceLinkLoginProtocol {
        SampleDeviceLink(code: SampleDeviceLinks.modeA, read: false, approvedAfter: engine.deviceLinkApprovedAfter)
    }

    /// The other device's code (mode B). A new device's code is the other
    /// direction, as in `klav-client`.
    func submitDeviceLink(code: String, deviceName: String) throws -> any DeviceLinkLoginProtocol {
        let normalized = SampleDeviceLinks.normalized(code)
        guard SampleDeviceLinks.isCode(normalized) else {
            throw KlavError.Invalid(message: "malformed data: device link offer is not base32")
        }
        if [SampleDeviceLinks.modeA, SampleDeviceLinks.otherNetwork, SampleDeviceLinks.stale]
            .map(SampleDeviceLinks.normalized).contains(normalized) {
            throw KlavError.Invalid(message: "this code is for the other direction: scan or paste the code shown by the signed-in device")
        }
        Thread.sleep(forTimeInterval: 0.3)
        return SampleDeviceLink(code: code, read: true, approvedAfter: engine.deviceLinkApprovedAfter)
    }

    /// The package is used up first, as in `klav-ffi`; then the sample's
    /// password, `sample`.
    func finishDeviceLink(_ link: any DeviceLinkLoginProtocol, password: String, deviceName: String) throws {
        guard let link = link as? SampleDeviceLink, link.consume() else {
            throw KlavError.Invalid(message: "the device-link package has not arrived")
        }
        Thread.sleep(forTimeInterval: 0.4)
        guard password == "sample" else { throw KlavError.WrongCredentials }
        engine.signedIn()
    }

    func signIn(server: String, email: String, password: String, secretKey: String, deviceName: String) throws {
        guard password == "sample" else { throw KlavError.WrongCredentials }
        engine.signedIn()
    }

    func signUp(server: String, email: String, password: String, deviceName: String, invite: String?) throws -> String {
        if try mode(of: server) == .invite { try check(invite: invite ?? "", email: email, server: server) }
        engine.signedIn()
        return """
        KLAV EMERGENCY KIT (SAMPLE, NOT A REAL ACCOUNT)
        ===============================================

        Server:     \(server)
        E-mail:     \(email)
        Account ID: 00000000-0000-0000-0000-000000000000
        Secret Key: SAMPLE-ONLY-NOT-A-KEY
        """
    }
}

/// The system as the screenshots and the tests see it: a LaunchAgent that
/// is only a flag, no administrator's password, the real `klav` (pointed at
/// temporary homes by `KLAV_BROWSER_HOME` and `KLAV_HOME`).
///
/// It never runs a program, nor sets anything up, on the person's real
/// home, `KLAV_HOME` or PATH (`SampleSafety`): a test run once wrote
/// `clients.json` in the real `KLAV_HOME` through `klav skill update`.
final class SampleSystem: MacSystem, @unchecked Sendable {
    private let mutex = NSLock()
    private var state: AgentState
    private(set) var administratorCommands: [String] = []
    private(set) var restarts = 0
    var other: String?

    init(agent: AgentState = .notRegistered, reader: BuildMarker.Reader = BuildMarker.Reader()) {
        state = agent
        self.reader = reader
    }

    func agentState() -> AgentState { mutex.lock(); defer { mutex.unlock() }; return state }
    /// Times the LaunchAgent was registered.
    private(set) var registrations = 0
    func registerAgent() throws { mutex.lock(); registrations += 1; state = registersAs; mutex.unlock() }
    /// What `registerAgent` leaves: `.requiresApproval` when macOS wants
    /// the person to allow it in Login Items.
    var registersAs: AgentState = .enabled
    /// The person allows it (or turns it off) in System Settings.
    func setAgentState(_ agent: AgentState) { mutex.lock(); state = agent; mutex.unlock() }
    /// What `unregisterAgent` throws instead (macOS keeping it).
    var agentError: Error?
    func unregisterAgent() throws {
        mutex.lock(); defer { mutex.unlock() }
        if let agentError { throw agentError }
        state = .notRegistered
    }
    /// What `restartAgent` throws instead (`launchctl kickstart` failing);
    /// the try still counts in `restarts`.
    var restartError: Error?
    /// Runs after each `restartAgent` that doesn't throw: tests start their
    /// `SampleEngine` there, as a kickstart starts `klavd`.
    var afterRestart: (@Sendable () -> Void)?
    func restartAgent() throws {
        mutex.lock()
        restarts += 1
        let failure = restartError, after = afterRestart
        mutex.unlock()
        if let failure { throw failure }
        after?()
    }

    /// The proxy's LaunchAgent (ADR 0036, layer 11): a flag too.
    private var proxyState: AgentState = .notRegistered
    /// What registering the proxy's agent leaves; `.notFound` for a build
    /// without its plist.
    var proxyRegistersAs: AgentState = .enabled
    private(set) var proxyRestarts = 0
    func proxyAgentState() -> AgentState { mutex.lock(); defer { mutex.unlock() }; return proxyState }
    func registerProxyAgent() throws {
        mutex.lock(); defer { mutex.unlock() }
        if proxyRegistersAs == .notFound { throw SetupError.failed("no plist") }
        proxyState = proxyRegistersAs
    }
    func unregisterProxyAgent() throws { mutex.lock(); proxyState = .notRegistered; mutex.unlock() }
    func restartProxyAgent() throws { mutex.lock(); proxyRestarts += 1; mutex.unlock() }

    /// The private bridge's LaunchAgent (ADR 0058, layer 7): a flag too.
    private var bridgeState: AgentState = .notRegistered
    /// What registering the bridge's agent leaves; `.notFound` for a build
    /// without its plist.
    var bridgeRegistersAs: AgentState = .enabled
    private(set) var bridgeRestarts = 0
    func bridgeAgentState() -> AgentState { mutex.lock(); defer { mutex.unlock() }; return bridgeState }
    func registerBridgeAgent() throws {
        mutex.lock(); defer { mutex.unlock() }
        if bridgeRegistersAs == .notFound { throw SetupError.failed("no plist") }
        bridgeState = bridgeRegistersAs
    }
    func unregisterBridgeAgent() throws { mutex.lock(); bridgeState = .notRegistered; mutex.unlock() }
    func restartBridgeAgent() throws { mutex.lock(); bridgeRestarts += 1; mutex.unlock() }
    /// Times System Settings › Login Items was opened.
    private(set) var loginItemsOpened = 0
    func openLoginItems() { mutex.lock(); loginItemsOpened += 1; mutex.unlock() }

    /// The app as a login item: never registered with macOS. `appRegistersAs`
    /// is what `register` leaves (`.requiresApproval` when macOS wants the
    /// person to allow it); `appError`, what it throws instead.
    private var appState: AgentState = .notRegistered
    var appRegistersAs: AgentState = .enabled
    var appError: Error?
    private(set) var appRegistrations = 0

    func appLoginState() -> AgentState { mutex.lock(); defer { mutex.unlock() }; return appState }
    func registerApp() throws {
        mutex.lock(); defer { mutex.unlock() }
        if let appError { throw appError }
        appRegistrations += 1
        appState = appRegistersAs
    }
    func unregisterApp() throws {
        mutex.lock(); defer { mutex.unlock() }
        if let appError { throw appError }
        appState = .notRegistered
    }
    /// The person turns it off (or on) in System Settings.
    func setAppLoginState(_ state: AgentState) { mutex.lock(); appState = state; mutex.unlock() }

    func runAsAdministrator(_ command: String) throws {
        mutex.lock(); administratorCommands.append(command); mutex.unlock()
        throw SetupError.cancelled
    }

    /// Runs `tool` only when what it gets, the app's environment with this
    /// call's on top, points at test folders (`SampleSafety`).
    func run(_ tool: URL, _ arguments: [String], environment: [String: String]) throws -> ToolResult {
        var effective = ProcessInfo.processInfo.environment
        for (key, value) in environment { effective[key] = value }
        if let why = SampleSafety.problem(environment: effective) { throw SetupError.failed(why) }
        guard arguments.contains("host-status") else { return try runTool(tool, arguments, environment: environment) }
        mutex.lock()
        let failure = hostStatusFailure, after = afterHostStatus
        mutex.unlock()
        if let failure { return ToolResult(status: 1, output: Data(), errors: failure) }
        let result = try runTool(tool, arguments, environment: environment)
        after?()
        return result
    }

    /// `klav` started as another program (`klav-bridge`), under the same
    /// rule: only with test folders.
    func run(_ tool: URL, argv0: String, _ arguments: [String], environment: [String: String]) throws -> ToolResult {
        var effective = ProcessInfo.processInfo.environment
        for (key, value) in environment { effective[key] = value }
        if let why = SampleSafety.problem(environment: effective) { throw SetupError.failed(why) }
        mutex.lock(); argv0Runs.append(([argv0] + arguments).joined(separator: " ")); mutex.unlock()
        return try runTool(tool, argv0: argv0, arguments, environment: environment)
    }

    /// Each `run(argv0:)`, as its command line.
    private(set) var argv0Runs: [String] = []

    private var hostStatusFailure: String?
    private var afterHostStatus: (@Sendable () -> Void)?

    /// Tests: `klav extension host-status` fails with this message (nil: runs).
    func failHostStatus(_ message: String?) { mutex.lock(); hostStatusFailure = message; mutex.unlock() }
    /// Tests: runs after each `host-status` has read the browsers and
    /// before its answer goes back (a slow read).
    func afterEachHostStatus(_ body: (@Sendable () -> Void)?) { mutex.lock(); afterHostStatus = body; mutex.unlock() }

    /// Files whose contents `probeCLIs` refused to read (`SampleSafety`).
    private(set) var refusedReads: [String] = []

    /// Reads another `klav`'s file, and cargo's record beside it, only in a
    /// test folder: one on the person's real PATH or in their home is only
    /// looked for, never read (`SampleSafety`).
    func probeCLIs(_ candidates: [String], appCLI: String, contents: Bool) -> [String: BuildMarker.Probe] {
        let jobs = candidates.map { path -> (path: String, contents: Bool) in
            guard contents, SampleSafety.problem(tool: URL(fileURLWithPath: path)) != nil else { return (path, contents) }
            mutex.lock(); refusedReads.append(path); mutex.unlock()
            return (path, false)
        }
        return reader.probe(jobs, appCLI: appCLI)
    }

    /// Its own reader, so one test's cache never answers for another's.
    let reader: BuildMarker.Reader

    /// Tests: browsers reported as installed apps on this Mac (nil: show
    /// every browser whose data folder exists under the test home).
    private var installedSet: Set<String>?
    func setInstalledBrowsers(_ browsers: Set<String>?) { mutex.lock(); installedSet = browsers; mutex.unlock() }
    func installedBrowsers() -> Set<String>? { mutex.lock(); defer { mutex.unlock() }; return installedSet }

    func executable(of pid: Int32) -> String? { mutex.lock(); defer { mutex.unlock() }; return other }

    func refusal(for paths: InstallPaths) -> String? { SampleSafety.problem(paths: paths) }
}

/// What keeps the sample vault off the person's real home (review of PR
/// #230): `klav` and the setup run there only on test folders, outside the
/// home folder. `scripts/macos/test.sh` gives the test host fresh ones
/// (`KLAV_HOME`, `KLAV_BROWSER_HOME`, `KLAV_CLI_LINK_DIR`); a run from
/// Xcode without them is refused, not let through.
enum SampleSafety {
    /// The home folder from the user database: `$HOME` can be moved.
    static var realHome: String {
        if let entry = getpwuid(getuid()), let dir = entry.pointee.pw_dir {
            return URL(fileURLWithPath: String(cString: dir)).standardizedFileURL.path
        }
        return FileManager.default.homeDirectoryForCurrentUser.standardizedFileURL.path
    }

    /// `path` is the real home or inside it, as written or once its links
    /// are followed.
    static func inRealHome(_ path: String) -> Bool {
        let home = realHome
        let url = URL(fileURLWithPath: path)
        return [url.standardizedFileURL.path, url.resolvingSymlinksInPath().standardizedFileURL.path]
            .contains { $0 == home || $0.hasPrefix(home + "/") }
    }

    /// Why `klav` may not run with this environment, or nil. `HOME` and
    /// `KLAV_HOME` must be test folders; `CODEX_HOME` and
    /// `CLAUDE_CONFIG_DIR`, which `klav client` follows, too when set.
    static func problem(environment: [String: String]) -> String? {
        for key in ["HOME", "KLAV_HOME"] {
            guard let value = environment[key], value.hasPrefix("/") else {
                return "The sample vault runs klav only on a test folder, and \(key) isn’t one: set KLAV_HOME and KLAV_BROWSER_HOME outside your home folder."
            }
        }
        for key in ["HOME", "KLAV_HOME", "CODEX_HOME", "CLAUDE_CONFIG_DIR"] {
            guard let value = environment[key], !value.isEmpty else { continue }
            if !value.hasPrefix("/") || inRealHome(value) {
                return "The sample vault doesn’t run klav on your real home (\(key) is \(value)): set KLAV_HOME and KLAV_BROWSER_HOME outside your home folder."
            }
        }
        return nil
    }

    /// Why the sample may not run or read this program, or nil: only one
    /// in a test folder, never in the real home, in a directory of the
    /// real PATH (the person's own `klav`, `/usr/local/bin/klav`) or in an
    /// Applications folder, as written or once its links are followed.
    static func problem(tool: URL) -> String? {
        let real = Set(InstallPaths.searchPath(home: URL(fileURLWithPath: realHome)).map { $0.standardizedFileURL.path })
        for url in [tool.standardizedFileURL, tool.resolvingSymlinksInPath().standardizedFileURL] {
            let dir = url.deletingLastPathComponent().path
            if inRealHome(url.path) || real.contains(dir) || url.path.hasPrefix("/Applications/") {
                return "The sample vault doesn’t run or read \(url.path): only programs in a test folder."
            }
        }
        return nil
    }

    /// Why the setup may not touch these places, or nil: the home, the
    /// `KLAV_HOME` and the link's folder must be test folders, not the
    /// person's nor a directory of the real PATH (`/usr/local/bin`).
    static func problem(paths: InstallPaths) -> String? {
        if inRealHome(paths.userHome.path) || inRealHome(paths.klavHome.path) {
            return "The sample vault sets nothing up on your real home: set KLAV_HOME and KLAV_BROWSER_HOME outside your home folder."
        }
        let link = paths.linkDirectory.standardizedFileURL.path
        let real = Set(InstallPaths.searchPath(home: URL(fileURLWithPath: realHome)).map { $0.standardizedFileURL.path })
        if inRealHome(link) || real.contains(link) {
            return "The sample vault doesn’t link klav in \(link): set KLAV_CLI_LINK_DIR to a test folder."
        }
        return nil
    }
}

extension MacModel {
    static func sample(_ engine: SampleEngine) -> MacModel {
        MacModel(engine: engine, accounts: SampleAccounts(engine: engine))
    }
}

// MARK: - The sample's import (ADR 0024, ADR 0055 layer 2)

/// What a sample import holds, read roughly as klav-import reads it: each
/// file's format and entries (title, user name, site, kind), never a value.
private struct SampleImport {
    struct Entry {
        var title: String
        var username: String?
        var host: String?
        var kind: Kind
    }

    private(set) var files: [ImportFileInfo] = []
    private(set) var entries: [Entry] = []

    var added: ImportAddedInfo {
        ImportAddedInfo(session: "sample-import", partial: false, files: files,
                        entries: UInt32(entries.count), passkeys: 0, missing: [])
    }

    mutating func add(name: String, data: Data) throws {
        guard let text = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
              !text.isEmpty else {
            throw KlavError.Invalid(message: "\(name): the file is not text, a .1pux or a PNG")
        }
        let read: (format: String, entries: [Entry])
        if text.hasPrefix("otpauth-migration://") || text.hasPrefix("otpauth://") {
            read = ("Google Authenticator", Self.codes(text))
        } else if text.hasPrefix("{") {
            read = ("Bitwarden", try Self.bitwarden(data, name: name))
        } else {
            read = try Self.csv(text, name: name)
        }
        files.append(ImportFileInfo(name: name, format: read.format, items: UInt32(read.entries.count),
                                    skipped: [], notes: [], moreRemarks: 0, passkeys: 0))
        entries += read.entries
    }

    /// One row per entry: merged into a live item of the same kind, site
    /// and user name, or new.
    func rows(against live: [ItemInfo]) -> [ImportRowInfo] {
        entries.map { entry in
            let match = live.first { info in
                info.kind == entry.kind && entry.host != nil && info.username == entry.username
                    && info.urls.contains { Self.host($0) == entry.host }
            }
            if let match {
                return ImportRowInfo(title: entry.title, kind: entry.kind, username: entry.username, host: entry.host,
                                     action: "merge", target: match.title, changes: ["password_replaced"],
                                     sitesAdded: [])
            }
            return ImportRowInfo(title: entry.title, kind: entry.kind, username: entry.username, host: entry.host,
                                 action: "new", target: entry.title, changes: [], sitesAdded: [])
        }
    }

    private static func host(_ url: String?) -> String? {
        guard let url, !url.isEmpty else { return nil }
        return displayHost(url.contains("://") ? url : "https://\(url)")
    }

    /// A browser's or Bitwarden's CSV: the header names the columns.
    private static func csv(_ text: String, name: String) throws -> (format: String, entries: [Entry]) {
        func cells(_ line: Substring) -> [String] {
            line.split(separator: ",", omittingEmptySubsequences: false)
                .map { $0.trimmingCharacters(in: CharacterSet(charactersIn: "\" ")) }
        }
        let lines = text.split(whereSeparator: \.isNewline)
        let header = lines.first.map { cells($0).map { $0.lowercased() } } ?? []
        func column(_ names: String...) -> Int? { names.lazy.compactMap { header.firstIndex(of: $0) }.first }
        guard let urlAt = column("url", "login_uri") else {
            throw KlavError.Invalid(message: "\(name): the file is not an export Klav knows")
        }
        let titleAt = column("name", "title"), userAt = column("username", "login_username")
        let format = header.contains("login_uri") ? "Bitwarden (CSV)"
            : header.contains("httprealm") ? "Firefox"
            : header.contains("otpauth") ? "Safari"
            : "Chrome"
        let entries = lines.dropFirst().compactMap { line -> Entry? in
            let row = cells(line)
            func at(_ index: Int?) -> String? {
                guard let index, index < row.count, !row[index].isEmpty else { return nil }
                return row[index]
            }
            let host = Self.host(at(urlAt))
            guard let title = at(titleAt) ?? host else { return nil }
            return Entry(title: title, username: at(userAt), host: host, kind: .login)
        }
        return (format, entries)
    }

    /// Bitwarden's .json: its items with their names, user names and sites.
    private static func bitwarden(_ data: Data, name: String) throws -> [Entry] {
        guard let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let items = root["items"] as? [[String: Any]] else {
            throw KlavError.Invalid(message: "\(name): the file is not an export Klav knows")
        }
        return items.compactMap { item in
            guard let title = item["name"] as? String else { return nil }
            let login = item["login"] as? [String: Any]
            let uri = (login?["uris"] as? [[String: Any]])?.first?["uri"] as? String
            return Entry(title: title, username: login?["username"] as? String, host: host(uri), kind: .login)
        }
    }

    /// `otpauth://totp/Issuer:account?…` links, one per line; a migration
    /// link stands for one code.
    private static func codes(_ text: String) -> [Entry] {
        text.split(whereSeparator: \.isNewline).enumerated().map { index, line in
            let label = URLComponents(string: String(line))?.path.trimmingCharacters(in: CharacterSet(charactersIn: "/")) ?? ""
            let parts = label.split(separator: ":", maxSplits: 1).map(String.init)
            let title = parts.first.flatMap { $0.isEmpty ? nil : $0 } ?? "Code \(index + 1)"
            return Entry(title: title, username: parts.count > 1 ? parts[1] : nil, host: nil, kind: .totp)
        }
    }
}

/// Export files for the screenshots of «Import» (`-KlavImportStep`): made
/// up, with made-up passwords the sample never keeps.
enum ImportSamples {
    static let chrome: (name: String, data: Data) = ("Chrome Passwords.csv", Data("""
    name,url,username,password,note
    GitHub,https://github.com/login,ana-dev,sample-gh-Vx7q,
    Fastmail,https://app.fastmail.com,ana@example.com,sample-fm-29Lm,
    Linear,https://linear.app,ana@example.com,sample-li-Q8rt,
    Figma,https://www.figma.com,ana@example.com,sample-fi-K2pw,
    Notion,https://www.notion.so,ana.lopez,sample-no-77xa,
    Vercel,https://vercel.com,ana-dev,sample-ve-Z3cd,
    Hacker News,https://news.ycombinator.com,analopez,sample-hn-Lp0q,
    """.utf8))
}

// MARK: - The proxy on this Mac (ADR 0036 E3.5, layer 11)

extension SampleEngine {
    /// Locked or not: the socket never goes through klavd.
    func localProxy() -> LocalProxyState {
        mutex.lock(); defer { mutex.unlock() }
        return localProxyState
    }

    func localProxyRevoke(sandboxId: String?) throws -> LocalRevokeInfo {
        mutex.lock(); defer { mutex.unlock() }
        localRevokeCalls.append(sandboxId ?? "all")
        guard case .running(var info) = localProxyState else {
            throw KlavError.NotFound(message: "No credential proxy runs on this Mac.")
        }
        let ended = info.sandboxes.filter { sandboxId == nil || $0.sandboxId == sandboxId }.map(\.sandboxId)
        if let sandboxId, ended.isEmpty {
            throw KlavError.NotFound(message: "this proxy has no live sandbox with that ID: \(sandboxId)")
        }
        info.sandboxes.removeAll { ended.contains($0.sandboxId) }
        localProxyState = .running(info: info)
        return LocalRevokeInfo(revoked: ended, logged: true)
    }
}

extension SandboxSamples {
    /// The account's proxy, running on this Mac, with two live sandboxes.
    static var localProxy: LocalProxyInfo {
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        return LocalProxyInfo(
            proxyId: proxy, port: 8790, localCalls: true, channel: true, mcpGateway: true,
            mcpProfiles: ["maple"],
            sandboxes: [
                LocalSandboxInfo(sandboxId: "ad1e2f3a-4b5c-4d6e-7f8a-9b0c1d2e3f4a", issuerId: t3code,
                                 label: "chat-123", profiles: ["northflank", "maple"],
                                 issuedMs: now - 3_600_000, expiresMs: now + 6 * 3_600_000,
                                 claimed: true, connected: true, lastSeenMs: now - 60_000),
                LocalSandboxInfo(sandboxId: "b7c8d9e0-1f2a-4b3c-8d4e-5f6a7b8c9d0e", issuerId: t3code,
                                 label: "chat-124", profiles: ["northflank"],
                                 issuedMs: now - 600_000, expiresMs: now + 7 * 3_600_000,
                                 claimed: false, connected: false, lastSeenMs: nil),
            ],
            unsentEnds: 0)
    }
}

// MARK: - Private bridges (ADR 0058, layer 7)

/// The sample's bridges: what `klav bridge ls` shows of an account with
/// one on this Mac and one under systemd on the home network.
enum BridgeSamples {
    static let mac = "6f1d2c3b-8a94-4e57-b1c2-0d3e4f5a6b7c"
    static let homeLan = "9c8b7a6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
    static let oldNas = "3a4b5c6d-7e8f-4091-a2b3-c4d5e6f7a8b9"

    static var bridges: [BridgeInfo] {
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        let day: Int64 = 86_400_000
        let ollama = BridgeProfileInfo(profile: "ollama", target: "ollama", kind: "http", tls: "none", sni: nil,
                                       authNone: true, itemId: nil, host: "ollama.localhost", requestTimeoutSecs: 300)
        let qwen = BridgeProfileInfo(profile: "qwen4", target: "qwen4", kind: "http", tls: "none", sni: nil,
                                     authNone: true, itemId: nil, host: "qwen4.lan", requestTimeoutSecs: 300)
        let cliproxy = BridgeProfileInfo(profile: "cliproxy", target: "cliproxy", kind: "http", tls: "pinned-spki",
                                         sni: "cliproxy.lan", authNone: false, itemId: "i-nf", host: "cliproxy.lan",
                                         requestTimeoutSecs: 300)
        return [
            BridgeInfo(id: mac, name: "Ana’s MacBook Pro", state: .active,
                       pairingWords: "amber canyon velvet orbit maple tide", proxyId: SandboxSamples.proxy,
                       proxy: "klav-proxy", label: nil, listed: true, targets: ["ollama", "postgres"], maxStreams: 64,
                       profiles: [ollama], createdAtMs: now - 3 * day, approvedAtMs: now - 3 * day, revokedAtMs: nil),
            BridgeInfo(id: homeLan, name: "home-lan", state: .active,
                       pairingWords: "quartz ember lantern harbor willow drift", proxyId: SandboxSamples.proxy,
                       proxy: "klav-proxy", label: "home-lan", listed: true, targets: ["cliproxy", "qwen4"],
                       maxStreams: 64, profiles: [cliproxy, qwen], createdAtMs: now - 12 * day,
                       approvedAtMs: now - 12 * day, revokedAtMs: nil),
            BridgeInfo(id: oldNas, name: "old-nas", state: .revoked,
                       pairingWords: "cedar pebble falcon meadow ripple stone", proxyId: SandboxSamples.proxy,
                       proxy: "klav-proxy", label: nil, listed: false, targets: [], maxStreams: nil, profiles: [],
                       createdAtMs: now - 40 * day, approvedAtMs: now - 40 * day, revokedAtMs: now - 20 * day),
        ]
    }

    /// The sample's `targets.json.mac`: not a MAC, a tag the sample can
    /// recognize (the sample has no keychain).
    static func tag(_ json: String) -> Data {
        Data([0x01]) + Data(String(json.hashValue, radix: 16).utf8.prefix(32))
    }
}

extension SampleEngine {
    func bridges() throws -> BridgeListInfo {
        try locked {
            let listed = sampleBridges.map { bridge -> BridgeInfo in
                var shown = bridge
                if bridge.state == .active && (pausedBridges.contains(bridge.id) || pauses.contains { $0.agentId == bridge.id }) {
                    shown.state = .paused
                }
                return shown
            }
            return BridgeListInfo(privateBridges: true, proxyId: SandboxSamples.proxy, proxy: "klav-proxy",
                                  hosted: false, bridges: listed, warnings: [])
        }
    }

    func bridgePairPreview(input: BridgePairInput) throws -> BridgePairPreviewInfo {
        try locked {
            BridgePairPreviewInfo(bridgeId: input.agentId, name: input.name, pairingWords: input.words,
                                  proxyId: SandboxSamples.proxy, proxy: "klav-proxy",
                                  proxyUrl: "tls://a7c1e2f90.proxy.klav.dev:443", registers: true, targets: input.targets,
                                  turnsPrivateBridgesOn: false, needsEveryDeviceUpdated: false, warnings: [])
        }
    }

    func pairBridgeWithPassword(input: BridgePairInput, everyDeviceUpdated: Bool,
                                password: String?) throws -> BridgePairResultInfo {
        try presence(true, password)
        return try locked {
            bridgeCalls.append("pair \(input.agentId)")
            sampleBridges.removeAll { $0.id == input.agentId }
            let now = Self.now
            sampleBridges.insert(BridgeInfo(id: input.agentId, name: input.name, state: .active, pairingWords: input.words,
                                            proxyId: SandboxSamples.proxy, proxy: "klav-proxy", label: nil, listed: true,
                                            targets: [], maxStreams: 64, profiles: [], createdAtMs: now,
                                            approvedAtMs: now, revokedAtMs: nil), at: 0)
            let descriptor = BridgeDescriptorInfo(bridgeId: input.agentId, proxyId: SandboxSamples.proxy,
                                                  proxyUrl: "tls://a7c1e2f90.proxy.klav.dev:443",
                                                  proxyPin: String(repeating: "ab", count: 32),
                                                  descriptor: "kbr1_sample")
            return BridgePairResultInfo(bridgeId: input.agentId, name: input.name, descriptor: descriptor,
                                        targetsAdded: false, grantError: nil, notes: [])
        }
    }

    /// As klav-client's gate: the first bridge in the proxy's grant makes
    /// it a `v: 7` grant older Klav apps can't read, so a change that
    /// widens needs the person's word that every device and proxy is
    /// updated. The sample has another device, so it always may.
    private var bridgesFirst: Bool { !sampleBridges.contains(where: \.listed) }

    func bridgeChangePreview(change: BridgeChangeInput) throws -> BridgeChangePreviewInfo {
        try locked {
            let (bridgeId, after, profile) = sampleChange(change)
            let before = sampleBridges.first { $0.id == bridgeId }?.targets ?? []
            return BridgeChangePreviewInfo(
                proxyId: SandboxSamples.proxy, proxy: "klav-proxy", first: false, pairingWords: SampleCredentialProxy.ownWords,
                baseVersion: 7, bridgeId: bridgeId, bridge: sampleBridges.first { $0.id == bridgeId }?.name,
                targetsBefore: before, targetsAfter: after ?? before, profile: profile, profileHost: profile.map { "\($0).localhost" },
                profilesRemoved: [], itemsRemoved: [], issuersLosing: [], widens: Self.widens(change),
                turnsPrivateBridgesOn: false, needsEveryDeviceUpdated: Self.widens(change) && bridgesFirst, warnings: [])
        }
    }

    func applyBridgeChangeWithPassword(change: BridgeChangeInput, baseVersion: UInt64, everyDeviceUpdated: Bool,
                                       shownWords: String?, password: String?) throws -> BridgeChangeResultInfo {
        let first = try locked { Self.widens(change) && bridgesFirst }
        if first && !everyDeviceUpdated {
            throw KlavError.Invalid(message: "older Klav apps can't read a grant with private bridges. Then confirm that every device is updated")
        }
        try presence(Self.widens(change), password)
        return try locked {
            let (bridgeId, after, _) = sampleChange(change)
            if let index = sampleBridges.firstIndex(where: { $0.id == bridgeId }), let after {
                sampleBridges[index].targets = after
                sampleBridges[index].listed = !after.isEmpty
            }
            bridgeCalls.append("change \(Self.name(change))")
            return BridgeChangeResultInfo(granted: true, complete: true, grantVersion: baseVersion + 1, failed: nil)
        }
    }

    func revokeBridge(bridgeId: String) throws -> BridgeRevokeInfo {
        try locked {
            bridgeCalls.append("revoke \(bridgeId)")
            guard let index = sampleBridges.firstIndex(where: { $0.id == bridgeId }) else {
                throw KlavError.NotFound(message: "no bridge \(bridgeId)")
            }
            let removed = sampleBridges[index].profiles.map(\.profile)
            sampleBridges[index].state = .revoked
            sampleBridges[index].listed = false
            sampleBridges[index].targets = []
            sampleBridges[index].profiles = []
            sampleBridges[index].revokedAtMs = Self.now
            pausedBridges.remove(bridgeId)
            return BridgeRevokeInfo(bridgeId: bridgeId, revoked: true, removedFromGrant: true,
                                    profilesRemoved: removed, grantError: nil, grantNote: nil)
        }
    }

    /// As klav-client's `expose_state`: no grant yet, no profile yet, a
    /// target reached without a credential, already listed, or the grant
    /// widens.
    func bridgeExposeCheck(bridgeId: String, targets: [String]) throws -> BridgeExposeStateInfo {
        try locked {
            if proxyNotApproved { return .noGrantYet }
            if proxyHoldsNoProfile { return .noProfileYet }
            let bridge = sampleBridges.first { $0.id == bridgeId }
            if let bridge, bridge.profiles.contains(where: { $0.authNone && targets.contains($0.target) }) {
                return .listedWithoutCredential
            }
            let listed = bridge?.targets ?? []
            return targets.allSatisfy(listed.contains) ? .alreadyListed : .widens
        }
    }

    /// As klavd's `bridge_targets_check`: what signing would ask, in its
    /// words, asking and signing nothing.
    func checkBridgeTargets(targetsJson: String) throws -> BridgeTargetsCheckInfo {
        try locked {
            let file = try JSONDecoder().decode(BridgeTargetsFile.self, from: Data(targetsJson.utf8))
            let before: BridgeTargetsOnDiskInfo
            var named = file.targets
            var unverified: String?
            if targetsOnDiskUnverified {
                before = .unverified
                unverified = "its targets.json.mac doesn't match it"
            } else if let onDisk = targetsOnDisk {
                before = .verified
                let old = (try? JSONDecoder().decode(BridgeTargetsFile.self, from: Data(onDisk.utf8)))?.targets ?? []
                named = file.targets.filter { t in
                    !old.contains { b in
                        b.name == t.name && b.kind == t.kind && b.addr == t.addr && b.requireTls == t.requireTls
                            && t.maxStreams <= b.maxStreams && (b.enabled || !t.enabled)
                    }
                }
            } else {
                before = .nothing
            }
            let asks = before != .verified || !named.isEmpty
            let items = named.map { $0.enabled ? "\($0.name) (\($0.addr))" : "\($0.name) (\($0.addr), turned off)" }
            var prompt: String?
            if asks {
                let list = items.count > 1 ? items.dropLast().joined(separator: ", ") + " and " + items.last! : items.first ?? ""
                prompt = "let the private bridge on this Mac reach \(list)"
                    + (before == .unverified ? " (its targets file on this Mac couldn’t be verified, so every service in the new file is named)" : "")
            }
            return BridgeTargetsCheckInfo(before: before, unverified: unverified, asks: asks,
                                          named: asks ? named.map { BridgeNamedTargetInfo(name: $0.name, addr: $0.addr, enabled: $0.enabled) } : [],
                                          prompt: prompt)
        }
    }

    /// As klavd: Touch ID, unless the file it reads on disk verifies and
    /// the new one strictly takes targets away from it. The app names no
    /// previous file.
    func signBridgeTargetsWithPassword(targetsJson: String, password: String?) throws -> BridgeTargetsMacInfo {
        let (narrows, unverified) = try locked { () -> (Bool, String?) in
            if targetsOnDiskUnverified { return (false, "its targets.json.mac doesn't match it") }
            guard let onDisk = targetsOnDisk else { return (false, nil) }
            return (Self.narrows(from: onDisk, to: targetsJson), nil)
        }
        try presence(!narrows, password)
        return try locked {
            bridgeCalls.append(narrows ? "sign narrowed" : unverified == nil ? "sign asked" : "sign asked unverified")
            targetsOnDisk = targetsJson
            targetsOnDiskUnverified = false
            let file = try? JSONDecoder().decode(BridgeTargetsFile.self, from: Data(targetsJson.utf8))
            return BridgeTargetsMacInfo(mac: BridgeSamples.tag(targetsJson),
                                        targets: (file?.enabled ?? []).map { "\($0.name) (\($0.addr))" },
                                        unverified: unverified)
        }
    }

    /// What a change does to its bridge's targets, and the profile it
    /// writes.
    private func sampleChange(_ change: BridgeChangeInput) -> (String?, [String]?, String?) {
        func targets(_ id: String) -> [String] { sampleBridges.first { $0.id == id }?.targets ?? [] }
        switch change {
        case .expose(let id, let added, _):
            return (id, Array(Set(targets(id) + added)).sorted(), nil)
        case .unexpose(let id, let removed):
            return (id, targets(id).filter { !removed.contains($0) }, nil)
        case .remove(let id):
            return (id, [], nil)
        case .authNone(let profile):
            return (profile.bridgeId, Array(Set(targets(profile.bridgeId) + [profile.target])).sorted(), profile.profile)
        case .removeProfile:
            return (nil, nil, nil)
        }
    }

    private static func widens(_ change: BridgeChangeInput) -> Bool {
        switch change {
        case .expose, .authNone: return true
        case .unexpose, .remove, .removeProfile: return false
        }
    }

    private static func name(_ change: BridgeChangeInput) -> String {
        switch change {
        case .expose: return "expose"
        case .unexpose: return "unexpose"
        case .remove: return "remove"
        case .authNone: return "auth-none"
        case .removeProfile: return "remove-profile"
        }
    }

    /// klavd's rule (`bridge_mac::narrows`): every target of the new file
    /// is in the old one, the same, with no more streams, and on there if
    /// it is on here. Only disabling, removing or fewer streams narrows.
    static func narrows(from previous: String, to next: String) -> Bool {
        let decoder = JSONDecoder()
        guard let before = try? decoder.decode(BridgeTargetsFile.self, from: Data(previous.utf8)),
              let after = try? decoder.decode(BridgeTargetsFile.self, from: Data(next.utf8)) else { return false }
        return after.targets.allSatisfy { t in
            before.targets.contains { b in
                b.name == t.name && b.kind == t.kind && b.addr == t.addr && b.requireTls == t.requireTls
                    && t.maxStreams <= b.maxStreams && (b.enabled || !t.enabled)
            }
        }
    }
}

// MARK: - The MCP gateway (ADR 0049, layer 6)

extension SampleEngine {
    func mcpServers() throws -> McpServersInfo {
        try locked {
            readCounts[.mcpServers, default: 0] += 1
            if let error = mcpServersFail { throw error }
            let maple = McpServerInfo(
                profile: "maple", itemId: "i-maple", title: "Maple", upstream: "https://api.maple.dev",
                endpoint: "/mcp", localUrl: "http://127.0.0.1:8790/maple/mcp",
                toolsAllow: ["get_*", "list_*", "query_*", "search_*", "find_*", "inspect_*"],
                toolsAsk: ["create_*", "update_*", "delete_*", "manage_*"],
                toolsDeny: ["create_api_key", "update_role"],
                clients: ["claude-code", "codex"])
            let cloudflare = McpServerInfo(
                profile: "cloudflare", itemId: "i-cf", title: "Cloudflare", upstream: "https://mcp.cloudflare.com",
                endpoint: "/mcp", localUrl: "http://127.0.0.1:8790/cloudflare/mcp",
                toolsAllow: ["list_*", "get_*"], toolsAsk: ["purge_*"], toolsDeny: [], clients: [])
            return McpServersInfo(
                gatewayOn: mcpGatewayOn,
                needsUpdateWarning: !mcpGatewayOn && mcpNeedsUpdateWarning,
                proxy: mcpNeedsUpdateWarning ? "klav-proxy" : nil,
                servers: mcpGatewayOn ? [maple, cloudflare] + addedMcpServers : [],
                localClients: mcpGatewayOn
                    ? [McpLocalClientInfo(name: "claude-code", profiles: ["maple"]),
                       McpLocalClientInfo(name: "codex", profiles: ["maple"])]
                    : [],
                problems: [])
        }
    }

    func turnMcpGatewayOnWithPassword(everyDeviceUpdated: Bool, password: String?) throws -> Bool {
        // As klavd: the word is asked only when something older may be on
        // the account.
        let nothingOlder = try locked { mcpGatewayOn || !mcpNeedsUpdateWarning }
        guard everyDeviceUpdated || nothingOlder else {
            throw KlavError.Invalid(message: "Update Klav on every device first, then confirm it.")
        }
        try presence(true, password)
        return try locked {
            mcpGatewayOn = true
            return true
        }
    }
}

// MARK: - Klav Cloud's proxy in the sample (ADR 0051, layer 5)

extension SampleEngine {
    func hostedProxy() throws -> HostedProxyInfo {
        try locked { cloudProxyInfo }
    }

    func hostedProxyActWithPassword(action: HostedProxyAction, password: String?) throws -> HostedProxyOutcomeInfo {
        try presence(true, password)
        return try locked {
            switch action {
            case .use:
                guard cloudProxyInfo.state == .notUsed, cloudProxyInfo.entitled == true else {
                    throw KlavError.Invalid(message: "the account already uses Klav Cloud's proxy")
                }
                // As klavd: enrolled, attested and named the proxy, its agent
                // pending until its first credential (what Omar hit).
                cloudProxyInfo = SampleCloud.verified(agent: "6f1c", credentials: 0)
                sampleProxy.cloud = []
                sampleProxy.cloudVersion = 0
                agentList.removeAll { $0.id == "6f1c" }
                agentList.append(SampleCloud.pendingAgent("6f1c", now: Self.now))
                return HostedProxyOutcomeInfo(info: cloudProxyInfo, notes: [])
            case .stop:
                guard cloudProxyInfo.state != .notUsed else {
                    throw KlavError.Invalid(message: "the account doesn't use Klav Cloud's proxy")
                }
                let held = cloudProxyInfo.credentials
                cloudProxyInfo = SampleCloud.notUsed()
                sampleProxy.cloud = []
                if let i = agentList.firstIndex(where: { $0.credentialProxy && $0.name == "klav-cloud-proxy" }) {
                    agentList[i].status = "revoked"
                    agentList[i].credentialProxy = false
                }
                return HostedProxyOutcomeInfo(info: cloudProxyInfo, notes: held > 0
                    ? ["rotate these provider tokens at each provider: Klav can't do it for you (ADR 0036 §18): Northflank"]
                    : [])
            case .reset:
                // The old issuers keep their role but lose the channel.
                sampleIssuers = []
                cloudProxyInfo = SampleCloud.verified(agent: "9a2e",
                                                      credentials: UInt32(max(sampleProxy.cloud.count, 1)))
                return HostedProxyOutcomeInfo(info: cloudProxyInfo,
                                              notes: ["shared with the new agent: Northflank"])
            }
        }
    }
}

// MARK: - Sharing a credential with the proxy (ADR 0036 §2, §7)

/// What the sample account's proxies hold, without a value.
struct SampleCredentialProxy {
    /// The own proxy, `klav-proxy`, waits for its first credential.
    var ownPending: Bool
    var own: [ProxyCredentialRowInfo]
    var ownVersion: UInt64
    var cloud: [ProxyCredentialRowInfo]
    var cloudVersion: UInt64
    /// No agent of the account holds an item one by one yet: the next
    /// share breaks older devices, so it needs the person's word.
    var firstOnAccount: Bool
    /// The own proxy's six words.
    static let ownWords = "orbit lantern maple quartz ember tide"

    static let northflank = ProxyCredentialRowInfo(itemId: "i-nf", title: "Northflank", profile: "northflank",
                                                   upstream: "https://api.northflank.com")
    static let maple = ProxyCredentialRowInfo(itemId: "i-maple", title: "Maple", profile: "maple",
                                              upstream: "https://api.maple.dev")
    /// Git over HTTPS, and the GitHub API (`-KlavSampleGitHub`).
    static let githubGit = ProxyCredentialRowInfo(itemId: "i-gh", title: "GitHub", profile: "github-git",
                                                  upstream: "https://github.com")
    static let githubApi = ProxyCredentialRowInfo(itemId: "i-gh-api", title: "GitHub API token", profile: "github",
                                                  upstream: "https://api.github.com")
    /// A second Git profile on github.com (`ungranted`): the person picks one.
    static let githubAcme = ProxyCredentialRowInfo(itemId: "i-gh-acme", title: "GitHub (acme)", profile: "github-acme",
                                                   upstream: "https://github.com")

    /// The own proxy's GitHub profiles for `-KlavSampleGitHub`.
    static func github(_ scenario: String?) -> [ProxyCredentialRowInfo] {
        switch scenario {
        case "granted": return [githubGit, githubApi]
        case "ungranted": return [githubGit, githubAcme, githubApi]
        case "api": return [githubApi]
        default: return []
        }
    }

    /// The sample's sandbox issuers: t3code, and for `-KlavSampleGitHub`
    /// its GitHub profiles (and, with `granted`, a paused namesake; with
    /// `ungranted`, a namesake and a paused issuer, none with a Git profile).
    static func issuers(github scenario: String?) -> [ProxyIssuerRowInfo] {
        var t3code = ProxyIssuerRowInfo(agentId: SandboxSamples.t3code, name: "t3code", profiles: ["northflank"],
                                        url: "tls://proxy-fly.example:9443", maxTtlSecs: 8 * 3_600, maxLive: 3,
                                        active: true)
        if scenario == "ungranted" {
            t3code.profiles += [githubApi.profile].compactMap { $0 }
            let namesake = ProxyIssuerRowInfo(agentId: SandboxSamples.runner, name: "t3code", profiles: ["maple"],
                                              url: "tls://proxy-fly.example:9443", maxTtlSecs: 3_600, maxLive: 1,
                                              active: true)
            let paused = ProxyIssuerRowInfo(agentId: SandboxSamples.writer, name: "ci-runner", profiles: ["northflank"],
                                            url: "tls://proxy-fly.example:9443", maxTtlSecs: 3_600, maxLive: 2,
                                            active: true, paused: true)
            return [t3code, namesake, paused]
        }
        t3code.profiles += github(scenario).compactMap(\.profile)
        guard scenario == "granted" else { return [t3code] }
        let namesake = ProxyIssuerRowInfo(agentId: SandboxSamples.runner, name: "t3code", profiles: ["github-git"],
                                          url: "tls://proxy-fly.example:9443", maxTtlSecs: 3_600, maxLive: 1,
                                          active: true, paused: true)
        return [t3code, namesake]
    }

    init(ownPending: Bool, cloudHolds: Bool, firstOnAccount: Bool = false, github: String? = nil) {
        self.ownPending = ownPending
        own = ownPending ? [] : [Self.northflank, Self.maple] + Self.github(github)
        ownVersion = ownPending ? 0 : 2
        cloud = cloudHolds ? [Self.northflank] : []
        cloudVersion = cloudHolds ? 1 : 0
        self.firstOnAccount = firstOnAccount
    }
}

extension SampleEngine {
    func credentialProxy() throws -> CredentialProxyInfo {
        try locked {
            readCounts[.credentialProxy, default: 0] += 1
            return proxyNow()
        }
    }

    /// Called with the lock held.
    private func proxyNow() -> CredentialProxyInfo {
        let hosted = cloudProxyInfo
        if hosted.state == .notUsed {
            if sandboxScenario == "none" {
                return CredentialProxyInfo(mode: .none, agentId: nil, agentName: nil, pending: false,
                                           canShare: false, credentials: [], issuers: [], hosted: hosted)
            }
            return CredentialProxyInfo(mode: .own, agentId: SandboxSamples.proxy, agentName: "proxy-fly",
                                       pending: sampleProxy.ownPending, canShare: true, credentials: sampleProxy.own,
                                       issuers: sampleIssuers, hosted: hosted)
        }
        return CredentialProxyInfo(mode: .klav, agentId: hosted.agentId, agentName: "klav-cloud-proxy",
                                   pending: sampleProxy.cloud.isEmpty, canShare: hosted.state == .verified,
                                   credentials: sampleProxy.cloud, issuers: sampleIssuers, hosted: hosted)
    }

    func proxyGrantPreview(itemId: String, spec: ProxyGrantSpecInput) throws -> ProxyGrantPreviewInfo {
        try locked { try previewNow(itemId: itemId, spec: spec) }
    }

    /// klav-client's checks, as far as the sample needs them. Called with
    /// the lock held.
    private func previewNow(itemId: String, spec: ProxyGrantSpecInput) throws -> ProxyGrantPreviewInfo {
        let proxy = proxyNow()
        guard proxy.canShare else {
            throw KlavError.Invalid(message: "Klav Cloud's proxy couldn't be verified: nothing new is shared with it")
        }
        let item = try sample(itemId).info
        if spec.field == nil, item.kind != .login, item.kind != .apiKey {
            throw KlavError.Invalid(message: "\"\(item.title)\" is neither a login nor an API key, so it has no main secret: name the field that holds the value with --field")
        }
        guard spec.methods.count + spec.askMethods.count <= ShareDraft.maxMethods else {
            throw KlavError.Invalid(message: "at most 4 methods per credential")
        }
        let host = URL(string: spec.upstream)?.host ?? spec.upstream
        let held = proxy.mode == .own ? sampleProxy.own : sampleProxy.cloud
        // An MCP profile (ADR 0049 §9): it turns the gateway on, and needs
        // the person's word when something older may be on the account.
        let mcp = spec.mcp
        let turnsMcpGatewayOn = mcp != nil && !mcpGatewayOn
        let mcpFirst = turnsMcpGatewayOn && mcpNeedsUpdateWarning
        var warnings: [String] = []
        if host.hasSuffix("northflank.com") {
            warnings.append("\(host) belongs to Northflank, which also hosts apps: if klav-proxy runs on Northflank, this token could reach the proxy's own service and its key (ADR 0036 §11). Run the proxy elsewhere, or use a token that cannot reach the proxy's project")
        }
        // As klav-client: at most 4 issuers, each an active issuer of the
        // proxy's grant, get the profile in the same grant; one that has it
        // keeps it once, and a paused or unaddressed one gets a warning.
        var asked: [String] = []
        for id in spec.grantToIssuers where !asked.contains(id) { asked.append(id) }
        guard asked.count <= SandboxIssuerPicks.limit else {
            throw KlavError.Invalid(message: "one grant gives its profile to at most 4 sandbox issuers, so the confirmation can name each: give \(spec.profile) to the rest with `klav proxy issuer add`")
        }
        var adding: [String] = []
        for id in asked {
            guard let issuer = proxy.issuers.first(where: { $0.agentId == id }) else {
                throw KlavError.Invalid(message: "agent \(id) is not a sandbox issuer of the proxy, so it can't get the profile \(spec.profile) here: make it one with `klav proxy issuer add` first")
            }
            guard issuer.active else {
                throw KlavError.Invalid(message: "the sandbox issuer \"\(issuer.name)\" is pending: finish making it an issuer with `klav proxy issuer add`, comparing its words, then give it the profile \(spec.profile)")
            }
            guard !issuer.profiles.contains(spec.profile) else { continue }
            adding.append(id)
            if issuer.paused {
                warnings.append("the sandbox issuer \"\(issuer.name)\" is paused: it gets the profile \(spec.profile) with this grant, and its sandboxes can use it once you resume it")
            }
            if issuer.url.isEmpty {
                warnings.append("the sandbox issuer \"\(issuer.name)\" has no address for this proxy in its own grant (`klav proxy use` clears it, or this device can't read that grant): it gets the profile \(spec.profile), but its sandboxes can't reach the proxy until `klav proxy issuer add --url` gives it one")
            }
        }
        let issuersAdding = proxy.issuers.filter { adding.contains($0.agentId) }.map(\.name)
        let issuersKeeping = proxy.issuers.filter { $0.profiles.contains(spec.profile) }.map(\.name)
        return ProxyGrantPreviewInfo(
            agentId: proxy.agentId ?? "", agent: proxy.agentName ?? "",
            first: proxy.mode == .own && proxy.pending, pairingWords: SampleCredentialProxy.ownWords,
            baseVersion: proxy.mode == .own ? sampleProxy.ownVersion : sampleProxy.cloudVersion,
            itemId: item.id, title: item.title, place: "\(item.vault)/\(item.project)",
            site: item.urls.first.flatMap { URL(string: $0)?.host },
            profile: spec.profile, upstream: spec.upstream, header: spec.header, prefix: spec.prefix, field: spec.field,
            hosts: [host], allowedMethods: spec.methods.filter { !spec.askMethods.contains($0) },
            askMethods: spec.askMethods, pathPrefixes: spec.pathPrefixes,
            replaces: held.contains { $0.itemId == item.id },
            needsEveryDeviceUpdated: sampleProxy.firstOnAccount || !spec.tunnelHosts.isEmpty || mcpFirst,
            tunnelHosts: spec.tunnelHosts.map { TunnelHostInfo(host: $0, wildcard: $0.hasPrefix("*.")) },
            tunnelPath: spec.tunnelHosts.isEmpty ? nil : "/tunnel", tunnelsAsk: spec.tunnelsAsk,
            turnsProxyTunnelsOn: !spec.tunnelHosts.isEmpty,
            mcpEndpoint: mcp?.endpoint, mcpHeaders: mcp?.headers ?? [],
            toolsAllow: mcp?.toolsAllow ?? [], toolsAsk: mcp?.toolsAsk ?? [], toolsDeny: mcp?.toolsDeny ?? [],
            turnsMcpGatewayOn: turnsMcpGatewayOn, issuersAdding: issuersAdding, issuersKeeping: issuersKeeping,
            warnings: warnings)
    }

    func proxyGrantWithPassword(itemId: String, spec: ProxyGrantSpecInput, baseVersion: UInt64, shownWords: String?,
                                everyDeviceUpdated: Bool, password: String?) throws -> ProxyGrantReportInfo {
        // As klavd: everything checked again before presence, and nothing
        // shared when what was shown is no longer so.
        let shown = try locked { try previewNow(itemId: itemId, spec: spec) }
        guard shown.baseVersion == baseVersion else {
            throw KlavError.Invalid(message: "the grant of the proxy \"\(shown.agent)\" changed since it was shown (version \(shown.baseVersion)); run it again")
        }
        if shown.first, shownWords != shown.pairingWords {
            throw KlavError.Security(message: "the key of the proxy \"\(shown.agent)\" is not the one whose words were shown; nothing granted. Run it again and compare the words")
        }
        guard !shown.needsEveryDeviceUpdated || everyDeviceUpdated else {
            throw KlavError.Invalid(message: "this is the account's first per-item grant: update every device first, then run it again with --every-device-is-updated")
        }
        try presence(true, password)
        return try locked {
            let row = ProxyCredentialRowInfo(itemId: shown.itemId, title: shown.title, profile: spec.profile,
                                             upstream: spec.upstream)
            let version: UInt64
            if cloudProxyInfo.state == .notUsed {
                sampleProxy.own.removeAll { $0.itemId == row.itemId }
                sampleProxy.own.append(row)
                sampleProxy.ownVersion += 1
                sampleProxy.ownPending = false
                version = sampleProxy.ownVersion
            } else {
                sampleProxy.cloud.removeAll { $0.itemId == row.itemId }
                sampleProxy.cloud.append(row)
                sampleProxy.cloudVersion += 1
                cloudProxyInfo.credentials = UInt32(sampleProxy.cloud.count)
                version = sampleProxy.cloudVersion
            }
            sampleProxy.firstOnAccount = false
            // The issuers asked for get the profile in this same grant.
            for id in spec.grantToIssuers {
                if let i = sampleIssuers.firstIndex(where: { $0.agentId == id }),
                   !sampleIssuers[i].profiles.contains(spec.profile) {
                    sampleIssuers[i].profiles.append(spec.profile)
                }
            }
            // An MCP profile: the gateway is on, and the server is listed.
            if let mcp = spec.mcp {
                mcpGatewayOn = true
                addedMcpServers.removeAll { $0.itemId == shown.itemId || $0.profile == spec.profile }
                addedMcpServers.append(McpServerInfo(
                    profile: spec.profile, itemId: shown.itemId, title: shown.title, upstream: spec.upstream,
                    endpoint: mcp.endpoint, localUrl: "http://127.0.0.1:8790/\(spec.profile)\(mcp.endpoint)",
                    toolsAllow: mcp.toolsAllow, toolsAsk: mcp.toolsAsk, toolsDeny: mcp.toolsDeny, clients: []))
            }
            // Its first credential approves the pending agent.
            if let i = agentList.firstIndex(where: { $0.credentialProxy && $0.status == "pending" }) {
                agentList[i].status = "active"
            }
            proxyGrantCalls.append(itemId)
            return ProxyGrantReportInfo(granted: true, complete: !shareLeavesUnfinished, grantVersion: version,
                                        failed: shareLeavesUnfinished ? "re-issuing the grants that hold its old key stopped" : nil,
                                        notRegranted: shareLeavesUnfinished ? ["deploy-bot: the server did not answer"] : [])
        }
    }

    func proxyRevoke(itemId: String) throws -> ProxyGrantReportInfo {
        try proxyRevokeWithPassword(itemId: itemId, password: nil)
    }

    /// As klavd: only an item the account's proxy holds, Touch ID (or the
    /// master password) before anything changes, then the item leaves the
    /// grant and the grant's version moves on.
    func proxyRevokeWithPassword(itemId: String, password: String?) throws -> ProxyGrantReportInfo {
        let proxy = try locked { proxyNow() }
        guard proxy.mode != .none else { throw KlavError.Invalid(message: "this account has no credential proxy") }
        guard proxy.credentials.contains(where: { $0.itemId == itemId }) else {
            throw KlavError.NotFound(message: "\"\(itemId)\" among the credentials of the proxy \"\(proxy.agentName ?? "")\", and no other agent holds it")
        }
        try presence(true, password)
        return try locked {
            let version: UInt64
            if cloudProxyInfo.state == .notUsed {
                sampleProxy.own.removeAll { $0.itemId == itemId }
                sampleProxy.ownVersion += 1
                version = sampleProxy.ownVersion
            } else {
                sampleProxy.cloud.removeAll { $0.itemId == itemId }
                sampleProxy.cloudVersion += 1
                cloudProxyInfo.credentials = UInt32(sampleProxy.cloud.count)
                version = sampleProxy.cloudVersion
            }
            proxyRevokeCalls.append(itemId)
            return ProxyGrantReportInfo(granted: true, complete: true, grantVersion: version, failed: nil, notRegranted: [])
        }
    }

    // MARK: Sandbox issuers in the sample (ADR 0036 §4)

    private func issuerAgent(_ id: String, name: String) -> AgentItem {
        agentList.first { $0.id == id }
            ?? AgentItem(id: id, name: name, note: nil, status: "active", pairingWords: "",
                         createdAt: Self.now - 86_400_000, expiresAt: 0, projects: [])
    }

    private func issuerSpecNow(_ row: ProxyIssuerRowInfo) -> ProxyIssuerSpecInput {
        ProxyIssuerSpecInput(profiles: row.profiles, url: row.url, maxTtlSecs: row.maxTtlSecs,
                             maxLive: row.maxLive, injectAsk: false)
    }

    func proxyIssuerPreview(agent: String, spec: ProxyIssuerSpecInput) throws -> ProxyIssuerPreviewInfo {
        try locked {
            // An agent that is not an issuer yet becomes one, as
            // `klav proxy issuer add` does: pending or active, never the proxy.
            let listed = sampleIssuers.first(where: { $0.agentId == agent || $0.name == agent })
            let candidate = agentList.first {
                ($0.id == agent || $0.name == agent)
                    && ($0.status == "active" || ($0.status == "pending" && $0.expiresAt > Self.now))
            }
            guard let row = listed ?? candidate.flatMap({ item -> ProxyIssuerRowInfo? in
                guard !item.credentialProxy, grants[item.id]?.readOnly != .proxy else { return nil }
                return ProxyIssuerRowInfo(agentId: item.id, name: item.name, profiles: [], url: "",
                                          maxTtlSecs: 8 * 3_600, maxLive: 3, active: true)
            }) else {
                throw KlavError.Invalid(message: "agent \(agent) cannot be an issuer")
            }
            guard !spec.profiles.isEmpty else { throw KlavError.Invalid(message: "give at least one profile") }
            guard spec.profiles.count <= 6 else { throw KlavError.Invalid(message: "an issuer carries at most 6 profiles") }
            guard (300...86_400).contains(spec.maxTtlSecs ?? 28_800) else {
                throw KlavError.Invalid(message: "--max-ttl must be between 5 minutes and 24 hours")
            }
            guard (1...100).contains(spec.maxLive ?? 3) else {
                throw KlavError.Invalid(message: "--max-live must be between 1 and 100")
            }
            guard spec.url.hasPrefix("tls://"), spec.url.count > 6 else {
                throw KlavError.Invalid(message: "--url: give where a sandbox reaches the proxy: tls://host:port")
            }
            let unknown = spec.profiles.filter { profile in
                !(proxyNow().credentials.contains { $0.profile == profile })
            }
            guard unknown.isEmpty else { throw KlavError.Invalid(message: "the proxy has no profile \(unknown[0])") }
            return ProxyIssuerPreviewInfo(
                issuerId: row.agentId, issuer: row.name, pending: candidate?.status == "pending",
                pairingWords: candidate?.pairingWords ?? "orbit lantern maple quartz ember tide",
                proxyId: proxyNow().agentId ?? SandboxSamples.proxy, proxy: proxyNow().agentName ?? "proxy-fly",
                remove: false, url: spec.url, profiles: spec.profiles,
                maxTtlSecs: spec.maxTtlSecs ?? 28_800, maxLive: spec.maxLive ?? 3,
                injectAllowed: true, injectAsk: spec.injectAsk, firstOnAccount: sampleIssuers.isEmpty,
                proxyBaseVersion: proxyNow().mode == .own ? sampleProxy.ownVersion : sampleProxy.cloudVersion,
                issuerBaseVersion: 1, issuerChanges: true, proxyChanges: true,
                warnings: spec.injectAsk ? [] : ["agent \"\(row.name)\" may `inject` without asking once it is approved for a project"])
        }
    }

    func proxyIssuerAddWithPassword(agent: String, spec: ProxyIssuerSpecInput, proxyBaseVersion: UInt64,
                                    issuerBaseVersion: UInt64, shownIssuer: String, shownProxy: String,
                                    everyDeviceUpdated: Bool, shownWords: String?, password: String?) throws -> ProxyIssuerReportInfo {
        let preview = try proxyIssuerPreview(agent: agent, spec: spec)
        guard preview.proxyBaseVersion == proxyBaseVersion, preview.issuerBaseVersion == issuerBaseVersion,
              preview.issuerId == shownIssuer, preview.proxyId == shownProxy else {
            throw KlavError.Invalid(message: "the grant changed since it was shown; run it again")
        }
        if preview.pending, shownWords != preview.pairingWords {
            throw KlavError.Security(message: "the key is not the one whose words were shown; nothing signed")
        }
        if preview.firstOnAccount, !everyDeviceUpdated {
            throw KlavError.Invalid(message: "confirm every device is updated before adding the first issuer")
        }
        try presence(true, password)
        return try locked {
            let row = ProxyIssuerRowInfo(agentId: preview.issuerId, name: preview.issuer,
                                         profiles: spec.profiles, url: spec.url,
                                         maxTtlSecs: spec.maxTtlSecs ?? 28_800,
                                         maxLive: spec.maxLive ?? 3, active: true)
            if let index = sampleIssuers.firstIndex(where: { $0.agentId == preview.issuerId }) {
                sampleIssuers[index] = row
            } else {
                sampleIssuers.append(row)
            }
            if preview.pending, let index = agentList.firstIndex(where: { $0.id == row.agentId }) {
                agentList[index].status = "active"
                agentList[index].pairingWords = ""
                agentList[index].projects = []
            }
            issuerAddCalls.append("\(preview.issuerId) \(spec.profiles.joined(separator: ","))")
            return ProxyIssuerReportInfo(issuer: issuerAgent(preview.issuerId, name: preview.issuer),
                                         issuerDone: true, proxyDone: true, complete: true, failed: nil)
        }
    }

    func proxyIssuerRemoveWithPassword(agent: String, password: String?) throws -> ProxyIssuerReportInfo {
        try presence(true, password)
        return try locked {
            guard let index = sampleIssuers.firstIndex(where: { $0.agentId == agent || $0.name == agent }) else {
                throw KlavError.NotFound(message: "agent \(agent) among the issuers of the proxy")
            }
            let row = sampleIssuers.remove(at: index)
            issuerRemoveCalls.append(row.agentId)
            return ProxyIssuerReportInfo(issuer: issuerAgent(row.agentId, name: row.name),
                                         issuerDone: true, proxyDone: true, complete: true, failed: nil)
        }
    }

}

/// Klav Cloud's proxy in the sample and the tests.
enum SampleCloud {
    static func notUsed(entitled: Bool? = true) -> HostedProxyInfo {
        HostedProxyInfo(state: .notUsed, needsAttention: false, entitled: entitled, replacesOwn: true,
                        reason: nil, message: "the account doesn't use Klav Cloud's proxy", agentId: nil,
                        version: nil, commit: nil, arch: nil, imageStatus: nil, pcr0: nil, pcr1: nil, pcr2: nil,
                        manifestSeq: nil, channel: nil, checkedAtMs: 0, credentials: 0, traffic: nil)
    }

    /// Klav Cloud's pending agent, as the server lists it: no words to
    /// compare (its attestation stands for them), marked as the proxy.
    static func pendingAgent(_ id: String, now: Int64) -> AgentItem {
        AgentItem(id: id, name: "klav-cloud-proxy", note: nil, status: "pending",
                  pairingWords: "dawn harbor ivory kettle meadow sonnet", createdAt: now - 5_000,
                  expiresAt: now + 595_000, projects: [], credentialProxy: true)
    }

    static func verified(agent: String, credentials: UInt32 = 1) -> HostedProxyInfo {
        HostedProxyInfo(state: .verified, needsAttention: false, entitled: true, replacesOwn: false,
                        reason: nil, message: "attested", agentId: agent,
                        version: "0.12.0", commit: "3b8f0c27d1a94e6b5c0f1e2d3c4b5a6978695a4b",
                        arch: "aarch64", imageStatus: "current",
                        pcr0: String(repeating: "a1", count: 48), pcr1: String(repeating: "b2", count: 48),
                        pcr2: String(repeating: "c3", count: 48), manifestSeq: 7,
                        channel: "tls://a\(agent).proxy.klav.dev:443", checkedAtMs: 0, credentials: credentials, traffic: nil)
    }

    static func failing(_ state: HostedProxyState, reason: String?) -> HostedProxyInfo {
        HostedProxyInfo(state: state, needsAttention: state != .unreachable && state != .verified,
                        entitled: true, replacesOwn: false, reason: reason, message: "m", agentId: "6f1c",
                        version: nil, commit: nil, arch: nil, imageStatus: nil, pcr0: nil, pcr1: nil, pcr2: nil,
                        manifestSeq: 7, channel: nil, checkedAtMs: 0, credentials: 1, traffic: nil)
    }
}
#endif

#if DEBUG
/// An agent's requests for a database that propose an environment link
/// (ADR 0054 §3), as `klav-ffi` resolves them on this device: one into the
/// sample's `development` of Trabajo / Backend (unprotected, so the link
/// starts checked) and one into its `production` (protected: unchecked,
/// with the warning, T314).
enum DatabaseRequestSamples {
    static let development = "sr-db-development"
    static let production = "sr-db-production"

    static func card(_ id: String, title: String, reason: String, placeholder: String,
                     link: SecretRequestEnvLinkItem, now: Int64) -> SecretRequestItem {
        SecretRequestItem(
            id: id, status: "pending", agentId: "ag1", agent: "claude-code", mode: "create",
            targetItemId: nil, targetReference: nil, targetTitle: nil, targetKind: nil, reason: reason,
            createdAt: now - 60_000, expiresAt: now + 14 * 60_000, decidedAt: nil,
            proposalDigest: "d-\(id)", proposalError: nil, kind: "database", title: title, vaultId: "v2",
            projectId: "p2", field: "url", placeholder: placeholder, setupUrl: nil, baseUrl: nil, urls: [],
            notes: nil, proxyProposal: nil, envLink: link,
            agentProjects: [SecretRequestProjectPair(vaultId: "v2", projectId: "p2")], fromSandbox: false,
            sandboxId: nil, sandboxLabel: nil, sandboxIssuerId: nil, sandboxIssuer: nil, sandboxLive: false,
            sandboxExpiresAt: nil, proxyProfileTaken: false, proxyProfileSuggested: nil, proxyIssuersKeeping: [],
            attachAvailable: false)
    }

    static func cards(now: Int64) -> [SecretRequestItem] {
        [
            card(development, title: "Redis (cache)",
                 reason: "The worker queue needs REDIS_URL in development to run the tests.",
                 placeholder: "redis://…",
                 link: SecretRequestEnvLinkItem(environment: "development", variable: "REDIS_URL",
                                                exists: true, protected: false),
                 now: now),
            card(production, title: "Postgres (production)",
                 reason: "The migration job needs the production DATABASE_URL.",
                 placeholder: "postgres://…",
                 link: SecretRequestEnvLinkItem(environment: "production", variable: "DATABASE_URL",
                                                exists: true, protected: true),
                 now: now),
        ]
    }
}
// MARK: - Adding a device with a QR code (ADR 0029)

extension SampleEngine {
    func devices() throws -> [DeviceInfo] { try locked { sampleDevices } }

    /// A new device's code: `SampleDeviceLinks.otherNetwork` says it is on
    /// another network and `.stale` that nobody waits on it; this Mac's
    /// own code is the other direction.
    func inspectDeviceLink(qrText: String) throws -> DeviceLinkPreviewInfo {
        try locked {
            let code = SampleDeviceLinks.normalized(qrText)
            guard SampleDeviceLinks.isCode(code) else {
                throw KlavError.Invalid(message: "malformed data: device link offer is not base32")
            }
            if code == SampleDeviceLinks.normalized(SampleDeviceLinks.slot) {
                throw KlavError.Invalid(message: "this code is shown by a signed-in device; scan it on the new device instead")
            }
            return DeviceLinkPreviewInfo(linkId: "sample-a", words: SampleDeviceLinks.wordsA,
                                         waiting: code != SampleDeviceLinks.normalized(SampleDeviceLinks.stale),
                                         sameNetwork: code != SampleDeviceLinks.normalized(SampleDeviceLinks.otherNetwork),
                                         expiresAtMs: Self.now + 4 * 60_000 + 30_000)
        }
    }

    func openDeviceLink() throws -> DeviceLinkSlotInfo {
        try locked {
            deviceOfferPolls = 0
            return DeviceLinkSlotInfo(linkId: "sample-b", qrText: SampleDeviceLinks.slot,
                                      text: SampleDeviceLinks.grouped(SampleDeviceLinks.slot),
                                      expiresAtMs: Self.now + 5 * 60_000)
        }
    }

    func pollDeviceLink(qrText: String) throws -> DeviceLinkOfferStateInfo {
        try locked {
            deviceOfferPolls += 1
            let ready = deviceOfferPolls >= deviceOfferAfterPolls
            return DeviceLinkOfferStateInfo(ready: ready, deviceName: ready ? "iPhone de Ana" : nil,
                                            deviceKind: ready ? "ios" : nil,
                                            words: ready ? SampleDeviceLinks.wordsB : nil,
                                            sameNetwork: ready ? !deviceOfferOtherNetwork : nil, waiting: ready,
                                            expiresAtMs: Self.now + 4 * 60_000)
        }
    }

    /// As klavd: the words again first, then Touch ID, or the sample's
    /// password (`sample`) where there is none.
    func approveDeviceLink(qrText: String, words: String) throws {
        try approveDeviceLinkWithPassword(qrText: qrText, words: words, password: nil)
    }

    func approveDeviceLinkWithPassword(qrText: String, words: String, password: String?) throws {
        let code = SampleDeviceLinks.normalized(qrText)
        let shown = code == SampleDeviceLinks.normalized(SampleDeviceLinks.slot)
        try locked {
            guard words == (shown ? SampleDeviceLinks.wordsB : SampleDeviceLinks.wordsA) else {
                throw KlavError.Security(message: "the device-link words changed; nothing was approved")
            }
        }
        try presence(true, password)
        try locked {
            deviceLinkApprovals.append(code)
            let now = Self.now
            sampleDevices.append(DeviceInfo(id: "d-new-\(deviceLinkApprovals.count)",
                                            name: shown ? "iPhone de Ana" : "klav on build-02",
                                            kind: shown ? "ios" : "cli", createdAt: now, lastSeenAt: now,
                                            revokedAt: nil, thisDevice: false, addedFromDeviceId: "d-mac",
                                            addedFromDeviceName: SampleDeviceLinks.thisMac))
        }
    }
}

/// The sample's codes, words and devices (ADR 0029). Made-up `KD2-…` text
/// in the real shape (ADR 0057 §4.1): nothing here opens anything.
enum SampleDeviceLinks {
    static let thisMac = "Ana’s MacBook Air"
    /// A new device's code (mode A), waiting on the same network.
    static let modeA = "KD2-AIEEDDATLCM5RG2JC2BO2WDENICPSCA23BY2MOONLEK7672U5KNYU26WXIZXF6RLHBX4Q2FMZKXZBBRSROWGYTCHQPADRUI"
    /// One on another network.
    static let otherNetwork = "KD2-AIEEC2PVZF4IIJGAJ3AUZFVVUV4GLUU63HDOKGN36DRV5WZDIMTLAV6NCGGWKKLKUCTW252I56PKQJ2SX3P5RMXZ66RLXOY"
    /// One nobody waits on: old, or photographed.
    static let stale = "KD2-AIEED55MGSVUOA7YYECWN3DK5GGCE3ZGJLVAF5O73YGLSCWCUVHB4APQUCCOCDXSBGB4GARGFS3XEXR3CAD3WMKBP4CSAMI"
    /// The code this Mac shows (mode B).
    static let slot = "KD2-AIEEEHF5FLMARJOIMDOTSMZUULPOBCB66FKTVYOTYMAJ6HOLWSJEAUB3V5VMR6AO4RJGSS4T4IUUS2FMDVXQ2YDJP7E6KBVIKM"
    static let wordsA = "anchor gravel tundra mosaic pelican sprout"
    static let wordsB = "lantern quarry velvet orbit thimble cascade"

    /// Hyphens, spaces and case don't matter (ADR 0029 §6).
    static func normalized(_ text: String) -> String {
        text.uppercased().filter { !$0.isWhitespace && $0 != "-" }
    }

    /// A `KD2-` code, or an older Klav's `KD1-`, as `klav-core` reads both.
    static func isCode(_ normalized: String) -> Bool {
        (normalized.hasPrefix("KD2") || normalized.hasPrefix("KD1")) && normalized.count > 20
    }

    /// The code's prefix (`KD2-`, or `KD1-`) and the rest unbroken, as in
    /// the QR code.
    static func qrText(_ code: String) -> String {
        let code = normalized(code)
        return String(code.prefix(3)) + "-" + String(code.dropFirst(3))
    }

    /// The code's prefix and the rest in groups of four, as the copyable
    /// text.
    static func grouped(_ qrText: String) -> String {
        let code = normalized(qrText)
        let body = Array(code.dropFirst(3))
        let groups = stride(from: 0, to: body.count, by: 4).map { String(body[$0..<min($0 + 4, body.count)]) }
        return String(code.prefix(3)) + "-" + groups.joined(separator: "-")
    }

    static func devices(now: Int64) -> [DeviceInfo] {
        let day: Int64 = 86_400_000
        return [
            DeviceInfo(id: "d-mac", name: thisMac, kind: "macos", createdAt: now - 41 * day, lastSeenAt: now,
                       revokedAt: nil, thisDevice: true, addedFromDeviceId: nil, addedFromDeviceName: nil),
            DeviceInfo(id: "d-iphone", name: "iPhone de Ana", kind: "ios", createdAt: now - 12 * day,
                       lastSeenAt: now - 3_600_000, revokedAt: nil, thisDevice: false,
                       addedFromDeviceId: "d-mac", addedFromDeviceName: thisMac),
            DeviceInfo(id: "d-build", name: "klav on build-01", kind: "cli", createdAt: now - 5 * day,
                       lastSeenAt: now - day, revokedAt: nil, thisDevice: false,
                       addedFromDeviceId: "d-iphone", addedFromDeviceName: "iPhone de Ana"),
            DeviceInfo(id: "d-old", name: "Old laptop", kind: "cli", createdAt: now - 300 * day,
                       lastSeenAt: now - 90 * day, revokedAt: now - 60 * day, thisDevice: false,
                       addedFromDeviceId: nil, addedFromDeviceName: nil),
        ]
    }

    /// The package the sample's iPhone approves: the made-up account.
    static func received(now: Int64) -> DeviceLinkReceivedInfo {
        DeviceLinkReceivedInfo(server: "https://api.klav.dev", email: "ana@example.com",
                               accountId: "00000000-0000-0000-0000-000000000000",
                               approvedByDeviceId: "d-iphone", approvedByName: "iPhone de Ana",
                               linkId: "sample", issuedAtMs: UInt64(max(0, now)))
    }
}

/// A new device's pending link on the sample: no key, no server. `claim`
/// waits until the sample's other device «approves» it, or it is cancelled.
final class SampleDeviceLink: DeviceLinkLoginProtocol, @unchecked Sendable {
    private enum State { case waiting, received, done }
    private let lock = NSLock()
    private let gate = DispatchSemaphore(value: 0)
    private var state = State.waiting
    private let code: String
    /// Mode B: the other device's code was read here.
    let read: Bool
    private let approvedAfter: TimeInterval?
    private let expires = Int64(Date().timeIntervalSince1970 * 1000) + 5 * 60_000

    init(code: String, read: Bool, approvedAfter: TimeInterval?) {
        self.code = code
        self.read = read
        self.approvedAfter = approvedAfter
    }

    private func whileWaiting<T>(_ value: T) throws -> T {
        lock.lock(); defer { lock.unlock() }
        guard state == .waiting else { throw KlavError.Invalid(message: "this device link is not waiting") }
        return value
    }

    func qrText() throws -> String { try whileWaiting(SampleDeviceLinks.qrText(code)) }
    func text() throws -> String { try whileWaiting(SampleDeviceLinks.grouped(code)) }
    func words() throws -> String { try whileWaiting(read ? SampleDeviceLinks.wordsB : SampleDeviceLinks.wordsA) }
    func linkId() throws -> String { try whileWaiting("sample") }
    func expiresAtMs() throws -> UInt64 { try whileWaiting(UInt64(expires)) }

    func claim() throws -> DeviceLinkReceivedInfo {
        _ = gate.wait(timeout: approvedAfter.map { DispatchTime.now() + $0 } ?? DispatchTime.distantFuture)
        lock.lock(); defer { lock.unlock() }
        guard state == .waiting else { throw KlavError.Invalid(message: "this device link is not waiting") }
        state = .received
        return SampleDeviceLinks.received(now: Int64(Date().timeIntervalSince1970 * 1000))
    }

    func cancel() {
        lock.lock(); state = .done; lock.unlock()
        gate.signal()
    }

    /// Finishing uses it up, as `finishDeviceLinkLogin` does: whether the
    /// package had arrived.
    func consume() -> Bool {
        lock.lock(); defer { lock.unlock() }
        let arrived = state == .received
        state = .done
        return arrived
    }
}
#endif
