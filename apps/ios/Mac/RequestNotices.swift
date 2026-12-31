import Foundation
import UserNotifications

/// One system notification for an agent's request (local: no APNs on the
/// Mac, ADR 0027 §1). Names, titles, kinds and the agent's reason, each
/// cut to one line (T136): a request carries no value, and none is ever
/// read for this.
struct RequestNotice: Equatable {
    /// The request's ID (the notification's identifier).
    let id: String
    let title: String
    var subtitle: String = ""
    let body: String
    /// Groups one agent's notifications in Notification Center.
    let thread: String
}

/// The words and the rules of the request notifications. Pure but for
/// `content` and `register`, so the tests read what the Mac would show.
enum RequestNotices {
    /// The category of every request notification, with «Review».
    static let category = "dev.klav.mac.request"
    /// «Review»: opens the window on Requests.
    static let review = "dev.klav.mac.review"
    /// More fresh requests than this at once: one summary instead.
    static let summaryAbove = 2

    // MARK: Words

    static func approval(_ a: ApprovalItem) -> RequestNotice {
        let said: (who: String, what: String)
        if let mcp = McpWords.summary(a) {
            said = mcp
        } else if let pg = PgWords.summary(a) {
            // Never the SQL in a notification (T294).
            said = pg
        } else {
            said = (ActivityWords.shown(a.agent, max: 40),
                    RequestWords.wants(a.permission, RequestWords.target(a.target).title))
        }
        return RequestNotice(id: a.id, title: said.who, body: said.what, thread: a.agentId)
    }

    static func registration(_ r: AgentItem) -> RequestNotice {
        RequestNotice(id: r.id, title: ActivityWords.shown(r.name, max: 40),
                      body: String(localized: "Wants to join your Klav as an agent"), thread: r.id)
    }

    static func task(_ t: TaskItem) -> RequestNotice {
        RequestNotice(id: t.id, title: ActivityWords.shown(t.agent, max: 40),
                      body: String(localized: "Asks to start the task “\(ActivityWords.shown(t.task, max: 80))”"),
                      thread: t.agentId)
    }

    /// «claude-code» · «Asks for “STRIPE_KEY” (API key)» and the reason
    /// in quotes, the agent's words. From a sandbox, the issuer that
    /// started it, with «From a sandbox» (ADR 0053 §3.3).
    static func secretRequest(_ sr: SecretRequestItem) -> RequestNotice {
        if sr.permissions != nil { return permissions(sr) }
        let who = sr.fromSandbox
            ? (SandboxRequestWords.issuer(sr) ?? ActivityWords.shown(sr.agent, max: 40))
            : ActivityWords.shown(sr.agent, max: 40)
        let updating = sr.mode == "update"
        let title = (updating ? sr.targetTitle : sr.title).map { ActivityWords.shown($0, max: 60) }
            .flatMap { $0.isEmpty ? nil : $0 }
        let kind = kindName(updating ? sr.targetKind : sr.kind)
        let what: String
        switch (title, kind, updating) {
        case let (title?, kind?, false): what = String(localized: "Asks for “\(title)” (\(kind))")
        case let (title?, nil, false): what = String(localized: "Asks for “\(title)”")
        case let (title?, kind?, true): what = String(localized: "Asks to update “\(title)” (\(kind))")
        case let (title?, nil, true): what = String(localized: "Asks to update “\(title)”")
        case (nil, _, _): what = String(localized: "Asks you to save a secret in Klav")
        }
        let reason = ActivityWords.shown(sr.reason, max: 120)
        return RequestNotice(id: sr.id, title: who,
                             subtitle: sr.fromSandbox ? SandboxRequestWords.badge : "",
                             body: reason.isEmpty ? what : "\(what)\n“\(reason)”",
                             thread: sr.agentId)
    }

    /// «claude-code» · «Wants more access» and its reason. What it
    /// asks for is on the card: a notification is no place to decide it.
    private static func permissions(_ sr: SecretRequestItem) -> RequestNotice {
        let what = PermissionWords.mark
        let reason = ActivityWords.shown(sr.reason, max: 120)
        return RequestNotice(id: sr.id, title: ActivityWords.shown(sr.agent, max: 40),
                             body: reason.isEmpty ? what : "\(what)\n“\(reason)”", thread: sr.agentId)
    }

    /// The kind a request names, in the interface's words; nil for one
    /// this app doesn't know (never the raw word).
    static func kindName(_ raw: String?) -> String? {
        let kind: Kind? = switch raw {
        case "login": .login
        case "card": .card
        case "identity": .identity
        case "ssh_key": .sshKey
        case "file": .file
        case "totp": .totp
        case "note": .note
        case "api_key": .apiKey
        case "database": .database
        case "environment": .environment
        default: nil
        }
        return kind?.label
    }

    /// Every request waiting for the person, oldest kinds first.
    static func pending(approvals: [ApprovalItem], registrations: [AgentItem], tasks: [TaskItem],
                        secretRequests: [SecretRequestItem]) -> [RequestNotice] {
        approvals.map(approval)
            + registrations.map(registration)
            + tasks.filter { $0.status == "pending" }.map(task)
            + secretRequests.filter { $0.status == "pending" }.map(secretRequest)
    }

    /// Several at once (Klav was closed or locked while they came): one.
    static func summary(_ fresh: [RequestNotice]) -> RequestNotice {
        RequestNotice(id: "summary-" + (fresh.first?.id ?? ""), title: "Klav",
                      body: String(localized: "\(Int64(fresh.count)) agent requests are waiting"),
                      thread: "summary")
    }

    /// What to show for `pending`: the requests `seen` doesn't have, one
    /// each, or a single summary past `summaryAbove`. All of them are seen
    /// from now on.
    static func plan(_ pending: [RequestNotice], seen: SeenRequests) -> [RequestNotice] {
        let fresh = pending.filter { !seen.contains($0.id) }
        seen.insert(fresh.map(\.id))
        guard !fresh.isEmpty else { return [] }
        return fresh.count > summaryAbove ? [summary(fresh)] : fresh
    }

    // MARK: The system

    static func content(_ notice: RequestNotice) -> UNMutableNotificationContent {
        let content = UNMutableNotificationContent()
        content.title = notice.title
        content.subtitle = notice.subtitle
        content.body = notice.body
        content.sound = .default
        content.interruptionLevel = .timeSensitive
        content.threadIdentifier = notice.thread
        content.categoryIdentifier = category
        content.userInfo = ["request": notice.id]
        return content
    }

    /// «Review» on every request notification.
    static func register(_ center: UNUserNotificationCenter = .current()) {
        let action = UNNotificationAction(identifier: Self.review, title: String(localized: "Review"),
                                          options: [.foreground])
        center.setNotificationCategories([
            UNNotificationCategory(identifier: Self.category, actions: [action], intentIdentifiers: [], options: []),
        ])
    }

    /// Whether this process may ask for notifications and leave them in
    /// the Mac's settings: never in the tests or on the sample vault.
    static func mayNotify(bundleID: String?, environment: [String: String], sample: Bool) -> Bool {
        bundleID != nil && environment["XCTestConfigurationFilePath"] == nil && !sample
    }
}

/// The requests already notified, newest last, at most `cap`. Kept in
/// `defaults` so a request that came while Klav was closed or locked is
/// told once it opens, and one already told isn't told again; in memory
/// only without `defaults` (the tests, the sample vault).
final class SeenRequests {
    static let key = "KlavSeenRequests"
    static let cap = 200

    private let defaults: UserDefaults?
    private(set) var ids: [String]

    init(defaults: UserDefaults?) {
        self.defaults = defaults
        ids = Array((defaults?.stringArray(forKey: Self.key) ?? []).suffix(Self.cap))
    }

    func contains(_ id: String) -> Bool { ids.contains(id) }

    func insert(_ new: [String]) {
        let added = new.filter { !ids.contains($0) }
        guard !added.isEmpty else { return }
        ids = Array((ids + added).suffix(Self.cap))
        defaults?.set(ids, forKey: Self.key)
    }
}
