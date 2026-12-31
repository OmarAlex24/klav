import Foundation

// An agent's request for more access (ADR 0067), apart from its card: what
// the person left checked and what that sends (`PermissionDraft`), and the
// words (`PermissionWords`). `klav-ffi` compares what the agent asked for
// with what it has; nothing here decides what changes.

/// What is checked on the card. It starts with everything the agent asked
/// for except what is worth a second look, and nothing in it goes past the
/// request: a permission can only be tightened to «ask me each time», which
/// is how a sensitive one is given unless the person says otherwise.
struct PermissionDraft: Equatable {
    /// The project each row shares, by the row's position. A name the
    /// person doesn't have starts with none: they choose or create one.
    var chosen: [Int: PermissionProjectChoice] = [:]
    var projects: Set<Int> = []
    var permissions: Set<String> = []
    /// Asked for without asking, given as «asks you each time».
    var gentler: Set<String> = []
    var sites = false
    var hours = false
    var end = false

    init(_ ask: PermissionRequestInfo) {
        for index in ask.projects.indices { start(project: index, ask) }
        for permission in ask.permissions where permission.state == .changes && !permission.sensitive {
            permissions.insert(permission.permission)
        }
        gentler = Set(ask.permissions.filter { $0.sensitive && Self.canTighten($0) }.map(\.permission))
        sites = ask.sites?.state == .changes
        hours = ask.hours?.state == .changes
        end = ask.end?.state == .changes
    }

    private mutating func start(project index: Int, _ ask: PermissionRequestInfo) {
        let row = ask.projects[index]
        chosen[index] = row.state == .changes ? row.project : nil
        if chosen[index] == nil { projects.remove(index) } else { projects.insert(index) }
    }

    /// The same request read again: what the person chose stays, and a row
    /// whose state changed meanwhile (its permission given from Agents, the
    /// missing project created on another device) starts over.
    mutating func refresh(from old: PermissionRequestInfo, to new: PermissionRequestInfo) {
        let fresh = PermissionDraft(new)
        guard old.projects.map(\.wanted) == new.projects.map(\.wanted) else {
            self = fresh
            return
        }
        for index in new.projects.indices where old.projects[index].state != new.projects[index].state {
            // One chosen here for a missing name is still the person's choice.
            if let mine = chosen[index], mine == new.projects[index].project || new.projects[index].state != .changes {
                continue
            }
            start(project: index, new)
        }
        for permission in new.permissions {
            let before = old.permissions.first { $0.permission == permission.permission }
            guard before != permission else { continue }
            permissions.remove(permission.permission)
            if fresh.permissions.contains(permission.permission) { permissions.insert(permission.permission) }
            gentler.remove(permission.permission)
            if fresh.gentler.contains(permission.permission) { gentler.insert(permission.permission) }
        }
        if old.sites?.state != new.sites?.state { sites = fresh.sites }
        if old.hours?.state != new.hours?.state { hours = fresh.hours }
        if old.end?.state != new.end?.state { end = fresh.end }
    }

    mutating func choose(_ project: PermissionProjectChoice, for index: Int) {
        chosen[index] = project
        projects.insert(index)
    }

    /// The effect a checked permission is given with.
    func effect(_ permission: PermissionAskItem) -> String {
        gentler.contains(permission.permission) ? "ask" : permission.wanted
    }

    /// «Ask me each time» in place of «don't ask me»: only where that is
    /// still more than the agent has.
    static func canTighten(_ permission: PermissionAskItem) -> Bool {
        permission.wanted == "allow" && permission.before == "deny"
    }

    /// A project the agent asked for is still without an answer: the person
    /// has none with that name and chose no other. The button says so.
    func leavesAProjectOut(_ ask: PermissionRequestInfo) -> Bool {
        !isEmpty(ask) && ask.projects.indices.contains { index in
            [.missing, .ambiguous].contains(ask.projects[index].state) && chosen[index] == nil
        }
    }

    /// Where its permissions will count: they are the agent's, not one
    /// project's, so giving «Edit items» gives it in all of them.
    func places(_ ask: PermissionRequestInfo) -> [String] {
        let new = ask.projects.indices.filter { projects.contains($0) }.compactMap { chosen[$0]?.name }
        return ask.currentProjects + new.filter { !ask.currentProjects.contains($0) }
    }

    func isEmpty(_ ask: PermissionRequestInfo) -> Bool {
        let input = input(digest: "", ask)
        return input.projectIds.isEmpty && input.permissions.isEmpty && input.fillSites.isEmpty
            && !input.anyHour && input.expiresAtSecs == nil
    }

    /// What the approval sends: only rows that change something.
    func input(digest: String, _ ask: PermissionRequestInfo) -> PermissionApprovalInput {
        var ids: [String] = []
        for index in ask.projects.indices where projects.contains(index) && ask.projects[index].state != .already {
            if let id = chosen[index]?.id, !ids.contains(id) { ids.append(id) }
        }
        return PermissionApprovalInput(
            digest: digest,
            grantVersion: ask.grantVersion,
            projectIds: ids,
            permissions: ask.permissions
                .filter { $0.state == .changes && permissions.contains($0.permission) }
                .map { PermissionSettingInput(permission: $0.permission, effect: effect($0)) },
            fillSites: sites && ask.sites?.state == .changes ? ask.sites?.wanted ?? [] : [],
            anyHour: hours && ask.hours?.state == .changes,
            expiresAtSecs: end && ask.end?.state == .changes ? ask.end?.afterSecs : nil)
    }
}

/// The card's words. Whatever the agent wrote goes through `AgentText`.
enum PermissionWords {
    static var mark: String { String(localized: "Wants more access") }

    static func who(_ card: SecretRequestItem) -> String { AgentText.line(card.agent, max: 64) }

    /// «Wants to do it without asking you. Asks you each time today.»: what
    /// it asks for, which the chips can tighten, then what it has.
    static func detail(_ permission: PermissionAskItem) -> String {
        let wants = permission.wanted == "allow"
            ? String(localized: "Wants to do it without asking you.", comment: "A permission request: what the agent asks for")
            : String(localized: "Wants to do it, asking you each time.", comment: "A permission request: what the agent asks for")
        return "\(wants) \(today(permission.before))"
    }

    static func today(_ effect: String) -> String {
        switch effect {
        // Only `fill` can have more to ask for from here: its sites.
        case "allow": return String(localized: "Today, only on the sites you chose.", comment: "A permission request: what the agent has now")
        case "ask": return String(localized: "Today it asks you each time.", comment: "A permission request: what the agent has now")
        default: return String(localized: "Today it can’t.", comment: "A permission request: what the agent has now")
        }
    }

    /// Why a permission starts unchecked.
    static func warning(_ permission: PermissionAskItem) -> String? {
        guard permission.sensitive else { return nil }
        switch permission.permission {
        case "reveal": return String(localized: "The agent will read your passwords and keys as they are, not just use them.")
        case "delete": return String(localized: "It will be able to delete any item in those projects.")
        case "inject": return String(localized: "This agent starts sandboxes: it could hand them your secrets without you knowing.")
        default: return nil
        }
    }

    static func projectTitle(_ name: String) -> String {
        String(localized: "See the project \(name)", comment: "A permission request: one project the agent would get")
    }

    static func sitesTitle(_ sites: PermissionSitesAsk) -> String {
        String(localized: "Fill on \(sites.wanted.joined(separator: ", "))", comment: "A permission request: more sites where the agent may fill a login")
    }

    static func sitesToday(_ sites: PermissionSitesAsk) -> String {
        sites.before.isEmpty
            ? today("deny")
            : String(localized: "Today, only on \(sites.before.joined(separator: ", ")).")
    }

    static func hoursToday(_ hours: PermissionHoursAsk) -> String {
        String(localized: "Today, only \(GrantWords.hours(hours.before)).", comment: "A permission request: the hours the agent has now («Mon–Fri 08:00–20:00»)")
    }

    static func endTitle(_ end: PermissionEndAsk) -> String {
        String(localized: "Keep its access until \(GrantWords.expiry(end.afterSecs))")
    }

    static func endNow(_ end: PermissionEndAsk) -> String {
        String(localized: "Now it ends on \(GrantWords.expiry(end.beforeSecs)).")
    }

    static func approve(leavingAProjectOut out: Bool) -> String {
        out ? String(localized: "Approve without the project") : String(localized: "Approve")
    }

    /// What it asked for and already has, in one quiet line.
    static func already(_ ask: PermissionRequestInfo) -> String? {
        let list = things(ask, in: .already)
        return list.isEmpty ? nil : String(localized: "It already has: \(list.joined(separator: ", "))")
    }

    /// What this card can't give, so it isn't silently missing.
    static func unavailable(_ ask: PermissionRequestInfo) -> String? {
        let list = things(ask, in: .unavailable)
        guard !list.isEmpty else { return nil }
        return String(localized: "Not from here: \(list.joined(separator: ", ")). This agent’s own rules limit it in another way; change them in Agents on your Mac.")
    }

    private static func things(_ ask: PermissionRequestInfo, in state: PermissionAskState) -> [String] {
        ask.projects.filter { $0.state == state }.map { $0.project?.name ?? AgentText.line($0.wanted, max: 64) }
            + ask.permissions.filter { $0.state == state }.map { GrantWords.permissionTitle($0.permission) }
            + [ask.sites.flatMap { $0.state == state ? sitesTitle($0) : nil },
               ask.hours.flatMap { $0.state == state ? String(localized: "Use Klav at any hour") : nil },
               ask.end.flatMap { $0.state == state ? String(localized: "\(Int64($0.days)) more days") : nil }].compactMap { $0 }
    }

    /// Nothing on the card can be approved, and what to do instead.
    static func blocked(_ kind: ReadOnlyKind) -> String {
        switch kind {
        case .proxy, .issuer:
            return String(localized: "This is your credential proxy. Choose what it may use in Sentinel, on your Mac.")
        case .unreadable, .olderKlavd, .rules:
            return String(localized: "This device can’t read what the agent has now, so it doesn’t change it. Update Klav.")
        case .notActive, .noGrant:
            return String(localized: "This agent has no access to your Klav anymore: there is nothing to approve.")
        }
    }

    /// What Face ID, or the master password's sheet, is asked for: never a
    /// name the agent chose (T140).
    static var presenceReason: String { String(localized: "Give an agent the permissions you chose") }

    /// The toast once it is signed. A project it asked for and didn't get is
    /// said: that may be all the person thought they were giving.
    static func approved(_ card: SecretRequestItem, _ input: PermissionApprovalInput, _ report: PermissionApprovalReport) -> String {
        let name = AgentText.line(card.agent, max: 40)
        if report.lines.isEmpty { return String(localized: "\(name) knows it already has them.") }
        let asked = (card.permissions?.projects ?? []).filter { $0.state != .already }
        if input.projectIds.isEmpty, let first = asked.first {
            return asked.count == 1
                ? String(localized: "\(name) has what you chose, without the project \(AgentText.line(first.wanted, max: 40)).")
                : String(localized: "\(name) has what you chose, without the projects it asked for.")
        }
        return String(localized: "\(name) has the permissions you chose.")
    }

    static var denied: String { String(localized: "Request denied.") }
}
