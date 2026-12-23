import Foundation

/// A secret request for a database (ADR 0054 §3) as the iPhone's and the
/// Mac's card tell it. Pure, so the tests read the same words the card
/// shows.
enum DatabaseRequestWords {
    /// A new database, or a database item's field being replaced.
    static func isDatabase(_ card: SecretRequestItem) -> Bool {
        (card.mode == "update" ? card.targetKind : card.kind) == "database"
    }

    /// The line under a pasted connection URL: the engine, the host and
    /// the database klav-core reads in it, never the user or the password.
    /// Nil until it reads as a connection URL.
    static func preview(_ raw: String,
                        parse: ItemDraft.ParseDatabaseUrl = { parseDatabaseUrl(raw: $0) }) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, let parts = parse(trimmed), !parts.host.isEmpty else { return nil }
        var place = parts.host
        if let port = parts.port { place += ":\(port)" }
        if !parts.database.isEmpty { place += " / \(parts.database)" }
        return "\(parts.engine) · \(place)"
    }

    /// The section's title, with what the person chose.
    static func linkTitle(_ draft: EnvLinkDraft) -> String {
        String(localized: "Also link as \(draft.variable) in \(draft.environment)",
               comment: "Secret request card: link the saved item into a project environment's variable (ADR 0054)")
    }

    /// Said next to a protected environment, in red (T314).
    static var protectedWarning: String {
        #if os(macOS)
        String(localized: "Protected environment — linking this item makes it require Touch ID every time.",
               comment: "Secret request card: the environment to link into is protected (ADR 0054 T314)")
        #else
        String(localized: "Protected environment — linking this item makes it require \(Biometry.name) every time.",
               comment: "Secret request card: the environment to link into is protected (ADR 0054 T314)")
        #endif
    }

    /// The Touch ID or Face ID prompt when saving links a variable.
    static func presenceReason(_ card: SecretRequestItem, link: SecretRequestEnvLinkInput) -> String {
        String(localized: "Save and link \(link.variable) in \(link.environment) for \(card.agent)",
               comment: "Touch ID or Face ID prompt: save an agent's secret request and link it into an environment")
    }

    /// An environment the destination project doesn't have yet, in the
    /// environment menu.
    static func newEnvironment(_ name: String) -> String {
        String(localized: "\(name) (new)", comment: "Secret request card: an environment that saving would create")
    }
}

/// The «Also link as VARIABLE in environment» section of an agent's secret
/// request (ADR 0054 §3). The rules are the security invariant of T314:
///
/// - It starts checked only for an unprotected environment of the project
///   the agent proposed (for `update`, the item's own project), and only
///   once that project's environments could be read.
/// - A protected environment (marked so, or named `production`/`prod`
///   while it doesn't exist) starts unchecked, and picking one unchecks it.
/// - Another destination project starts over from the proposal, so an
///   item is never linked in a project the person didn't look at.
/// - A sandbox's request never carries one (T315).
struct EnvLinkDraft: Equatable {
    /// Link the item when saving.
    var on: Bool
    var environment: String
    var variable: String

    /// What the card starts with for the destination `projectId`;
    /// `environments` is that project's (nil: they could not be read).
    static func start(_ card: SecretRequestItem, projectId: String?,
                      environments: [EnvironmentInfo]?) -> EnvLinkDraft? {
        guard let link = card.envLink, !card.fromSandbox else { return nil }
        let guarded = isProtected(link.environment, card: card, projectId: projectId, environments: environments)
        let on = matchesProposal(card, projectId: projectId) && environments != nil && !guarded
        return EnvLinkDraft(on: on, environment: link.environment, variable: link.variable)
    }

    /// The project the proposal was resolved against is the destination:
    /// an update stays in its item's project; a new item, in the one the
    /// agent named.
    static func matchesProposal(_ card: SecretRequestItem, projectId: String?) -> Bool {
        if card.mode == "update" { return true }
        guard let proposed = card.projectId else { return false }
        return proposed == projectId
    }

    /// Whether linking into `name` protects the item (ADR 0032 §3): the
    /// environment is protected, or it is named `production`/`prod`, or
    /// klav-ffi said so for the proposed project. Fails closed.
    static func isProtected(_ name: String, card: SecretRequestItem, projectId: String?,
                            environments: [EnvironmentInfo]?) -> Bool {
        let wanted = name.trimmingCharacters(in: .whitespaces)
        if EnvironmentRules.protectedByDefault(wanted) { return true }
        if environments?.first(where: { $0.name == wanted })?.protected == true { return true }
        if matchesProposal(card, projectId: projectId), let link = card.envLink,
           link.environment == wanted, link.protected {
            return true
        }
        return false
    }

    /// The person picked or typed another environment: a protected one
    /// unchecks the link; the person checks it again knowingly.
    mutating func retarget(_ name: String, protected: Bool) {
        environment = name
        if protected { on = false }
    }

    /// What keeps it from saving while checked; nil when it can be saved.
    var problem: String? {
        guard on else { return nil }
        if !EnvironmentRules.isEnvironmentName(environment.trimmingCharacters(in: .whitespaces)) {
            return String(localized: "Lowercase letters, digits, - and _ (up to 64), like development.")
        }
        if !EnvironmentRules.isVariableName(variable.trimmingCharacters(in: .whitespaces)) {
            return String(localized: "Letters, digits and _, not starting with a digit (up to 128).",
                          comment: "A variable's name is not valid")
        }
        return nil
    }

    /// What `fulfill_secret_request` gets: nil when unchecked.
    var input: SecretRequestEnvLinkInput? {
        guard on, problem == nil else { return nil }
        return SecretRequestEnvLinkInput(environment: environment.trimmingCharacters(in: .whitespaces),
                                         variable: variable.trimmingCharacters(in: .whitespaces))
    }
}
