import Foundation

/// The Postgres SQL guard in words (ADR 0052, layer 16), on the iPhone and
/// the Mac: the SQL approval card's state and buttons, its Face ID /
/// Touch ID reason, the notification line and Activity's rows.
///
/// The database and the verbs reach the app only inside their grammars
/// (`klav-client` checked them), and the SQL only from the sealed blob,
/// opened on this device and checked against the digest the person signs
/// (T292), with control, bidi and zero-width characters already shown as
/// `⟨U+XXXX⟩` (T294). The SQL is shown only on the card, as verbatim text:
/// never in a reason, a notification, the menu bar or Activity.
enum PgWords {
    /// The approval is a Postgres session or statement the card can show.
    static func isPg(_ approval: ApprovalItem) -> Bool {
        approval.pg != nil && !approval.security
    }

    /// `DELETE`, `DROP TABLE`… capped for one line.
    static func verb(_ verbs: [String]) -> String? {
        verbs.first.map { AgentText.line($0, max: 32) }
    }

    /// «Write · DELETE», «DDL · DROP TABLE», «Admin · GRANT», «Unknown»,
    /// or «Read session» for a session's access.
    static func classLabel(pgClass: String?, verbs: [String]) -> String {
        let name: String
        switch pgClass {
        case nil: return String(localized: "Read session")
        case "write": name = String(localized: "Write")
        case "ddl": name = String(localized: "DDL")
        case "admin": name = String(localized: "Admin")
        default: name = String(localized: "pg-class-unknown", defaultValue: "Unknown")
        }
        guard let verb = verb(verbs) else { return name }
        let more = verbs.count > 1 ? " +\(verbs.count - 1)" : ""
        return "\(name) · \(verb)\(more)"
    }

    static func classLabel(_ pg: PgApprovalItem) -> String {
        classLabel(pgClass: pg.sqlClass, verbs: pg.verbs)
    }

    /// `admin` and `unknown` are shown in red, the others in ink.
    static func isRisky(_ pg: PgApprovalItem) -> Bool {
        pg.sqlClass == "admin" || pg.sqlClass == "unknown"
    }

    /// What the card can do with the statement.
    enum CardState: Equatable { case shown, session, tooLarge, tampered, closed }

    static func state(_ pg: PgApprovalItem) -> CardState {
        switch pg.state {
        case "shown": return .shown
        case "session": return .session
        case "too_large": return .tooLarge
        case "closed": return .closed
        // Anything else, a state this build doesn't know included, fails
        // closed.
        default: return .tampered
        }
    }

    /// Which buttons a card shows (ADR 0052 §9.6, §13 #11): «Approve 15
    /// min» never on `admin` or `unknown`, and only «Deny» for a statement
    /// too large to show or whose sealed copy doesn't check.
    enum Actions: Equatable { case none, denyOnly, once, onceAndLease }

    static func actions(_ approval: ApprovalItem) -> Actions {
        guard let pg = approval.pg, !approval.security else { return .none }
        if approval.status != "pending" || state(pg) == .closed { return .none }
        guard pg.canApprove, state(pg) == .shown || state(pg) == .session else { return .denyOnly }
        return pg.canLease ? .onceAndLease : .once
    }

    /// Throws unless the card offers this decision: the apps check before
    /// any prompt; `klav-client` and `klavd` refuse it again.
    static func check(_ approval: ApprovalItem, approve: Bool, lease: Bool) throws {
        guard approve, isPg(approval) else { return }
        switch actions(approval) {
        case .onceAndLease: return
        case .once where !lease: return
        default: throw RequestError.notApprovable
        }
    }

    /// «klav-proxy wants to run a statement on app».
    static func wants(_ pg: PgApprovalItem) -> String {
        let db = AgentText.line(pg.database, max: 63)
        return pg.sqlClass == nil
            ? String(localized: "Open a read session on the database \(db)")
            : String(localized: "Run a statement on the database \(db)")
    }

    /// «From sandbox 0193aaaa (according to the proxy)».
    static func callerLine(_ approval: ApprovalItem) -> String? {
        McpWords.caller(approval).map { String(localized: "From \($0) (according to the proxy)") }
    }

    /// «2 parameters · 48 bytes».
    static func sizeLine(_ pg: PgApprovalItem) -> String {
        let params = pg.paramCount == 1 ? String(localized: "1 parameter")
                                        : String(localized: "\(Int(pg.paramCount)) parameters")
        return "\(params) · " + String(localized: "\(Int(pg.statementLen)) bytes")
    }

    /// Why only «Deny», in red.
    static func denyOnlyText(_ pg: PgApprovalItem) -> String? {
        switch state(pg) {
        case .tooLarge:
            return String(localized: "This statement is over 64 KiB, too large to show whole, so it can’t be approved. Deny it, and ask the agent to split it.")
        case .tampered:
            return String(localized: "The exact SQL is missing or isn’t the statement this request names. Something changed it on the way, so it can’t be approved. Deny it.")
        default:
            return nil
        }
    }

    /// What each approval covers.
    static func onceNote(_ pg: PgApprovalItem) -> String {
        pg.sqlClass == nil
            ? String(localized: "Approve once: this one session.")
            : String(localized: "Approve once: only this statement, with these exact parameters. Sent again with any change, it asks you again.")
    }

    static func leaseNote(_ pg: PgApprovalItem) -> String {
        guard let verb = verb(pg.verbs) else {
            return String(localized: "Approve 15 min: read sessions on this database, from this sandbox, for 15 minutes.")
        }
        return String(localized: "Approve 15 min: any \(verb) statement on this database, from this sandbox, for 15 minutes.")
    }

    /// Why there is no «Approve 15 min» on `admin` and `unknown`.
    static var noLeaseNote: String {
        String(localized: "Admin and unknown statements ask every time.")
    }

    /// The Face ID / Touch ID reason (T294): fixed text, the database and
    /// the first verb. Never the SQL, its parameters or the agent's words.
    static func presenceReason(_ approval: ApprovalItem, lease: Bool) -> String {
        guard let pg = approval.pg else { return String(localized: "Approve \(approval.agent)’s request") }
        let db = AgentText.line(pg.database, max: 63)
        guard let verb = verb(pg.verbs) else {
            return lease ? String(localized: "Let read sessions open on \(db) for 15 minutes")
                         : String(localized: "Open one read session on \(db)")
        }
        return lease ? String(localized: "Let \(verb) statements run on \(db) for 15 minutes")
                     : String(localized: "Approve one \(verb) statement on \(db)")
    }

    /// A notification's or the menu bar's line: «Postgres · app · DELETE».
    static func summary(_ approval: ApprovalItem) -> (who: String, what: String)? {
        guard isPg(approval), let pg = approval.pg else { return nil }
        return (McpWords.caller(approval) ?? AgentText.line(approval.agent, max: 40), line(database: pg.database, verbs: pg.verbs))
    }

    /// «Postgres · app · DELETE», or «Postgres · app» for a session.
    static func line(database: String, verbs: [String]) -> String {
        var parts = ["Postgres", AgentText.line(database, max: 63)]
        if let verb = verb(verbs) { parts.append(verb) }
        return parts.joined(separator: " · ")
    }

    // MARK: Activity (ADR 0052 §9.6)

    /// «ran Postgres · app · DELETE», «opened a session on Postgres · app».
    static func did(_ e: LogEntryInfo) -> String? {
        guard let db = e.pgDatabase else { return nil }
        let line = line(database: db, verbs: e.pgVerbs)
        return e.pgClass == nil ? String(localized: "opened a session on \(line)")
                                : String(localized: "ran \(line)")
    }
}
