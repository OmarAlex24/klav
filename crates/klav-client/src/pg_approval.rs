//! A Postgres statement on an approval card (ADR 0052 §9.6, layer 16): the
//! sealed blob (kind `0x29`) opened with the account's identity, its
//! `pg_sql` recomputed and compared with the claim the person signs (T292),
//! and the exact SQL escaped so that control, *bidi* and zero-width
//! characters show (T294).
//!
//! Every way the blob can be wrong is a state, never an error: one bad
//! approval must not hide the others, and a card in `too_large` or
//! `tampered` still lets the person deny it. Approving needs
//! [`PgStatementState::Shown`] (or a session's access), and a lease never
//! covers `admin` or `unknown` (§13 #11): [`check_decision`] holds both
//! wherever a decision is signed.

use klav_core::crypto::identity::IdentityKeyPair;
use klav_core::ids::AccountId;
use klav_core::policy::SqlClass;
use klav_proto::agent::{ApprovalRequest, SEALED_TOO_LARGE};
use serde::{Deserialize, Serialize};

use crate::error::{ClientError, ClientResult};

/// What a card can show of a Postgres approval's statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PgStatementState {
    /// A session's access (a database, no class): no statement to show.
    Session,
    /// The sealed statement opened, and it is the one `pg_sql` names.
    Shown,
    /// The agent sent the "too large" marker (over 64 KiB, risk 119):
    /// nothing to show, deny only.
    TooLarge,
    /// The blob is missing, doesn't open, or isn't the statement the
    /// approval names (T292): deny only.
    Tampered,
    /// The approval is decided or expired, and the server deleted its blob.
    Closed,
}

impl PgStatementState {
    /// The name the apps read.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::Shown => "shown",
            Self::TooLarge => "too_large",
            Self::Tampered => "tampered",
            Self::Closed => "closed",
        }
    }
}

/// A Postgres approval as a card shows it. The claims (`database`, `class`,
/// `verbs`) passed their grammar on this device; `sql` and `params` are
/// the sealed statement's, escaped. Its `Debug` shows only sizes.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PgApproval {
    /// The database the proxy names (`pg_database`).
    pub database: String,
    /// `write`, `ddl`, `admin` or `unknown`; `None` for a session's access.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<SqlClass>,
    /// The leading verbs, from a closed vocabulary (`DELETE`, `DROP TABLE`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verbs: Vec<String>,
    /// What the card can show.
    pub state: PgStatementState,
    /// The exact statement, escaped ([`escape_sql`]): only when `Shown`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sql: Option<String>,
    /// Each parameter, escaped: `NULL`, a text value in quotes, or a binary
    /// one as its length and hex. Only when `Shown`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub params: Vec<String>,
    /// How many parameters the statement carries (when `Shown`).
    #[serde(default)]
    pub param_count: u32,
    /// The statement's length in bytes (when `Shown`).
    #[serde(default)]
    pub statement_len: u32,
    /// Whether "Approve once" may be offered.
    #[serde(default)]
    pub can_approve: bool,
    /// Whether "Approve 15 min" may be offered: never for `admin` or
    /// `unknown` (§13 #11), and only with something approvable.
    #[serde(default)]
    pub can_lease: bool,
}

impl std::fmt::Debug for PgApproval {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgApproval")
            .field("class", &self.class)
            .field("verbs", &self.verbs.len())
            .field("state", &self.state)
            .field("sql_len", &self.sql.as_ref().map(String::len))
            .field("params", &self.params.len())
            .field("can_approve", &self.can_approve)
            .field("can_lease", &self.can_lease)
            .finish()
    }
}

/// What an Activity row names of a Postgres access (ADR 0052 §9.6): the
/// claims the proxy signed, never SQL (the log has only class, verbs and
/// digest).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PgClaim {
    /// The database.
    pub database: String,
    /// The class; `None` for a session's access.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<SqlClass>,
    /// The verbs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verbs: Vec<String>,
}

/// The Postgres claims of a request, once they keep their grammar
/// ([`crate::agents::pg_fields_ok`]).
pub(crate) fn pg_claim(
    permission: klav_core::policy::Permission,
    claims: &klav_proto::agent::Claims,
    local_client: Option<&str>,
) -> Option<PgClaim> {
    if !claims.uses_pg() || !crate::agents::pg_fields_ok(permission, claims, local_client) {
        return None;
    }
    Some(PgClaim {
        database: claims.pg_database.clone()?,
        class: claims.pg_class,
        verbs: claims.pg_verbs.clone(),
    })
}

/// Whether a lease may cover `class` (§13 #11): a session's access and
/// `write` or `ddl`, never `admin` or `unknown`.
pub fn class_leasable(class: Option<SqlClass>) -> bool {
    !matches!(class, Some(SqlClass::Admin | SqlClass::Unknown))
}

/// Why a sealed statement can't be shown, for [`open_checked`]'s callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SealedProblem {
    /// The approval names no item or no digest.
    NoDigest,
    /// HPKE refused it, or its plaintext is malformed.
    DoesNotOpen,
    /// It is in a newer format (ADR 0057): this device must update to
    /// open it, which is no sign of tampering.
    NewerFormat(u8),
    /// It opened, but it isn't the statement `pg_sql` names, or it is for
    /// another database.
    NotTheOne,
}

/// The sealed statement of `request`: opened with the account's identity,
/// its digest recomputed and compared with `pg_sql`, and its database
/// compared with `pg_database`. The marker is
/// [`crate::proxy_admin::SealedStatement::TooLarge`].
pub(crate) fn open_checked(
    identity: &IdentityKeyPair,
    account: AccountId,
    request: &ApprovalRequest,
    blob: &[u8],
) -> Result<crate::proxy_admin::SealedStatement, SealedProblem> {
    let (Some(item), Some(digest)) = (request.item_id, request.claims.pg_sql.as_deref()) else {
        return Err(SealedProblem::NoDigest);
    };
    if blob == SEALED_TOO_LARGE {
        return Ok(crate::proxy_admin::SealedStatement::TooLarge);
    }
    // v1 or v2 by its header (ADR 0057 layer 08); a newer version is an
    // update to make, not tampering.
    let opened = klav_core::crypto::v2::open_pg_statement_any(
        identity,
        account,
        request.agent_id,
        item,
        blob,
    )
    .map_err(|e| {
        e.newer_format()
            .map_or(SealedProblem::DoesNotOpen, SealedProblem::NewerFormat)
    })?;
    let recomputed = opened
        .digest(request.agent_id, item)
        .map_err(|_| SealedProblem::DoesNotOpen)?;
    if klav_core::crypto::mcp::digest_text(&recomputed) != digest
        || request
            .claims
            .pg_database
            .as_deref()
            .is_some_and(|db| db != opened.database())
    {
        return Err(SealedProblem::NotTheOne);
    }
    Ok(crate::proxy_admin::SealedStatement::Opened(opened))
}

/// The card's Postgres part of `request` (`None` when it names nothing of
/// Postgres, or names it out of grammar: that is the security card).
/// `blob` is the server's sealed blob; `pending`, whether the approval
/// still waits; `always_asks`, the target never leases.
pub fn pg_approval(
    identity: &IdentityKeyPair,
    account: AccountId,
    request: &ApprovalRequest,
    blob: Option<&[u8]>,
    pending: bool,
    always_asks: bool,
) -> Option<PgApproval> {
    let local = request
        .caller
        .as_ref()
        .and_then(|c| c.local_client.as_deref());
    let claim = pg_claim(request.permission, &request.claims, local)?;
    let mut card = PgApproval {
        database: claim.database,
        class: claim.class,
        verbs: claim.verbs,
        state: PgStatementState::Tampered,
        sql: None,
        params: Vec::new(),
        param_count: 0,
        statement_len: 0,
        can_approve: false,
        can_lease: false,
    };
    card.state = match (card.class, blob) {
        // A session's access carries no statement; a blob there is wrong.
        (None, None) => PgStatementState::Session,
        (None, Some(_)) => PgStatementState::Tampered,
        (Some(_), _) if !pending => PgStatementState::Closed,
        // A pending statement the server shows without its blob: the
        // server hides it until the blob lands, so this is not one to
        // approve blind (T292).
        (Some(_), None) => PgStatementState::Tampered,
        (Some(_), Some(blob)) => match open_checked(identity, account, request, blob) {
            Ok(crate::proxy_admin::SealedStatement::TooLarge) => PgStatementState::TooLarge,
            Ok(crate::proxy_admin::SealedStatement::Opened(opened)) => {
                card.sql = Some(escape_sql(opened.statement()));
                card.params = params_shown(&opened);
                card.param_count = u32::try_from(card.params.len()).unwrap_or(u32::MAX);
                card.statement_len = u32::try_from(opened.statement().len()).unwrap_or(u32::MAX);
                PgStatementState::Shown
            }
            Err(_) => PgStatementState::Tampered,
        },
    };
    card.can_approve = pending
        && matches!(
            card.state,
            PgStatementState::Session | PgStatementState::Shown
        );
    card.can_lease = card.can_approve && !always_asks && class_leasable(card.class);
    Some(card)
}

/// Refuses a decision the card never offered: approving a statement that
/// isn't shown whole and checked (too large, tampered), or a lease on
/// `admin` or `unknown` (§13 #11). Denying is always allowed.
pub fn check_decision(pg: Option<&PgApproval>, approve: bool, lease: bool) -> ClientResult<()> {
    let Some(pg) = pg else { return Ok(()) };
    if !approve {
        return Ok(());
    }
    match pg.state {
        PgStatementState::TooLarge => {
            return Err(ClientError::Invalid(
                "this statement is too large to show (over 64 KiB): it can only be denied".into(),
            ));
        }
        PgStatementState::Tampered => {
            return Err(ClientError::Security(
                "this statement's sealed copy is missing or isn't the one the approval names: nothing was signed; deny it".into(),
            ));
        }
        _ if !pg.can_approve => {
            return Err(ClientError::Invalid(
                "this statement can't be approved here".into(),
            ));
        }
        _ => {}
    }
    if lease && !pg.can_lease {
        return Err(ClientError::Invalid(
            "a lease never covers admin or unknown statements: approve it once".into(),
        ));
    }
    Ok(())
}

/// The opener of every escape: shown escaped itself wherever the SQL has
/// one, so `⟨U+202E⟩` typed into a statement can't pass for an escape.
const ESCAPE_OPEN: char = '⟨';

/// Whether `c` is shown as `⟨U+XXXX⟩`: control, format, separator and
/// unusual whitespace characters (T294), and the escape opener.
fn escaped(c: char, keep_lines: bool) -> bool {
    if c == ' ' || (keep_lines && (c == '\n' || c == '\t')) {
        return false;
    }
    c == ESCAPE_OPEN
        || klav_core::text::is_hidden(c)
        || c.is_whitespace()
        || matches!(u32::from(c), 0xFE00..=0xFE0F | 0xE0100..=0xE01EF | 0x115F | 0x1160 | 0x3164 | 0xFFA0 | 0x2800)
}

/// The statement's bytes as a card shows them, nothing cut: line breaks
/// and tabs kept; control, *bidi*, zero-width and unusual whitespace
/// characters as `⟨U+202E⟩`; bytes that aren't UTF-8 as `⟨0xFF⟩`.
pub fn escape_sql(bytes: &[u8]) -> String {
    escape(bytes, true)
}

/// A parameter's bytes as a card shows them: as [`escape_sql`], but line
/// breaks and tabs escaped too, so a value can't draw a row of its own
/// (`42'\n$2 = 'x`, T294).
pub fn escape_param(bytes: &[u8]) -> String {
    escape(bytes, false)
}

fn escape(bytes: &[u8], keep_lines: bool) -> String {
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            if escaped(c, keep_lines) {
                out.push_str(&format!("{ESCAPE_OPEN}U+{:04X}⟩", u32::from(c)));
            } else {
                out.push(c);
            }
        }
        for b in chunk.invalid() {
            out.push_str(&format!("{ESCAPE_OPEN}0x{b:02X}⟩"));
        }
    }
    out
}

/// Each parameter as a card shows it: `NULL`, a text value escaped in
/// quotes, or a binary value as its length and hex (`Bind` format `1`).
fn params_shown(opened: &klav_core::crypto::pg::OpenedPgStatement) -> Vec<String> {
    let formats = opened.param_formats();
    opened
        .params()
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let binary = match formats.len() {
                0 => false,
                1 => formats[0] == 1,
                _ => formats.get(i).copied() == Some(1),
            };
            match p {
                None => "NULL".to_owned(),
                Some(v) if binary => {
                    let hex: String = v.iter().map(|b| format!("{b:02x}")).collect();
                    format!("binary, {} bytes: 0x{hex}", v.len())
                }
                Some(v) => format!("'{}'", escape_param(v)),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use klav_core::crypto::pg::{PgStatement, seal_pg_statement};
    use klav_core::ids::{AgentId, ApprovalId, ItemId, ProjectId, VaultId};
    use klav_core::policy::Permission;
    use klav_proto::agent::Claims;

    struct Fixture {
        identity: IdentityKeyPair,
        account: AccountId,
        agent: AgentId,
        item: ItemId,
    }

    fn fixture() -> Fixture {
        Fixture {
            identity: IdentityKeyPair::generate(),
            account: AccountId::from_bytes([1; 16]),
            agent: AgentId::from_bytes([2; 16]),
            item: ItemId::from_bytes([3; 16]),
        }
    }

    fn request(
        f: &Fixture,
        class: Option<SqlClass>,
        verbs: &[&str],
        digest: Option<String>,
    ) -> ApprovalRequest {
        ApprovalRequest {
            v: 1,
            approval_id: ApprovalId::from_bytes([4; 16]),
            agent_id: f.agent,
            agent_name: "klav-proxy".into(),
            permission: Permission::Proxy,
            vault_id: VaultId::from_bytes([5; 16]),
            project_id: ProjectId::from_bytes([6; 16]),
            item_id: Some(f.item),
            reason: "psql".into(),
            claims: Claims {
                domain: Some("db.example.com".into()),
                pg_database: Some("app".into()),
                pg_class: class,
                pg_verbs: verbs.iter().map(|v| (*v).to_owned()).collect(),
                pg_sql: digest,
                ..Claims::default()
            },
            grant_version: 1,
            requested_at: 0,
            caller: None,
            items: Vec::new(),
        }
    }

    fn sealed(f: &Fixture, st: &PgStatement<'_>) -> (Vec<u8>, String) {
        let blob = seal_pg_statement(f.identity.public(), f.account, f.agent, f.item, st).unwrap();
        let digest = klav_core::crypto::mcp::digest_text(&st.digest(f.agent, f.item).unwrap());
        (blob, digest)
    }

    const TRICKY: &[u8] = "DELETE FROM users WHERE note = '\u{202E}gnp.exe' AND x = '\u{200B}' AND y = '⟨U+202E⟩'\r\n-- \u{7}".as_bytes();

    #[test]
    fn a_valid_blob_opens_and_its_hidden_characters_show() {
        let f = fixture();
        let st = PgStatement {
            database: "app",
            statement: TRICKY,
            param_formats: &[0, 1, 0],
            params: &[Some(b"4\xE2\x80\x8F2"), Some(&[0xDE, 0xAD]), None],
        };
        let (blob, digest) = sealed(&f, &st);
        let req = request(&f, Some(SqlClass::Write), &["DELETE"], Some(digest));
        let card = pg_approval(&f.identity, f.account, &req, Some(&blob), true, false).unwrap();
        assert_eq!(card.state, PgStatementState::Shown);
        let sql = card.sql.as_deref().unwrap();
        assert_eq!(
            sql,
            "DELETE FROM users WHERE note = '⟨U+202E⟩gnp.exe' AND x = '⟨U+200B⟩' AND y = '⟨U+27E8⟩U+202E⟩'⟨U+000D⟩\n-- ⟨U+0007⟩"
        );
        for c in ['\u{202E}', '\u{200B}', '\r', '\u{7}'] {
            assert!(!sql.contains(c), "{c:?}");
        }
        assert_eq!(
            card.params,
            ["'4⟨U+200F⟩2'", "binary, 2 bytes: 0xdead", "NULL"]
        );
        assert_eq!(
            (card.param_count, card.statement_len),
            (3, u32::try_from(TRICKY.len()).unwrap())
        );
        assert!(card.can_approve && card.can_lease);
        check_decision(Some(&card), true, true).unwrap();
        // Its Debug shows sizes, never the statement.
        assert!(!format!("{card:?}").contains("users"));
    }

    #[test]
    fn a_parameter_cannot_draw_a_row_of_its_own() {
        let forged = escape_param(b"42'\n$2 = 'harmless\t");
        assert_eq!(forged, "42'⟨U+000A⟩$2 = 'harmless⟨U+0009⟩");
        assert!(!forged.contains('\n') && !forged.contains('\t'));
        // The statement keeps its lines.
        assert_eq!(escape_sql(b"a\n\tb"), "a\n\tb");
    }

    #[test]
    fn bytes_that_are_not_utf8_show_as_hex() {
        assert_eq!(escape_sql(b"SELECT '\xFF\xFE'"), "SELECT '⟨0xFF⟩⟨0xFE⟩'");
        assert_eq!(
            escape_sql("a\u{00A0}b\u{FE0F}".as_bytes()),
            "a⟨U+00A0⟩b⟨U+FE0F⟩"
        );
    }

    #[test]
    fn a_digest_mismatch_is_tampered_and_deny_only() {
        let f = fixture();
        let st = PgStatement {
            database: "app",
            statement: b"DELETE FROM users WHERE id = 1",
            param_formats: &[],
            params: &[],
        };
        let (blob, _) = sealed(&f, &st);
        let other = PgStatement {
            statement: b"DELETE FROM users",
            ..st
        };
        let (_, wrong) = sealed(&f, &other);
        let req = request(&f, Some(SqlClass::Write), &["DELETE"], Some(wrong));
        let card = pg_approval(&f.identity, f.account, &req, Some(&blob), true, false).unwrap();
        assert_eq!(card.state, PgStatementState::Tampered);
        assert!(card.sql.is_none() && !card.can_approve && !card.can_lease);
        assert!(matches!(
            check_decision(Some(&card), true, false),
            Err(ClientError::Security(_))
        ));
        check_decision(Some(&card), false, false).unwrap();

        // A blob for another database, a flipped byte, another account's
        // identity, and a missing blob: all tampered.
        let elsewhere = PgStatement {
            database: "other",
            ..st
        };
        let (blob2, digest2) = sealed(&f, &elsewhere);
        let req2 = request(
            &f,
            Some(SqlClass::Write),
            &["DELETE"],
            Some(digest2.clone()),
        );
        assert_eq!(
            pg_approval(&f.identity, f.account, &req2, Some(&blob2), true, false)
                .unwrap()
                .state,
            PgStatementState::Tampered
        );
        let (mut flipped, digest) = sealed(&f, &st);
        let last = flipped.len() - 1;
        flipped[last] ^= 1;
        let req = request(&f, Some(SqlClass::Write), &["DELETE"], Some(digest.clone()));
        for (blob, id) in [(Some(flipped.as_slice()), &f.identity), (None, &f.identity)] {
            assert_eq!(
                pg_approval(id, f.account, &req, blob, true, false)
                    .unwrap()
                    .state,
                PgStatementState::Tampered
            );
        }
        let stranger = IdentityKeyPair::generate();
        let (good, _) = sealed(&f, &st);
        assert_eq!(
            pg_approval(&stranger, f.account, &req, Some(&good), true, false)
                .unwrap()
                .state,
            PgStatementState::Tampered
        );
    }

    #[test]
    fn the_too_large_marker_is_deny_only() {
        let f = fixture();
        let req = request(
            &f,
            Some(SqlClass::Write),
            &["INSERT"],
            Some(klav_core::crypto::mcp::digest_text(&[7; 32])),
        );
        let card = pg_approval(
            &f.identity,
            f.account,
            &req,
            Some(&SEALED_TOO_LARGE),
            true,
            false,
        )
        .unwrap();
        assert_eq!(card.state, PgStatementState::TooLarge);
        assert!(!card.can_approve && !card.can_lease && card.sql.is_none());
        assert!(check_decision(Some(&card), true, false).is_err());
        check_decision(Some(&card), false, false).unwrap();
    }

    #[test]
    fn admin_and_unknown_never_lease() {
        let f = fixture();
        let st = PgStatement {
            database: "app",
            statement: b"GRANT ALL ON users TO bob",
            param_formats: &[],
            params: &[],
        };
        let (blob, digest) = sealed(&f, &st);
        for (class, verb, lease) in [
            (SqlClass::Admin, "GRANT", false),
            (SqlClass::Unknown, "GRANT", false),
            (SqlClass::Ddl, "DROP TABLE", true),
            (SqlClass::Write, "DELETE", true),
        ] {
            let req = request(&f, Some(class), &[verb], Some(digest.clone()));
            let card = pg_approval(&f.identity, f.account, &req, Some(&blob), true, false).unwrap();
            assert_eq!(card.state, PgStatementState::Shown, "{class:?}");
            assert!(card.can_approve);
            assert_eq!(card.can_lease, lease, "{class:?}");
            assert_eq!(check_decision(Some(&card), true, true).is_ok(), lease);
            check_decision(Some(&card), true, false).unwrap();
            // A target that always asks never leases either.
            let asks = pg_approval(&f.identity, f.account, &req, Some(&blob), true, true).unwrap();
            assert!(!asks.can_lease);
        }
    }

    #[test]
    fn sessions_closed_approvals_and_other_requests() {
        let f = fixture();
        let session = request(&f, None, &[], None);
        let card = pg_approval(&f.identity, f.account, &session, None, true, false).unwrap();
        assert_eq!(card.state, PgStatementState::Session);
        assert!(card.can_approve && card.can_lease);
        // A blob on a session's access is wrong.
        assert_eq!(
            pg_approval(
                &f.identity,
                f.account,
                &session,
                Some(&SEALED_TOO_LARGE),
                true,
                false
            )
            .unwrap()
            .state,
            PgStatementState::Tampered
        );
        // Decided: the server deleted the blob, which is no tampering.
        let req = request(
            &f,
            Some(SqlClass::Write),
            &["DELETE"],
            Some(klav_core::crypto::mcp::digest_text(&[7; 32])),
        );
        let closed = pg_approval(&f.identity, f.account, &req, None, false, false).unwrap();
        assert_eq!(closed.state, PgStatementState::Closed);
        assert!(!closed.can_approve);
        // Not Postgres, or out of grammar (the security card): nothing.
        let mut plain = request(&f, None, &[], None);
        plain.claims = Claims::default();
        assert!(pg_approval(&f.identity, f.account, &plain, None, true, false).is_none());
        let bad = request(
            &f,
            Some(SqlClass::Read),
            &["SELECT"],
            Some(klav_core::crypto::mcp::digest_text(&[7; 32])),
        );
        assert!(pg_approval(&f.identity, f.account, &bad, None, true, false).is_none());
    }
}
