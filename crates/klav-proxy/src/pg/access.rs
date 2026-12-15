//! What a Postgres session asks the server (ADR 0052 §9.2, §9.6, Q6):
//! one access opens the session (`claims.pg_database`, judged as a
//! `read`), the same access re-checks it every 60 s, and every non-read
//! statement or batch is an access of its own, with its class, verbs and
//! the `pg_sql` digest of the exact bytes and parameters.
//!
//! Behind [`PgAccess`] so the wire engine does not know where decisions
//! come from: [`ServerAccess`] asks the Klav server through `klav-sdk`
//! (with the sealed statement uploaded for the card, layer 14's route),
//! and the tests answer from a table.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::future::BoxFuture;
use klav_client::ClientError;
use klav_core::crypto::pg::{MAX_SEALED_PG_STATEMENT, PgStatement};
use klav_core::ids::{ApprovalId, ItemId, SandboxId};
use klav_core::policy::{Effect, SqlClass};
use klav_proto::agent::{ApprovalStatus, PgProfile};
use klav_sdk::{PgCall, ProxyAccess, ProxyCall};
use secrecy::SecretString;

use super::classify::Classification;
use super::upstream::Credential;
use crate::proxy::ProxyState;

/// How long a statement waits for the person's decision (ADR 0052 §9.6,
/// §13 #12).
pub(crate) const APPROVAL_HOLD: Duration = Duration::from_secs(120);

/// A Postgres profile of the grant (ADR 0052 §7).
#[derive(Debug, Clone)]
pub struct PgTarget {
    /// Its name.
    pub name: String,
    /// The item that holds the session's role and password.
    pub item: ItemId,
    /// The profile's `pg` part.
    pub pg: PgProfile,
}

impl PgTarget {
    /// The `direct` host and port; `None` for another transport.
    pub(crate) fn direct(&self) -> Option<(&str, u16)> {
        match &self.pg.transport {
            klav_proto::agent::PgTransport::Direct { host, port } => Some((host, *port)),
            _ => None,
        }
    }
}

/// A session's access: opening it, or its 60 s re-check.
pub(crate) struct SessionAsk<'a> {
    pub(crate) profile: &'a PgTarget,
    /// `claims.domain`: the database host, or the tunnel host (ADR 0052
    /// §9.2).
    pub(crate) host: &'a str,
    pub(crate) sandbox: SandboxId,
    pub(crate) database: &'a str,
    pub(crate) recheck: bool,
}

/// One non-read statement or batch.
pub(crate) struct StatementAsk<'a> {
    pub(crate) profile: &'a PgTarget,
    /// `claims.domain`, as the session's.
    pub(crate) host: &'a str,
    pub(crate) sandbox: SandboxId,
    pub(crate) classification: &'a Classification,
    pub(crate) statement: PgStatement<'a>,
}

impl StatementAsk<'_> {
    /// Whether the statement fits the sealed blob, so the card can show it
    /// whole (risk 119).
    pub(crate) fn sealable(&self) -> bool {
        self.statement.sealed_len() <= MAX_SEALED_PG_STATEMENT
    }
}

/// Why an access did not let a session or statement through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Refused {
    /// The policy or the person said no.
    Denied,
    /// The person has not decided within the hold.
    Pending(ApprovalId),
    /// The approval expired: ask again.
    Expired,
    /// Over the sealed blob's 64 KiB, an `ask` can only be denied.
    TooLarge,
    /// The person paused the agents.
    Paused,
    /// The sandbox ended or was revoked.
    Revoked,
    /// The server could not be reached, or could not decide.
    Unavailable,
    /// The item holds no usable role or password.
    Credential,
}

impl Refused {
    /// Whether the session closes on it (else only the statement fails).
    pub(crate) fn closes(&self) -> bool {
        matches!(self, Self::Paused | Self::Revoked)
    }
}

/// What a non-read statement's access gives: with `write_item_id`, the
/// write role's credential (ADR 0052 §9.6); else nothing more.
pub(crate) type Approved = Option<Credential>;

/// Where a Postgres session's decisions come from.
pub(crate) trait PgAccess: Send + Sync {
    /// Opens or re-checks a session: the role and password of its item.
    fn session<'a>(&'a self, ask: SessionAsk<'a>) -> BoxFuture<'a, Result<Credential, Refused>>;
    /// Asks for one non-read statement, holding up to [`APPROVAL_HOLD`]
    /// for the person.
    fn statement<'a>(&'a self, ask: StatementAsk<'a>) -> BoxFuture<'a, Result<Approved, Refused>>;
}

/// The Klav server, through `klav-sdk`'s `proxy_access` with the `pg_*`
/// claims. Until the server's `pg_guard` switch exists (layer 14) the
/// proxy never opens a session ([`crate::pg::PgState::guard_on`]), so this
/// runs only once the server takes the claims.
pub(crate) struct ServerAccess {
    pub(crate) state: Arc<ProxyState>,
    /// Approvals asked for, by digest: a retry of the same statement
    /// checks that one instead of asking again.
    pub(crate) pending: Mutex<HashMap<String, ApprovalId>>,
}

impl ServerAccess {
    pub(crate) fn new(state: Arc<ProxyState>) -> Self {
        Self {
            state,
            pending: Mutex::new(HashMap::new()),
        }
    }

    async fn ask(&self, item: ItemId, call: &ProxyCall<'_>) -> Result<ProxyAccess, Refused> {
        let (version, tags) = self.state.seen_of(item);
        let call = ProxyCall {
            tags: &tags,
            ..call.clone()
        };
        let got = {
            let session = self.state.session().await;
            session.proxy_access(&call, version).await
        };
        match got {
            Ok(ProxyAccess::Granted {
                item: opened,
                version,
                approval_id,
                ..
            }) => {
                self.state
                    .record_seen(item, version, opened.tags().to_vec());
                Ok(ProxyAccess::Granted {
                    item: opened,
                    version,
                    approval_id,
                    oauth_state: None,
                })
            }
            Ok(pending) => Ok(pending),
            Err(e) => Err(refusal(&e)),
        }
    }
}

/// A client error as a refusal. Never its text.
fn refusal(e: &ClientError) -> Refused {
    match e {
        ClientError::Paused(_) => Refused::Paused,
        ClientError::Api {
            code: Some(klav_proto::ErrorCode::SandboxRevoked),
            ..
        } => Refused::Revoked,
        ClientError::Denied(_) | ClientError::NotFound(_) => Refused::Denied,
        _ => Refused::Unavailable,
    }
}

/// The role (the profile's `user_field`) and the password (the item's main
/// secret) of an item.
pub(crate) fn credential_of(
    item: &klav_core::model::Item,
    user_field: &str,
) -> Result<Credential, Refused> {
    // Defence in depth, matching `Profile::credential` (ADR 0059 §1): an
    // OAuth item's refresh token or client secret never becomes a static
    // Postgres password, even if a malformed profile points at one.
    if item.kind() == klav_core::model::item::ItemKind::OAuth {
        return Err(Refused::Credential);
    }
    let (_, role) =
        klav_sdk::session::field_value(item, user_field).map_err(|_| Refused::Credential)?;
    let (_, password) =
        klav_sdk::session::field_value(item, "password").map_err(|_| Refused::Credential)?;
    let role = role.expose().to_owned();
    if role.is_empty() || role.len() > 63 || role.bytes().any(|b| b == 0) {
        return Err(Refused::Credential);
    }
    if password.expose().is_empty() || password.expose().bytes().any(|b| b == 0) {
        return Err(Refused::Credential);
    }
    Ok(Credential {
        role,
        password: SecretString::from(password.expose().to_owned()),
    })
}

/// The proxy's call for a Postgres access: no method and no path go to
/// the server (`klav-sdk` drops them when `pg` is set).
fn pg_call<'a>(
    host: &'a str,
    item: ItemId,
    sandbox: SandboxId,
    pg: PgCall<'a>,
    reason: &'a str,
) -> ProxyCall<'a> {
    ProxyCall {
        item,
        host,
        method: "",
        path: "",
        tags: &[],
        reason,
        sandbox: Some(sandbox),
        caller: None,
        mcp_tool: None,
        mcp_args: None,
        local_client: None,
        upgrade: None,
        pg: Some(pg),
    }
}

/// What the proxy does with a non-read statement before the server, from
/// the policy here: over 64 KiB, an `ask` is denied (risk 119).
pub(crate) fn local_refusal(effect: Effect, sealable: bool) -> Option<Refused> {
    (effect == Effect::Ask && !sealable).then_some(Refused::TooLarge)
}

impl PgAccess for ServerAccess {
    fn session<'a>(&'a self, ask: SessionAsk<'a>) -> BoxFuture<'a, Result<Credential, Refused>> {
        Box::pin(async move {
            let reason = if ask.recheck {
                "Postgres session from a sandbox (re-check)"
            } else {
                "Postgres session from a sandbox"
            };
            let call = pg_call(
                ask.host,
                ask.profile.item,
                ask.sandbox,
                PgCall {
                    database: ask.database,
                    class: None,
                    verbs: &[],
                    sql: None,
                },
                reason,
            );
            match self.ask(ask.profile.item, &call).await? {
                ProxyAccess::Granted { item, .. } => {
                    credential_of(&item, &ask.profile.pg.user_field)
                }
                // Reads are allowed by a rule; a session never waits.
                ProxyAccess::Pending { .. } => Err(Refused::Denied),
            }
        })
    }

    fn statement<'a>(&'a self, ask: StatementAsk<'a>) -> BoxFuture<'a, Result<Approved, Refused>> {
        Box::pin(async move {
            let class = ask.classification.class;
            if class == SqlClass::Read {
                return Err(Refused::Denied);
            }
            let item = ask.profile.pg.write_item_id.unwrap_or(ask.profile.item);
            let proxy = self.state.proxy_id().await;
            let digest = ask
                .statement
                .digest(proxy, item)
                .map_err(|_| Refused::TooLarge)?;
            let sql = klav_core::crypto::mcp::digest_text(&digest);
            let verbs = ask.classification.claim_verbs();
            let call = pg_call(
                ask.host,
                item,
                ask.sandbox,
                PgCall {
                    database: ask.statement.database,
                    class: Some(class),
                    verbs: &verbs,
                    sql: Some(&sql),
                },
                "Postgres statement from a sandbox",
            );
            let effect = {
                let session = self.state.session().await;
                session
                    .evaluate_proxy(&call, &self.state.seen_tags(item))
                    .effect
            };
            if let Some(refused) = local_refusal(effect, ask.sealable()) {
                return Err(refused);
            }
            // A retry of a statement already asked for: its decision.
            let earlier = self
                .pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&sql)
                .copied();
            if let Some(id) = earlier {
                let status = {
                    let session = self.state.session().await;
                    session.wait_decision(id, Duration::ZERO).await
                };
                match status.map(|i| i.status) {
                    Ok(ApprovalStatus::Pending) => return Err(Refused::Pending(id)),
                    Ok(ApprovalStatus::Denied) => {
                        self.forget(&sql);
                        return Err(Refused::Denied);
                    }
                    _ => self.forget(&sql),
                }
            }
            let started = tokio::time::Instant::now();
            let id = match self.ask(item, &call).await? {
                ProxyAccess::Granted { item: opened, .. } => {
                    return approved(ask.profile, &opened);
                }
                ProxyAccess::Pending { approval_id, .. } => approval_id,
            };
            self.pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(sql.clone(), id);
            // The card shows the exact statement from the sealed blob; the
            // server keeps the approval hidden until it arrives.
            let uploaded = {
                let session = self.state.session().await;
                match session.seal_pg_statement(item, &ask.statement) {
                    Ok(blob) => session.put_sealed(id, &blob).await.is_ok(),
                    // Never the statement: only why it was not sealed. A
                    // security refusal (a v2 identity of the account that
                    // does not verify, ADR 0057 layer 08) is the operator's
                    // to see, not only an opaque refusal.
                    Err(e @ ClientError::Security(_)) => {
                        tracing::error!(error = %e, "a Postgres statement was not sealed for its approval card: refused");
                        false
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "a Postgres statement could not be sealed for its approval card: refused");
                        false
                    }
                }
            };
            if !uploaded {
                self.forget(&sql);
                return Err(Refused::Unavailable);
            }
            let left = APPROVAL_HOLD.saturating_sub(started.elapsed());
            let decided = {
                let session = self.state.session().await;
                session.wait_decision(id, left).await
            };
            match decided.map(|i| i.status) {
                Ok(ApprovalStatus::Approved) => {
                    self.forget(&sql);
                    match self.ask(item, &call).await? {
                        ProxyAccess::Granted { item: opened, .. } => approved(ask.profile, &opened),
                        ProxyAccess::Pending { approval_id, .. } => {
                            Err(Refused::Pending(approval_id))
                        }
                    }
                }
                Ok(ApprovalStatus::Denied) => {
                    self.forget(&sql);
                    Err(Refused::Denied)
                }
                Ok(ApprovalStatus::Expired) => {
                    self.forget(&sql);
                    Err(Refused::Expired)
                }
                Ok(_) => Err(Refused::Pending(id)),
                Err(e) => Err(refusal(&e)),
            }
        })
    }
}

impl ServerAccess {
    fn forget(&self, digest: &str) {
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(digest);
    }
}

/// The access's answer for an allowed or approved statement: the write
/// role's credential when the profile has one.
fn approved(profile: &PgTarget, item: &klav_core::model::Item) -> Result<Approved, Refused> {
    match profile.pg.write_item_id {
        Some(_) => credential_of(item, &profile.pg.user_field).map(Some),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ask_over_the_sealed_cap_is_denied_before_the_server() {
        assert_eq!(local_refusal(Effect::Ask, false), Some(Refused::TooLarge));
        assert_eq!(local_refusal(Effect::Ask, true), None);
        assert_eq!(local_refusal(Effect::Allow, false), None);
        assert_eq!(local_refusal(Effect::Deny, false), None);
        let c = super::super::classify("DELETE FROM t");
        let target = PgTarget {
            name: "pg".into(),
            item: ItemId::generate(),
            pg: PgProfile {
                transport: klav_proto::agent::PgTransport::Direct {
                    host: "db.example.com".into(),
                    port: 5432,
                },
                databases: vec!["app".into()],
                user_field: "username".into(),
                tls: klav_proto::agent::PgTls::VerifyFull,
                write_item_id: None,
                allow_cleartext_over_tls: false,
            },
        };
        let big = vec![b'x'; MAX_SEALED_PG_STATEMENT];
        let small = b"DELETE FROM t".to_vec();
        let ask = |s: &'static [u8]| StatementAsk {
            profile: &target,
            host: "db.example.com",
            sandbox: SandboxId::generate(),
            classification: &c,
            statement: PgStatement {
                database: "app",
                statement: s,
                param_formats: &[],
                params: &[],
            },
        };
        let big: &'static [u8] = Box::leak(big.into_boxed_slice());
        let small: &'static [u8] = Box::leak(small.into_boxed_slice());
        assert!(!ask(big).sealable());
        assert!(ask(small).sealable());
    }

    #[test]
    fn oauth_items_never_provide_postgres_credentials() {
        let mut item =
            klav_core::model::Item::from_template(klav_core::model::item::ItemKind::OAuth, "Boat")
                .expect("template");
        item.field_mut("client_secret")
            .expect("field")
            .set_value("secret")
            .expect("value");
        assert!(matches!(
            credential_of(&item, "client_id"),
            Err(Refused::Credential)
        ));
    }
}
