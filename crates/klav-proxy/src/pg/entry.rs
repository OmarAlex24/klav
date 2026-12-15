//! Where a Postgres session enters (ADR 0052 §6, §10): the channel's
//! `POST /_klav/pg/<profile>` with `Upgrade: klav-pg/1`, from the sandbox
//! the channel key is bound to. The proxy answers `101`, and the session
//! runs on that stream in the connection's own task ([`crate::channel`]),
//! so the per-key cap, the sandbox's checks and the stop hold for it.
//!
//! Refused before the `101`: a browser's headers, a key bound to no live
//! sandbox, paused agents, the account's `pg_guard` switch off, a profile
//! that is not one of the sandbox's Postgres profiles, and a
//! `northflank-addon` transport whose Northflank profile is missing, has no
//! signed tunnel hosts, or whose tunnels are off. The long-lived place is taken only once the
//! first packet is a real `StartupMessage`, so a `CancelRequest` (which
//! takes this same route) never needs one.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{ConnectInfo, Path, Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use klav_core::ids::SandboxId;

use super::access::ServerAccess;
use super::northflank::{Addon, StateTunnels, Tunnels};
use super::session::{Ctx, Host};
use crate::channel::Peer;
use crate::cuts::CutHandle;
use crate::errors::{NotAllowed, ProxyError};
use crate::proxy::{Caller, ProxyState};

/// The upgrade token (ADR 0052 §10).
pub(crate) const UPGRADE: &str = "klav-pg/1";
/// The route, under the channel's own prefix.
pub(crate) const ROUTE: &str = "/_klav/pg/{profile}";

/// Where the handler leaves an accepted session for the connection.
pub(crate) type PgSlot = Arc<Mutex<Option<Pending>>>;

/// An accepted session: the stream to come and what it runs with.
pub(crate) struct Pending {
    pub(crate) upgrade: hyper::upgrade::OnUpgrade,
    pub(crate) ctx: Ctx,
}

/// What a session takes from the proxy, and the private bridge's target it
/// goes through, if any (its cut goes with the bridge's, ADR 0058 §2.3).
struct StateHost(Arc<ProxyState>, Option<crate::cuts::BridgeTarget>);

impl Host for StateHost {
    fn take_slot(&self, sandbox: SandboxId) -> Option<Box<dyn Send>> {
        self.0
            .take_long_lived(sandbox)
            .map(|l| Box::new(l) as Box<dyn Send>)
    }

    fn register_cut(&self, sandbox: SandboxId) -> CutHandle {
        self.0.register_cut_on(Some(sandbox), self.1.clone())
    }

    fn report_extensions(&self, profile: &str, database: &str, extensions: &[String]) {
        self.0.pg().note_extensions(profile, database, extensions);
    }
}

/// `POST /_klav/pg/<profile>`.
pub(crate) async fn upgrade(
    State(state): State<Arc<ProxyState>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Path(name): Path<String>,
    mut req: Request,
) -> Response {
    let result = accept(&state, peer, &name, &mut req).await;
    let error = result.as_ref().err().map_or("", ProxyError::code);
    tracing::info!(error, "postgres upgrade");
    match result {
        Ok(res) => res,
        Err(e) => e.into_response(),
    }
}

async fn accept(
    state: &Arc<ProxyState>,
    peer: Peer,
    name: &str,
    req: &mut Request,
) -> Result<Response, ProxyError> {
    if crate::proxy::not_forwarder_own(req.headers()) {
        return Err(ProxyError::NotAllowed(NotAllowed::NotLocal));
    }
    let headers = req.headers();
    let one_upgrade = {
        let mut u = headers.get_all(header::UPGRADE).iter();
        matches!((u.next(), u.next()), (Some(v), None) if v.as_bytes() == UPGRADE.as_bytes())
    };
    let connection_upgrade = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|t| t.trim().eq_ignore_ascii_case("upgrade"));
    let body = headers.contains_key(header::TRANSFER_ENCODING)
        || headers
            .get(header::CONTENT_LENGTH)
            .is_some_and(|v| v.as_bytes() != b"0");
    if req.method() != Method::POST || !one_upgrade || !connection_upgrade || body {
        return Err(ProxyError::NotAllowed(NotAllowed::PgUpgradeOnly));
    }
    let Some(slot) = req.extensions().get::<PgSlot>().cloned() else {
        return Err(ProxyError::NotAllowed(NotAllowed::PgUpgradeOnly));
    };
    let bound = crate::claims::bound(state, &peer.key)
        .await
        .map_err(|e| match e {
            crate::claims::ChannelError::Expired => ProxyError::SandboxExpired,
            crate::claims::ChannelError::Ended(reason) => ProxyError::SandboxEnded(reason),
            crate::claims::ChannelError::ServerUnreachable => ProxyError::ServerUnreachable,
            _ => ProxyError::SandboxRevoked,
        })?;
    if state.paused() {
        return Err(ProxyError::AgentsPaused);
    }
    if !state.pg().guard_on() {
        return Err(ProxyError::NotAllowed(NotAllowed::PgOff));
    }
    // A `caller_only` profile is never a sandbox's (ADR 0059 §5.1, T360),
    // though the server already refuses to issue one.
    if state.profiles().get(name).is_some_and(|p| p.caller_only) {
        return Err(ProxyError::NotAllowed(NotAllowed::UnknownProfile));
    }
    let profile = state
        .pg()
        .profile(&state.profiles(), name)
        .filter(|_| bound.profiles.iter().any(|p| p == name))
        .ok_or(ProxyError::NotAllowed(NotAllowed::UnknownProfile))?;
    // `northflank-addon` (ADR 0052 §8): the Northflank profile of the same
    // grant whose token opens the tunnel, with its signed tunnel hosts.
    let tunnels: Option<Arc<dyn Tunnels>> = match Addon::of(&profile.pg.transport) {
        None => None,
        Some(addon) => {
            let usable = state
                .profiles()
                .get(&addon.profile)
                .is_some_and(|p| p.tunnel.is_some() && p.mcp.is_none());
            if !usable {
                return Err(ProxyError::NotAllowed(NotAllowed::UnknownProfile));
            }
            if state.tunnel_client().is_none() {
                return Err(ProxyError::NotAllowed(NotAllowed::TunnelsOff));
            }
            Some(Arc::new(StateTunnels {
                state: Arc::clone(state),
                caller: Caller::Sandbox {
                    bound: bound.clone(),
                    key: peer.key,
                },
                addon,
            }))
        }
    };
    // `bridge` (ADR 0058 §2.4): through the profile's private bridge, a
    // `pg` stream to its target; refused at once when it is not attached.
    let bridge: Option<Arc<dyn super::upstream::BridgeDial>> = match &profile.pg.transport {
        klav_proto::agent::PgTransport::Bridge {
            bridge_agent_id,
            target,
            ..
        } => {
            if !state.bridges().serves(*bridge_agent_id, target) {
                return Err(ProxyError::BridgeOffline);
            }
            Some(Arc::new(crate::bridge::PgBridge {
                state: Arc::clone(state),
                bridge: *bridge_agent_id,
                target: target.clone(),
                sandbox: bound.sandbox_id,
            }))
        }
        _ => None,
    };
    let bridge_target = match &profile.pg.transport {
        klav_proto::agent::PgTransport::Bridge {
            bridge_agent_id,
            target,
            ..
        } => Some((*bridge_agent_id, target.clone())),
        _ => None,
    };
    let upstream = state
        .pg()
        .upstream()
        .map_err(|_| ProxyError::NotAllowed(NotAllowed::PgOff))?;
    let left = bound.expires_at.saturating_sub(state.sandboxes().now());
    let expiry =
        tokio::time::Instant::now() + Duration::from_millis(u64::try_from(left).unwrap_or(0));
    let access = state
        .pg()
        .access_override()
        .unwrap_or_else(|| Arc::new(ServerAccess::new(Arc::clone(state))));
    let ctx = Ctx {
        profile,
        sandbox: bound.sandbox_id,
        access,
        upstream,
        tunnels,
        bridge,
        host: Arc::new(StateHost(Arc::clone(state), bridge_target)),
        cancels: Arc::clone(&state.pg().cancels),
        rates: Arc::clone(&state.pg().rates),
        limits: state.pg().limits(),
        expiry: Some(expiry),
    };
    let upgrade = hyper::upgrade::on(req);
    *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(Pending { upgrade, ctx });
    let mut res = Response::new(Body::empty());
    *res.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    res.headers_mut()
        .insert(header::UPGRADE, HeaderValue::from_static(UPGRADE));
    res.headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    Ok(res)
}
