//! Exercise the real sandbox reader and verifier over paged HTTP.
use std::sync::Mutex;

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use klav_core::crypto::keys::LocalKey;
use klav_core::ids::{DeviceId, SecretRequestId};
use klav_core::secret_request::SecretRequestMode;
use klav_proto::audit::{AuditHead, AuditQuery};
use klav_proto::secret_request::{SecretRequestInfo, SecretRequestList, SecretRequestState};
use serde_json::{Value, json};
use tokio::sync::{Notify, RwLock};

use super::*;
use crate::api::Api;
use crate::sandboxes::ListCheck;
use crate::state::{Cache, Tokens};
use crate::{AccountFile, Home, ServerUrl};

#[derive(Default)]
struct Log {
    entries: Vec<Entry>,
    after: Vec<u64>,
    posted: Vec<u64>,
    heads: Vec<AuditHead>,
    agents: Value,
    requests: Vec<SecretRequestInfo>,
    lookups: usize,
    refused: usize,
    refreshes: usize,
    bad_overlap: bool,
    pause_post: Option<Arc<PendingPost>>,
}

#[derive(Default)]
struct PendingPost {
    sent: Notify,
    acknowledge: Notify,
}

type Shared = Arc<Mutex<Log>>;

async fn page(
    State(log): State<Shared>,
    Query(q): Query<AuditQuery>,
) -> Result<Json<AuditPage>, StatusCode> {
    let mut log = log.lock().unwrap();
    log.after.push(q.after);
    if log.refused > 0 {
        log.refused -= 1;
        return Err(StatusCode::UNAUTHORIZED);
    }
    let start = usize::try_from(q.after).unwrap().min(log.entries.len());
    let end = (start + 2).min(log.entries.len());
    let mut page = chain_of(
        &log.entries[start..end],
        u64::try_from(log.entries.len()).unwrap(),
    );
    if q.after > 0 && log.bad_overlap {
        page.entries[0].hash = Blob::new(vec![0; 32]);
        log.bad_overlap = false;
    }
    Ok(Json(page))
}

async fn fixture(w: World) -> (tempfile::TempDir, Unlocked, Shared) {
    let log = Arc::new(Mutex::new(Log {
        agents: json!({"agents": [{
            "id": w.agent, "name": "proxy", "status": "active", "created_at": AT,
            "expires_at": 0, "public_identity": Blob::new(w.agent_keys.public().encode().to_vec())
        }]}),
        ..Log::default()
    }));
    let app = Router::new()
        .route("/v1/sync", get(async || Json(json!({"vaults": []}))))
        .route("/v1/audit", get(page))
        .route(
            "/v1/agents",
            get(async |State(log): State<Shared>| {
                let mut log = log.lock().unwrap();
                log.lookups += 1;
                Json(log.agents.clone())
            }),
        )
        .route(
            "/v1/secret-requests",
            get(async |State(log): State<Shared>| {
                Json(SecretRequestList {
                    secret_requests: log.lock().unwrap().requests.clone(),
                })
            }),
        )
        .route(
            "/v1/audit/heads",
            get(async |State(log): State<Shared>| {
                Json(AuditHeads {
                    heads: log.lock().unwrap().heads.clone(),
                })
            })
            .post(
                async |State(log): State<Shared>, Json(head): Json<SignHead>| {
                    let pending = {
                        let mut log = log.lock().unwrap();
                        log.posted.push(head.seq);
                        log.pause_post.take()
                    };
                    if let Some(pending) = pending {
                        pending.sent.notify_one();
                        pending.acknowledge.notified().await;
                    }
                    StatusCode::NO_CONTENT
                },
            ),
        )
        .route(
            "/v1/auth/refresh",
            post(async |State(log): State<Shared>| {
                log.lock().unwrap().refreshes += 1;
                Json(json!({
                    "access_token": "fixture-next", "refresh_token": "fixture-next-refresh",
                    "access_expires_at": i64::MAX, "refresh_expires_at": i64::MAX
                }))
            }),
        )
        .with_state(Arc::clone(&log));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let dir = tempfile::tempdir().unwrap();
    let account = AccountFile {
        v: 1,
        server: server.clone(),
        email: "ana@example.com".into(),
        account_id: w.account,
        device_id: DeviceId::generate(),
        device_name: "test".into(),
        kdf_params: Blob::new(Vec::new()),
        public_identity: Blob::new(w.keys.public().encode().to_vec()),
        sealed_identity: Blob::new(Vec::new()),
        local_identity: Blob::new(Vec::new()),
    };
    let tokens = Tokens {
        access: "fixture".to_owned().into(),
        access_expires_at: i64::MAX,
        refresh: "fixture-refresh".to_owned().into(),
        refresh_expires_at: i64::MAX,
    };
    let u = Unlocked::assemble(
        Home::at(dir.path()),
        account,
        LocalKey::generate(),
        w.keys,
        Api::new(ServerUrl::parse(&server).unwrap()).unwrap(),
        tokens,
        Cache::empty(),
    );
    (dir, u, log)
}

fn pages(log: &Shared) -> Vec<u64> {
    std::mem::take(&mut log.lock().unwrap().after)
}

async fn refused(u: &Unlocked) {
    let refusal = u.sandbox_list_checked().await.unwrap().unwrap_err();
    assert_eq!(refusal.check, ListCheck::Log);
}

#[tokio::test]
async fn polls_overlap_one_event_and_replay_the_whole_verifier() {
    let w = World::new();
    let id = SandboxId::generate();
    let mut events = vec![w.granted(), w.access(), w.issued(id, AgentId::generate())];
    let claimed = w.claimed(id);
    let ended = w.ended(id, "stop");
    let (_dir, u, log) = fixture(w).await;
    log.lock().unwrap().entries = entries_of(events.clone());
    let first = u.sandbox_list_checked().await.unwrap().unwrap();
    assert_eq!(first.sandboxes[0].claimed_at, None);
    assert_eq!(pages(&log), [0, 2]);
    // The overlap and two new events span two pages. The grant and the
    // issue are in the prefix, the claim and end are in the tail.
    events.extend([claimed, ended]);
    log.lock().unwrap().entries = entries_of(events.clone());
    let second = u.sandbox_list_checked().await.unwrap().unwrap();
    assert_eq!(second.sandboxes[0].claimed_at, Some(AT));
    assert_eq!(second.sandboxes[0].ended_at, Some(AT));
    assert_eq!(pages(&log), [2, 4]);
    let sealed = std::fs::read(u.chain_path()).unwrap();
    *u.audit_chain.lock().unwrap() = None;
    u.sandbox_list().await.unwrap();
    assert_eq!(pages(&log), [4]);
    assert!(std::fs::read(u.chain_path()).unwrap() == sealed);
    assert_eq!(log.lock().unwrap().lookups, 3);
    assert_eq!(log.lock().unwrap().posted, [3, 5]);
    u.verify_audit().await.unwrap();
    assert_eq!(pages(&log), [0, 2, 4]);

    // Replayed nonce across the boundary, then a different key for an
    // old grant, even though no event in the prefix was requested.
    events.push(events[1].clone());
    log.lock().unwrap().entries = entries_of(events);
    refused(&u).await;
    {
        let mut server = log.lock().unwrap();
        server.entries.pop();
        server.agents["agents"][0]["public_identity"] = json!(Blob::new(
            IdentityKeyPair::generate().public().encode().to_vec()
        ));
    }
    refused(&u).await;
    assert_eq!(log.lock().unwrap().posted, [3, 5]);
}

/// The apps list the requests every few seconds while one waits. Its card
/// needs the sandbox from the verified log, never the whole log again.
#[tokio::test]
async fn a_waiting_sandbox_request_downloads_only_what_is_new() {
    let w = World::new();
    let id = SandboxId::generate();
    let proxy = w.agent;
    let mut events = vec![w.granted(), w.access(), w.issued(id, AgentId::generate())];
    let claimed = w.claimed(id);
    let (_dir, u, log) = fixture(w).await;
    {
        let mut server = log.lock().unwrap();
        server.entries = entries_of(events.clone());
        server.requests = vec![SecretRequestInfo {
            id: SecretRequestId::generate(),
            agent_id: proxy,
            agent_name: "proxy".into(),
            mode: SecretRequestMode::Create,
            target_item_id: None,
            reason: "deploy".into(),
            proposal_digest: Blob::new(vec![0; 32]),
            proposal_blob: None,
            status: SecretRequestState::Pending,
            created_at: AT,
            expires_at: i64::MAX,
            decided_at: None,
            decision: None,
            signature: None,
            sandbox_id: Some(id),
            sandbox_label: None,
        }];
    }
    let cards = u.secret_requests(false).await.unwrap();
    assert_eq!(cards[0].sandbox.as_ref().unwrap().sandbox_id, id);
    assert_eq!(pages(&log), [0, 2], "the first one needs the whole log");
    u.secret_requests(false).await.unwrap();
    assert_eq!(pages(&log), [2], "then only the event it verified last");
    events.push(claimed);
    log.lock().unwrap().entries = entries_of(events);
    let cards = u.secret_requests(false).await.unwrap();
    assert_eq!(cards[0].sandbox.as_ref().unwrap().sandbox_id, id);
    assert_eq!(pages(&log), [2], "and what came after it");

    // A tail that disagrees with what this device verified still refuses
    // the sandbox, not the list.
    log.lock().unwrap().bad_overlap = true;
    let cards = u.secret_requests(false).await.unwrap();
    assert!(cards[0].sandbox.is_none());
    assert!(cards[0].proposal_error.is_some());
}

#[tokio::test]
async fn missing_damaged_or_behind_pin_copies_rebuild_from_zero() {
    let (_dir, u, log) = fixture(World::new()).await;
    log.lock().unwrap().entries = chain(3);
    u.sandbox_list().await.unwrap();
    let older = std::fs::read(u.chain_path()).unwrap();
    log.lock().unwrap().entries = chain(5);
    u.sandbox_list().await.unwrap();
    pages(&log);
    for copy in [None, Some(vec![1, 2, 3]), Some(older)] {
        *u.audit_chain.lock().unwrap() = None;
        match copy {
            None => std::fs::remove_file(u.chain_path()).unwrap(),
            Some(bytes) => std::fs::write(u.chain_path(), bytes).unwrap(),
        }
        assert_eq!(u.sandbox_list().await.unwrap().verified_events, 5);
        assert_eq!(pages(&log), [0, 2, 4]);
    }
    *u.audit_chain.lock().unwrap() = None;
    std::fs::remove_file(u.chain_path()).unwrap();
    log.lock().unwrap().entries = chain(4);
    refused(&u).await;
    assert_eq!(u.audit_status().verified, Some(5));
    assert!(!u.chain_path().exists());
}

#[tokio::test]
async fn a_disagreeing_overlap_or_signed_head_never_advances_the_pin() {
    let (_dir, u, log) = fixture(World::new()).await;
    log.lock().unwrap().entries = chain(4);
    u.sandbox_list().await.unwrap();
    pages(&log);
    // The server contradicts the overlap but serves the right full chain.
    log.lock().unwrap().bad_overlap = true;
    refused(&u).await;
    assert_eq!(pages(&log), [3, 0, 2]);
    // Even an empty response to the overlapping request cannot hide a rollback.
    log.lock().unwrap().entries = chain(2);
    refused(&u).await;
    assert_eq!(pages(&log), [3, 0]);
    let mut fork = chain(4);
    fork[0].event.action = "item.updated".into();
    log.lock().unwrap().entries = entries_of(fork.into_iter().map(|e| e.event).collect());
    refused(&u).await;
    let hash = chain(6)[5].hash;
    let signature = sign_head(&u.identity, u.account.account_id, 6, &hash);
    {
        let mut server = log.lock().unwrap();
        server.entries = chain(4);
        server.heads.push(AuditHead {
            seq: 6,
            hash: Blob::new(hash.to_vec()),
            signature: Blob::new(signature.to_bytes().to_vec()),
            device_id: DeviceId::generate(),
            signed_at: AT,
        });
    }
    refused(&u).await;
    {
        let mut server = log.lock().unwrap();
        server.entries = chain(6);
        server.heads[0].signature = Blob::new(vec![0; 64]);
    }
    refused(&u).await;
    assert_eq!(
        u.audit_status(),
        ChainStatus {
            events: 4,
            verified: Some(4)
        }
    );
    assert_eq!(log.lock().unwrap().posted, [4]);
}

#[tokio::test]
async fn explicit_verification_sees_an_edit_outside_the_overlap() {
    let (_dir, u, log) = fixture(World::new()).await;
    log.lock().unwrap().entries = chain(4);
    u.sandbox_list().await.unwrap();
    pages(&log);
    // An inconsistent server returns the original last event and hash.
    log.lock().unwrap().entries[0].hash = [0; 32];
    assert!(matches!(
        u.verify_audit().await,
        Err(ClientError::Security(_))
    ));
    assert_eq!(pages(&log), [0]);
}

#[tokio::test]
async fn a_refused_page_refreshes_and_retries_only_once() {
    let (_dir, u, log) = fixture(World::new()).await;
    log.lock().unwrap().refused = 1;
    u.sandbox_list().await.unwrap();
    assert_eq!(pages(&log), [0, 0]);
    assert_eq!(log.lock().unwrap().refreshes, 1);
    log.lock().unwrap().refused = 2;
    assert!(matches!(
        u.verify_audit().await,
        Err(ClientError::SessionExpired)
    ));
    assert_eq!(pages(&log), [0, 0]);
    assert_eq!(log.lock().unwrap().refreshes, 2);
}

#[tokio::test]
async fn a_view_ahead_of_the_pin_cannot_skip_unverified_pages() {
    let (_dir, u, log) = fixture(World::new()).await;
    log.lock().unwrap().entries = chain(3);
    u.sandbox_list().await.unwrap();
    log.lock().unwrap().entries = chain(8);
    u.audit_log(&LogFilter::default()).await.unwrap();
    assert_eq!(u.audit_status().unverified(), 5);
    pages(&log);
    // Keep the correct overlap and last event but change an unverified one.
    log.lock().unwrap().entries[4].hash = [0; 32];
    refused(&u).await;
    assert_eq!(pages(&log), [2, 4, 0, 2, 4]);
    assert_eq!(u.audit_status().verified, Some(3));
    log.lock().unwrap().entries = chain(8);
    u.sandbox_list().await.unwrap();
    assert_eq!(pages(&log), [2, 4, 6]);
    assert_eq!(log.lock().unwrap().posted, [3, 8]);
}

struct Guard<'a>(tokio::sync::RwLockReadGuard<'a, Unlocked>);
impl AsRef<Unlocked> for Guard<'_> {
    fn as_ref(&self) -> &Unlocked {
        &self.0
    }
}
struct TestSession(RwLock<Unlocked>);

impl SessionRead for TestSession {
    async fn read_session(&self) -> ClientResult<impl AsRef<Unlocked>> {
        Ok(Guard(self.0.read().await))
    }
}

#[tokio::test]
async fn an_acknowledgement_after_reset_cannot_restore_the_pin() {
    let (_dir, u, log) = fixture(World::new()).await;
    let pending = Arc::new(PendingPost::default());
    log.lock().unwrap().pause_post = Some(Arc::clone(&pending));
    log.lock().unwrap().entries = chain(3);
    let session = TestSession(RwLock::new(u));
    let plan = session.0.read().await.audit_read(&session);
    let reset = async {
        pending.sent.notified().await;
        let mut u = session.0.try_write().expect("upload released the session");
        assert_eq!(u.audit_status().verified, None);
        u.forget_audit_copy().unwrap();
        pending.acknowledge.notify_one();
    };
    let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(plan.verify_audit(), reset)
    })
    .await
    .expect("verification reached the upload");
    assert!(matches!(result, Err(ClientError::Invalid(_))));
    assert_eq!(
        session.0.read().await.audit_status(),
        ChainStatus::default()
    );
}

#[tokio::test]
async fn a_view_overtaken_by_another_must_agree_on_their_common_prefix() {
    let (_dir, u, log) = fixture(World::new()).await;
    log.lock().unwrap().entries = chain(4);
    let earlier = u.audit_read(&u).entries(Download::View).await.unwrap();
    log.lock().unwrap().entries = chain(6);
    u.audit_entries().await.unwrap();
    u.keep_chain(&earlier, Download::View).unwrap();
    let mut fork = earlier;
    Arc::make_mut(&mut fork)[2].hash = [9; 32];
    assert!(matches!(
        u.keep_chain(&fork, Download::View),
        Err(AuditError::Tampered(_))
    ));
    *u.audit_chain.lock().unwrap() = None;
    assert_eq!(u.audit_status().events, 6);
}
