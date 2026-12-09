//! The Postgres credential proxy (ADR 0052 Part 2).
//!
//! - **The SQL guard** (§9.4, layer 11): a strict PostgreSQL lexer and the
//!   classifier that gives every statement text the sandbox sends a class
//!   (`read`, `write`, `ddl`, `admin`, `unknown`), a verb from a closed
//!   vocabulary, and whether it touches a setting the proxy owns or holds
//!   transaction control. Layer B only: the engine's read-only transaction
//!   (Layer A, §9.3) and a read-only role stay the barriers behind it.
//!   What it doesn't see (user code reached without call syntax: operators,
//!   views, casts, field selection such as `t.f`) is risk 117.
//! - **The wire** (§9, layer 12): a sandbox's forwarder sends
//!   `POST /_klav/pg/<profile>` with `Upgrade: klav-pg/1` on its pinned
//!   channel ([`entry`]); the proxy answers `101` and speaks protocol 3.0
//!   on that stream as a server, and to the database as a client
//!   ([`session`], [`upstream`]), asking the server for the session and
//!   for every non-read statement ([`access`]).
//! - **The `northflank-addon` transport** (§8, layer 13): the same engine
//!   over a Northflank port-forwarding tunnel ([`northflank`]), opened with
//!   another profile's token to a tunnel host the person signed.

pub(crate) mod access;
pub mod allowlist;
mod classify;
pub(crate) mod entry;
mod lex;
pub(crate) mod northflank;
pub(crate) mod session;
pub(crate) mod upstream;
pub(crate) mod wire;

pub use access::PgTarget;

pub use classify::{
    Classification, MAX_STATEMENT_BYTES, MAX_VERBS, SqlVerb, classify, classify_bytes,
};

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use access::PgAccess;
use session::{Cancels, Limits, Rates};
use upstream::{Dialer, Upstream};

/// The proxy's Postgres state: the account's switch, how databases are
/// reached, the cancel keys and the per-sandbox rates.
pub struct PgState {
    /// The account's `pg_guard` switch (ADR 0052 §10), as `GET
    /// /v1/agent/me` last advertised it: while it is off no session opens.
    guard: AtomicBool,
    dialer: Mutex<Option<Dialer>>,
    upstream: Mutex<Option<Upstream>>,
    pub(crate) cancels: Arc<Cancels>,
    pub(crate) rates: Arc<Rates>,
    /// Tests: decisions from a table instead of the server.
    access: Mutex<Option<Arc<dyn PgAccess>>>,
    limits: Mutex<Limits>,
    /// What sessions found of `dblink` and `postgres_fdw` (risk 117), by
    /// profile and database, as of each one's last session start.
    extensions: Mutex<BTreeMap<(String, String), Vec<String>>>,
    /// Tests: a Postgres profile served under this name, apart from the
    /// grant (the server takes Postgres grants only from layer 14 on).
    #[cfg(test)]
    test_profile: Mutex<Option<PgTarget>>,
}

impl Default for PgState {
    fn default() -> Self {
        Self {
            guard: AtomicBool::new(false),
            dialer: Mutex::new(None),
            upstream: Mutex::new(None),
            cancels: Arc::default(),
            rates: Arc::default(),
            access: Mutex::new(None),
            limits: Mutex::new(Limits::default()),
            extensions: Mutex::default(),
            #[cfg(test)]
            test_profile: Mutex::new(None),
        }
    }
}

impl PgState {
    /// Whether the account's `pg_guard` switch is on.
    pub(crate) fn guard_on(&self) -> bool {
        self.guard.load(Ordering::SeqCst)
    }

    /// Sets what the server said of the switch (the proxy's refresh,
    /// [`crate::proxy::ProxyState::refresh_gone_issuers`]).
    pub(crate) fn set_guard(&self, on: bool) {
        self.guard.store(on, Ordering::SeqCst);
    }

    /// Klav Cloud's enclave: databases through the parent's egress.
    #[cfg_attr(not(feature = "enclave"), allow(dead_code))]
    pub(crate) fn set_dialer(&self, dialer: Dialer) {
        *self.dialer.lock().unwrap_or_else(|e| e.into_inner()) = Some(dialer);
        *self.upstream.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// How sessions reach databases, built once: the proxy's checked
    /// resolver (or the parent's egress) and TLS with the system's roots.
    pub(crate) fn upstream(&self) -> Result<Upstream, String> {
        let mut up = self.upstream.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(u) = up.as_ref() {
            return Ok(u.clone());
        }
        let dialer = self
            .dialer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .unwrap_or_else(|| Dialer::Direct(Arc::new(crate::net::GuardedResolver::system())));
        let built = Upstream {
            dialer,
            tls: upstream::tls_config()?,
        };
        *up = Some(built.clone());
        Ok(built)
    }

    /// Tests: this upstream instead.
    #[cfg(test)]
    pub(crate) fn set_upstream(&self, up: Upstream) {
        *self.upstream.lock().unwrap_or_else(|e| e.into_inner()) = Some(up);
    }

    /// Tests: decisions from `access` instead of the server.
    #[cfg(test)]
    pub(crate) fn set_access(&self, access: Arc<dyn PgAccess>) {
        *self.access.lock().unwrap_or_else(|e| e.into_inner()) = Some(access);
    }

    pub(crate) fn access_override(&self) -> Option<Arc<dyn PgAccess>> {
        self.access
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// The Postgres profile called `name`, from the grant.
    pub(crate) fn profile(
        &self,
        profiles: &crate::profiles::Profiles,
        name: &str,
    ) -> Option<PgTarget> {
        #[cfg(test)]
        if let Some(p) = self
            .test_profile
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .filter(|p| p.name == name)
        {
            return Some(p);
        }
        profiles.pg(name).cloned()
    }

    /// Tests: serve `profile` as a Postgres profile.
    #[cfg(test)]
    pub(crate) fn set_test_profile(&self, profile: PgTarget) {
        *self.test_profile.lock().unwrap_or_else(|e| e.into_inner()) = Some(profile);
    }

    pub(crate) fn limits(&self) -> Limits {
        *self.limits.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Notes what a session found of `dblink` and `postgres_fdw` in
    /// `database` (risk 117).
    pub(crate) fn note_extensions(&self, profile: &str, database: &str, extensions: &[String]) {
        self.extensions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                (profile.to_owned(), database.to_owned()),
                extensions.to_vec(),
            );
    }

    /// The Postgres profiles among `names`, as a sandbox's forwarder lists
    /// them (the claim and status answers, ADR 0052 §6): no host, role or
    /// password, only what its listener and status need.
    pub(crate) fn listed(
        &self,
        profiles: &crate::profiles::Profiles,
        names: &[String],
    ) -> Vec<PgListed> {
        let found = self
            .extensions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        names
            .iter()
            .filter_map(|n| self.profile(profiles, n))
            .map(|p| {
                let checked =
                    p.pg.databases
                        .iter()
                        .filter_map(|db| {
                            found
                                .get(&(p.name.clone(), db.clone()))
                                .map(|e| (db.clone(), e.clone()))
                        })
                        .collect();
                PgListed {
                    profile: p.name.clone(),
                    databases: p.pg.databases.clone(),
                    transport: match &p.pg.transport {
                        klav_proto::agent::PgTransport::Direct { host, port } => {
                            format!("direct {host}:{port}")
                        }
                        klav_proto::agent::PgTransport::NorthflankAddon {
                            project, addon, ..
                        } => format!("Northflank addon {project}/{addon}"),
                        klav_proto::agent::PgTransport::Bridge { target, host, .. } => {
                            format!("private bridge target {target} ({host})")
                        }
                    },
                    extensions: checked,
                }
            })
            .collect()
    }
}

/// A Postgres profile, as the claim and status answers list it for the
/// sandbox's forwarder (ADR 0052 §6, risk 117).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PgListed {
    /// The profile's name.
    pub profile: String,
    /// Its databases.
    pub databases: Vec<String>,
    /// How the proxy reaches it, for the person (`direct host:port`, or
    /// `Northflank addon project/addon`).
    pub transport: String,
    /// By database, the extensions that reach other servers (`dblink`,
    /// `postgres_fdw`) the last session there found; a database no
    /// session opened yet is absent ("not checked yet").
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, Vec<String>>,
}

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) mod e2e_tests;
