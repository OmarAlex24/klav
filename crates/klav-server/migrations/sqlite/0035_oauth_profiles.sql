-- OAuth2 profiles and orchestrator callers (ADR 0059 §3.3, §7, layer 2).
--
-- `accounts.oauth_profiles_at` and `accounts.proxy_callers_at`: when the
-- person turned each independent switch on (Unix ms); NULL while off, the
-- default for every account. Only their `POST /v1/account/…` routes set
-- them, and nothing clears them. While `oauth_profiles_at` is NULL the
-- server refuses OAuth grant profiles, refresh claims and OAuth state
-- routes with `400 oauth_profiles_off`; while `proxy_callers_at` is NULL
-- it refuses grant callers, caller-only profiles and `AccessRequest.caller`
-- with `400 proxy_callers_off`.
ALTER TABLE accounts ADD COLUMN oauth_profiles_at INTEGER;
ALTER TABLE accounts ADD COLUMN proxy_callers_at INTEGER;
ALTER TABLE items ADD COLUMN oauth_epoch TEXT;

-- The zero-knowledge companion state of an OAuth item: blob kind 0x17,
-- sealed by the device or proxy under the item key. The server can check
-- its envelope and sequence, never open it. `seq` is 0 and `ciphertext`
-- NULL before the first rotating refresh commit. `lease_holder_agent_id`
-- is NULL for a device lease of the person and the proxy agent's ID for a
-- refresh lease; the random `lease_id` distinguishes one lease from the
-- next. `recovery_used` makes the post-indeterminate recovery lease
-- one-shot, and `reauth_required_at` latches the first provider
-- re-authentication signal. The row is hard-deleted when the item is
-- trashed, expires, is purged, or its vault/account is deleted.
CREATE TABLE item_oauth_state (
    item_id               TEXT PRIMARY KEY REFERENCES items (id) ON DELETE CASCADE,
    account_id            TEXT NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    oauth_epoch           TEXT NOT NULL,
    seq                   INTEGER NOT NULL,
    ciphertext            BLOB,
    updated_at            INTEGER NOT NULL,
    updated_by_agent_id   TEXT,
    lease_state           TEXT NOT NULL,
    lease_id              TEXT,
    lease_holder_agent_id TEXT,
    lease_expires_at      INTEGER,
    indeterminate_since   INTEGER,
    last_access_expires_at INTEGER,
    recovery_used         INTEGER NOT NULL DEFAULT 0,
    reauth_required_at    INTEGER
);
CREATE INDEX item_oauth_state_account ON item_oauth_state (account_id);
