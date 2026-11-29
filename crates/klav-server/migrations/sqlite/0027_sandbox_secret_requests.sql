-- Secret requests from sandboxes (ADR 0053 §3.2, §7, §9, layer 3).
--
-- `accounts.sandbox_secret_requests_at`: when the person turned the
-- account's `sandbox_secret_requests` switch on (Unix ms); NULL while it is
-- off, the default for every account, old or new. Only
-- `POST /v1/account/sandbox-secret-requests` sets it, and nothing clears it.
-- While it is NULL the server refuses a secret request that names a
-- sandbox, a decision with `attach_sandbox` and a `v: 6` grant with
-- `400 sandbox_secret_requests_off`, and every other answer stays what it
-- was.
ALTER TABLE accounts ADD COLUMN sandbox_secret_requests_at INTEGER;

-- `secret_requests.sandbox_id`: the live sandbox a credential proxy asked
-- for, or NULL for every other request (every request made before this
-- migration). Its pending requests count against the per-sandbox caps and
-- expire when it ends.
ALTER TABLE secret_requests ADD COLUMN sandbox_id TEXT;
CREATE INDEX secret_requests_sandbox ON secret_requests (sandbox_id, created_at)
    WHERE sandbox_id IS NOT NULL;

-- `sandboxes.label`: the label the proxy signed in `sandbox.issued`, copied
-- out of its body so a sandbox's secret request can name it
-- (`SecretRequestInfo.sandbox_label`, the server's copy; devices show the
-- one in their verified chain). NULL for sandboxes issued before this
-- migration, whose requests then carry no label. This supersedes 0018's
-- "no label is stored here" for new rows only.
ALTER TABLE sandboxes ADD COLUMN label TEXT;
