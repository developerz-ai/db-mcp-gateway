-- Cluster tokens the gateway issued for a run (spec 15 §Minting). A row lands
-- before the API server is asked, so whatever it may have created can be found
-- and ended again: by the run's `release_mints`, or by the sweep at
-- `expires_at`, also after a restart.
--
-- Never the token: `handle` is the Secret it is bound to, whose deletion ends
-- it.
--
-- `issued_at` is set once the API server confirmed, just before the value is
-- handed out, and never after `release_requested_at`. A row without it may
-- belong to a mint still running, or to one that was cut off whose last
-- request is yet to be served: it stays live until `settles_at`, when nothing
-- more can follow, and the sweep then looks once more.

CREATE TABLE minted_credentials (
    id                   UUID        PRIMARY KEY,
    request_id           TEXT        NOT NULL,
    user_sub             TEXT        NOT NULL,
    run_id               TEXT        NOT NULL,
    server_name          TEXT        NOT NULL,
    namespace            TEXT        NOT NULL,
    service_account      TEXT        NOT NULL,
    -- Unique: ending one token must never end another.
    handle               TEXT        NOT NULL UNIQUE,
    -- Which cluster `server_name` meant at the time. "Not there" counts as
    -- ended only where the token was made, or once it has expired.
    target               TEXT        NOT NULL,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at           TIMESTAMPTZ NOT NULL,
    settles_at           TIMESTAMPTZ NOT NULL,
    issued_at            TIMESTAMPTZ,
    release_requested_at TIMESTAMPTZ,
    released_at          TIMESTAMPTZ,
    -- Releases of the sweep the cluster failed, and when the next is due.
    failures             INTEGER     NOT NULL DEFAULT 0,
    retry_at             TIMESTAMPTZ
);

-- `release_mints`, and the caps on live tokens.
CREATE INDEX minted_credentials_run_live_idx
    ON minted_credentials (user_sub, run_id)
    WHERE released_at IS NULL;

-- The sweep: what is live, oldest expiry first.
CREATE INDEX minted_credentials_expiry_live_idx
    ON minted_credentials (expires_at)
    WHERE released_at IS NULL;
