ALTER TABLE audit_calls
    ADD COLUMN authorization_grants JSONB,
    ADD COLUMN permissions_version JSONB,
    ADD CHECK ((authorization_grants IS NULL) = (permissions_version IS NULL)) NOT VALID;

ALTER TABLE audit_call_intents
    ADD COLUMN authorization_grants JSONB,
    ADD COLUMN permissions_version JSONB,
    ADD CHECK ((authorization_grants IS NULL) = (permissions_version IS NULL)) NOT VALID;

CREATE TABLE audit_fence_decisions (
    request_id TEXT NOT NULL,
    step INTEGER NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    authorization_grants JSONB NOT NULL,
    permissions_version JSONB NOT NULL,
    PRIMARY KEY (request_id, step)
);
CREATE INDEX audit_fence_decisions_occurred_at_idx ON audit_fence_decisions (occurred_at);
