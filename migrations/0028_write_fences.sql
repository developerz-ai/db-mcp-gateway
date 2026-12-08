-- Write fences (spec 03 §Write fences): the highest epoch the gateway has
-- seen per caller-chosen key on one (server, database). A `run_query` write
-- carrying a fence whose epoch is below the recorded one is refused
-- `stale_fence` and never reaches the target.
--
-- Scoped by (server_name, database_name): a key on one database never fences
-- writes to another, and only a caller holding `query_write` there can move
-- it. `epoch` is BIGINT; the tool edge refuses an epoch above its range.
-- `touched_at` is the DB clock at the last fenced call, so the retention
-- sweep (`state::fences::prune_idle`) agrees across replicas.

CREATE TABLE write_fences (
    server_name   TEXT        NOT NULL,
    database_name TEXT        NOT NULL,
    fence_key     TEXT        NOT NULL,
    epoch         BIGINT      NOT NULL CHECK (epoch >= 0),
    touched_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (server_name, database_name, fence_key)
);

CREATE INDEX write_fences_touched_at_idx ON write_fences (touched_at);
