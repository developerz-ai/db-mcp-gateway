//! The error messages the gateway writes, as `report` shows them.
//!
//! A message can hold what a caller typed, or the name of something in a
//! target: a table, a namespace, a value quoted back. So the report never
//! prints one. It prints the shape the message has, which is the gateway's own
//! words up to where the message starts to vary, with `…` for what varies
//! inside them. A message without a shape here is counted as [`UNKNOWN`]: a new
//! wording costs the report a line, never a leak.

mod statements;

/// Shown for a message that has none of the shapes.
pub const UNKNOWN: &str = "(a message this build does not know)";

/// Every shape. The first one a message has is the one shown, so the narrower
/// stands before the wider.
pub fn all() -> impl Iterator<Item = &'static str> {
    WHOLE.iter().copied().chain(openings())
}

/// [`all`] as `LIKE` patterns.
pub fn patterns() -> Vec<String> {
    let openings = openings().map(|shape| like(shape) + "%");
    WHOLE
        .iter()
        .map(|shape| like(shape))
        .chain(openings)
        .collect()
}

fn like(shape: &str) -> String {
    let mut pattern = String::with_capacity(shape.len() + 8);
    for c in shape.chars() {
        match c {
            '…' => pattern.push('%'),
            '%' | '_' | '\\' => pattern.extend(['\\', c]),
            c => pattern.push(c),
        }
    }
    pattern
}

/// The shapes a message begins with.
fn openings() -> impl Iterator<Item = &'static str> {
    let groups = [
        ARGUMENTS,
        TOOL_ARGUMENTS,
        CLUSTER_ARGUMENTS,
        statements::REFUSED,
        GRANTS,
        DISPATCH,
        CLUSTER,
        statements::POSTGRES,
        statements::MONGO,
        statements::REDIS,
    ];
    groups.into_iter().flatten().copied()
}

/// The shapes a message has from end to end. serde quotes the caller's value and
/// then says what it expected: only the end of the message is sure to be its
/// own. A long value is cut off together with that end.
const WHOLE: &[&str] = &[
    "invalid arguments: invalid type: …, expected a sequence",
    "invalid arguments: invalid type: …, expected a string",
    "invalid arguments: invalid type: …, expected string or map",
    "invalid arguments: invalid type: …, expected a boolean",
    "invalid arguments: invalid type: …, expected a nonzero u32",
    "invalid arguments: invalid type: …, expected u32",
    "invalid arguments: invalid type: …, expected u64",
    "invalid arguments: invalid type: …, expected struct FenceArg",
    "invalid arguments: invalid value: …, expected a nonzero u32",
    "invalid arguments: invalid value: …, expected u32",
    "invalid arguments: invalid value: …, expected u64",
];

/// `tools/args.rs`, `tools/mod.rs` and what else serde says there.
const ARGUMENTS: &[&str] = &[
    "invalid arguments: invalid type",
    "invalid arguments: invalid value",
    "invalid arguments: invalid length",
    "invalid arguments: missing field",
    "invalid arguments: unknown field",
    "invalid arguments: unknown variant",
    "invalid arguments: duplicate field",
    "invalid arguments: `max_bytes` must be at least …, the size of an empty `rows` array",
    "invalid arguments: a `*_seconds` argument takes seconds",
    "invalid arguments: `limit` and `tail_lines` take a whole number",
    "invalid arguments: `contains`, `excludes` and `by` each take a list of texts",
    "invalid arguments: `matchers` takes a list",
    "`arguments` must be an object",
    "an argument name is too long or contains a control character",
    "`fence.epoch` exceeds",
    "`…` exceeds … bytes",
    "`…` contains a control character",
    "missing or invalid `name`",
    "unknown tool",
];

/// The database tools.
const TOOL_ARGUMENTS: &[&str] = &[
    "`…` must be at least 1",
    "`…` must match",
    "every `columns` entry must match",
    "`columns` must name at least one column",
    "`columns` names … twice",
    "column does not exist",
    "`cursor` must be a value returned as `next_cursor`",
    "`dry_run` applies only to an INSERT/UPDATE/DELETE under a query_write grant",
    "`fence` applies only to an INSERT/UPDATE/DELETE under a query_write grant",
    "`fence.key` must not be empty",
    "`request_id` must be a UUID",
    "`search` must not be blank",
    "`since` must be an RFC 3339 timestamp",
    "`sql_sha256` must be 64 hex digits",
    "`params`: at most … values",
    "`params[…]` …: … bytes of JSON",
    "`params[…]` …: integer past int8",
    "`params[…]` …: not a number",
    "`params` is not supported for",
    "`run_scoped` needs a service-account call that carries the `x-dbmcp-run-id` header",
];

/// The cluster tools, and the selectors of `exec/k8s/selector.rs`.
const CLUSTER_ARGUMENTS: &[&str] = &[
    "`resource` must be one of",
    "`namespace` takes the name of one namespace",
    "`name` takes the name of one object",
    "`name` takes the bare name of one Deployment",
    "`name` needs its `namespace`",
    "Secrets are never listed; name one with `name`",
    "… belong to no namespace; drop `namespace`",
    "`…` is for a list; drop it, or drop `name`",
    "`object` takes the bare name of one object",
    "`pod` takes the full name of one pod",
    "`container` takes one container name of the pod",
    "`since_seconds` must be from 1 to",
    "`step_seconds` needs a range to step through",
    "`window_seconds` must be from 1 to",
    "`window_seconds` needs a `function` that looks back over it",
    "`ttl_seconds` must be from 600 to 900",
    "`secret` takes the name of one Secret",
    "pass `namespace` with `matchers`, `contains` and `excludes`",
    "pass `namespace` with `metric`",
    "at most … `matchers`",
    "at most … `contains` and `excludes` together",
    "`matchers` must not name `namespace`: the `namespace` argument already does",
    "`matchers` must not name …: the gateway sets it",
    "a `matchers` label holds letters, digits and `_`",
    "`metric` is one bare name",
    "`metric` is missing: pass one metric name",
    "`by` lists at most",
    "`by` needs an `aggregate` to group",
    "this tool needs a service-account call that carries the `x-dbmcp-run-id` header",
];

/// `tools/refusal.rs`, `tools/target.rs`, `tools/cluster/grant.rs` and
/// `transport/upstream.rs`.
const GRANTS: &[&str] = &[
    "no grants for this server/database",
    "no grants for this server",
    "your grants on this database do not cover …",
    "your grants on this server do not cover …",
    "this server has no database configured",
    "`…` is a kubernetes cluster and holds no database",
    "no … grant on that namespace",
    "no … grant on this server",
    "a call without a `namespace` spans the whole cluster",
    "this kind belongs to no namespace",
    "free `query` text cannot be held to a namespace",
    "free `query` text cannot be confined to a namespace",
    "this server's backend holds other clusters' data too",
    "this cronjob is not in the server's `job_run` list",
    "this service account is not in the server's `mint_service_accounts` list",
    "this service account requires the `x-dbmcp-run-id` and `x-dbmcp-on-behalf-of` headers",
    "`x-dbmcp-run-id` must be one value of",
    "`x-dbmcp-on-behalf-of` must be one value of",
    "policy requires a `reason` for this server/database",
    "no request of yours with that request_id on this server/database",
    "system collections are not readable through the gateway",
];

/// `tools/audit_dispatch`, `tools/fence.rs` and the ends the database tools
/// share.
const DISPATCH: &[&str] = &[
    "tool outcome …",
    "query exceeded the configured statement_timeout",
    "EXPLAIN exceeded the configured statement_timeout",
    "catalog query exceeded statement_timeout",
    "statistics query exceeded statement_timeout",
    "activity query exceeded statement_timeout",
    "cancel request exceeded statement_timeout",
    "query was cancelled on the server",
    "client disconnected before completion",
    "target database is unreachable",
    "the caller's share of the connection pool is in use",
    "the gateway's own database did not answer",
    "the commit was not confirmed; the write may or may not have been applied",
    "read, then dropped for lack of memory, and nothing was changed: the answers in flight",
    "read, then dropped for lack of memory, and nothing was changed: your answers in flight",
    "target returned a value the gateway could not decode",
    "the target DB rejected the SQL",
    "catalog query was rejected",
    "statistics query was rejected",
    "activity query was rejected",
    "cancel request was rejected",
    "this database accepts no writes through the gateway",
    "this tool is not supported on this database's backend",
    "explain is not supported on this database's backend",
    "cancel_query is not supported on this database's backend",
    "server-side configuration error",
    "audit log unavailable; request refused",
    "internal error",
    "permissions_cache_load_failed",
    "failed to serialize result",
    "tool.list_servers.serialization_failed",
    "session lookup failed",
    "history query failed",
    "activity ownership lookup failed",
    "cancel ownership lookup failed",
    "activity response shape changed unexpectedly",
    "catalog response shape changed unexpectedly",
    "EXPLAIN returned an unexpected row shape",
    "write fence is stale",
    "waited … s for a turn on the fence key",
    "too many fenced writes are waiting for their targets",
    "too little of this call's time is left",
    "write fence store unavailable, or the hold on the key lost",
    "the write fence store did not confirm the epoch",
    "your query_write grant on this database ended while the call waited",
    "your grant on this database changed while the call waited",
];

/// `tools/cluster` and `exec/k8s`, once the call was allowed.
const CLUSTER: &[&str] = &[
    "the cluster API is unreachable",
    "the connection to the cluster API was lost before it answered",
    "the cluster API did not answer in time",
    "the cluster API refused the gateway's token",
    "the cluster API refused the list",
    "the cluster API rejected the request as invalid",
    "the cluster API is overloaded",
    "the cluster API answered HTTP",
    "the cluster API answered something the gateway cannot read",
    "the gateway's service account is not allowed to do this in the cluster",
    "the cluster's RBAC does not let the gateway's service account",
    "no such object in the cluster",
    "the object changed or already exists",
    "the `continue` token expired; list again without it",
    "the answer is larger than the gateway accepts; narrow the request",
    "the gateway has no memory for the cluster's answer",
    "the answer is larger than the gateway reads",
    "the metrics API answers every object at once",
    "this cluster serves no metrics API, which k8s_top reads",
    "the cluster has no such log",
    "the last line of this log alone is more than the 4 MiB the gateway reads",
    "this server has no `loki_url` configured",
    "this server has no `prometheus_url` configured",
    "Loki refused the query: it does not parse",
    "Loki refused the query",
    "Loki did not answer in time",
    "Loki refuses the gateway",
    "Loki asks for credentials",
    "Loki answered something the gateway cannot read",
    "Loki is unreachable or overloaded",
    "Prometheus refused the query: it does not parse",
    "Prometheus refused the query",
    "Prometheus did not answer in time",
    "Prometheus refuses the gateway",
    "Prometheus asks for credentials",
    "Prometheus answered something the gateway cannot read",
    "Prometheus is unreachable or overloaded",
    "nothing answers queries at the configured",
    "a pod-owned volume claim exists in this namespace",
    "only a Deployment can be restarted here",
    "this Deployment is being deleted",
    "this Deployment is paused",
    "this Deployment has zero replicas",
    "the Deployment's replica count is not a positive number",
    "the cluster issued a token that lives longer than 900 seconds",
    "no random source",
    "only an Opaque Secret takes a minted key",
    "this key already holds a value",
    "the Secret was written, but the key it holds now is not the value minted",
];

#[cfg(test)]
#[path = "shapes_tests.rs"]
mod tests;
