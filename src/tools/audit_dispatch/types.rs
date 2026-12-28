//! Shared data types for the audit-dispatch chokepoint.

use std::net::IpAddr;

use serde::Serialize;
use sqlx::PgPool;
use uuid::Uuid;

use crate::audit::OutcomeCode;
use crate::audit::drain::DetachedTasks;
use crate::audit::stream::StreamSinks;
use crate::exec::answer_memory::Full;
use crate::exec::sql_guard::SqlLocation;
use crate::mcp::jsonrpc::Response;

use super::Later;

/// What goes back to the client for one dispatch.
#[derive(Debug)]
pub enum Reply {
    /// A finished response (a tool result, or a JSON-RPC error envelope).
    /// Boxed: a `Response` dwarfs the unit `ToolError` variant.
    Response(Box<Response>),
    /// A spec 03 tool error. Rendered by the chokepoint from the outcome's
    /// `code` and `error_message`, because only it knows the gateway
    /// `request_id` the error body carries.
    ToolError,
    /// A spec 03 tool error raised by a gateway cap: rendered like
    /// [`Self::ToolError`], with the body's `limit` naming the cap. The second
    /// field is the next step, when the gateway found out what the time went
    /// on; `None` keeps the hint of the code.
    LimitHit(HitLimit, Option<String>),
    /// A spec 03 tool error the target DB raised: rendered like
    /// [`Self::ToolError`], with what the DB pointed at in the statement.
    Rejected(Box<RejectionDetail>),
    /// A `forbidden_sql` from the SQL guard's parser: rendered like
    /// [`Self::ToolError`], with the body's `location` saying where it stopped.
    Unparsed(SqlLocation),
    /// A spec 03 tool error whose next step is not the one its code usually
    /// has: rendered like [`Self::ToolError`], with this `hint`.
    Hinted(&'static str),
    /// [`Self::Hinted`], with a step worked out for this caller.
    Directed(String),
    /// A spec 03 tool error with a wait of its own: rendered like
    /// [`Self::ToolError`], with what [`Later`] says of its cause.
    Later(Later),
    /// The read is done, but there is no memory for its answer: the JSON-RPC
    /// error of a shed request, which the transport answers `429` or `503`.
    Overloaded(Full),
}

/// What a target DB's refusal adds to the error body (spec 03 §Errors):
/// `position`, `db_hint`, `near_misses`, each omitted when absent or empty,
/// and `next_step` in place of the code's usual `hint`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RejectionDetail {
    pub position: Option<usize>,
    pub db_hint: Option<String>,
    pub near_misses: Vec<String>,
    pub next_step: Option<&'static str>,
}

/// The gateway cap a call ran into, as the error body's `limit` names it:
/// `{"name": "statement_timeout_ms", "value": 200}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct HitLimit {
    pub name: &'static str,
    pub value: u64,
}

/// Result of a tool's compute step. Carries the reply to send back AND
/// the audit fields the helper will persist.
#[derive(Debug)]
pub struct Outcome {
    pub reply: Reply,
    /// Stringified once, into the audit row, by the chokepoint.
    pub code: OutcomeCode,
    pub elapsed_ms: Option<i64>,
    /// Rows returned to the agent (after any truncation). `None` for tools
    /// that don't return rows.
    pub row_count: Option<i64>,
    /// `Some(true)` if the row cap clipped the result; `None` for tools
    /// that don't have a row cap.
    pub truncated: Option<bool>,
    /// User-facing error message we surfaced; mirrored to the audit row.
    /// `None` on success. MUST be the typed string we sent, never a raw
    /// DB error.
    pub error_message: Option<String>,
    /// `Some` when the call reached the target with write access (a
    /// `query_write` grant running DML); `None` for reads. Drives the
    /// `access` metric label and `audit_calls.rows_affected`.
    pub write: Option<WriteEffect>,
}

/// What a write-access call did to the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteEffect {
    /// Rows the statement changed (rolled back again under `dry_run`).
    /// `None` when the statement never completed.
    pub rows_affected: Option<i64>,
    pub state: WriteState,
}

/// Whether a write-access call's change is in the target: the `write` field
/// of its error body (spec 03 §Errors), so an agent knows whether a retry
/// would write twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WriteState {
    /// Nothing committed: refused, failed before commit, rolled back, or
    /// never a change (`dry_run`, plain `EXPLAIN`).
    NotApplied,
    /// Cut off where the commit may have landed (timeout, cancel, lost
    /// commit reply, panic).
    Unknown,
    /// The commit succeeded.
    Applied,
}

/// Audit context known up-front from the tool's arguments — before any work
/// runs. `server`/`database` are `Some` for per-DB tools whose arguments
/// parsed; `sql` is what the call reads — the agent's SQL for `run_query` /
/// `explain`, the target `schema.table` for `sample_table` /
/// `describe_schema`.
#[derive(Debug, Clone, Copy)]
pub struct AuditHeader<'a> {
    pub tool: &'static str,
    pub server: Option<&'a str>,
    pub database: Option<&'a str>,
    pub sql: Option<&'a str>,
    pub reason: Option<&'a str>,
    /// Backend kind — `"postgres"` / `"mongo"` — derived from `server.kind`.
    /// `None` for tools that don't dispatch to a target DB (`list_servers`).
    /// Spec 12 line 241 / #58 acceptance.
    pub db_type: Option<&'a str>,
}

impl AuditHeader<'_> {
    /// A header for a call whose arguments never parsed: no target, nothing
    /// read.
    pub fn untargeted(tool: &'static str) -> Self {
        Self {
            tool,
            server: None,
            database: None,
            sql: None,
            reason: None,
            db_type: None,
        }
    }
}

/// Where a dispatch's audit rows go: the state DB, the stream sinks fed
/// after each durable write, and the tracked set the drop-guard's fallback
/// write runs on.
#[derive(Debug, Clone, Copy)]
pub struct AuditStore<'a> {
    pub pool: &'a PgPool,
    pub sinks: &'a StreamSinks,
    pub tasks: &'a DetachedTasks,
}

/// Per-request context the transport layer captures (IP, agent client).
/// Threaded through `dispatch_call` so every tool's audit row gets the same
/// view of the request, with no per-tool plumbing.
#[derive(Debug, Clone)]
pub struct RequestContext {
    pub ip: Option<IpAddr>,
    pub agent_client: Option<String>,
    /// Gateway-minted correlation id for this dispatch — NOT the client's
    /// JSON-RPC `id`. That value is caller-controlled (arbitrary JSON: a
    /// number, a string with embedded quotes, unbounded length, or the same
    /// value reused across every call a buggy/malicious client makes) and is
    /// only ever echoed back in the JSON-RPC response envelope, never
    /// persisted. `request_id` is what both the `tool_dispatch` tracing span
    /// and `audit_calls.request_id` use, so a log line and its audit row
    /// always correlate through one canonical, well-formed value. No
    /// `Default`: a shared nil id would collide on `audit_call_intents`'
    /// primary key, so every caller supplies a fresh one.
    pub request_id: Uuid,
    /// Upstream attribution claimed by a service-token caller.
    pub upstream: Upstream,
}

/// Attribution a service-token caller CLAIMED for one call through the
/// `x-dbmcp-run-id` / `x-dbmcp-on-behalf-of` headers (spec 14). Unverified:
/// stored in the audit row and logged, never used for authz — the audit
/// subject stays `service:<name>`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpstreamClaim {
    pub run_id: Option<String>,
    pub actor: Option<String>,
}

/// The transport's verdict on the upstream headers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Upstream {
    /// Nothing claimed: an SSO session (headers ignored — its identity is
    /// verified), or a service token that sent neither header.
    #[default]
    Absent,
    Claimed(UpstreamClaim),
    /// A header is malformed, or the account sets `require_upstream` and a
    /// header is missing. The call is refused `invalid_arguments`, audited.
    Rejected(&'static str),
}

impl Upstream {
    /// The claim to record, if any.
    pub fn claim(&self) -> Option<&UpstreamClaim> {
        match self {
            Self::Claimed(claim) => Some(claim),
            Self::Absent | Self::Rejected(_) => None,
        }
    }

    pub fn run_id(&self) -> Option<&str> {
        self.claim().and_then(|c| c.run_id.as_deref())
    }

    pub fn actor(&self) -> Option<&str> {
        self.claim().and_then(|c| c.actor.as_deref())
    }
}
