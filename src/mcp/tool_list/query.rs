//! The tools that run caller-supplied work on a target: sampling, planning,
//! querying and cancelling.

use serde_json::json;

use super::{REASON_DESCRIPTION, RUN_SCOPED_DESCRIPTION};
use crate::mcp::limits::{
    result_cap, row_ceiling, run_query_default_rows, sample_default_rows, timeout_ceiling,
};
use crate::mcp::protocol::{
    ADVANCE_FENCE_TOOL, CANCEL_QUERY_TOOL, EXPLAIN_TOOL, RUN_QUERY_TOOL, SAMPLE_TABLE_TOOL, Tool,
    ToolAnnotations,
};
use crate::state::fences::{FENCE_EPOCH_MAX, FENCE_KEY_MAX_BYTES};

const MAX_BYTES_DESCRIPTION: &str = "Cap on the JSON size of the returned rows: the leading \
                                     rows that fit are kept, truncated_by: byte_cap.";
const MAX_CELL_BYTES_DESCRIPTION: &str = "Replace any cell whose JSON is longer with a \
                                          {\"$dbmcp_truncated\": {bytes, preview}} marker; \
                                          drops no row.";

const PARAMS_DESCRIPTION: &str = "Postgres only: values bound to $1..$n, in order — never \
                                  parsed as SQL. JSON null, boolean, integer, number, string, \
                                  array/object bind as an untyped NULL, bool, int8, float8, \
                                  text, jsonb; cast in the SQL for any other type \
                                  ($1::date). At most 100, each at most 64 KiB of JSON.";

/// The `params` property `run_query` and `explain` share.
fn params_schema() -> serde_json::Value {
    json!({
        "type": "array",
        "maxItems": 100,
        // Any JSON value; a type list is beyond some clients' schema support.
        "items": {},
        "description": PARAMS_DESCRIPTION
    })
}

const FENCE_DESCRIPTION: &str = "Write fence: `key` names your unit of work, `epoch` your \
                                 lease on it. A write whose epoch is below the one recorded for \
                                 the key is refused stale_fence and never sent; otherwise the \
                                 epoch is recorded.";

/// The `fence` property `run_query` and `advance_fence` share. `maxLength`
/// counts characters, the gateway bytes: the description says so.
fn fence_schema() -> serde_json::Value {
    json!({
        "type": "object",
        "properties": {
            "key":   { "type": "string", "minLength": 1, "maxLength": FENCE_KEY_MAX_BYTES,
                       "description": format!(
                           "1 to {FENCE_KEY_MAX_BYTES} bytes of UTF-8 (not characters); no \
                            control characters." ) },
            "epoch": { "type": "integer", "minimum": 0, "maximum": FENCE_EPOCH_MAX,
                       "description": "At most 2^53 - 1, the largest integer a JSON \
                                       double keeps exact." }
        },
        "required": ["key", "epoch"],
        "additionalProperties": false,
        "description": FENCE_DESCRIPTION
    })
}

const SQL_DESCRIPTION: &str = "By server kind: postgres — one SQL statement; mongo — a JSON \
                               command document, e.g. {\"find\":\"users\",\"filter\":{}}; \
                               redis — a JSON argv array, e.g. [\"HGETALL\",\"user:1\"].";

pub(super) fn sample_table() -> Tool {
    Tool {
        name: SAMPLE_TABLE_TOOL,
        title: "Sample table",
        description: format!(
            "A few rows of one table — `SELECT * FROM \"<schema>\".\"<table>\" \
             LIMIT n`, default {} rows, at most {}; `columns` keeps only those. Mongo: \
             a limited `find` on the collection, one `document` column per row \
             (`columns` picks top-level fields). Not on Redis. Schema and table are \
             plain identifiers (letters, digits, `_`; a Mongo collection may also \
             hold `-` and `.`). Same result shape as run_query. Needs query_read.",
            sample_default_rows(),
            row_ceiling(),
        ),
        input_schema: json!({
            "type": "object",
            "properties": {
                "server":   { "type": "string" },
                "database": { "type": "string" },
                "table":    { "type": "string" },
                "schema":   { "type": "string" },
                "limit":    { "type": "integer", "minimum": 1 },
                "columns":  { "type": "array", "items": { "type": "string" },
                              "minItems": 1, "uniqueItems": true },
                "max_bytes":      { "type": "integer", "minimum": 2,
                                    "description": MAX_BYTES_DESCRIPTION },
                "max_cell_bytes": { "type": "integer", "minimum": 1,
                                    "description": MAX_CELL_BYTES_DESCRIPTION },
                "reason":   { "type": "string", "description": REASON_DESCRIPTION }
            },
            "required": ["server", "database", "table"],
            "additionalProperties": false
        }),
        annotations: ToolAnnotations::read_only(),
        meta: None,
    }
}

pub(super) fn explain() -> Tool {
    Tool {
        name: EXPLAIN_TOOL,
        title: "Explain query",
        description: format!(
            "The query plan from `EXPLAIN (FORMAT JSON)`, plus a `summary`: the root's \
             total_cost and plan_rows, seq_scans (relations read by a sequential scan) \
             and node_count. Plain EXPLAIN never executes the statement; INSERT/UPDATE/DELETE need a query_write \
             grant. `analyze: true` runs the statement for real timings — read \
             statements only, inside a read-only transaction and the {} statement \
             timeout. Postgres only.",
            timeout_ceiling(),
        ),
        input_schema: json!({
            "type": "object",
            "properties": {
                "server":   { "type": "string" },
                "database": { "type": "string" },
                "sql":      { "type": "string",
                              "description": "The bare statement; an EXPLAIN in front is accepted, not needed." },
                "analyze":  { "type": "boolean", "default": false },
                "params":   params_schema(),
                "reason":   { "type": "string", "description": REASON_DESCRIPTION }
            },
            "required": ["server", "database", "sql"],
            "additionalProperties": false
        }),
        annotations: ToolAnnotations::mutating(false).idempotent(),
        meta: None,
    }
}

pub(super) fn run_query() -> Tool {
    Tool {
        name: RUN_QUERY_TOOL,
        title: "Run query",
        description: format!(
            "Run one statement under your grants. `sql` depends on the server \
             kind (see its description). Take table and column names from \
             describe_schema, never from memory. Returns columns, rows, truncated, row_limit, \
             elapsed_ms and, for a write, rows_affected. Rows: default {}, `limit` \
             up to {}, a grant may lower both; a result stops at {}. When `truncated`, \
             `truncated_by` says which cap hit and `hint` what to do next. \
             Statement timeout {} (a grant may lower it). \
             Read-only unless a query_write grant allows one INSERT/UPDATE/DELETE \
             on Postgres; `dry_run: true` runs that write and rolls it back (triggers \
             fire; sequences advance); `fence` refuses a write from a superseded \
             holder. Mongo and Redis are always read-only.",
            run_query_default_rows(),
            row_ceiling(),
            result_cap(),
            timeout_ceiling(),
        ),
        input_schema: json!({
            "type": "object",
            "properties": {
                "server":   { "type": "string" },
                "database": { "type": "string" },
                "sql":      { "type": "string", "description": SQL_DESCRIPTION },
                "limit":    { "type": "integer", "minimum": 1 },
                "params":   params_schema(),
                "dry_run":  { "type": "boolean", "default": false },
                "fence":    fence_schema(),
                "max_bytes":      { "type": "integer", "minimum": 2,
                                    "description": MAX_BYTES_DESCRIPTION },
                "max_cell_bytes": { "type": "integer", "minimum": 1,
                                    "description": MAX_CELL_BYTES_DESCRIPTION },
                "reason":   { "type": "string", "description": REASON_DESCRIPTION }
            },
            "required": ["server", "database", "sql"],
            "additionalProperties": false
        }),
        annotations: ToolAnnotations::mutating(true),
        meta: None,
    }
}

pub(super) fn advance_fence() -> Tool {
    Tool {
        name: ADVANCE_FENCE_TOOL,
        title: "Advance write fence",
        description: "Record your epoch for a write-fence key without writing, when you \
                      take over a unit of work: from then on a run_query write fenced \
                      with a lower epoch is refused stale_fence. A lower epoch than the \
                      recorded one is itself refused stale_fence. Needs query_write; \
                      sends nothing to the database."
            .to_owned(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "server":   { "type": "string" },
                "database": { "type": "string" },
                "fence":    fence_schema(),
                "reason":   { "type": "string", "description": REASON_DESCRIPTION }
            },
            "required": ["server", "database", "fence"],
            "additionalProperties": false
        }),
        annotations: ToolAnnotations::mutating(false).idempotent(),
        meta: None,
    }
}

pub(super) fn cancel_query() -> Tool {
    Tool {
        name: CANCEL_QUERY_TOOL,
        title: "Cancel query",
        description: "Cancel one of your own running queries by its gateway \
                      `request_id` (from the error body, `x-request-id`, or \
                      db_activity). Postgres only. Needs query_read on the \
                      database."
            .to_owned(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "server":   { "type": "string" },
                "database": { "type": "string" },
                "request_id": { "type": "string", "format": "uuid" },
                "reason":   { "type": "string", "description": REASON_DESCRIPTION },
                "run_scoped": { "type": "boolean", "default": false,
                                "description": RUN_SCOPED_DESCRIPTION }
            },
            "required": ["server", "database", "request_id"],
            "additionalProperties": false
        }),
        annotations: ToolAnnotations::mutating(false).idempotent(),
        meta: None,
    }
}
