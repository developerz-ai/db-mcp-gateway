//! What `db-mcp-gateway report` reads from the audit log.
//!
//! Every list is grouped, ordered and cut in the database, and the one that
//! cannot be cut ([`for_each_use`]) is handed over row by row, so the command
//! holds the same few kilobytes whatever the tables hold. No query selects
//! `sql`, `params` or `reason`, and an error message is folded before calls are
//! grouped by it.

use chrono::{DateTime, Utc};
use futures::TryStreamExt;
use serde::Serialize;
use sqlx::postgres::{PgArguments, PgRow};
use sqlx::query::Query;
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgPool, Postgres, Row, Transaction};

/// One snapshot for every section, and nothing that lasts past it: behind a
/// transaction-mode pooler a session setting would stay on a connection the
/// gateway writes its audit rows on.
///
/// One backend, no JIT: the gateway's audit writes wait on the same server.
/// The lock wait is short because a migration queued for `audit_calls` holds up
/// every reader behind it.
const BEGIN_SQL: &str = "BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY; \
     SET LOCAL statement_timeout = '30s'; SET LOCAL lock_timeout = '5s'; \
     SET LOCAL idle_in_transaction_session_timeout = '30s'; \
     SET LOCAL max_parallel_workers_per_gather = 0; SET LOCAL jit = off";

/// The outcomes of a call that did its work. A macro, so that `concat!` keeps
/// every statement static.
macro_rules! worked {
    () => {
        "('success', 'dry_run')"
    };
}

const CALLS_SQL: &str = "SELECT tool, outcome, count(*) AS calls, \
       percentile_disc(0.5) WITHIN GROUP (ORDER BY elapsed_ms) AS p50_ms, \
       percentile_disc(0.95) WITHIN GROUP (ORDER BY elapsed_ms) AS p95_ms, \
       max(elapsed_ms) AS max_ms, count(*) OVER () AS total \
     FROM audit_calls WHERE occurred_at >= $1 \
     GROUP BY tool, outcome ORDER BY calls DESC, tool, outcome LIMIT $2";

/// Quoted text becomes `…` and a number `N`, but not the code of a target's
/// error, which stands first or behind a colon. `abandoned` has its own list.
const REFUSALS_SQL: &str = concat!(
    "WITH calls AS ( \
       SELECT user_sub, upstream_run_id, outcome, error_message, \
              lead(outcome) OVER following AS next_outcome, lead(tool) OVER following AS next_tool \
       FROM audit_calls WHERE occurred_at >= $1 \
       WINDOW following AS (PARTITION BY user_sub, upstream_run_id ORDER BY occurred_at, id) \
     ), refused AS ( \
       SELECT outcome, ROW(user_sub, upstream_run_id) AS caller, next_outcome, next_tool, \
              left(regexp_replace( \
                regexp_replace(error_message, \
                  '`[^`]*`|\"[^\"]*\"|(?<!\\w)''[^'']*''(?!\\w)', '…', 'g'), \
                '(?<!^|: )\\m\\d[\\w-]*(\\.\\d+)?', 'N', 'g'), 300) AS message \
       FROM calls WHERE outcome <> 'abandoned' AND outcome NOT IN ",
    worked!(),
    " ) \
     SELECT outcome, message, count(*) AS calls, count(DISTINCT caller) AS callers, \
            count(*) FILTER (WHERE next_outcome IN ",
    worked!(),
    " ) AS next_succeeded, \
            count(*) FILTER (WHERE next_outcome IS NULL) AS next_none, \
            mode() WITHIN GROUP (ORDER BY next_tool) AS next_tool, count(*) OVER () AS total \
     FROM refused GROUP BY outcome, message ORDER BY calls DESC, outcome, message LIMIT $2"
);

const CALLERS_SQL: &str = concat!(
    "SELECT user_sub, count(*) AS calls, count(*) FILTER (WHERE outcome NOT IN ",
    worked!(),
    ") AS errors, max(occurred_at) AS last_call, count(*) OVER () AS total \
     FROM audit_calls WHERE occurred_at >= $1 \
     GROUP BY user_sub ORDER BY calls DESC, user_sub LIMIT $2"
);

/// Only the intent says that an `explain` was of a write. It is written before
/// its call's row, by no more than the call took.
const USES_SQL: &str = concat!(
    "SELECT c.user_sub, coalesce(c.groups, '[]') AS groups, c.tool, c.server_name, \
            c.database_name, w.request_id IS NOT NULL AS wrote, min(c.occurred_at) AS first_at \
     FROM audit_calls c LEFT JOIN audit_call_intents w \
       ON w.request_id = c.request_id AND w.access = 'write' \
      AND w.occurred_at >= $1::timestamptz - interval '1 hour' \
     WHERE c.occurred_at >= $1 AND c.server_name IS NOT NULL AND c.database_name IS NOT NULL \
       AND c.outcome IN ",
    worked!(),
    " GROUP BY 1, 2, 3, 4, 5, 6"
);

const ABANDONED_SQL: &str = "SELECT c.occurred_at, c.request_id, c.tool, \
       c.server_name AS server, c.database_name AS database, i.access, count(*) OVER () AS total \
     FROM audit_calls c LEFT JOIN audit_call_intents i ON i.request_id = c.request_id \
     WHERE c.occurred_at >= $1 AND c.outcome = 'abandoned' \
     ORDER BY c.occurred_at DESC, c.id LIMIT $2";

const SLOWEST_SQL: &str = "SELECT occurred_at, request_id, tool, server_name AS server, \
       database_name AS database, elapsed_ms \
     FROM audit_calls \
     WHERE occurred_at >= $1 AND outcome = 'success' AND elapsed_ms IS NOT NULL \
     ORDER BY elapsed_ms DESC, occurred_at DESC LIMIT 10";

/// The first rows of a list, and how many the whole list has.
#[derive(Debug, Serialize)]
pub struct Top<T> {
    pub total: usize,
    /// `items` is shorter than the whole list.
    pub cut: bool,
    pub items: Vec<T>,
}

impl<T> Top<T> {
    /// `items` are the first of a list of `total`.
    pub fn new(items: Vec<T>, total: usize) -> Self {
        let cut = total > items.len();
        Self { total, cut, items }
    }
}

/// The report's sections on calls, each list cut to what a reader takes in.
#[derive(Debug, Serialize)]
pub struct Activity {
    pub calls: Top<ToolCalls>,
    pub refusals: Top<Refusal>,
    pub callers: Top<Caller>,
    /// Newest first.
    pub abandoned: Top<AbandonedCall>,
    /// The ten calls that took longest and worked.
    pub slowest: Vec<SlowCall>,
}

/// The calls the report is about, by the state DB's clock.
#[derive(Debug, Clone, Serialize, sqlx_macros::FromRow)]
pub struct Window {
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    /// The oldest call in the log, in the window or not.
    pub log_starts: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize, sqlx_macros::FromRow)]
pub struct ToolCalls {
    pub tool: String,
    pub outcome: String,
    pub calls: i64,
    /// `None` when no call of the group got as far as doing work.
    pub p50_ms: Option<i64>,
    pub p95_ms: Option<i64>,
    pub max_ms: Option<i64>,
}

/// One kind of refusal or error. A caller is a `user_sub` and the run it
/// claimed.
#[derive(Debug, Serialize, sqlx_macros::FromRow)]
pub struct Refusal {
    pub outcome: String,
    pub message: Option<String>,
    pub calls: i64,
    pub callers: i64,
    /// How often the same caller's next call, whatever its tool, worked.
    pub next_succeeded: i64,
    /// How often the caller made no further call in the window.
    pub next_none: i64,
    /// The tool the same callers called next most often.
    pub next_tool: Option<String>,
}

#[derive(Debug, Serialize, sqlx_macros::FromRow)]
pub struct Caller {
    pub user_sub: String,
    pub calls: i64,
    pub errors: i64,
    pub last_call: DateTime<Utc>,
}

#[derive(Debug, Serialize, sqlx_macros::FromRow)]
pub struct AbandonedCall {
    pub occurred_at: DateTime<Utc>,
    pub request_id: String,
    pub tool: String,
    pub server: Option<String>,
    pub database: Option<String>,
    /// `write`: the statement may have committed.
    pub access: Option<String>,
}

#[derive(Debug, Serialize, sqlx_macros::FromRow)]
pub struct SlowCall {
    pub occurred_at: DateTime<Utc>,
    pub request_id: String,
    pub tool: String,
    pub server: Option<String>,
    pub database: Option<String>,
    pub elapsed_ms: i64,
}

/// Calls that worked, alike in everything a grant is judged by.
#[derive(Debug, sqlx_macros::FromRow)]
pub struct Use {
    pub user_sub: String,
    pub groups: Json<Vec<String>>,
    pub tool: String,
    pub server_name: String,
    /// For a cluster tool the namespace, or `*`.
    pub database_name: String,
    /// The call needed write access.
    pub wrote: bool,
    /// The first of them.
    pub first_at: DateTime<Utc>,
}

/// The transaction the whole report is read in. Dropping it rolls it back.
pub async fn begin(pool: &PgPool) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
    pool.begin_with(BEGIN_SQL).await
}

/// The last `hours`.
pub async fn window(conn: &mut PgConnection, hours: i32) -> Result<Window, sqlx::Error> {
    sqlx::query_as(
        "SELECT now() - make_interval(hours => $1) AS \"from\", now() AS \"to\", \
                (SELECT min(occurred_at) FROM audit_calls) AS log_starts",
    )
    .bind(hours)
    .fetch_one(conn)
    .await
}

/// What the calls since `from` say by themselves.
pub async fn activity(
    conn: &mut PgConnection,
    from: DateTime<Utc>,
) -> Result<Activity, sqlx::Error> {
    let since = |sql, limit: i64| sqlx::query(sql).bind(from).bind(limit);
    Ok(Activity {
        calls: top(conn, since(CALLS_SQL, 200)).await?,
        refusals: top(conn, since(REFUSALS_SQL, 50)).await?,
        callers: top(conn, since(CALLERS_SQL, 50)).await?,
        abandoned: top(conn, since(ABANDONED_SQL, 20)).await?,
        slowest: sqlx::query_as(SLOWEST_SQL)
            .bind(from)
            .fetch_all(conn)
            .await?,
    })
}

/// Hand every [`Use`] of the window to `each`, one at a time: callers times
/// databases times tools is more than a report should hold.
pub async fn for_each_use(
    conn: &mut PgConnection,
    from: DateTime<Utc>,
    mut each: impl FnMut(&Use),
) -> Result<(), sqlx::Error> {
    let mut uses = sqlx::query_as::<_, Use>(USES_SQL).bind(from).fetch(conn);
    while let Some(used) = uses.try_next().await? {
        each(&used);
    }
    Ok(())
}

/// Those of `subs` that made no call at all, refused ones included.
pub async fn without_calls(
    conn: &mut PgConnection,
    from: DateTime<Utc>,
    subs: &[String],
) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT sub FROM unnest($2::text[]) WITH ORDINALITY AS account(sub, place) \
         WHERE NOT EXISTS (SELECT 1 FROM audit_calls c \
                           WHERE c.user_sub = account.sub AND c.occurred_at >= $1) \
         ORDER BY place",
    )
    .bind(from)
    .bind(subs)
    .fetch_all(conn)
    .await
}

/// The rows of a query whose `total` column counts the list before its `LIMIT`.
async fn top<T>(
    conn: &mut PgConnection,
    query: Query<'_, Postgres, PgArguments>,
) -> Result<Top<T>, sqlx::Error>
where
    T: for<'r> FromRow<'r, PgRow>,
{
    let rows = query.fetch_all(conn).await?;
    let total: i64 = rows
        .first()
        .map_or(Ok(0), |row: &PgRow| row.try_get("total"))?;
    let items = rows.iter().map(T::from_row).collect::<Result<_, _>>()?;
    Ok(Top::new(
        items,
        usize::try_from(total).unwrap_or(usize::MAX),
    ))
}
