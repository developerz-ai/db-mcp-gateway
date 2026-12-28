//! What `db-mcp-gateway report` reads from the audit log.
//!
//! Every list is grouped, ordered and cut in the database, and the one that
//! cannot be cut ([`for_each_use`]) is handed over row by row, so the command
//! holds the same few kilobytes whatever the tables hold. No query selects
//! `sql`, `params`, `reason` or an error message.

use chrono::{DateTime, Utc};
use futures::TryStreamExt;
use serde::Serialize;
use sqlx::postgres::{PgArguments, PgRow};
use sqlx::query::Query;
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgPool, Postgres, Row, Transaction};

/// The outcomes of a call that did its work. A macro, so that `concat!` keeps
/// every statement static.
macro_rules! worked {
    () => {
        "('success', 'dry_run')"
    };
}

/// When a call began, as near as its row says: `occurred_at` is when it ended.
/// `elapsed_ms` is missing from a call that was refused before it did any work.
macro_rules! began {
    () => {
        "occurred_at - coalesce(elapsed_ms, 0) * interval '1 millisecond'"
    };
}

mod refusals;
mod shapes;

use refusals::REFUSALS_SQL;
pub use refusals::Refusal;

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

const CALLS_SQL: &str = "SELECT tool, outcome, count(*) AS calls, \
       percentile_disc(0.5) WITHIN GROUP (ORDER BY elapsed_ms) AS p50_ms, \
       percentile_disc(0.95) WITHIN GROUP (ORDER BY elapsed_ms) AS p95_ms, \
       max(elapsed_ms) AS max_ms, count(*) OVER () AS total \
     FROM audit_calls WHERE occurred_at BETWEEN $1 AND $2 \
     GROUP BY tool, outcome ORDER BY calls DESC, tool, outcome LIMIT $3";

const CALLERS_SQL: &str = concat!(
    "SELECT user_sub, count(*) AS calls, count(*) FILTER (WHERE outcome NOT IN ",
    worked!(),
    ") AS errors, max(occurred_at) AS last_call, count(*) OVER () AS total \
     FROM audit_calls WHERE occurred_at BETWEEN $1 AND $2 \
     GROUP BY user_sub ORDER BY calls DESC, user_sub LIMIT $3"
);

/// Every call but those refused for what they asked: whatever became of one of
/// the others, a grant let it through. What access a `run_query` or `explain`
/// needed is in its intent, written before the call's row by no more than the
/// call took. A Mongo `describe_schema` that read documents says so in brackets
/// after what it read.
const USES_SQL: &str = concat!(
    "SELECT user_sub, groups, tool, server_name, database_name, access, \
            coalesce(tool = 'describe_schema' AND db_type = 'mongo' AND sql LIKE '% [%]', false) \
              AS sampled, min(",
    began!(),
    ") AS first_at \
     FROM audit_calls LEFT JOIN ( \
       SELECT request_id, access FROM audit_call_intents \
       WHERE tool IN ('run_query', 'explain') \
         AND occurred_at BETWEEN $1::timestamptz - interval '1 hour' AND $2 \
     ) AS intent USING (request_id) \
     WHERE occurred_at BETWEEN $1 AND $2 AND server_name IS NOT NULL \
       AND outcome NOT IN ('forbidden', 'forbidden_sql', 'invalid_arguments', 'reason_required', \
                           'unsupported_backend') \
     GROUP BY 1, 2, 3, 4, 5, 6, 7"
);

const ABANDONED_SQL: &str = "SELECT c.occurred_at, c.request_id, c.tool, \
       c.server_name AS server, c.database_name AS database, i.access, count(*) OVER () AS total \
     FROM audit_calls c LEFT JOIN audit_call_intents i ON i.request_id = c.request_id \
     WHERE c.occurred_at BETWEEN $1 AND $2 AND c.outcome = 'abandoned' \
     ORDER BY c.occurred_at DESC, c.id LIMIT $3";

const SLOWEST_SQL: &str = "SELECT occurred_at, request_id, tool, server_name AS server, \
       database_name AS database, elapsed_ms \
     FROM audit_calls \
     WHERE occurred_at BETWEEN $1 AND $2 AND outcome = 'success' AND elapsed_ms IS NOT NULL \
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

/// Calls a grant let through, alike in everything a grant is judged by.
#[derive(Debug, sqlx_macros::FromRow)]
pub struct Use {
    pub user_sub: String,
    /// `None` for an abandoned call, whose row does not say.
    pub groups: Option<Json<Vec<String>>>,
    pub tool: String,
    pub server_name: String,
    /// For a cluster tool the namespace, or `*`. `None` for a call about the
    /// whole server.
    pub database_name: Option<String>,
    /// `read` or `write`, of a `run_query` or `explain`; `None` when no intent
    /// says.
    pub access: Option<String>,
    /// A `describe_schema` that read documents.
    pub sampled: bool,
    /// When the first of them began.
    pub first_at: DateTime<Utc>,
}

/// A transaction to read the report in. Dropping it rolls it back.
pub async fn begin(pool: &PgPool) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
    pool.begin_with(BEGIN_SQL).await
}

/// The last `hours`, up to when this transaction began.
pub async fn window(conn: &mut PgConnection, hours: i32) -> Result<Window, sqlx::Error> {
    sqlx::query_as(
        "SELECT now() - make_interval(hours => $1) AS \"from\", now() AS \"to\", \
                (SELECT min(occurred_at) FROM audit_calls) AS log_starts",
    )
    .bind(hours)
    .fetch_one(conn)
    .await
}

/// What the calls of the window say by themselves.
pub async fn activity(conn: &mut PgConnection, window: &Window) -> Result<Activity, sqlx::Error> {
    let first = |sql, limit: i64| {
        let within = sqlx::query(sql).bind(window.from).bind(window.to);
        within.bind(limit)
    };
    let patterns = shapes::patterns();
    Ok(Activity {
        calls: top(conn, first(CALLS_SQL, 200)).await?,
        refusals: top(conn, first(REFUSALS_SQL, 50).bind(patterns)).await?,
        callers: top(conn, first(CALLERS_SQL, 50)).await?,
        abandoned: top(conn, first(ABANDONED_SQL, 20)).await?,
        slowest: sqlx::query_as(SLOWEST_SQL)
            .bind(window.from)
            .bind(window.to)
            .fetch_all(conn)
            .await?,
    })
}

/// Hand every [`Use`] of the window to `each`, one at a time: callers times
/// databases times tools is more than a report should hold.
pub async fn for_each_use(
    conn: &mut PgConnection,
    window: &Window,
    mut each: impl FnMut(&Use),
) -> Result<(), sqlx::Error> {
    let uses = sqlx::query_as::<_, Use>(USES_SQL);
    let mut uses = uses.bind(window.from).bind(window.to).fetch(conn);
    while let Some(used) = uses.try_next().await? {
        each(&used);
    }
    Ok(())
}

/// Those of `subs` that made no call at all, refused ones included.
pub async fn without_calls(
    conn: &mut PgConnection,
    window: &Window,
    subs: &[String],
) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT sub FROM unnest($3::text[]) WITH ORDINALITY AS account(sub, place) \
         WHERE NOT EXISTS (SELECT 1 FROM audit_calls c \
                           WHERE c.user_sub = account.sub AND c.occurred_at BETWEEN $1 AND $2) \
         ORDER BY place",
    )
    .bind(window.from)
    .bind(window.to)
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
