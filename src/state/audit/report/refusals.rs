//! The calls that were refused or failed, by the shape of their message.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::postgres::{PgArguments, PgRow};
use sqlx::query::Query;
use sqlx::{FromRow, Postgres, Row};

use super::shapes;

/// Of a message only the place of its shape in [`shapes::all`] leaves the
/// database, `0` when it has none of them. Who refused the statement is cut off
/// first: the shapes begin after it. `abandoned` has its own list.
const REFUSALS_SQL: &str = concat!(
    "WITH calls AS ( \
       SELECT user_sub, upstream_run_id, outcome, \
              regexp_replace(error_message, \
                '^([\\w ]+ (rejected by gateway|rejected the SQL|was rejected)|`sql`): ', '') AS said, \
              lead(outcome) OVER following AS next_outcome, lead(tool) OVER following AS next_tool \
       FROM audit_calls WHERE occurred_at >= $1 \
       WINDOW following AS (PARTITION BY user_sub, upstream_run_id ORDER BY occurred_at, id) \
     ), refused AS ( \
       SELECT outcome, ROW(user_sub, upstream_run_id) AS caller, next_outcome, next_tool, \
              CASE WHEN said IS NOT NULL THEN coalesce( \
                (SELECT min(place) FROM unnest($3::text[]) WITH ORDINALITY AS shape(pattern, place) \
                 WHERE said LIKE pattern), 0) END AS shape \
       FROM calls WHERE outcome <> 'abandoned' AND outcome NOT IN ",
    worked!(),
    " ) \
     SELECT outcome, shape, count(*) AS calls, count(DISTINCT caller) AS callers, \
            count(*) FILTER (WHERE next_outcome IN ",
    worked!(),
    " ) AS next_succeeded, \
            count(*) FILTER (WHERE next_outcome IS NULL) AS next_none, \
            mode() WITHIN GROUP (ORDER BY next_tool) AS next_tool, count(*) OVER () AS total \
     FROM refused GROUP BY outcome, shape ORDER BY calls DESC, outcome, shape LIMIT $2"
);

/// One kind of refusal or error. A caller is a `user_sub` and the run it
/// claimed.
#[derive(Debug, Serialize)]
pub struct Refusal {
    pub outcome: String,
    /// The shape of the message, which is no text of the log's. `None` when the
    /// calls had no message.
    pub message: Option<&'static str>,
    pub calls: i64,
    pub callers: i64,
    /// How often the same caller's next call, whatever its tool, worked.
    pub next_succeeded: i64,
    /// How often the caller made no further call in the window.
    pub next_none: i64,
    /// The tool the same callers called next most often.
    pub next_tool: Option<String>,
}

impl FromRow<'_, PgRow> for Refusal {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        let place: Option<i64> = row.try_get("shape")?;
        Ok(Self {
            outcome: row.try_get("outcome")?,
            message: place.map(shape_at),
            calls: row.try_get("calls")?,
            callers: row.try_get("callers")?,
            next_succeeded: row.try_get("next_succeeded")?,
            next_none: row.try_get("next_none")?,
            next_tool: row.try_get("next_tool")?,
        })
    }
}

/// The shape at `place`, counted from 1 as the query counts them.
fn shape_at(place: i64) -> &'static str {
    let before = usize::try_from(place).ok().and_then(|at| at.checked_sub(1));
    before
        .and_then(|before| shapes::all().nth(before))
        .unwrap_or(shapes::UNKNOWN)
}

/// The refusals since `from`, the most frequent `limit` of them.
pub(super) fn query(from: DateTime<Utc>, limit: i64) -> Query<'static, Postgres, PgArguments> {
    let patterns: Vec<String> = shapes::all().map(shapes::pattern).collect();
    sqlx::query(REFUSALS_SQL)
        .bind(from)
        .bind(limit)
        .bind(patterns)
}
