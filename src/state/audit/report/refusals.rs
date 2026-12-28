//! The calls that were refused or failed, by the shape of their message.

use serde::Serialize;
use sqlx::postgres::PgRow;
use sqlx::{FromRow, Row};

use super::shapes;

/// Of a message only the place of its shape in [`shapes::all`] leaves the
/// database, `0` when it has none of them. Who refused the statement is cut off
/// first: the shapes begin after it. `abandoned` has its own list.
///
/// The next call is the next one to begin: a slow call that was under way when
/// another was refused is no answer to that refusal, though its row is later.
pub(super) const REFUSALS_SQL: &str = concat!(
    "WITH calls AS ( \
       SELECT user_sub, upstream_run_id, outcome, \
              regexp_replace(error_message, \
                '^([\\w ]+ (rejected by gateway|rejected the SQL|was rejected)|`sql`): ', '') AS said, \
              lead(outcome) OVER following AS next_outcome, lead(tool) OVER following AS next_tool \
       FROM audit_calls WHERE occurred_at BETWEEN $1 AND $2 \
       WINDOW following AS (PARTITION BY user_sub, upstream_run_id ORDER BY ",
    began!(),
    ", id) \
     ), refused AS ( \
       SELECT outcome, ROW(user_sub, upstream_run_id) AS caller, next_outcome, next_tool, \
              CASE WHEN said IS NOT NULL THEN coalesce( \
                (SELECT min(place) FROM unnest($4::text[]) WITH ORDINALITY AS shape(pattern, place) \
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
     FROM refused GROUP BY outcome, shape ORDER BY calls DESC, outcome, shape LIMIT $3"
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
    /// How often the next call the same caller began, whatever its tool, worked.
    pub next_succeeded: i64,
    /// How often the caller began no further call in the window.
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
