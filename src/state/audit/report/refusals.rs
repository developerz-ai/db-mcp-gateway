//! The calls that were refused or failed, by the shape of their message.

use serde::Serialize;
use sqlx::postgres::PgRow;
use sqlx::{FromRow, Row};

use super::shapes;

/// Of a message only the place of its shape in [`shapes::all`] leaves the
/// database, `0` when it has none of them. Who refused the statement is cut off
/// first: the shapes begin after it. `abandoned` has its own list.
///
/// The next call is the first that the caller began once the refusal was
/// recorded: one it ran beside the refused call is no answer to the refusal. So
/// the beginning of every call and the end of every refused one are laid out in
/// time, and `later`, how many calls begin after a point, is the same for a
/// refusal as for the call that comes next.
pub(super) const REFUSALS_SQL: &str = concat!(
    "WITH events AS ( \
       SELECT id, user_sub, upstream_run_id, true AS begins, ",
    began!(),
    " AS at, outcome, tool, NULL AS said \
       FROM audit_calls WHERE occurred_at BETWEEN $1 AND $2 \
       UNION ALL \
       SELECT id, user_sub, upstream_run_id, false, occurred_at, outcome, NULL, \
              regexp_replace(error_message, \
                '^([\\w ]+ (rejected by gateway|rejected the SQL|was rejected)|`sql`): ', '') \
       FROM audit_calls WHERE occurred_at BETWEEN $1 AND $2 \
         AND outcome <> 'abandoned' AND outcome NOT IN ",
    worked!(),
    " ), numbered AS ( \
       SELECT *, count(*) FILTER (WHERE begins) OVER ( \
         PARTITION BY user_sub, upstream_run_id ORDER BY at DESC, begins, id \
         ROWS UNBOUNDED PRECEDING) AS later \
       FROM events \
     ), followed AS ( \
       SELECT begins, outcome, said, ROW(user_sub, upstream_run_id) AS caller, \
              max(outcome) FILTER (WHERE begins) OVER next AS next_outcome, \
              max(tool) FILTER (WHERE begins) OVER next AS next_tool \
       FROM numbered WINDOW next AS (PARTITION BY user_sub, upstream_run_id, later) \
     ), refused AS ( \
       SELECT outcome, caller, next_outcome, next_tool, \
              CASE WHEN said IS NOT NULL THEN coalesce( \
                (SELECT min(place) FROM unnest($4::text[]) WITH ORDINALITY AS shape(pattern, place) \
                 WHERE said LIKE pattern), 0) END AS shape \
       FROM followed WHERE NOT begins \
     ) \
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
    /// How often the next call the same caller began after it, whatever its tool,
    /// worked.
    pub next_succeeded: i64,
    /// How often the caller began no other in the window.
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
