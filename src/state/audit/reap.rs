//! The reaper's walk over `audit_call_intents`: an aged intent with no
//! completion becomes an `abandoned` `audit_calls` row. The sweep around it
//! is `crate::audit::reaper`.

use std::collections::HashSet;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, PgPool, Row};
use uuid::Uuid;

use crate::audit::{AuditRow, OutcomeCode};

/// The `(occurred_at, request_id)` key of one intent row: the reaper's
/// keyset position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentKey {
    pub occurred_at: DateTime<Utc>,
    pub request_id: String,
}

/// What one reaper batch did.
#[derive(Debug)]
pub struct ReapBatch {
    /// Aged intents examined (at most the batch limit).
    pub scanned: u64,
    /// The `abandoned` rows written for those without a completion, as
    /// committed — the reaper streams them to the sinks.
    pub reaped: Vec<AuditRow>,
    /// Where the next batch resumes; `None` is the oldest intent.
    pub next: Option<IntentKey>,
}

/// The rows of a batch whose `COMMIT` has no answer yet. Lost, the answer
/// leaves them here for the next try to look up: committed after all, they
/// are still to be counted and streamed.
pub type Unanswered = Mutex<Vec<AuditRow>>;

/// A batch is a short index range and one key probe per intent, but its
/// `LIMIT` is a large enough share of a small-to-middling table that the
/// planner preferred reading all of it, once per batch: a restarted replica
/// catching up on a million intents read the table a hundred times over.
const REAP_BEGIN_SQL: &str = "BEGIN; SET LOCAL enable_seqscan = off";

/// Under the transaction-scoped advisory lock `lock_key`, examine up to
/// `limit` intents older than `grace` that sort after `after`, oldest first,
/// and write an `abandoned` `audit_calls` row for each with no `audit_calls`
/// row of its `request_id`, returning the rows written, those of an
/// `unanswered` earlier try included. `Ok(None)` when another replica holds
/// the lock.
/// The xact-scoped lock releases on commit or rollback, so a dropped
/// connection can never strand it on a pooled session.
pub async fn reap_abandoned_batch(
    pool: &PgPool,
    lock_key: i64,
    grace: Duration,
    after: Option<&IntentKey>,
    limit: i64,
    unanswered: &Unanswered,
) -> Result<Option<ReapBatch>, sqlx::Error> {
    let mut tx = pool.begin_with(REAP_BEGIN_SQL).await?;
    let (locked, horizon): (bool, DateTime<Utc>) =
        sqlx::query_as("SELECT pg_try_advisory_xact_lock($1), now() - make_interval(secs => $2)")
            .bind(lock_key)
            .bind(grace.as_secs_f64())
            .fetch_one(&mut *tx)
            .await?;
    if !locked {
        tx.rollback().await?;
        return Ok(None);
    }
    let after = after.filter(|key| !is_past(key, horizon));
    let mut reaped = committed(&mut tx, unanswered).await?;
    // The bare `occurred_at >= $3` duplicates the row comparison's leading
    // column so the scan is an `audit_call_intents_occurred_at_idx` range even
    // under a generic plan; `-infinity` / `''` stand for "from the start".
    // Orphans are few, so their whole rows are fetched by key only once the
    // completions have ruled the rest out.
    let rows = sqlx::query(
        "WITH scanned AS MATERIALIZED ( \
           SELECT request_id, occurred_at FROM audit_call_intents \
           WHERE occurred_at < now() - make_interval(secs => $2) \
             AND occurred_at >= COALESCE($3, '-infinity'::timestamptz) \
             AND (occurred_at, request_id) \
                 > (COALESCE($3, '-infinity'::timestamptz), COALESCE($4, '')) \
           ORDER BY occurred_at, request_id \
           LIMIT $5 \
         ), orphaned AS MATERIALIZED ( \
           SELECT s.request_id FROM scanned s \
           WHERE NOT EXISTS (SELECT 1 FROM audit_calls c WHERE c.request_id = s.request_id) \
         ), reaped AS ( \
           INSERT INTO audit_calls \
           (id, request_id, user_sub, user_email, tool, server_name, database_name, db_type, \
            outcome, error_message, occurred_at, upstream_actor, upstream_run_id, \
            sql, sql_truncated, reason, params, authorization_grants, permissions_version) \
           SELECT gen_random_uuid(), i.request_id, i.user_sub, i.user_email, i.tool, \
                  i.server_name, i.database_name, i.db_type, $1, \
                  'no completion recorded before the gateway stopped (access: ' || i.access || ')', \
                  i.occurred_at, i.upstream_actor, i.upstream_run_id, \
                  i.sql, i.sql_truncated, i.reason, i.params, \
                  json_agg(json_build_object('step', step, 'authorization_grants', authorization_grants, 'permissions_version', permissions_version)) AS fence_decisions, \
                  /* f removed: fence decisions aggregated below */ \
           FROM audit_call_intents i \
           LEFT JOIN LATERAL (SELECT json_agg(json_build_object('step', step, 'authorization_grants', authorization_grants, 'permissions_version', permissions_version) ORDER BY step) FROM audit_fence_decisions WHERE request_id = i.request_id) f ON true \
           WHERE i.request_id = ANY (ARRAY(SELECT request_id FROM orphaned)) \
           RETURNING id, request_id, user_sub, user_email, tool, server_name, \
                     database_name, db_type, error_message, upstream_actor, \
                     upstream_run_id, sql, sql_truncated, reason, params, authorization_grants, permissions_version \
         ), last AS ( \
           SELECT occurred_at, request_id FROM scanned \
           ORDER BY occurred_at DESC, request_id DESC LIMIT 1 \
         ), summary AS ( \
           SELECT (SELECT count(*) FROM scanned) AS scanned, \
                  (SELECT occurred_at FROM last) AS last_occurred_at, \
                  (SELECT request_id FROM last) AS last_request_id \
         ) \
         SELECT s.scanned, s.last_occurred_at, s.last_request_id, r.* \
         FROM summary s LEFT JOIN reaped r ON true",
    )
    .bind(OutcomeCode::Abandoned.as_str())
    .bind(grace.as_secs_f64())
    .bind(after.map(|key| key.occurred_at))
    .bind(after.map(|key| key.request_id.as_str()))
    .bind(limit)
    .fetch_all(&mut *tx)
    .await?;

    // One row per reaped call, or a single row with NULL call columns when
    // nothing was reaped; the summary columns repeat on every row.
    let Some(first) = rows.first() else {
        return Err(sqlx::Error::RowNotFound);
    };
    let scanned: i64 = first.try_get("scanned")?;
    let last_occurred_at: Option<DateTime<Utc>> = first.try_get("last_occurred_at")?;
    let last_request_id: Option<String> = first.try_get("last_request_id")?;
    let last = last_occurred_at
        .zip(last_request_id)
        .map(|(occurred_at, request_id)| IntentKey {
            occurred_at,
            request_id,
        });
    for row in &rows {
        if let Some(reaped_row) = abandoned_row(row)? {
            reaped.push(reaped_row);
        }
    }
    *held(unanswered) = reaped;
    tx.commit().await?;
    Ok(Some(ReapBatch {
        scanned: u64::try_from(scanned).unwrap_or(0),
        reaped: std::mem::take(&mut held(unanswered)),
        next: last.or_else(|| after.cloned()),
    }))
}

/// Whether the reaper's position lies ahead of everything it may examine: the
/// state DB's clock went back (a failover to a server whose clock is behind).
/// Intents written since sort before that position and would never be reaped,
/// so the walk starts over from the oldest.
fn is_past(key: &IntentKey, horizon: DateTime<Utc>) -> bool {
    let past = key.occurred_at > horizon;
    if past {
        tracing::warn!("the state DB clock went back; examining the retained intents again");
    }
    past
}

/// The `unanswered` rows an earlier try did commit. The rest rolled back with
/// it, and this try finds their intents again.
async fn committed(
    tx: &mut PgConnection,
    unanswered: &Unanswered,
) -> Result<Vec<AuditRow>, sqlx::Error> {
    let mut rows = held(unanswered).clone();
    if rows.is_empty() {
        return Ok(rows);
    }
    let ids: Vec<Uuid> = rows.iter().map(|row| row.id).collect();
    let found: HashSet<Uuid> = sqlx::query_scalar("SELECT id FROM audit_calls WHERE id = ANY($1)")
        .bind(&ids)
        .fetch_all(tx)
        .await?
        .into_iter()
        .collect();
    rows.retain(|row| found.contains(&row.id));
    Ok(rows)
}

fn held(unanswered: &Unanswered) -> MutexGuard<'_, Vec<AuditRow>> {
    unanswered.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The `audit_calls` row the reaper wrote, from its `RETURNING` columns;
/// `None` for the summary-only row of a batch that reaped nothing. Columns
/// the reaper never sets (no completion was seen) stay empty.
fn abandoned_row(row: &PgRow) -> Result<Option<AuditRow>, sqlx::Error> {
    let Some(id) = row.try_get::<Option<Uuid>, _>("id")? else {
        return Ok(None);
    };
    Ok(Some(AuditRow {
        id,
        request_id: row.try_get("request_id")?,
        user_sub: row.try_get("user_sub")?,
        user_email: row.try_get("user_email")?,
        groups: Vec::new(),
        tool: row.try_get("tool")?,
        server: row.try_get("server_name")?,
        database: row.try_get("database_name")?,
        sql: row.try_get("sql")?,
        reason: row.try_get("reason")?,
        outcome: OutcomeCode::Abandoned,
        elapsed_ms: None,
        row_count: None,
        truncated: None,
        error_message: row.try_get("error_message")?,
        agent_client: None,
        ip: None,
        db_type: row.try_get("db_type")?,
        upstream_actor: row.try_get("upstream_actor")?,
        upstream_run_id: row.try_get("upstream_run_id")?,
        rows_affected: None,
        sql_truncated: row.try_get("sql_truncated")?,
        params: row.try_get("params")?,
        authorization_grants: row.try_get("authorization_grants")?,
        permissions_version: row.try_get("permissions_version")?,
    }))
}
