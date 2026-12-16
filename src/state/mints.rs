//! `minted_credentials` (migration 0029): which credential the gateway issued
//! to which run, and how to end it. Never the credential itself.

use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

/// One credential, as recorded before its issuer is called.
#[derive(Debug, Clone, FromRow)]
pub struct Mint {
    pub id: Uuid,
    pub request_id: String,
    pub user_sub: String,
    pub run_id: String,
    pub server_name: String,
    pub namespace: String,
    pub service_account: String,
    pub handle: String,
    /// Which cluster `server_name` meant when this was made.
    pub target: String,
    pub expires_at: DateTime<Utc>,
    /// How often the cluster failed the sweep's release.
    pub failures: i32,
}

/// Why a mint was not recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Full {
    Run,
    Account,
}

/// Most unexpired credentials one run, and one account over all its runs, may
/// hold. A run needs a handful; without a bound a looping one would fill
/// the cluster with Secrets.
pub const MAX_LIVE_PER_RUN: i64 = 10;
pub const MAX_LIVE_PER_ACCOUNT: i64 = 100;

/// How long after its row a mint can still make its issuer act. Longer than a
/// request may run (75 s) and than an API server works on a call nobody waits
/// for.
const SETTLES_AFTER_SECS: f64 = 120.0;

const COLUMNS: &str = "id, request_id, user_sub, run_id, server_name, namespace, \
                       service_account, handle, target, expires_at, failures";

/// Commit the row, unless its run or account is at its cap; one past its expiry
/// that could not be ended yet is no longer held by anyone. The issuer MUST
/// NOT be asked on anything but `Ok(Ok(()))`: nothing could find what it made.
pub async fn insert(pool: &PgPool, mint: &Mint) -> Result<Result<(), Full>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    // Two mints of one account count one after the other, or both would see
    // the last free place.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('mint:' || $1, 0))")
        .bind(&mint.user_sub)
        .execute(&mut *tx)
        .await?;
    let (run, account): (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE run_id = $2), count(*) FROM minted_credentials \
         WHERE user_sub = $1 AND released_at IS NULL AND expires_at > now()",
    )
    .bind(&mint.user_sub)
    .bind(&mint.run_id)
    .fetch_one(&mut *tx)
    .await?;
    if run >= MAX_LIVE_PER_RUN {
        return Ok(Err(Full::Run));
    }
    if account >= MAX_LIVE_PER_ACCOUNT {
        return Ok(Err(Full::Account));
    }
    sqlx::query(
        "INSERT INTO minted_credentials \
         (id, request_id, user_sub, run_id, server_name, namespace, service_account, handle, \
          target, expires_at, settles_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, now() + make_interval(secs => $11))",
    )
    .bind(mint.id)
    .bind(&mint.request_id)
    .bind(&mint.user_sub)
    .bind(&mint.run_id)
    .bind(&mint.server_name)
    .bind(&mint.namespace)
    .bind(&mint.service_account)
    .bind(&mint.handle)
    .bind(&mint.target)
    .bind(mint.expires_at)
    .bind(SETTLES_AFTER_SECS)
    .execute(&mut *tx)
    .await?;
    tx.commit().await.map(Ok)
}

/// The issuer confirmed. `false` when the run released its credentials
/// meanwhile: the caller must end this one and not hand it out.
pub async fn mark_issued(pool: &PgPool, id: Uuid) -> Result<bool, sqlx::Error> {
    let updated = sqlx::query(
        "UPDATE minted_credentials SET issued_at = now() \
         WHERE id = $1 AND release_requested_at IS NULL AND released_at IS NULL",
    )
    .bind(id)
    .execute(pool)
    .await?;
    Ok(updated.rows_affected() == 1)
}

/// Every live credential `user_sub` was issued under `run_id`, each marked as
/// asked to end. The run id alone never selects: it is claimed, the identity
/// is not.
pub async fn request_release(
    pool: &PgPool,
    user_sub: &str,
    run_id: &str,
) -> Result<Vec<Mint>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "UPDATE minted_credentials SET release_requested_at = now(), retry_at = NULL \
         WHERE user_sub = $1 AND run_id = $2 AND released_at IS NULL RETURNING {COLUMNS}"
    )))
    .bind(user_sub)
    .bind(run_id)
    .fetch_all(pool)
    .await
}

/// Take the credentials that should end: past their expiry, asked to end, or
/// cut off before they were confirmed. At most `per_server` of each server, so
/// one with a backlog leaves room for the rest. Taken ones are not due again
/// for `lease`: another replica's sweep passes them by.
pub async fn claim_due(
    pool: &PgPool,
    per_server: i64,
    lease: Duration,
) -> Result<Vec<Mint>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "UPDATE minted_credentials SET retry_at = now() + make_interval(secs => $2) \
         WHERE released_at IS NULL AND (retry_at IS NULL OR retry_at <= now()) AND id IN ( \
           SELECT id FROM ( \
             SELECT id, row_number() OVER (PARTITION BY server_name ORDER BY expires_at) AS nth \
             FROM minted_credentials \
             WHERE released_at IS NULL AND (retry_at IS NULL OR retry_at <= now()) \
               AND (expires_at <= now() \
                    OR (issued_at IS NULL AND settles_at <= now()) \
                    OR (issued_at IS NOT NULL AND release_requested_at IS NOT NULL)) \
           ) ranked WHERE nth <= $1) \
         RETURNING {COLUMNS}"
    )))
    .bind(per_server)
    .bind(lease.as_secs_f64())
    .fetch_all(pool)
    .await
}

/// The issuer holds it no longer. `false` while the mint that asked for it may
/// still reach the issuer: nobody will be given that credential, but what it
/// leaves must still be found, so the row stays live for the sweep.
pub async fn mark_released(pool: &PgPool, id: Uuid) -> Result<bool, sqlx::Error> {
    let updated = sqlx::query(
        "UPDATE minted_credentials SET released_at = now() \
         WHERE id = $1 AND released_at IS NULL AND (issued_at IS NOT NULL OR settles_at <= now())",
    )
    .bind(id)
    .execute(pool)
    .await?;
    Ok(updated.rows_affected() == 1)
}

/// The mint knows its issuer is done, and ended what it had made: nothing can
/// follow.
pub async fn mark_withdrawn(pool: &PgPool, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE minted_credentials SET released_at = now() WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .map(|_| ())
}

/// The mint failed and may have left something. `settled`: its issuer has
/// answered, so the next sweep may look; otherwise only once `settles_at` has
/// passed.
pub async fn hand_to_sweep(pool: &PgPool, id: Uuid, settled: bool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE minted_credentials SET release_requested_at = now(), \
                settles_at = CASE WHEN $2 THEN now() ELSE settles_at END \
         WHERE id = $1",
    )
    .bind(id)
    .bind(settled)
    .execute(pool)
    .await
    .map(|_| ())
}

/// Not tried again before `after`; `failed` when the cluster is why.
pub async fn postpone(
    pool: &PgPool,
    id: Uuid,
    after: Duration,
    failed: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE minted_credentials SET retry_at = now() + make_interval(secs => $2), \
                failures = failures + $3 WHERE id = $1",
    )
    .bind(id)
    .bind(after.as_secs_f64())
    .bind(i32::from(failed))
    .execute(pool)
    .await
    .map(|_| ())
}

/// Delete rows released more than `days` ago; the audit rows keep the record.
pub async fn prune_released(pool: &PgPool, days: i32) -> Result<u64, sqlx::Error> {
    sqlx::query(
        "DELETE FROM minted_credentials WHERE released_at < now() - make_interval(days => $1)",
    )
    .bind(days)
    .execute(pool)
    .await
    .map(|done| done.rows_affected())
}
