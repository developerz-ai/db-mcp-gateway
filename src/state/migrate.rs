//! Boot-time schema migrations for the state DB and the MySQL permissions
//! store.
//!
//! Versions applied by a newer image are tolerated, so a one-release rollback
//! boots: a drop lands only after the release that stopped using the object
//! runs everywhere (expand/contract, plan 101 slice 03), so release N-1 runs on
//! schema N. A known migration whose checksum changed, or a failed one, still
//! refuses boot.

use std::time::Duration;

use sqlx::migrate::{MigrateError, Migrator};
use sqlx::{Executor, MySqlPool, PgConnection, PgPool};
use tokio::time::Instant;

use super::stall::is_lock_not_available;

const NEWEST_APPLIED_SQL: &str = "SELECT max(version) FROM _sqlx_migrations";

/// A migration's own session. No statement ceiling: the request pool's 10 s
/// aborted a backfill or an index build on a large `audit_calls`, and every
/// boot after it met the same wall. A lock is waited for only briefly
/// instead: while an `ALTER TABLE` queues behind a long reader, every audit
/// insert of the release still running queues behind the `ALTER TABLE`.
const MIGRATION_SESSION_SQL: &str = "SET statement_timeout = 0; SET lock_timeout = '3s'";

/// How long boot keeps coming back for a lock it did not get, the migrator's
/// own (another replica is migrating) included, and the pause that lets the
/// writers queued behind a try through.
const LOCK_PATIENCE: Duration = Duration::from_secs(60);
const LOCK_RETRY_EVERY: Duration = Duration::from_secs(1);

pub(super) async fn state_db(pool: &PgPool) -> Result<(), MigrateError> {
    let mut migrator = sqlx_macros::migrate!("./migrations");
    migrator.set_ignore_missing(true);
    let give_up_at = Instant::now() + LOCK_PATIENCE;
    while let Err(err) = run_on_own_connection(pool, &migrator).await {
        if !could_not_lock(&err) || Instant::now() > give_up_at {
            return Err(err);
        }
        tracing::warn!("a state DB migration could not get its lock yet; retrying");
        tokio::time::sleep(LOCK_RETRY_EVERY).await;
    }
    let newest_applied = sqlx::query_scalar(NEWEST_APPLIED_SQL)
        .fetch_one(pool)
        .await
        .map_err(MigrateError::Execute)?;
    warn_if_schema_ahead("state DB", &migrator, newest_applied);
    Ok(())
}

/// Migrate on a connection that never goes back to the pool: its settings are
/// not a request's, and the migrator keeps its advisory lock on an error.
async fn run_on_own_connection(pool: &PgPool, migrator: &Migrator) -> Result<(), MigrateError> {
    let mut conn = pool.acquire().await?;
    conn.close_on_drop();
    conn.execute(MIGRATION_SESSION_SQL).await?;
    if is_current(&mut conn, migrator).await? {
        // All that is left to run is the driver's `CREATE TABLE IF NOT EXISTS
        // _sqlx_migrations`, whose "already exists, skipping" was logged on
        // every boot. With a migration pending, its notices are kept.
        conn.execute("SET client_min_messages = warning").await?;
    }
    migrator.run(&mut *conn).await
}

/// Whether every migration this binary knows is already applied.
async fn is_current(conn: &mut PgConnection, migrator: &Migrator) -> Result<bool, sqlx::Error> {
    let migrated: bool = sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations') IS NOT NULL")
        .fetch_one(&mut *conn)
        .await?;
    if !migrated {
        return Ok(false);
    }
    let applied: Vec<i64> = sqlx::query_scalar("SELECT version FROM _sqlx_migrations")
        .fetch_all(conn)
        .await?;
    Ok(migrator.iter().all(|m| applied.contains(&m.version)))
}

/// A migration that ran into its `lock_timeout` rolled back whole.
fn could_not_lock(err: &MigrateError) -> bool {
    match err {
        MigrateError::Execute(source) | MigrateError::ExecuteMigration(source, _) => {
            is_lock_not_available(source)
        }
        _ => false,
    }
}

pub(super) async fn permissions_mysql(pool: &MySqlPool) -> Result<(), MigrateError> {
    let mut migrator = sqlx_macros::migrate!("./migrations-mysql");
    migrator.set_ignore_missing(true);
    migrator.run(pool).await?;
    let newest_applied = sqlx::query_scalar(NEWEST_APPLIED_SQL)
        .fetch_one(pool)
        .await
        .map_err(MigrateError::Execute)?;
    warn_if_schema_ahead("permissions store", &migrator, newest_applied);
    Ok(())
}

/// Booting on a schema a newer release migrated is allowed, but loudly: an
/// operator who rolled back further than one release must see it at boot.
fn warn_if_schema_ahead(store: &'static str, migrator: &Migrator, newest_applied: Option<i64>) {
    let newest_known = migrator.iter().map(|m| m.version).max();
    if let (Some(applied), Some(known)) = (newest_applied, newest_known)
        && applied > known
    {
        tracing::warn!(
            store,
            applied,
            known,
            "schema was migrated by a newer gateway release; running on it as a rollback"
        );
    }
}
