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
use sqlx::{Connection, Executor, MySqlPool, PgConnection, PgPool};
use tokio::time::Instant;

use super::ACQUIRE_TIMEOUT;
use super::stall::{is_lock_not_available, within};

const NEWEST_APPLIED_SQL: &str = "SELECT max(version) FROM _sqlx_migrations";

/// A migration's own session. No statement ceiling: the request pool's 10 s
/// aborted a backfill or an index build on a large `audit_calls`, and every
/// boot after it met the same wall. A lock is waited for only briefly
/// instead: while an `ALTER TABLE` queues behind a long reader, every audit
/// insert of the release still running queues behind the `ALTER TABLE`.
const MIGRATION_SESSION_SQL: &str = "SET statement_timeout = 0; SET lock_timeout = '3s'";

/// One replica migrates at a time, under a lock of its own and not the
/// driver's, which belongs to the session: a pooler in front of the state DB
/// may keep the server's session when its client goes, and pgcat hands it on
/// with the lock. A boot that failed there, or was killed, would lock every
/// later one out. Letting go of all of a session's locks is no cure: a killed
/// process does not come to it, and they need not all be the gateway's. A
/// transaction ends with its client, whoever is in between.
///
/// It is open for as long as the migrations take, and says nothing meanwhile.
const TURN_SQL: &str = "BEGIN; SET LOCAL lock_timeout = '3s'; SET LOCAL statement_timeout = 0; \
     SET LOCAL idle_in_transaction_session_timeout = 0";
const TAKE_TURN_SQL: &str =
    "SELECT pg_advisory_xact_lock(hashtextextended('state_db_migrations', 0))";

/// How long boot keeps coming back for a lock it did not get, the turn itself
/// (another replica is migrating) included, and the pause that lets the
/// writers queued behind a try through.
const LOCK_PATIENCE: Duration = Duration::from_secs(60);
const LOCK_RETRY_EVERY: Duration = Duration::from_secs(1);

pub(super) async fn state_db(pool: &PgPool) -> Result<(), MigrateError> {
    let mut migrator = sqlx_macros::migrate!("./migrations");
    migrator.set_ignore_missing(true);
    migrator.set_locking(false);
    let give_up_at = Instant::now() + LOCK_PATIENCE;
    while let Err(err) = migrate_in_turn(pool, &migrator).await {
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

/// The turn is held on a second connection, not one of the pool, which may
/// have room for only one: each migration commits a transaction of its own.
async fn migrate_in_turn(pool: &PgPool, migrator: &Migrator) -> Result<(), MigrateError> {
    let options = pool.connect_options();
    let mut own = within(ACQUIRE_TIMEOUT, PgConnection::connect_with(&options)).await?;
    let mut turn = within(ACQUIRE_TIMEOUT, own.begin_with(TURN_SQL)).await?;
    let take = sqlx::query(TAKE_TURN_SQL).execute(&mut *turn);
    within(ACQUIRE_TIMEOUT, take).await?;
    run_on_own_connection(pool, migrator).await?;
    // Migrated, whatever becomes of the lock: it ends with the connection.
    let _ = within(ACQUIRE_TIMEOUT, turn.rollback()).await;
    Ok(())
}

/// Migrate on a connection that never goes back to the pool: its settings are
/// not a request's.
async fn run_on_own_connection(pool: &PgPool, migrator: &Migrator) -> Result<(), MigrateError> {
    let mut conn = pool.acquire().await?;
    conn.close_on_drop();
    conn.execute(MIGRATION_SESSION_SQL).await?;
    migrator.run(&mut *conn).await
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
