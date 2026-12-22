//! How boot migrates a state DB that is large, busy, or already current:
//! without the request pool's statement ceiling, without holding up the
//! release that is still writing, and without a log line for nothing.
//! `migrations_real_db` covers what the migrations create.

use std::num::NonZeroU32;

use crate::audit_state_support::ScratchDatabase;
use crate::permissions_listener_liveness_real_db::{capture_logs, eventually};
use db_mcp_gateway::state;
use sqlx::{Connection, Executor, PgConnection, PgPool};

const TWO: NonZeroU32 = NonZeroU32::new(2).expect("2 is non-zero");
const NOTICE: &str = "already exists, skipping";

/// Undo migration 0027, an index on `audit_calls`, so that boot has one to run
/// that needs a lock on a table in use.
async fn undo_0027(pool: &PgPool) {
    sqlx::raw_sql(
        "DROP INDEX audit_calls_history_sha_idx; \
         DELETE FROM _sqlx_migrations WHERE version = 27",
    )
    .execute(pool)
    .await
    .expect("undo a migration");
}

/// A backfill or an index build on millions of audit rows takes longer than
/// any request may, and a migration cancelled at the ceiling fails every boot
/// from then on. The settings each migration ran under are recorded by a
/// trigger on the migrator's own bookkeeping.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_migration_has_no_statement_ceiling_but_a_short_lock_wait() {
    let scratch = ScratchDatabase::create().await;
    let mut setup = PgConnection::connect(&scratch.url).await.unwrap();
    setup
        .execute(
            "CREATE TABLE _sqlx_migrations (version BIGINT PRIMARY KEY, \
               description TEXT NOT NULL, installed_on TIMESTAMPTZ NOT NULL DEFAULT now(), \
               success BOOLEAN NOT NULL, checksum BYTEA NOT NULL, \
               execution_time BIGINT NOT NULL); \
             CREATE TABLE ran_under (statement TEXT, lock TEXT, messages TEXT); \
             CREATE FUNCTION note_settings() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
               INSERT INTO ran_under VALUES (current_setting('statement_timeout'), \
                 current_setting('lock_timeout'), current_setting('client_min_messages')); \
               RETURN NEW; END $$; \
             CREATE TRIGGER note_settings BEFORE INSERT ON _sqlx_migrations \
               FOR EACH ROW EXECUTE FUNCTION note_settings();",
        )
        .await
        .expect("instrument the bookkeeping table");
    setup.close().await.unwrap();

    let pool = state::connect(&scratch.url, TWO).await.expect("migrates");
    let ran_under: Vec<(String, String, String)> =
        sqlx::query_as("SELECT DISTINCT statement, lock, messages FROM ran_under")
            .fetch_all(&pool)
            .await
            .unwrap();
    // The pool's own connections keep the request ceiling.
    let serving: String = sqlx::query_scalar("SELECT current_setting('statement_timeout')")
        .fetch_one(&pool)
        .await
        .unwrap();
    pool.close().await;
    scratch.drop_database().await;

    assert_eq!(ran_under, [("0".into(), "3s".into(), "notice".into())]);
    assert_eq!(serving, "10s");
}

/// Boot on a current schema says nothing. A boot that has a migration to run
/// still reports every notice the server sends.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_current_schema_boots_without_a_notice() {
    let scratch = ScratchDatabase::create().await;
    let pool = state::connect(&scratch.url, TWO).await.expect("migrates");
    let (logs, _guard) = capture_logs();

    state::connect(&scratch.url, TWO)
        .await
        .expect("boots on a current schema")
        .close()
        .await;
    let on_current = logs.count(NOTICE);
    undo_0027(&pool).await;
    state::connect(&scratch.url, TWO)
        .await
        .expect("applies the one pending migration")
        .close()
        .await;
    let with_one_pending = logs.count(NOTICE);
    pool.close().await;
    scratch.drop_database().await;

    assert_eq!(on_current, 0);
    assert_eq!(with_one_pending, 1);
}

/// While a migration's lock is taken, boot asks for it again and again instead
/// of queueing (everything after it in the queue would wait too), and applies
/// the migration once the lock is free.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_migration_comes_back_for_a_lock_it_did_not_get() {
    let scratch = ScratchDatabase::create().await;
    let pool = state::connect(&scratch.url, TWO).await.expect("migrates");
    undo_0027(&pool).await;
    let (logs, _guard) = capture_logs();
    let mut writer = PgConnection::connect(&scratch.url).await.unwrap();
    let mut held = writer.begin().await.unwrap();
    held.execute("LOCK TABLE audit_calls IN ROW EXCLUSIVE MODE")
        .await
        .unwrap();

    let release_after_one_try = async {
        eventually("a try at the lock runs out", || async {
            logs.contains("could not get its lock yet")
        })
        .await;
        held.rollback().await.unwrap();
    };
    let (booted, ()) = tokio::join!(state::connect(&scratch.url, TWO), release_after_one_try);
    let booted = booted.expect("boots");
    let applied: bool =
        sqlx::query_scalar("SELECT to_regclass('audit_calls_history_sha_idx') IS NOT NULL")
            .fetch_one(&booted)
            .await
            .unwrap();
    booted.close().await;
    pool.close().await;
    scratch.drop_database().await;

    assert!(applied, "the index is there again");
}
