//! How boot migrates a state DB that is large, busy, or shared with other
//! replicas: without the request pool's statement ceiling, without holding up
//! the release that is still writing, and one replica at a time, whatever
//! became of the one before. `migrations_real_db` covers what the migrations
//! create.

use std::num::NonZeroU32;
use std::time::Duration;

use crate::audit_state_support::{Fault, ScratchDatabase, SessionPooler, StallProxy};
use crate::permissions_listener_liveness_real_db::{capture_logs, eventually};
use db_mcp_gateway::state;
use sqlx::migrate::Migrate;
use sqlx::{Connection, Executor, PgConnection, PgPool};
use tokio::time::timeout;

const TWO: NonZeroU32 = NonZeroU32::new(2).expect("2 is non-zero");
/// Boot on a current schema, on a loaded machine. Far less than the minute it
/// waits for another replica.
const BOOTS_WITHIN: Duration = Duration::from_secs(20);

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
             CREATE TABLE ran_under (statement TEXT, lock TEXT); \
             CREATE FUNCTION note_settings() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
               INSERT INTO ran_under VALUES (current_setting('statement_timeout'), \
                 current_setting('lock_timeout')); \
               RETURN NEW; END $$; \
             CREATE TRIGGER note_settings BEFORE INSERT ON _sqlx_migrations \
               FOR EACH ROW EXECUTE FUNCTION note_settings();",
        )
        .await
        .expect("instrument the bookkeeping table");
    setup.close().await.unwrap();

    let pool = state::connect(&scratch.url, TWO).await.expect("migrates");
    let ran_under: Vec<(String, String)> =
        sqlx::query_as("SELECT DISTINCT statement, lock FROM ran_under")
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

    assert_eq!(ran_under, [("0".into(), "3s".into())]);
    assert_eq!(serving, "10s");
}

/// Replicas started together on an empty database create each object once.
#[tokio::test]
#[serial_test::parallel(world)]
async fn replicas_that_boot_together_migrate_one_after_the_other() {
    let scratch = ScratchDatabase::create().await;
    let boot = || state::connect(&scratch.url, TWO);
    let (first, second, third) = tokio::join!(boot(), boot(), boot());
    for booted in [first, second, third] {
        booted.expect("boots").close().await;
    }
    scratch.drop_database().await;
}

/// pgcat keeps a server connection when its client goes, with the locks of
/// its session. A replica that failed to migrate, or was killed at it, must
/// not lock out those that boot after it.
#[tokio::test]
#[serial_test::parallel(world)]
async fn no_boot_leaves_its_lock_in_a_pooler() {
    let scratch = ScratchDatabase::create().await;
    let pool = state::connect(&scratch.url, TWO).await.expect("migrates");
    for killed in [false, true] {
        undo_0027(&pool).await;
        let (logs, _guard) = capture_logs();
        let mut writer = PgConnection::connect(&scratch.url).await.unwrap();
        let mut held = writer.begin().await.unwrap();
        held.execute("LOCK TABLE audit_calls IN ROW EXCLUSIVE MODE")
            .await
            .unwrap();

        let pooler = SessionPooler::start(&scratch.url).await;
        let through = pooler.url(&scratch.url);
        let mut boot = Box::pin(state::connect(&through, TWO));
        let second_try = async {
            eventually("a try at the lock runs out", || async {
                logs.contains("could not be migrated yet")
            })
            .await;
            eventually("the next one waits", || waits_for_audit_calls(&pool)).await;
        };
        tokio::select! {
            booted = &mut boot => panic!("migrated a locked table: {booted:?}"),
            () = second_try => {}
        }
        if killed {
            drop(boot);
            held.rollback().await.unwrap();
        } else {
            held.rollback().await.unwrap();
            boot.await.expect("boots").close().await;
        }

        let next = timeout(BOOTS_WITHIN, state::connect(&scratch.url, TWO)).await;
        let next = next.unwrap_or_else(|_| panic!("locked out, killed: {killed}"));
        next.expect("boots").close().await;
    }
    pool.close().await;
    scratch.drop_database().await;
}

async fn waits_for_audit_calls(pool: &PgPool) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_locks \
         WHERE relation = 'audit_calls'::regclass AND NOT granted)",
    )
    .fetch_one(pool)
    .await
    .unwrap()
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
            logs.contains("could not be migrated yet")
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

/// A connection that breaks while boot takes its turn, or migrates, or loses an
/// answer and stays open, costs seconds and another try, not the boot.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_turn_whose_connection_is_lost_is_taken_again() {
    let proxy = StallProxy::start().await;
    for (sent, fault) in [
        ("CREATE TABLE sessions", Fault::LoseAnswer),
        ("pg_advisory_xact_lock", Fault::LoseAnswer),
        ("CREATE TABLE sessions", Fault::GoSilent),
    ] {
        let scratch = ScratchDatabase::create().await;
        proxy.when_sent(sent, fault);
        let booted = timeout(BOOTS_WITHIN, state::connect(&proxy.url(&scratch.url), TWO)).await;
        assert!(proxy.fault_met(), "{sent}");
        booted.expect("in time").expect("boots").close().await;
        scratch.drop_database().await;
    }
}

/// Another replica can have the turn as soon as this one has lost it, so the
/// migration under way does not go on without it.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_migration_ends_with_its_turn() {
    let (scratch, proxy) = (ScratchDatabase::create().await, StallProxy::start().await);
    let pool = state::connect(&scratch.url, TWO).await.expect("migrates");
    undo_0027(&pool).await;
    let (logs, _guard) = capture_logs();
    let mut writer = PgConnection::connect(&scratch.url).await.unwrap();
    let mut held = writer.begin().await.unwrap();
    held.execute("LOCK TABLE audit_calls IN ROW EXCLUSIVE MODE")
        .await
        .unwrap();

    // What the turn asks while the migration waits for the table.
    proxy.when_sent("pg_stat_activity", Fault::LoseAnswer);
    let release = async {
        eventually("the try is over with the turn", || async {
            logs.contains("trying again error_class=io/UnexpectedEof")
        })
        .await;
        held.rollback().await.unwrap();
    };
    let url = proxy.url(&scratch.url);
    let (booted, ()) = tokio::join!(state::connect(&url, TWO), release);
    booted.expect("boots").close().await;
    pool.close().await;
    scratch.drop_database().await;
}

/// Boot waits while a release that lets the driver lock migrates, or `sqlx
/// migrate run`. Then the name leads to a standby. The lock of that server keeps
/// out nobody who migrates the primary: boot waits on.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_turn_is_not_taken_on_a_standby() {
    let mut scratch = ScratchDatabase::create().await;
    let (logs, _guard) = capture_logs();
    let mut other = PgConnection::connect(&scratch.url).await.unwrap();
    other.lock().await.unwrap();

    let url = scratch.url.clone();
    let mut boot = Box::pin(state::connect(&url, TWO));
    let failover = async {
        eventually("boot waits for its turn", || async {
            logs.contains("could not be migrated yet")
        })
        .await;
        scratch.set_read_only(true).await;
        other.unlock().await.unwrap();
        eventually("boot finds a standby", || async {
            logs.contains("trying again error_class=io/ReadOnlyFilesystem")
        })
        .await;
        scratch.set_read_only(false).await;
    };
    tokio::select! {
        booted = &mut boot => panic!("took its turn on a standby: {booted:?}"),
        () = failover => {}
    }
    boot.await.expect("boots").close().await;
    scratch.drop_database().await;
}
