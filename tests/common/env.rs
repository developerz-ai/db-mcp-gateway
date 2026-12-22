//! Connection strings for the `bin/dev up` stack, overridable by env var so
//! CI service containers can sit on other ports.
//!
//! Each default dials the port compose publishes: the same `*_PORT` knob
//! `docker-compose.dev.yml` interpolates, else its default. A runner that
//! moves the stack's host ports (exporting the knobs) moves these clients too.

use std::ffi::OsString;
use std::num::NonZeroU32;
use std::sync::OnceLock;

use db_mcp_gateway::state;
use sha2::{Digest, Sha256};
use sqlx::{Connection, MySqlPool, PgConnection, PgPool};

/// Five connections: plenty for one test binary's concurrent tests.
const TEST_POOL_SIZE: NonZeroU32 = NonZeroU32::new(5).expect("5 is non-zero");

/// The host port compose publishes for knob `var`: its value when set, else
/// `default` (the compose file's own default). See [`parse_compose_port`].
pub fn compose_port(var: &str, default: u16) -> u16 {
    parse_compose_port(var, std::env::var_os(var), default)
}

/// [`compose_port`] over an already-read value. Unset is `default`; a set
/// value that is not a port, non-Unicode included, panics naming it and never
/// falls back: the stack is not on the default then.
pub fn parse_compose_port(var: &str, value: Option<OsString>, default: u16) -> u16 {
    let Some(raw) = value else { return default };
    let port = raw
        .into_string()
        .unwrap_or_else(|raw| panic!("{var}={raw:?} is not a port: not Unicode"));
    port.parse()
        .unwrap_or_else(|err| panic!("{var}={port:?} is not a port: {err}"))
}

/// nextest's number for the slot a test runs in: `0..width`, never shared by
/// two tests running at the same time.
const SLOT_VAR: &str = "NEXTEST_TEST_GLOBAL_SLOT";

/// This process's gateway state DB (Postgres, :5433 or `STATE_DB_PORT`),
/// created on first use.
///
/// nextest runs tests side by side in separate processes, and much of what
/// the gateway does to its state DB is database-wide: a `NOTIFY` that flushes
/// every listener's cache, a reaper, pruner or GC sweep, a cap on a whole
/// table. So each slot has a database of its own, and two running tests never
/// see each other's. Slot 0, and `cargo test`, use the configured one.
pub fn state_db_url() -> String {
    static URL: OnceLock<String> = OnceLock::new();
    URL.get_or_init(|| {
        let configured = std::env::var("STATE_DB_URL").unwrap_or_else(|_| {
            format!(
                "postgres://gateway:gateway-dev-only@localhost:{}/gateway",
                compose_port("STATE_DB_PORT", 5433)
            )
        });
        let slot = parse_slot(std::env::var_os(SLOT_VAR));
        let (url, database) = slot_database(&configured, slot);
        if let Some(database) = database {
            create_database(&configured, &database, &url);
        }
        url
    })
    .clone()
}

/// [`SLOT_VAR`]'s value: 0 outside nextest. Anything but a number panics:
/// guessing a slot would share a database with the test that holds it.
pub fn parse_slot(value: Option<OsString>) -> u32 {
    let Some(raw) = value else { return 0 };
    raw.to_str()
        .and_then(|slot| slot.parse().ok())
        .unwrap_or_else(|| panic!("{SLOT_VAR}={raw:?} is not a slot number"))
}

/// The URL `slot` uses in place of `configured`, and the database to create
/// for it, or none for slot 0. Its name holds a hash of the configured one,
/// which may be as long as Postgres allows, need escaping in a URL, or be
/// another run's slot.
pub fn slot_database(configured: &str, slot: u32) -> (String, Option<String>) {
    if slot == 0 {
        return (configured.to_owned(), None);
    }
    // The parse error only: the URL holds the password.
    let mut url =
        url::Url::parse(configured).unwrap_or_else(|err| panic!("the state DB URL: {err}"));
    let digest: [u8; 32] = Sha256::digest(url.path()).into();
    let run = u128::from_be_bytes(*digest.first_chunk().expect("32 bytes hold 16"));
    let database = format!("dbmcp_{run:032x}_slot{slot}");
    url.set_path(&database);
    (url.into(), Some(database))
}

/// [`create_and_migrate`] on a thread of its own, so that callers need not be
/// async.
fn create_database(configured: &str, database: &str, url: &str) {
    std::thread::scope(|scope| {
        scope.spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime")
                .block_on(create_and_migrate(configured, database, url));
        });
    });
}

/// Create `database` on `configured`'s server and migrate it over `url`,
/// unless it is there.
async fn create_and_migrate(configured: &str, database: &str, url: &str) {
    let mut admin = PgConnection::connect(configured)
        .await
        .expect("state DB up (run `bin/dev up`)");
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM pg_database WHERE datname = $1)")
            .bind(database)
            .fetch_one(&mut admin)
            .await
            .expect("look the slot's database up");
    if !exists {
        let sql = format!("CREATE DATABASE \"{database}\"");
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(&mut admin)
            .await
            .expect("create the slot's database");
        let migrated = state::connect(url, NonZeroU32::MIN)
            .await
            .expect("migrate the slot's database");
        migrated.close().await;
    }
    admin.close().await.expect("close the admin connection");
}

/// Target Postgres (:5434, or `TARGET_DB_PORT`) as a plain DSN, for monitor
/// connections that bypass the adapter.
pub fn target_db_url() -> String {
    std::env::var("TARGET_DB_URL").unwrap_or_else(|_| super::pg_target::owner_url())
}

/// MySQL permissions store (:3307 or `PERMISSIONS_MYSQL_PORT`).
pub fn mysql_dsn() -> String {
    std::env::var("PERMISSIONS_DB_DSN").unwrap_or_else(|_| {
        format!(
            "mysql://permissions:permissions-dev-only@localhost:{}/permissions",
            compose_port("PERMISSIONS_MYSQL_PORT", 3307)
        )
    })
}

/// Migrated state-DB pool, five connections.
pub async fn state_pool() -> PgPool {
    state::connect(&state_db_url(), TEST_POOL_SIZE)
        .await
        .expect("state DB up (run `bin/dev up`)")
}

/// Migrated MySQL permissions-store pool, five connections.
pub async fn mysql_pool() -> MySqlPool {
    state::connect_permissions_mysql(&mysql_dsn(), TEST_POOL_SIZE)
        .await
        .expect("mysql permissions store up (run `bin/dev up`)")
}
