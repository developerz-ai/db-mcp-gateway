//! Connection strings for the `bin/dev up` stack, overridable by env var so
//! CI service containers can sit on other ports.
//!
//! Each default dials the port compose publishes: the same `*_PORT` knob
//! `docker-compose.dev.yml` interpolates, else its default. A runner that
//! moves the stack's host ports (exporting the knobs) moves these clients too.

use std::ffi::OsString;
use std::num::NonZeroU32;

use db_mcp_gateway::state;
use sqlx::{MySqlPool, PgPool};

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

/// Gateway state DB (Postgres, :5433 or `STATE_DB_PORT`).
pub fn state_db_url() -> String {
    std::env::var("STATE_DB_URL").unwrap_or_else(|_| {
        format!(
            "postgres://gateway:gateway-dev-only@localhost:{}/gateway",
            compose_port("STATE_DB_PORT", 5433)
        )
    })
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
