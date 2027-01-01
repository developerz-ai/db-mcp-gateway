//! Fixtures for the Redis-protocol targets: `target-redis` (:6380) and
//! `target-dragonfly` (:6381). Every Redis test runs against both
//! ([`Flavor::ALL`]), so a protocol difference fails the suite.
//!
//! The containers' `default` user is the superuser, which the gateway
//! refuses; [`ensure_read_user`] creates the least-privilege ACL user an
//! operator would (`+@read -keys`, keys scoped to [`KEY_PATTERN`]) through
//! the admin side connection.

use db_mcp_gateway::config::{Database, Password, Server, ServerKind, Tls};
use db_mcp_gateway::exec::{
    Access, DbAdapter, ExecError, ExecQuery, ExecResult, PoolSizing, RedisAdapter,
};
use redis::aio::MultiplexedConnection;
use redis::{Client, ConnectionAddr, IntoConnectionInfo, RedisConnectionInfo};
use uuid::Uuid;

pub const TARGET_HOST: &str = "localhost";
/// The gateway's ACL user. Same name on both servers.
pub const READ_USER: &str = "gateway_ro";
pub const READ_PASSWORD: &str = "gateway-ro-dev-only";
/// Every key a test seeds lives under this prefix; the ACL user can read
/// nothing else.
pub const KEY_PREFIX: &str = "gw:";
const KEY_PATTERN: &str = "~gw:*";
/// A non-zero logical database, so the tests prove `name` selects it.
pub const DB_INDEX: &str = "3";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flavor {
    Redis,
    Dragonfly,
}

impl Flavor {
    pub const ALL: [Flavor; 2] = [Flavor::Redis, Flavor::Dragonfly];

    pub fn name(self) -> &'static str {
        match self {
            Flavor::Redis => "redis",
            Flavor::Dragonfly => "dragonfly",
        }
    }

    pub fn port(self) -> u16 {
        let (var, default) = match self {
            Flavor::Redis => ("TARGET_REDIS_PORT", 6380),
            Flavor::Dragonfly => ("TARGET_DRAGONFLY_PORT", 6381),
        };
        std::env::var(var)
            .ok()
            .and_then(|port| port.parse().ok())
            .unwrap_or(default)
    }

    fn admin_password(self) -> String {
        let (var, default) = match self {
            Flavor::Redis => ("TARGET_REDIS_PASSWORD", "redis-dev-only"),
            Flavor::Dragonfly => ("TARGET_DRAGONFLY_PASSWORD", "dragonfly-dev-only"),
        };
        std::env::var(var).unwrap_or_else(|_| default.to_string())
    }
}

/// A `kind: redis` server named after `flavor`, holding [`database`].
pub fn server(flavor: Flavor) -> Server {
    Server {
        name: flavor.name().to_string(),
        kind: ServerKind::Redis,
        description: String::new(),
        host: TARGET_HOST.to_string(),
        port: flavor.port(),
        tls: Tls::Insecure,
        tls_ca_file: None,
        kubernetes: None,
        pool: None,
        databases: vec![database()],
    }
}

pub fn database() -> Database {
    Database {
        name: DB_INDEX.to_string(),
        role: READ_USER.to_string(),
        password: Password::Literal(READ_PASSWORD.into()),
        description: String::new(),
        auth_database: None,
        connect_name: None,
        pool: None,
        write_role: None,
        write_password: None,
    }
}

/// The gateway's adapter for `flavor`, its ACL user provisioned first.
pub async fn adapter(flavor: Flavor, sizing: PoolSizing) -> RedisAdapter {
    ensure_read_user(flavor).await;
    RedisAdapter::open(&server(flavor), &database(), sizing)
        .await
        .expect("redis adapter opens")
}

/// Side connection as the `default` superuser, on [`DB_INDEX`] — setup,
/// teardown and `CLIENT PAUSE` only. NEVER a production path.
pub async fn admin(flavor: Flavor) -> MultiplexedConnection {
    let settings = RedisConnectionInfo::default()
        .set_password(flavor.admin_password())
        .set_db(DB_INDEX.parse().expect("numeric index"));
    let info = ConnectionAddr::Tcp(TARGET_HOST.to_string(), flavor.port())
        .into_connection_info()
        .expect("connection info")
        .set_redis_settings(settings);
    Client::open(info)
        .expect("client builds")
        .get_multiplexed_async_connection()
        .await
        .unwrap_or_else(|err| panic!("{} reachable; run `bin/dev up`: {err}", flavor.name()))
}

/// Create (or re-assert) the least-privilege ACL user: read commands only,
/// no `KEYS`, keys under [`KEY_PREFIX`] only, plus `SELECT` so the client
/// can switch to [`DB_INDEX`] on connect. One command, so applied atomically
/// even while another test is using the user.
pub async fn ensure_read_user(flavor: Flavor) {
    let mut conn = admin(flavor).await;
    redis::cmd("ACL")
        .arg("SETUSER")
        .arg(READ_USER)
        .arg("on")
        .arg(format!(">{READ_PASSWORD}"))
        .arg("resetkeys")
        .arg(KEY_PATTERN)
        .arg("-@all")
        .arg("+@read")
        .arg("-keys")
        .arg("+select")
        .exec_async(&mut conn)
        .await
        .unwrap_or_else(|err| panic!("ACL SETUSER on {}: {err}", flavor.name()));
}

/// Run one command on the admin side connection (seeding, inspection).
pub async fn admin_cmd(conn: &mut MultiplexedConnection, argv: &[&str]) -> redis::Value {
    let mut cmd = redis::cmd(argv[0]);
    cmd.arg(&argv[1..]);
    cmd.query_async(conn)
        .await
        .unwrap_or_else(|err| panic!("admin {argv:?}: {err}"))
}

/// Build large fixture values on the target so setup does not send megabytes
/// of repeated bytes through the admin connection for each field.
pub async fn seed_padded_hash_field(
    side: &mut MultiplexedConnection,
    flavor: Flavor,
    key: &str,
    field: &str,
    prefix: &str,
    padding: usize,
) {
    let inserted = redis::cmd("EVAL")
        .arg(
            // Lua 5.1's repeat repeatedly flushes its small buffer for big
            // values. Double blocks and join once instead.
            "local n = tonumber(ARGV[3]); local parts = {ARGV[2], string.rep('x', n % 4096)}; \
             local block = string.rep('x', 4096); n = math.floor(n / 4096); \
             while n > 0 do \
               if n % 2 == 1 then parts[#parts + 1] = block end; \
               n = math.floor(n / 2); if n > 0 then block = block .. block end; \
             end; \
             return redis.call('HSET', KEYS[1], ARGV[1], table.concat(parts))",
        )
        .arg(1)
        .arg(key)
        .arg(field)
        .arg(prefix)
        .arg(padding)
        .query_async::<u32>(side)
        .await
        .unwrap_or_else(|err| {
            panic!(
                "{}: heavy hash seed ({padding} padding bytes): {:?} (timeout: {}, dropped: {})",
                flavor.name(),
                err.kind(),
                err.is_timeout(),
                err.is_connection_dropped()
            )
        });
    assert_eq!(
        inserted,
        1,
        "{}: heavy hash seed overwrote a field",
        flavor.name()
    );
}

/// A fresh key under [`KEY_PREFIX`], so concurrent runs never share data.
pub fn unique_key(label: &str) -> String {
    format!("{KEY_PREFIX}{label}:{}", Uuid::new_v4().simple())
}

/// Best-effort delete of everything a test seeded.
pub async fn delete_keys(conn: &mut MultiplexedConnection, keys: &[&str]) {
    let _ = redis::cmd("DEL")
        .arg(keys)
        .query_async::<redis::Value>(conn)
        .await;
}

/// `execute` a read-only argv as the gateway would, no statement budget.
pub async fn run(a: &RedisAdapter, argv: &str, row_limit: u32) -> Result<ExecResult, ExecError> {
    a.execute(ExecQuery {
        sql: argv,
        binds: &[],
        statement_timeout_ms: None,
        row_limit,
        access: Access::ReadOnly,
        dry_run: false,
        request_id: Uuid::new_v4(),
    })
    .await
}

/// [`run`] that must succeed.
pub async fn ok(a: &RedisAdapter, flavor: Flavor, argv: &str, row_limit: u32) -> ExecResult {
    run(a, argv, row_limit)
        .await
        .unwrap_or_else(|err| panic!("{}: {argv}: {err:?}", flavor.name()))
}

/// Seed with one command per 500 items, so a big collection costs a handful
/// of round trips.
pub async fn seed(side: &mut MultiplexedConnection, head: &[&str], items: &[String]) {
    for chunk in items.chunks(500) {
        let mut argv: Vec<&str> = head.to_vec();
        argv.extend(chunk.iter().map(String::as_str));
        admin_cmd(side, &argv).await;
    }
}

/// Column `column` of every row, as text.
pub fn texts(result: &ExecResult, column: usize) -> Vec<String> {
    result
        .rows
        .iter()
        .map(|row| row[column].as_str().unwrap_or_default().to_string())
        .collect()
}

/// Calls of `command` the server has seen (`INFO commandstats`, which Redis
/// and Dragonfly both keep).
pub async fn calls(side: &mut MultiplexedConnection, command: &str) -> u64 {
    let info = match admin_cmd(side, &["INFO", "commandstats"]).await {
        redis::Value::BulkString(bytes) => String::from_utf8(bytes).expect("UTF-8 INFO"),
        redis::Value::VerbatimString { text, .. } => text,
        other => panic!("INFO: {other:?}"),
    };
    let prefix = format!("cmdstat_{command}:calls=");
    info.lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .and_then(|rest| rest.split(',').next())
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}
