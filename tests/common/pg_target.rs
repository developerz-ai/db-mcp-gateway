//! Fixtures for the target Postgres (`target-db`, :5434, user/db `app`).
//!
//! The port is `TARGET_DB_PORT` when set, so the same suite runs against
//! another Postgres-wire target — `bin/test-yugabyte` points it at
//! `target-yugabyte` (:5435).

use db_mcp_gateway::audit::drain::DetachedTasks;
use db_mcp_gateway::config::{Database, Password, Server, ServerKind, Tls};
use db_mcp_gateway::exec::{PgAdapter, PoolSizing};
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection, PgConnection};
use tokio::sync::OnceCell;

pub const TARGET_HOST: &str = "localhost";
const DEFAULT_TARGET_PORT: u16 = 5434;
pub const TARGET_USER: &str = "app";
pub const TARGET_PASSWORD: &str = "app-dev-only";
pub const TARGET_DB: &str = "app";

/// The placeholder [`config_yaml`] swaps for [`target_port`]. Left
/// unreplaced it is not a valid port, so a forgotten call fails config parse.
pub const PORT_PLACEHOLDER: &str = "__TARGET_PORT__";

/// The target's port: `TARGET_DB_PORT`, else the dev stack's 5434.
pub fn target_port() -> u16 {
    super::env::compose_port("TARGET_DB_PORT", DEFAULT_TARGET_PORT)
}

/// `TARGET_FLAVOR=yugabyte`: the target is YugabyteDB YSQL, not Postgres.
pub fn is_yugabyte() -> bool {
    std::env::var("TARGET_FLAVOR").is_ok_and(|flavor| flavor == "yugabyte")
}

/// A gateway config template with every [`PORT_PLACEHOLDER`] set to
/// [`target_port`].
pub fn config_yaml(template: &str) -> String {
    template.replace(PORT_PLACEHOLDER, &target_port().to_string())
}

/// The owner (`app`) DSN of the target, for fixture setup that bypasses the
/// gateway.
pub fn owner_url() -> String {
    format!(
        "postgres://{TARGET_USER}:{TARGET_PASSWORD}@{TARGET_HOST}:{}/{TARGET_DB}",
        target_port()
    )
}

/// The read-only role of [`writable_database`]: SELECT on `public`, nothing
/// else. Created by [`ensure_read_role`]; the gateway never provisions it.
pub const READ_ROLE: &str = "dbmcp_test_ro";
pub const READ_ROLE_PASSWORD: &str = "ro-dev-only";

/// The `target` server, holding [`database`].
pub fn server() -> Server {
    Server {
        name: "target".to_string(),
        kind: ServerKind::Postgres,
        description: String::new(),
        host: TARGET_HOST.to_string(),
        port: target_port(),
        tls: Tls::Insecure,
        tls_ca_file: None,
        kubernetes: None,
        pool: None,
        databases: vec![database()],
    }
}

pub fn database() -> Database {
    Database {
        name: TARGET_DB.to_string(),
        role: TARGET_USER.to_string(),
        password: Password::Literal(TARGET_PASSWORD.into()),
        description: String::new(),
        auth_database: None,
        connect_name: None,
        pool: None,
        write_role: None,
        write_password: None,
    }
}

pub async fn adapter() -> PgAdapter {
    adapter_with(PoolSizing::default()).await
}

/// An adapter whose query pool holds exactly one connection, so consecutive
/// calls are guaranteed to share a backend — what a test of state leaking
/// between pooled callers needs.
pub async fn single_connection_adapter() -> PgAdapter {
    adapter_with(PoolSizing {
        max_connections: 1,
        ..PoolSizing::default()
    })
    .await
}

async fn adapter_with(sizing: PoolSizing) -> PgAdapter {
    PgAdapter::open(&server(), &database(), sizing, DetachedTasks::new())
        .await
        .expect("target-db reachable; run `bin/dev up`")
}

/// [`database`] split into two tiers, the way a deployment with writes is
/// configured: reads connect as [`READ_ROLE`], `query_write` as `app`.
pub fn writable_database() -> Database {
    Database {
        role: READ_ROLE.to_string(),
        password: Password::Literal(READ_ROLE_PASSWORD.into()),
        write_role: Some(TARGET_USER.to_string()),
        write_password: Some(Password::Literal(TARGET_PASSWORD.into())),
        ..database()
    }
}

/// An adapter over [`writable_database`], its read role provisioned first.
pub async fn writable_adapter() -> PgAdapter {
    ensure_read_role().await;
    PgAdapter::open(
        &server(),
        &writable_database(),
        PoolSizing::default(),
        DetachedTasks::new(),
    )
    .await
    .expect("target-db reachable; run `bin/dev up`")
}

/// Make sure [`READ_ROLE`] is there, as the operator would create it: LOGIN,
/// SELECT on every current and future table in `public`.
///
/// `target-db` has it before any test runs ([`read_role_sql`], in
/// docker-compose.dev.yml), because granting it later fails whatever other
/// tests drop or grant meanwhile ("tuple concurrently updated"). So this only
/// looks, unless the target is another server, or YugabyteDB, whose suite runs
/// one test at a time. There one test provisions, under an advisory lock
/// (YugabyteDB refuses those: `0A000`, preview flag off as in production), and
/// the others find it done.
pub async fn ensure_read_role() {
    static READY: OnceCell<()> = OnceCell::const_new();
    READY
        .get_or_init(|| async {
            let mut owner = PgConnection::connect(&owner_url())
                .await
                .expect("target-db reachable; run `bin/dev up`");
            if read_role_provisioned(&mut owner).await {
                return;
            }
            // `GRANT … ON ALL TABLES` fails when a table it is rewriting is
            // dropped under it ("tuple concurrently deleted"). That is
            // retried, anything else fails the test.
            let mut attempt = 0;
            while let Err(err) = provision_read_role(&mut owner).await {
                attempt += 1;
                assert!(
                    attempt < 5 && err.to_string().contains("concurrently"),
                    "provision {READ_ROLE}: {err}"
                );
            }
        })
        .await;
}

/// Read-only: the role can connect and read every table in `public`, those
/// the owner creates later included — so nothing is left for
/// [`provision_read_role`] to write.
async fn read_role_provisioned(owner: &mut PgConnection) -> bool {
    let sql = format!(
        "SELECT EXISTS (SELECT FROM pg_roles r WHERE r.rolname = '{READ_ROLE}' \
           AND has_database_privilege(r.oid, '{TARGET_DB}', 'CONNECT') \
           AND has_schema_privilege(r.oid, 'public', 'USAGE') \
           AND NOT EXISTS (SELECT FROM pg_class c \
             WHERE c.relnamespace = 'public'::regnamespace \
               AND c.relkind IN ('r', 'p', 'v', 'm', 'f') \
               AND NOT has_table_privilege(r.oid, c.oid, 'SELECT')) \
           AND EXISTS (SELECT FROM pg_default_acl d \
             JOIN pg_namespace n ON n.oid = d.defaclnamespace \
             JOIN pg_roles o ON o.oid = d.defaclrole \
             WHERE n.nspname = 'public' AND o.rolname = '{TARGET_USER}' \
               AND d.defaclobjtype = 'r' \
               AND array_to_string(d.defaclacl, ',') LIKE '%{READ_ROLE}=r/%'))"
    );
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .fetch_one(owner)
        .await
        .expect("read the role's privileges")
}

async fn provision_read_role(owner: &mut PgConnection) -> Result<(), sqlx::Error> {
    let mut tx = owner.begin().await?;
    if !is_yugabyte() {
        sqlx::query("SELECT pg_advisory_xact_lock(424242)")
            .execute(&mut *tx)
            .await?;
        if read_role_provisioned(&mut tx).await {
            return Ok(());
        }
    }
    for sql in read_role_sql() {
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await
}

/// What provisions [`READ_ROLE`]. docker-compose.dev.yml runs the same
/// statements; `it_offline::isolation_guard` fails when they differ.
pub fn read_role_sql() -> [String; 5] {
    [
        format!(
            "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{READ_ROLE}') \
             THEN CREATE ROLE {READ_ROLE} LOGIN PASSWORD '{READ_ROLE_PASSWORD}'; END IF; END $$"
        ),
        format!("GRANT CONNECT ON DATABASE {TARGET_DB} TO {READ_ROLE}"),
        format!("GRANT USAGE ON SCHEMA public TO {READ_ROLE}"),
        format!(
            "ALTER DEFAULT PRIVILEGES FOR ROLE {TARGET_USER} IN SCHEMA public \
             GRANT SELECT ON TABLES TO {READ_ROLE}"
        ),
        // Last: from here to the commit, another test's DROP of a table this
        // rewrote fails.
        format!("GRANT SELECT ON ALL TABLES IN SCHEMA public TO {READ_ROLE}"),
    ]
}

/// Wait until the target runs a statement containing `marker` — read off
/// `pg_stat_activity` as the owner, which sees every backend. What a test
/// that needs a query in flight polls instead of sleeping.
pub async fn await_active_query(marker: &str) {
    let owner = PgPoolOptions::new()
        .max_connections(1)
        .connect(&owner_url())
        .await
        .expect("target-db reachable; run `bin/dev up`");
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let active: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
             WHERE state = 'active' AND pid <> pg_backend_pid() AND strpos(query, $1) > 0)",
        )
        .bind(marker)
        .fetch_one(&owner)
        .await
        .expect("pg_stat_activity");
        if active {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no active query containing {marker:?} after 10 s"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}
