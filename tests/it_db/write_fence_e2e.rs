//! Write fences (spec 03 §Write fences): a `run_query` write carrying a fence
//! whose epoch is below the one recorded for its key is refused
//! `stale_fence` and never reaches the target; `advance_fence` records a new
//! holder's epoch before it writes; the row lock a fenced write holds across
//! its send keeps a newer epoch from being recorded while an older write is
//! still in flight.
//!
//! Needs the state and target Postgres (`bin/dev up`).

use std::num::NonZeroU32;
use std::time::Duration;

use crate::audit_state_support::{Fault, StallProxy};
use crate::common::audit::{calls_for_request, latest_audit};
use crate::common::env::state_db_url;
use crate::common::gateway::{GatewayBuilder, LoggedInGateway, login, spawn_logged_in};
use crate::common::idp::{MockUser, spawn_mock_idp};
use crate::common::pg_target::ensure_read_role;
use crate::permissions_listener_liveness_real_db::eventually;
use db_mcp_gateway::authz::PermissionsCache;
use db_mcp_gateway::exec::DEFAULT_POOL_MAX_CONNECTIONS;
use db_mcp_gateway::state;
use db_mcp_gateway::state::permissions::pg::PgPermissionsRepo;
use db_mcp_gateway::state::permissions::{
    GrantAction, GrantTarget, PermissionsChange, PermissionsSeed,
};
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection, PgPool, Postgres, Transaction};
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout};

const FENCE_YAML: &str = r#"
servers:
  - name: target
    kind: postgres
    description: E2E target DB
    host: localhost
    port: __TARGET_PORT__
    tls: insecure
    databases:
      - name: app
        role: dbmcp_test_ro
        password: ro-dev-only
        write_role: app
        write_password: app-dev-only

permissions:
  - group: writers
    grants:
      - { server: target, database: app, action: query_write }
  - group: readers
    grants:
      - { server: target, database: app, action: query_read }
"#;

/// A logged-in caller in `group`, a scratch log table on the target, and a
/// fence key no other test uses.
struct Fixture {
    gw: LoggedInGateway,
    target: PgPool,
    table: String,
    key: String,
}

impl Fixture {
    async fn new(group: &str) -> Self {
        let yaml = crate::common::pg_target::config_yaml(FENCE_YAML);
        Self::with_yaml(group, &yaml).await
    }

    /// [`Self::new`] on a gateway booted from `yaml` (ports already filled).
    async fn with_yaml(group: &str, yaml: &str) -> Self {
        ensure_read_role().await;
        Self::on(spawn_logged_in(yaml, fence_user(group)).await).await
    }

    /// A writer on a gateway whose state DB is behind `proxy`.
    async fn behind(proxy: &StallProxy) -> Self {
        ensure_read_role().await;
        let user = fence_user("writers");
        let user_sub = user.sub.clone();
        let idp = spawn_mock_idp("test-client", "test-secret", user).await;
        let gw = GatewayBuilder::new(&crate::common::pg_target::config_yaml(FENCE_YAML))
            .idp(&idp)
            .spawn(state_pool_behind(proxy).await)
            .await;
        let bearer = login(&gw.url).await;
        Self::on(LoggedInGateway {
            url: gw.url,
            bearer,
            state_db: gw.state_db,
            user_sub,
        })
        .await
    }

    async fn on(gw: LoggedInGateway) -> Self {
        let target = PgPool::connect(&crate::common::env::target_db_url())
            .await
            .expect("target-db reachable; run `bin/dev up`");
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let table = format!("fence_e2e_{suffix}");
        // `seq` comes from a sequence: a statement that reached the target
        // advances it even if it then failed, so an untouched sequence proves
        // nothing was sent.
        for sql in [
            format!("CREATE TABLE \"{table}\" (seq bigserial PRIMARY KEY, epoch bigint)"),
            format!("INSERT INTO \"{table}\" (seq, epoch) VALUES (0, 0)"),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(sql))
                .execute(&target)
                .await
                .expect("scratch table");
        }
        Self {
            gw,
            target,
            table,
            key: format!("work:{suffix}"),
        }
    }

    async fn call(&self, tool: &str, args: Value) -> Value {
        self.spawn_call(tool, args).await.expect("call task")
    }

    /// The call on its own task, so the test can watch the databases while it
    /// is in flight.
    fn spawn_call(&self, tool: &str, args: Value) -> tokio::task::JoinHandle<Value> {
        let mut arguments = json!({ "server": "target", "database": "app" });
        for (name, value) in args.as_object().expect("object") {
            arguments[name] = value.clone();
        }
        let (url, bearer, tool) = (self.gw.url.clone(), self.gw.bearer.clone(), tool.to_owned());
        tokio::spawn(async move { post(&url, &bearer, &tool, arguments).await })
    }

    /// Wait until a backend of `pool` whose query starts with `prefix` is
    /// waiting on a lock.
    async fn until_lock_wait(pool: &PgPool, prefix: &str) {
        let deadline = tokio::time::Instant::now() + LOCK_WAIT_DEADLINE;
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                 WHERE wait_event_type = 'Lock' AND starts_with(query, $1))",
            )
            .bind(prefix)
            .fetch_one(pool)
            .await
            .unwrap();
            if waiting {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "no backend ever waited on a lock running {prefix:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn touched_at(&self) -> chrono::DateTime<chrono::Utc> {
        sqlx::query_scalar(
            "SELECT touched_at FROM write_fences \
             WHERE server_name = 'target' AND database_name = 'app' AND fence_key = $1",
        )
        .bind(&self.key)
        .fetch_one(&self.gw.state_db)
        .await
        .unwrap()
    }

    /// Append a row tagged `epoch`, fenced at `epoch`.
    async fn write(&self, epoch: u64) -> Value {
        let sql = format!("INSERT INTO \"{}\" (epoch) VALUES ({epoch})", self.table);
        let fence = json!({ "key": self.key, "epoch": epoch });
        self.call("run_query", json!({ "sql": sql, "fence": fence }))
            .await
    }

    async fn advance(&self, epoch: u64) -> Value {
        let fence = json!({ "key": self.key, "epoch": epoch });
        self.call("advance_fence", json!({ "fence": fence })).await
    }

    /// Epochs of the rows written through the gateway, in landing order.
    async fn landed(&self) -> Vec<i64> {
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT epoch FROM \"{}\" WHERE seq > 0 ORDER BY seq",
            self.table
        )))
        .fetch_all(&self.target)
        .await
        .unwrap()
    }

    /// Whether any statement has drawn from the table's sequence.
    async fn sequence_touched(&self) -> bool {
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT is_called FROM \"{}_seq_seq\"",
            self.table
        )))
        .fetch_one(&self.target)
        .await
        .unwrap()
    }

    async fn recorded(&self) -> Option<i64> {
        sqlx::query_scalar(
            "SELECT epoch FROM write_fences \
             WHERE server_name = 'target' AND database_name = 'app' AND fence_key = $1",
        )
        .bind(&self.key)
        .fetch_optional(&self.gw.state_db)
        .await
        .unwrap()
    }

    async fn latest(&self, tool: &str, label: &str) -> db_mcp_gateway::audit::AuditRow {
        latest_audit(&self.gw.state_db, &self.gw.user_sub, tool, label).await
    }

    async fn finish(self) {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP TABLE \"{}\"",
            self.table
        )))
        .execute(&self.target)
        .await
        .expect("drop scratch table");
        sqlx::query("DELETE FROM write_fences WHERE fence_key = $1")
            .bind(&self.key)
            .execute(&self.gw.state_db)
            .await
            .expect("drop fence row");
    }
}

fn fence_user(group: &str) -> MockUser {
    MockUser {
        sub: format!("fence-{}", uuid::Uuid::new_v4().simple()),
        email: "fence-e2e@example.com".into(),
        groups: vec![group.into()],
    }
}

async fn state_pool_behind(proxy: &StallProxy) -> PgPool {
    let size = NonZeroU32::new(5).expect("5 is non-zero");
    state::connect(&proxy.url(&state_db_url()), size)
        .await
        .expect("connects through the proxy")
}

/// Only a stuck run waits this long: the waits below end in milliseconds.
const LOCK_WAIT_DEADLINE: Duration = Duration::from_secs(30);

async fn post(url: &str, bearer: &str, tool: &str, arguments: Value) -> Value {
    reqwest::Client::new()
        .post(format!("{url}/mcp"))
        .bearer_auth(bearer)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": tool, "arguments": arguments }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

fn payload(response: &Value) -> Value {
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("text content: {response}"));
    serde_json::from_str(text).expect("payload is valid JSON")
}

fn assert_success(response: &Value) {
    assert_eq!(response["result"]["isError"], false, "{response}");
}

fn assert_stale(response: &Value) {
    assert_eq!(response["result"]["isError"], true, "{response}");
    let body = payload(response);
    assert_eq!(body["code"], "stale_fence", "{response}");
    assert_eq!(body["retryable"], false, "{response}");
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_stale_epoch_is_refused_and_the_target_sees_no_statement() {
    let fx = Fixture::new("writers").await;
    assert_success(&fx.advance(5).await);

    let resp = fx.write(4).await;
    assert_stale(&resp);
    let body = payload(&resp);
    assert_eq!(body["write"], "not_applied", "{resp}");
    let message = body["message"].as_str().unwrap();
    assert!(message.contains("epoch 5"), "{message}");

    assert!(
        !fx.sequence_touched().await,
        "a refused write reached the target"
    );
    assert!(fx.landed().await.is_empty());
    assert_eq!(fx.recorded().await, Some(5), "a stale fence moves nothing");
    let row = fx.latest("run_query", "stale write").await;
    assert!(row.authorization_grants.is_none() && row.permissions_version.is_none());
    assert_eq!(row.outcome, "stale_fence");
    assert_eq!(row.rows_affected, None);
    fx.finish().await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn an_equal_or_higher_epoch_passes_and_advances() {
    let fx = Fixture::new("writers").await;

    for epoch in [1, 1, 3] {
        let resp = fx.write(epoch).await;
        assert_success(&resp);
        assert_eq!(payload(&resp)["rows_affected"], 1, "{resp}");
        assert_eq!(fx.recorded().await, Some(epoch.try_into().unwrap()));
        assert_eq!(
            fx.latest("run_query", "fenced write").await.outcome,
            "success"
        );
    }
    assert_stale(&fx.write(2).await);
    assert_eq!(fx.landed().await, vec![1, 1, 3]);
    assert_eq!(fx.recorded().await, Some(3));
    fx.finish().await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn an_advance_refuses_the_old_holders_late_write() {
    let fx = Fixture::new("writers").await;
    assert_success(&fx.write(1).await);

    let resp = fx.advance(2).await;
    assert_success(&resp);
    assert_eq!(payload(&resp), json!({ "key": fx.key, "epoch": 2 }));
    let row = fx.latest("advance_fence", "advance").await;
    assert_eq!(row.outcome, "success");
    assert_eq!(row.sql, Some(format!("epoch 2 key {}", fx.key)));

    assert_stale(&fx.write(1).await);
    assert_stale(&fx.advance(1).await);
    assert_eq!(
        fx.latest("advance_fence", "stale advance").await.outcome,
        "stale_fence"
    );
    assert_success(&fx.advance(2).await);
    assert_success(&fx.write(2).await);
    assert_eq!(fx.landed().await, vec![1, 2]);
    fx.finish().await;
}

/// A checkpoint insert may take longer than the grant freshness window without
/// forcing an unchanged grant through the same durable checkpoint forever.
#[tokio::test]
#[serial_test::serial(world, state)]
async fn slow_checkpoint_persistence_does_not_repeat_unchanged_decisions() {
    let fx = Fixture::new("writers").await;
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let function = format!("slow_fence_decision_{suffix}");
    let trigger = format!("slow_fence_decision_insert_{suffix}");
    for sql in [
        format!(
            "CREATE FUNCTION {function}() RETURNS trigger LANGUAGE plpgsql AS $$ \
             BEGIN PERFORM pg_sleep(1.05); RETURN NEW; END $$"
        ),
        format!(
            "CREATE TRIGGER {trigger} BEFORE INSERT ON audit_fence_decisions \
             FOR EACH ROW EXECUTE FUNCTION {function}()"
        ),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(&fx.gw.state_db)
            .await
            .unwrap();
    }

    // Keep the responses until the trigger has been removed, including on the
    // old looping implementation's bounded refusal.
    let advanced = fx.advance(1).await;
    let written = fx.write(1).await;
    for sql in [
        format!("DROP TRIGGER {trigger} ON audit_fence_decisions"),
        format!("DROP FUNCTION {function}()"),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(&fx.gw.state_db)
            .await
            .unwrap();
    }

    let advance_row = fx.latest("advance_fence", "slow checkpoint advance").await;
    let write_row = fx.latest("run_query", "slow checkpoint write").await;
    let landed = fx.landed().await;
    let recorded = fx.recorded().await;
    let mut counts = Vec::new();
    for row in [&advance_row, &write_row] {
        let count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM audit_fence_decisions WHERE request_id = $1")
                .bind(&row.request_id)
                .fetch_one(&fx.gw.state_db)
                .await
                .unwrap();
        counts.push(count);
    }
    fx.finish().await;

    assert_success(&advanced);
    assert_success(&written);
    assert_eq!(advance_row.outcome, "success");
    assert_eq!(write_row.outcome, "success");
    assert_eq!(recorded, Some(1));
    assert_eq!(landed, vec![1]);
    assert_eq!(counts, vec![1, 3], "one checkpoint per unchanged phase");
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn persisted_checkpoints_do_not_copy_the_cumulative_phase_history() {
    let fx = Fixture::new("writers").await;
    let response = fx.write(1).await;
    let row = fx.latest("run_query", "checkpoint shape").await;
    let checkpoints: Vec<(Value, Value)> = sqlx::query_as(
        "SELECT authorization_grants, permissions_version FROM audit_fence_decisions \
         WHERE request_id = $1 ORDER BY step",
    )
    .bind(&row.request_id)
    .fetch_all(&fx.gw.state_db)
    .await
    .unwrap();
    fx.finish().await;

    assert_success(&response);
    assert_eq!(row.outcome, "success");
    assert_eq!(
        checkpoints.len(),
        3,
        "two fence turns and one send candidate"
    );
    for (grants, version) in checkpoints {
        assert!(!grants.as_array().unwrap().is_empty(), "{grants}");
        assert!(
            version.get("phases").is_none(),
            "a durable checkpoint must contain only its own version, not cumulative phases: {version}"
        );
        assert!(version["yaml"].is_string(), "{version}");
    }
}

/// The fenced write holds the key's row lock while its statement is in the
/// target, so an advance to a newer epoch waits for it to land. Synchronised
/// on what the target reports and the gateway sends, never on elapsed time.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_newer_advance_waits_for_an_older_write_in_flight() {
    let proxy = StallProxy::start().await;
    let fx = Fixture::behind(&proxy).await;
    // Hold the target table, so the epoch-1 write blocks inside the target.
    let mut blocker = fx.target.begin().await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "LOCK TABLE \"{}\" IN EXCLUSIVE MODE",
        fx.table
    )))
    .execute(&mut *blocker)
    .await
    .unwrap();

    let sql = format!("INSERT INTO \"{}\" (epoch) VALUES (1)", fx.table);
    let fence = json!({ "key": fx.key, "epoch": 1 });
    let old = fx.spawn_call("run_query", json!({ "sql": sql, "fence": fence }));
    // The write holds the fence and is blocked inside the target.
    Fixture::until_lock_wait(&fx.target, &sql).await;

    let fence = json!({ "key": fx.key, "epoch": 2 });
    let new = fx.spawn_call("advance_fence", json!({ "fence": fence }));
    // The advance asks for the row the write holds, and rolls back each time.
    // The write got both of its turns at once: it has rolled nothing back.
    proxy.until_a_fenced_call_is_turned_away().await;
    assert!(!old.is_finished() && !new.is_finished());
    assert_eq!(fx.recorded().await, Some(1), "epoch 2 recorded mid-write");

    blocker.commit().await.unwrap();
    assert_success(&old.await.unwrap());
    assert_success(&new.await.unwrap());
    assert_eq!(fx.recorded().await, Some(2));
    assert_stale(&fx.write(1).await);
    assert_eq!(fx.landed().await, vec![1]);
    let row = fx.latest("run_query", "late write").await;
    assert_eq!(row.outcome, "stale_fence");
    let row = fx.latest("advance_fence", "waited advance").await;
    assert_eq!(row.outcome, "success");
    fx.finish().await;
}

/// A refused advance changes nothing, not even the retention clock; an
/// accepted one, equal epoch included, refreshes it.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_stale_advance_leaves_the_retention_clock_alone() {
    let fx = Fixture::new("writers").await;
    assert_success(&fx.advance(5).await);
    sqlx::query(
        "UPDATE write_fences SET touched_at = now() - interval '10 days' WHERE fence_key = $1",
    )
    .bind(&fx.key)
    .execute(&fx.gw.state_db)
    .await
    .unwrap();
    let before = fx.touched_at().await;

    assert_stale(&fx.advance(4).await);
    assert_stale(&fx.write(4).await);
    assert_eq!(
        fx.touched_at().await,
        before,
        "a stale fence moved touched_at"
    );
    let row = fx.latest("advance_fence", "stale advance").await;
    assert!(row.authorization_grants.is_none() && row.permissions_version.is_none());
    assert_eq!(row.outcome, "stale_fence");

    assert_success(&fx.advance(5).await);
    assert!(
        fx.touched_at().await > before,
        "an equal epoch refreshes retention"
    );
    fx.finish().await;
}

/// Writers at two epochs race on one key: once the higher one is recorded,
/// no lower write lands after it.
#[tokio::test]
#[serial_test::parallel(world)]
async fn concurrent_writers_never_land_a_lower_epoch_after_a_higher_one() {
    let fx = Fixture::new("writers").await;
    for round in 0..10_u64 {
        let low = 2 * round + 1;
        let high = low + 1;
        let writes = (0..6).map(|i| fx.write(if i % 2 == 0 { low } else { high }));
        for resp in futures::future::join_all(writes).await {
            let ok = resp["result"]["isError"] == false;
            assert!(ok || payload(&resp)["code"] == "stale_fence", "{resp}");
        }
    }
    let landed = fx.landed().await;
    assert!(
        landed.windows(2).all(|pair| pair[0] <= pair[1]),
        "a lower epoch landed after a higher one: {landed:?}"
    );
    assert_eq!(fx.recorded().await, Some(20));
    let row = fx.latest("run_query", "racing writes").await;
    assert!(
        ["success", "stale_fence"].contains(&row.outcome.as_str()),
        "{}",
        row.outcome
    );
    fx.finish().await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_write_without_a_fence_is_unchanged() {
    let fx = Fixture::new("writers").await;
    let sql = format!("INSERT INTO \"{}\" (epoch) VALUES (7)", fx.table);
    let resp = fx.call("run_query", json!({ "sql": sql })).await;
    assert_success(&resp);
    assert_eq!(payload(&resp)["rows_affected"], 1, "{resp}");
    assert_eq!(fx.latest("run_query", "unfenced").await.outcome, "success");
    assert_eq!(fx.landed().await, vec![7]);
    assert_eq!(fx.recorded().await, None, "no fence, no record");
    fx.finish().await;
}

/// A fence only means something on a write that can land: on a read, a
/// `dry_run`, or malformed, it is refused `invalid_arguments`, audited.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_fence_off_a_real_write_is_invalid_arguments() {
    let fx = Fixture::new("writers").await;
    let insert = format!("INSERT INTO \"{}\" (epoch) VALUES (1)", fx.table);
    let fence = json!({ "key": fx.key, "epoch": 1 });
    let cases = [
        json!({ "sql": "SELECT 1", "fence": fence }),
        json!({ "sql": insert, "dry_run": true, "fence": fence }),
        json!({ "sql": insert, "fence": { "key": "", "epoch": 1 } }),
        json!({ "sql": insert, "fence": null }),
        json!({ "sql": insert, "fence": { "key": "k", "epoch": u64::MAX } }),
        // Past 2^53 - 1 a JSON client's double rounds two epochs to one.
        json!({ "sql": insert, "fence": { "key": "k", "epoch": 9_007_199_254_740_992_u64 } }),
        json!({ "sql": insert, "fence": { "key": "k", "epoch": -1 } }),
        json!({ "sql": insert, "fence": { "key": "k", "epoch": 1, "x": 1 } }),
    ];
    for args in cases {
        let resp = fx.call("run_query", args.clone()).await;
        assert_eq!(resp["error"]["code"], -32602, "{args} → {resp}");
        let row = fx.latest("run_query", "bad fence").await;
        assert_eq!(row.outcome, "invalid_arguments", "{args}");
    }
    assert!(!fx.sequence_touched().await);
    assert_eq!(fx.recorded().await, None);
    fx.finish().await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn advance_needs_query_write() {
    let fx = Fixture::new("readers").await;
    let resp = fx.advance(1).await;
    assert_eq!(payload(&resp)["code"], "forbidden", "{resp}");
    assert_eq!(
        fx.latest("advance_fence", "reader").await.outcome,
        "forbidden"
    );
    assert_eq!(fx.recorded().await, None);
    fx.finish().await;
}

/// A caller whose YAML grant reads and whose store grant writes, with that
/// grant's id and the gateway's own cache to revoke it through. The gateway's
/// state DB is behind `proxy`.
async fn writer_by_store_grant(
    proxy: &StallProxy,
) -> (Fixture, PgPermissionsRepo, uuid::Uuid, PermissionsCache) {
    // Longer than the test: only the revocation ends the cached grant.
    writer_with_grants_cached_for(proxy, Duration::from_secs(600)).await
}

async fn writer_with_grants_cached_for(
    proxy: &StallProxy,
    ttl: Duration,
) -> (Fixture, PgPermissionsRepo, uuid::Uuid, PermissionsCache) {
    ensure_read_role().await;
    let pool = state_pool_behind(proxy).await;
    let user = MockUser {
        sub: format!("fence-revoked-{}", uuid::Uuid::new_v4().simple()),
        email: "fence-e2e@example.com".into(),
        groups: vec!["readers".into()],
    };
    let user_sub = user.sub.clone();
    let repo = PgPermissionsRepo::new(pool.clone());
    let row = repo.upsert_user(&user_sub, &user.email, &[]).await.unwrap();
    let target = GrantTarget::Wildcard {
        server: "target".into(),
    };
    let grant = repo
        .create_grant(row.id, target, GrantAction::QueryWrite, json!({}))
        .await
        .unwrap();
    let store = std::sync::Arc::new(PgPermissionsRepo::new(pool.clone()));
    let cache = PermissionsCache::new(store, ttl);
    let idp = spawn_mock_idp("test-client", "test-secret", user).await;
    let gw = GatewayBuilder::new(&crate::common::pg_target::config_yaml(FENCE_YAML))
        .idp(&idp)
        .cache(cache.clone())
        .spawn(pool)
        .await;
    let bearer = login(&gw.url).await;
    let fx = Fixture::on(LoggedInGateway {
        url: gw.url,
        bearer,
        state_db: gw.state_db,
        user_sub,
    })
    .await;
    (fx, repo, grant.id, cache)
}

/// The row of the fixture's key, at epoch 0 and locked until the connection
/// is closed. Not a gateway's session, which would end it when idle for 30 s.
async fn hold_the_key(fx: &Fixture) -> PgConnection {
    let mut holder = PgConnection::connect(&state_db_url()).await.unwrap();
    sqlx::query(
        "INSERT INTO write_fences (server_name, database_name, fence_key, epoch) \
         VALUES ('target', 'app', $1, 0)",
    )
    .bind(&fx.key)
    .execute(&mut holder)
    .await
    .unwrap();
    sqlx::query("BEGIN").execute(&mut holder).await.unwrap();
    sqlx::query("SELECT 1 FROM write_fences WHERE fence_key = $1 FOR UPDATE")
        .bind(&fx.key)
        .execute(&mut holder)
        .await
        .unwrap();
    holder
}

/// Call `tool` while the test holds the key's row, revoke the caller's grant
/// once the call has asked for its turn in vain (it is past its own check of
/// the grant), and only then let the turn come.
async fn answer_after_a_revocation(
    fx: &Fixture,
    proxy: &StallProxy,
    revoke: impl Future<Output = ()>,
    (tool, args): (&str, Value),
) -> Value {
    let holder = hold_the_key(fx).await;
    let call = fx.spawn_call(tool, args);
    proxy.until_a_fenced_call_is_turned_away().await;
    revoke.await;
    assert!(!call.is_finished(), "it waits for the row the test holds");
    holder.close().await.unwrap();
    call.await.unwrap()
}

/// The refusal is of the second look at the grant, not of the first one that
/// every call takes.
fn assert_ended_while_waiting(refused: &Value) {
    assert_eq!(refused["result"]["isError"], true, "{refused}");
    let body = payload(refused);
    assert_eq!(body["code"], "forbidden", "{refused}");
    let message = body["message"].as_str().unwrap();
    assert!(message.contains("ended while the call waited"), "{message}");
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn replacement_with_equal_limits_is_the_grant_at_send() {
    let proxy = StallProxy::start().await;
    let (fx, repo, old, cache) = writer_by_store_grant(&proxy).await;
    let user = repo
        .get_user_by_sub(&fx.gw.user_sub)
        .await
        .unwrap()
        .unwrap();
    let holder = hold_the_key(&fx).await;
    let sql = format!("INSERT INTO \"{}\" (epoch) VALUES (1)", fx.table);
    let write = fx.spawn_call(
        "run_query",
        json!({ "sql": sql, "fence": { "key": fx.key, "epoch": 1 } }),
    );
    proxy.until_a_fenced_call_is_turned_away().await;
    assert!(repo.revoke_grant(old).await.unwrap());
    let new = repo
        .create_grant(
            user.id,
            GrantTarget::Wildcard {
                server: "target".into(),
            },
            GrantAction::QueryWrite,
            json!({}),
        )
        .await
        .unwrap();
    cache
        .apply(&PermissionsChange::User(fx.gw.user_sub.clone()))
        .await;
    holder.close().await.unwrap();
    assert_success(&write.await.unwrap());
    let row = fx.latest("run_query", "equal-limits replacement").await;
    let version = row.permissions_version.unwrap();
    let selected = version["send_approval_index"].as_u64().unwrap() as usize;
    let has = |grants: &Value, id| {
        grants
            .as_array()
            .unwrap()
            .iter()
            .any(|grant| grant["grant_id"] == json!(id))
    };
    assert!(has(&version["phases"][0]["grants"], old));
    assert_eq!(version["phases"][selected]["phase"], "send_candidate");
    assert!(has(&version["phases"][selected]["grants"], new.id));
    assert_ne!(
        version["phases"][0]["version"]["dynamic"],
        version["dynamic"]
    );
    let final_grants = row.authorization_grants.unwrap();
    assert!(has(&final_grants, new.id));
    assert!(!has(&final_grants, old));
    forget_store_user(&fx, user.id).await;
    fx.finish().await;
}

async fn revoke_grant(
    fx: &Fixture,
    repo: &PgPermissionsRepo,
    id: uuid::Uuid,
    cache: &PermissionsCache,
) {
    assert!(repo.revoke_grant(id).await.unwrap());
    let change = PermissionsChange::User(fx.gw.user_sub.clone());
    cache.apply(&change).await;
}

async fn forget_store_user(fx: &Fixture, id: uuid::Uuid) {
    for table in [
        "permissions_grants WHERE user_id",
        "permissions_users WHERE id",
    ] {
        sqlx::query(sqlx::AssertSqlSafe(format!("DELETE FROM {table} = $1")))
            .bind(id)
            .execute(&fx.gw.state_db)
            .await
            .unwrap();
    }
}

/// A write authorised by a grant that is revoked while it waits for its turn
/// on the key is not sent, and shuts no other holder out.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_grant_revoked_while_the_write_waits_stops_it() {
    let proxy = StallProxy::start().await;
    let (fx, repo, grant, cache) = writer_by_store_grant(&proxy).await;
    let sql = format!("INSERT INTO \"{}\" (epoch) VALUES (1)", fx.table);
    let fence = json!({ "key": fx.key, "epoch": 1 });
    let write = ("run_query", json!({ "sql": sql, "fence": fence }));
    let revoke = revoke_grant(&fx, &repo, grant, &cache);
    let resp = answer_after_a_revocation(&fx, &proxy, revoke, write).await;
    assert_ended_while_waiting(&resp);
    assert_eq!(payload(&resp)["write"], "not_applied", "{resp}");
    assert!(!fx.sequence_touched().await, "the write reached the target");
    assert_eq!(fx.recorded().await, Some(0), "the epoch moved");
    let outcomes: Vec<String> =
        sqlx::query_scalar("SELECT outcome FROM audit_calls WHERE user_sub = $1")
            .bind(&fx.gw.user_sub)
            .fetch_all(&fx.gw.state_db)
            .await
            .unwrap();
    assert_eq!(outcomes, ["forbidden"], "one audit row");
    // The key is free again, and a grant that still stands writes.
    let user = repo
        .get_user_by_sub(&fx.gw.user_sub)
        .await
        .unwrap()
        .unwrap();
    let target = GrantTarget::Wildcard {
        server: "target".into(),
    };
    repo.create_grant(user.id, target, GrantAction::QueryWrite, json!({}))
        .await
        .unwrap();
    let change = PermissionsChange::User(fx.gw.user_sub.clone());
    cache.apply(&change).await;
    assert_success(&fx.write(1).await);
    assert_eq!(fx.landed().await, vec![1]);
    forget_store_user(&fx, user.id).await;
    fx.finish().await;
}

/// `advance_fence` reaches no target, but an epoch it raised for a caller
/// revoked in the meantime would shut the rightful holder out.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_grant_revoked_while_advance_fence_waits_leaves_the_epoch() {
    let proxy = StallProxy::start().await;
    let (fx, repo, grant, cache) = writer_by_store_grant(&proxy).await;
    let fence = json!({ "key": fx.key, "epoch": 7 });
    let advance = ("advance_fence", json!({ "fence": fence }));
    let revoke = revoke_grant(&fx, &repo, grant, &cache);
    let resp = answer_after_a_revocation(&fx, &proxy, revoke, advance).await;
    assert_eq!(fx.recorded().await, Some(0), "the epoch moved: {resp}");
    assert_ended_while_waiting(&resp);
    let row = fx.latest("advance_fence", "revoked").await;
    assert!(row.authorization_grants.is_none() && row.permissions_version.is_none());
    assert_eq!(row.outcome, "forbidden");
    let user = repo.get_user_by_sub(&fx.gw.user_sub).await.unwrap();
    forget_store_user(&fx, user.unwrap().id).await;
    fx.finish().await;
}

/// A durable checkpoint records a candidate, not permission to commit after a
/// revocation that happened while the candidate's insert was blocked.
#[tokio::test]
#[serial_test::serial(world, state)]
async fn a_grant_revoked_during_advance_checkpoint_persistence_leaves_no_approval() {
    let proxy = StallProxy::start().await;
    let (fx, repo, grant, cache) = writer_by_store_grant(&proxy).await;
    let mut blocker = fx.gw.state_db.begin().await.unwrap();
    sqlx::query("LOCK TABLE audit_fence_decisions IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let call = fx.spawn_call(
        "advance_fence",
        json!({ "fence": { "key": fx.key, "epoch": 7 } }),
    );
    Fixture::until_lock_wait(&fx.gw.state_db, "INSERT INTO audit_fence_decisions").await;
    revoke_grant(&fx, &repo, grant, &cache).await;
    blocker.commit().await.unwrap();
    let response = call.await.unwrap();
    let row = fx
        .latest("advance_fence", "revoked during checkpoint")
        .await;
    let recorded = fx.recorded().await;
    let touched = fx.sequence_touched().await;
    let user = repo.get_user_by_sub(&fx.gw.user_sub).await.unwrap();
    forget_store_user(&fx, user.unwrap().id).await;
    fx.finish().await;

    assert_ended_while_waiting(&response);
    assert_eq!(recorded, None, "the revoked advance committed its epoch");
    assert!(!touched, "advance sent a statement to the target");
    assert_eq!(row.outcome, "forbidden");
    assert!(row.authorization_grants.is_none(), "{row:?}");
    assert!(row.permissions_version.is_none(), "{row:?}");
}

/// Overwrite `column` of the grant, and let the gateway see it.
async fn change_grant(
    fx: &Fixture,
    cache: &PermissionsCache,
    (grant, column, value): (uuid::Uuid, &str, String),
) {
    let sql = format!("UPDATE permissions_grants SET {column} = '{value}' WHERE id = $1");
    let update = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(grant);
    update.execute(&fx.gw.state_db).await.unwrap();
    let change = PermissionsChange::User(fx.gw.user_sub.clone());
    cache.apply(&change).await;
}

/// The call was checked against the grant as it was: one that by now sets
/// other limits, or wants a reason, does not cover it.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_grant_changed_while_the_call_waits_stops_it() {
    for (tool, constraints) in [
        ("run_query", json!({ "row_limit": 1 })),
        ("advance_fence", json!({ "require_reason": true })),
    ] {
        let proxy = StallProxy::start().await;
        let (fx, repo, grant, cache) = writer_by_store_grant(&proxy).await;
        let mut args = json!({ "fence": { "key": fx.key, "epoch": 7 } });
        if tool == "run_query" {
            args["sql"] = format!("INSERT INTO \"{}\" (epoch) VALUES (7)", fx.table).into();
        }
        let change = change_grant(&fx, &cache, (grant, "constraints", constraints.to_string()));
        let resp = answer_after_a_revocation(&fx, &proxy, change, (tool, args)).await;
        let body = payload(&resp);
        assert_eq!(body["code"], "unavailable", "{resp}");
        assert_eq!(body["retryable"], true, "{resp}");
        let message = body["message"].as_str().unwrap();
        assert!(message.contains("changed while the call"), "{message}");
        assert_eq!(fx.latest(tool, "changed").await.outcome, "unavailable");
        assert_eq!(fx.recorded().await, Some(0), "the epoch moved");
        assert!(!fx.sequence_touched().await, "the write reached the target");
        let user = repo.get_user_by_sub(&fx.gw.user_sub).await.unwrap();
        forget_store_user(&fx, user.unwrap().id).await;
        fx.finish().await;
    }
}

/// The caller's whole share of the write pool, taken by unfenced writes that
/// wait in the target for a lock this test holds.
struct FullShare {
    writes: Vec<JoinHandle<Value>>,
    lock: Transaction<'static, Postgres>,
}

/// The epoch those writes put in their rows.
const HOLDERS: i64 = 100;

impl FullShare {
    async fn of(fx: &Fixture) -> Self {
        let mut lock = fx.target.begin().await.unwrap();
        let sql = format!("LOCK TABLE \"{}\" IN EXCLUSIVE MODE", fx.table);
        let locked = sqlx::query(sqlx::AssertSqlSafe(sql));
        locked.execute(&mut *lock).await.unwrap();
        let share = DEFAULT_POOL_MAX_CONNECTIONS - 1;
        let write = json!({ "sql": insert(fx, HOLDERS) });
        let writes = (0..share).map(|_| fx.spawn_call("run_query", write.clone()));
        let writes = writes.collect();
        eventually("the share is full", || async {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity \
                 WHERE wait_event_type = 'Lock' AND starts_with(query, $1)",
            )
            .bind(insert(fx, HOLDERS))
            .fetch_one(&fx.target)
            .await
            .unwrap();
            waiting == i64::from(share)
        })
        .await;
        Self { writes, lock }
    }

    /// Let them write, and nothing else has: neither before nor after them.
    async fn alone_writes(self, fx: &Fixture) {
        let all = vec![HOLDERS; self.writes.len()];
        self.lock.commit().await.unwrap();
        for write in self.writes {
            assert_success(&write.await.unwrap());
        }
        assert_eq!(fx.landed().await, all);
    }
}

fn insert(fx: &Fixture, epoch: i64) -> String {
    format!("INSERT INTO \"{}\" (epoch) VALUES ({epoch})", fx.table)
}

/// A fenced write at `epoch`, past its turn on the key and holding it.
async fn write_that_holds_the_key(fx: &Fixture, epoch: i64) -> JoinHandle<Value> {
    let fence = json!({ "key": fx.key, "epoch": epoch });
    let args = json!({ "sql": insert(fx, epoch), "fence": fence });
    let write = fx.spawn_call("run_query", args);
    eventually("the write holds its key", || async {
        // Recorded by its first turn, and locked by its second. In this order:
        // a row its first turn has not committed yet is as absent from the
        // probe as a locked one, and an advance would get in between the two.
        let recorded = fx.recorded().await;
        let free =
            sqlx::query("SELECT 1 FROM write_fences WHERE fence_key = $1 FOR UPDATE SKIP LOCKED")
                .bind(&fx.key)
                .fetch_optional(&fx.gw.state_db)
                .await
                .unwrap();
        recorded == Some(epoch) && free.is_none()
    })
    .await;
    write
}

/// The answer of a write that got no place in its caller's share: soon, and
/// nothing was sent.
async fn refused_soon(fx: &Fixture, write: JoinHandle<Value>) -> Value {
    let refused = timeout(2 * state::ACQUIRE_TIMEOUT, write)
        .await
        .expect("a write does not wait long for its share")
        .unwrap();
    assert_eq!(refused["result"]["isError"], true, "{refused}");
    let body = payload(&refused);
    assert_eq!(body["write"], "not_applied", "{body}");
    let request_id = body["request_id"].as_str().unwrap();
    let rows = calls_for_request(&fx.gw.state_db, request_id).await;
    assert_eq!(rows.len(), 1, "one row per call: {rows:?}");
    assert_eq!(rows[0].0, body["code"].as_str().unwrap(), "{rows:?}");
    body
}

/// A fenced write waits for its caller's share with its key locked. It gives
/// up soon, and the holder that takes the work over gets past it.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_fenced_write_with_no_share_left_gives_its_key_back_soon() {
    let fx = Fixture::new("writers").await;
    let share = FullShare::of(&fx).await;
    let asked = Instant::now();
    let write = write_that_holds_the_key(&fx, 1).await;
    let fence = json!({ "key": fx.key, "epoch": 2 });
    let advance = fx.spawn_call("advance_fence", json!({ "fence": fence }));

    let body = refused_soon(&fx, write).await;
    assert!(
        asked.elapsed() >= state::ACQUIRE_TIMEOUT,
        "it had its wait: {body}"
    );
    assert_eq!(body["code"], "unavailable", "{body}");
    assert_eq!(body["retryable"], true, "{body}");
    let limit = json!({ "name": "concurrent_calls", "value": DEFAULT_POOL_MAX_CONNECTIONS - 1 });
    assert_eq!(body["limit"], limit, "{body}");

    let advanced = timeout(state::ACQUIRE_TIMEOUT, advance).await;
    assert_success(&advanced.expect("the key is free").unwrap());
    assert_eq!(fx.recorded().await, Some(2));
    assert_eq!(
        fx.latest("advance_fence", "took over").await.outcome,
        "success"
    );
    share.alone_writes(&fx).await;
    fx.finish().await;
}

/// Nothing looks at the grant again once a write waits for its share, so the
/// wait is short: a write that is refused at its end has written nothing, and
/// the next one meets the revocation.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_grant_revoked_while_writes_wait_for_their_share_writes_nothing() {
    let proxy = StallProxy::start().await;
    let (fx, repo, grant, cache) = writer_by_store_grant(&proxy).await;
    let share = FullShare::of(&fx).await;
    let fenced = write_that_holds_the_key(&fx, 1).await;
    let plain = fx.spawn_call("run_query", json!({ "sql": insert(&fx, 2) }));
    eventually("the unfenced write commits its intent", || async {
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM audit_call_intents WHERE user_sub = $1 AND sql = $2)",
        )
        .bind(&fx.gw.user_sub)
        .bind(insert(&fx, 2))
        .fetch_one(&fx.gw.state_db)
        .await
        .unwrap()
    })
    .await;
    revoke_grant(&fx, &repo, grant, &cache).await;

    let body = refused_soon(&fx, plain).await;
    assert_eq!(body["code"], "unavailable", "{body}");
    // `forbidden` if the revocation came before its last look at the grant.
    let body = refused_soon(&fx, fenced).await;
    let code = body["code"].as_str().unwrap();
    assert!(["unavailable", "forbidden"].contains(&code), "{body}");
    share.alone_writes(&fx).await;

    let next = fx.call("run_query", json!({ "sql": insert(&fx, 3) })).await;
    assert_eq!(next["result"]["isError"], true, "{next}");
    assert!(!fx.landed().await.contains(&3), "written without a grant");
    let user = repo.get_user_by_sub(&fx.gw.user_sub).await.unwrap();
    forget_store_user(&fx, user.unwrap().id).await;
    fx.finish().await;
}

#[derive(Clone, Copy, PartialEq)]
enum End {
    RunsOut,
    Revoked,
    /// In a store whose changes nothing announces: only the cache's TTL ends it.
    RevokedInSilence,
}

/// The grant ends while the hold is asked for its last sign of life; also
/// where grants are never cached.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_grant_that_ends_during_the_last_check_stops_the_write() {
    for (end, ttl) in [
        (End::RunsOut, 600),
        (End::Revoked, 600),
        (End::Revoked, 0),
        (End::RevokedInSilence, 2),
    ] {
        ends_during_the_last_check(end, Duration::from_secs(ttl)).await;
    }
}

async fn ends_during_the_last_check(end: End, ttl: Duration) {
    let proxy = StallProxy::start().await;
    let (fx, repo, grant, cache) = writer_with_grants_cached_for(&proxy, ttl).await;
    let ends = chrono::Utc::now() + Duration::from_secs(3);
    if end == End::RunsOut {
        change_grant(&fx, &cache, (grant, "expires_at", ends.to_rfc3339())).await;
    }
    proxy.when_sent("SELECT 1\0", Fault::GoSilent);
    let sql = format!("INSERT INTO \"{}\" (epoch) VALUES (1)", fx.table);
    let fence = json!({ "key": fx.key, "epoch": 1 });
    let write = fx.spawn_call("run_query", json!({ "sql": sql, "fence": fence }));
    eventually("the hold is checked", || async { proxy.fault_met() }).await;
    match end {
        End::RunsOut => {
            while chrono::Utc::now() <= ends {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
        End::Revoked => revoke_grant(&fx, &repo, grant, &cache).await,
        End::RevokedInSilence => {
            assert!(repo.revoke_grant(grant).await.unwrap());
            tokio::time::sleep(ttl).await;
        }
    }
    proxy.resume();

    let resp = write.await.unwrap();
    assert_ended_while_waiting(&resp);
    assert!(!fx.sequence_touched().await, "the write reached the target");
    let row = fx.latest("run_query", "grant ran out").await;
    assert_eq!(row.outcome, "forbidden");
    let user = repo.get_user_by_sub(&fx.gw.user_sub).await.unwrap();
    forget_store_user(&fx, user.unwrap().id).await;
    fx.finish().await;
}

/// The caller's grants leave the cache while the hold is asked. Reading them
/// again takes time, in which the hold can be lost: it is asked once more.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_hold_lost_while_the_grants_are_read_again_stops_the_write() {
    let proxy = StallProxy::start().await;
    let (fx, repo, _grant, cache) = writer_by_store_grant(&proxy).await;
    proxy.when_sent("SELECT 1\0", Fault::GoSilent);
    let sql = format!("INSERT INTO \"{}\" (epoch) VALUES (1)", fx.table);
    let fence = json!({ "key": fx.key, "epoch": 1 });
    let write = fx.spawn_call("run_query", json!({ "sql": sql, "fence": fence }));
    eventually("the hold is checked", || async { proxy.fault_met() }).await;
    let change = PermissionsChange::User(fx.gw.user_sub.clone());
    cache.apply(&change).await;
    // The caller's name goes to the state DB with that read alone.
    proxy.when_sent(&fx.gw.user_sub, Fault::GoSilent);
    proxy.resume();
    eventually("the grants are read again", || async { proxy.fault_met() }).await;
    proxy.cut_who_sent("SELECT 1\0");
    proxy.resume();

    let resp = write.await.unwrap();
    assert_eq!(resp["result"]["isError"], true, "{resp}");
    assert_eq!(payload(&resp)["code"], "unavailable", "{resp}");
    assert_eq!(payload(&resp)["write"], "not_applied", "{resp}");
    assert!(!fx.sequence_touched().await, "the write reached the target");
    let user = repo.get_user_by_sub(&fx.gw.user_sub).await.unwrap();
    forget_store_user(&fx, user.unwrap().id).await;
    fx.finish().await;
}

/// `PERMISSIONS_CACHE_TTL_SECONDS=0`: no grant is ever in the cache.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_fenced_write_is_sent_where_no_grants_are_cached() {
    let proxy = StallProxy::start().await;
    let (fx, repo, ..) = writer_with_grants_cached_for(&proxy, Duration::ZERO).await;
    assert_success(&fx.write(1).await);
    assert_eq!(fx.landed().await, vec![1]);
    let user = repo.get_user_by_sub(&fx.gw.user_sub).await.unwrap();
    forget_store_user(&fx, user.unwrap().id).await;
    fx.finish().await;
}

/// Another holder keeps the key for longer than a call can wait and still
/// send its write in time. Both tools say so themselves, long before the
/// request is cut off, and nothing was sent.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_call_that_never_gets_its_turn_is_refused_while_a_send_would_still_fit() {
    let fx = Fixture::new("writers").await;
    let holder = hold_the_key(&fx).await;
    let asked = tokio::time::Instant::now();
    let (write, advance) = tokio::join!(fx.write(1), fx.advance(1));
    let waited = asked.elapsed();
    // 45 s of the request's 75 s are for the longest send.
    assert!(waited < Duration::from_secs(40), "{waited:?}");
    for (tool, resp) in [("run_query", &write), ("advance_fence", &advance)] {
        assert_eq!(resp["result"]["isError"], true, "{resp}");
        let body = payload(resp);
        assert_eq!(body["code"], "unavailable", "{resp}");
        assert_eq!(body["retryable"], true, "{resp}");
        let message = body["message"].as_str().unwrap();
        let says = message.contains("waited 30 s for a turn on the fence key");
        assert!(says && message.contains("nothing was sent"), "{message}");
        assert_eq!(fx.latest(tool, "no turn").await.outcome, "unavailable");
    }
    assert_eq!(payload(&write)["write"], "not_applied", "{write}");
    assert!(!fx.sequence_touched().await, "the write reached the target");
    assert_eq!(fx.recorded().await, Some(0), "the epoch moved");
    holder.close().await.unwrap();
    fx.finish().await;
}

/// A target that cannot be opened is told at once, whoever has the key: the
/// write neither waits its turn nor moves the epoch.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_write_to_a_dead_target_does_not_wait_for_its_fence() {
    // It takes connections and never answers one.
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = silent.local_addr().unwrap().port().to_string();
    let yaml = FENCE_YAML.replace(crate::common::pg_target::PORT_PLACEHOLDER, &port);
    let fx = Fixture::with_yaml("writers", &yaml).await;
    let holder = hold_the_key(&fx).await;

    let resp = fx.write(1).await;
    let body = payload(&resp);
    assert_eq!(body["code"], "unavailable", "{resp}");
    assert_eq!(body["write"], "not_applied", "{resp}");
    assert_eq!(body["message"], "target database is unreachable", "{resp}");
    let row = fx.latest("run_query", "dead target").await;
    assert_eq!(row.outcome, "unavailable");
    assert!(row.elapsed_ms.is_some(), "{row:?}");
    assert_eq!(fx.recorded().await, Some(0), "the epoch moved");
    holder.close().await.unwrap();
    fx.finish().await;
}

/// The epoch is committed, and the answer that says so is lost: the caller is
/// told that it may be recorded, and that calling again is right.
#[tokio::test]
#[serial_test::parallel(world)]
async fn an_advance_whose_commit_was_not_confirmed_says_so() {
    let proxy = StallProxy::start().await;
    let fx = Fixture::behind(&proxy).await;
    proxy.when_sent("COMMIT", Fault::LoseAnswer);
    let resp = fx.advance(3).await;
    assert!(proxy.fault_met());
    let body = payload(&resp);
    assert_eq!(body["code"], "unavailable", "{resp}");
    assert_eq!(body["retryable"], true, "{resp}");
    let message = body["message"].as_str().unwrap();
    assert!(message.contains("may be recorded"), "{message}");
    let row = fx.latest("advance_fence", "unconfirmed").await;
    assert_eq!(row.outcome, "unavailable");
    assert_eq!(fx.recorded().await, Some(3));
    assert_success(&fx.advance(3).await);
    fx.finish().await;
}

/// The write is in the target when its fence session goes silent. Its row and
/// its answer do not wait for the release, which is given up after 5 s.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_write_is_audited_and_answered_before_its_fence_is_released() {
    let proxy = StallProxy::start().await;
    let fx = Fixture::behind(&proxy).await;
    let mut blocker = fx.target.begin().await.unwrap();
    let lock = format!("LOCK TABLE \"{}\" IN EXCLUSIVE MODE", fx.table);
    let lock = sqlx::query(sqlx::AssertSqlSafe(lock));
    lock.execute(&mut *blocker).await.unwrap();
    let sql = format!("INSERT INTO \"{}\" (epoch) VALUES (1)", fx.table);
    let fence = json!({ "key": fx.key, "epoch": 1 });
    let write = fx.spawn_call("run_query", json!({ "sql": sql, "fence": fence }));
    // It has its hold, so the next COMMIT is the one that releases it.
    Fixture::until_lock_wait(&fx.target, &sql).await;
    proxy.when_sent("COMMIT", Fault::GoSilent);
    blocker.commit().await.unwrap();

    let answered = tokio::time::timeout(Duration::from_secs(4), write).await;
    assert_success(&answered.expect("waits for no release").unwrap());
    let row = fx.latest("run_query", "unreleased").await;
    assert_eq!(row.outcome, "success");
    eventually("the release is sent", || async { proxy.fault_met() }).await;
    proxy.resume();
    fx.finish().await;
}

/// End to end: a fenced write whose hold session dies before the send is
/// refused at the pre-send check, and the target sees nothing.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_write_whose_hold_dies_before_the_send_is_refused_unsent() {
    let proxy = StallProxy::start().await;
    let fx = Fixture::behind(&proxy).await;
    // The check, whole: what takes the hold has these words in it, too.
    proxy.when_sent("SELECT 1\0", Fault::LoseAnswer);
    let resp = fx.write(1).await;
    assert!(proxy.fault_met(), "the hold was never checked");
    assert_eq!(resp["result"]["isError"], true, "{resp}");
    let body = payload(&resp);
    assert_eq!(body["code"], "unavailable", "{resp}");
    assert_eq!(body["write"], "not_applied", "{resp}");
    assert!(
        !fx.sequence_touched().await,
        "a write without its hold reached the target"
    );
    assert!(fx.landed().await.is_empty());
    let row = fx.latest("run_query", "lost hold").await;
    assert_eq!(row.outcome, "unavailable");
    assert_eq!(fx.recorded().await, Some(1), "the committed advance stays");
    fx.finish().await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn an_advance_with_a_bad_fence_is_invalid_arguments() {
    let fx = Fixture::new("writers").await;
    for fence in [
        Value::Null,
        json!({ "key": fx.key, "epoch": 9_007_199_254_740_992_u64 }),
        json!({ "key": "", "epoch": 1 }),
    ] {
        let resp = fx.call("advance_fence", json!({ "fence": fence })).await;
        assert_eq!(resp["error"]["code"], -32602, "{fence} → {resp}");
        let row = fx.latest("advance_fence", "bad fence").await;
        assert_eq!(row.outcome, "invalid_arguments", "{fence}");
    }
    assert_eq!(fx.recorded().await, None);
    fx.finish().await;
}

/// A hold whose state session died (a failover, a killed backend) no longer
/// holds the lock: `confirm` says so, so the write is refused unsent.
/// Serial: the hold's backend is found by its statement text.
#[tokio::test]
#[serial_test::serial(world)]
async fn a_lost_hold_fails_its_confirm() {
    use db_mcp_gateway::state::fences::{self, Fence, FenceEpoch, FenceKey, FenceScope, Patience};
    let pool = crate::common::env::state_pool().await;
    let key = format!("lost:{}", uuid::Uuid::new_v4().simple());
    let fence = Fence {
        key: FenceKey::parse(&key).unwrap(),
        epoch: FenceEpoch::try_from(1).unwrap(),
    };
    let scope = FenceScope {
        server: "lost",
        database: "db",
    };

    let mut patience = Patience::until(tokio::time::Instant::now() + Duration::from_secs(30));
    let live = fences::take_turn(&pool, None, scope, &fence, &mut patience).await;
    let mut live = live.unwrap().unwrap();
    live.confirm().await.expect("a live hold confirms");
    live.release().await.unwrap();

    let lost = fences::take_turn(&pool, None, scope, &fence, &mut patience).await;
    let mut lost = lost.unwrap().unwrap();
    let killed: bool = sqlx::query_scalar(
        "SELECT bool_or(pg_terminate_backend(pid)) FROM pg_stat_activity \
         WHERE state = 'idle in transaction' AND starts_with(query, 'INSERT INTO write_fences')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(killed, "found the hold's backend");
    assert!(lost.confirm().await.is_err(), "a dead hold confirmed");
    drop(lost);

    sqlx::query("DELETE FROM write_fences WHERE fence_key = $1")
        .bind(&key)
        .execute(&pool)
        .await
        .unwrap();
}

/// The retention sweep deletes fences idle past the cutoff and keeps the rest.
#[tokio::test]
#[serial_test::serial(world, state)]
async fn the_sweep_deletes_only_idle_fences() {
    let pool = crate::common::env::state_pool().await;
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let (idle, fresh) = (format!("idle:{suffix}"), format!("fresh:{suffix}"));
    for (key, age_days) in [(&idle, 31), (&fresh, 29)] {
        sqlx::query(
            "INSERT INTO write_fences (server_name, database_name, fence_key, epoch, touched_at) \
             VALUES ('sweep', 'db', $1, 1, now() - make_interval(days => $2))",
        )
        .bind(key)
        .bind(age_days)
        .execute(&pool)
        .await
        .unwrap();
    }
    let deleted = db_mcp_gateway::state::fences::prune_idle(&pool, 30)
        .await
        .unwrap();
    assert!(deleted >= 1, "{deleted}");
    let left: Vec<String> =
        sqlx::query_scalar("SELECT fence_key FROM write_fences WHERE fence_key IN ($1, $2)")
            .bind(&idle)
            .bind(&fresh)
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(left, vec![fresh.clone()]);
    sqlx::query("DELETE FROM write_fences WHERE fence_key = $1")
        .bind(&fresh)
        .execute(&pool)
        .await
        .unwrap();
}
