//! Slow fenced writes and everyone else (spec 03 §Write fences): they keep
//! their own state-DB connections while their targets work, never the ones
//! every call's audit row goes through, and there is a limit to how many.
//!
//! Needs the state and target Postgres (`bin/dev up`).

use std::num::NonZeroU32;
use std::time::Duration;

use db_mcp_gateway::auth::{SessionStore, jwt};
use db_mcp_gateway::state;
use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, Transaction};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use uuid::Uuid;

use crate::common::audit::latest_audit;
use crate::common::env::{state_db_url, target_db_url};
use crate::common::gateway::{GatewayBuilder, login};
use crate::common::idp::{MockUser, spawn_mock_idp};
use crate::common::pg_target::{config_yaml, ensure_read_role};
use crate::permissions_listener_liveness_real_db::eventually;

const YAML: &str = r#"
servers:
  - name: target
    kind: postgres
    host: localhost
    port: __TARGET_PORT__
    tls: insecure
    databases:
      - name: app
        role: dbmcp_test_ro
        password: ro-dev-only
        write_role: app
        write_password: app-dev-only
        # Room for more fenced writes than there are slots.
        pool: { max_connections: 8 }

permissions:
  - group: writers
    grants:
      - { server: target, database: app, action: query_write }
"#;

const TWO: NonZeroU32 = NonZeroU32::new(2).expect("2 is non-zero");

/// Less than a call waits for a slot that does not come free, and room for a
/// loaded machine.
const WITHOUT_A_WAIT: Duration = Duration::from_secs(4);

/// Slow fenced writes one caller may have in flight: `state::FENCE_SHARE`.
const ONE_CALLER: u32 = state::FENCE_POOL_SIZE - 1;

/// A gateway with two state-DB connections for requests, and a target table
/// this test has locked: a write to it waits until [`Self::unlock`].
struct SlowTarget {
    url: String,
    bearer: String,
    user: String,
    sessions: SessionStore,
    signing_key: secrecy::SecretSlice<u8>,
    state_db: PgPool,
    target: PgPool,
    table: String,
    lock: Transaction<'static, Postgres>,
}

impl SlowTarget {
    async fn start() -> Self {
        ensure_read_role().await;
        let id = Uuid::new_v4().simple();
        let (user, table) = (format!("fence-pool-{id}"), format!("fence_pool_{id}"));
        let caller = MockUser {
            sub: user.clone(),
            email: "fence-pool@example.com".into(),
            groups: vec!["writers".into()],
        };
        let idp = spawn_mock_idp("test-client", "test-secret", caller).await;
        let pool = state::connect(&state_db_url(), TWO)
            .await
            .expect("state DB");
        let gw = GatewayBuilder::new(&config_yaml(YAML))
            .idp(&idp)
            .spawn(pool)
            .await;
        let bearer = login(&gw.url).await;

        let target = PgPool::connect(&target_db_url()).await.expect("target DB");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE TABLE {table} (key text)"
        )))
        .execute(&target)
        .await
        .expect("scratch table");
        let mut lock = target.begin().await.expect("begin");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "LOCK TABLE {table} IN EXCLUSIVE MODE"
        )))
        .execute(&mut *lock)
        .await
        .expect("lock");
        Self {
            url: gw.url,
            bearer,
            user,
            sessions: gw.sessions,
            signing_key: gw.auth_config.session_signing_key,
            state_db: gw.state_db,
            target,
            table,
            lock,
        }
    }

    /// The bearer of a second caller who may write as well.
    async fn log_in(&self, sub: &str) -> String {
        let (email, groups, lasts) = (
            "fence-pool@example.com",
            ["writers".to_owned()],
            Duration::from_secs(600),
        );
        let session = self.sessions.create(sub, email, &groups, lasts, None);
        let session = session.await.expect("create session");
        jwt::issue(&self.signing_key, session.id, sub, lasts).expect("jwt")
    }

    fn call(&self, tool: &str, arguments: Value) -> JoinHandle<Value> {
        self.call_as(&self.bearer, tool, arguments)
    }

    fn call_as(&self, bearer: &str, tool: &str, arguments: Value) -> JoinHandle<Value> {
        let request = reqwest::Client::new()
            .post(format!("{}/mcp", self.url))
            .bearer_auth(bearer)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": tool, "arguments": arguments }
            }));
        tokio::spawn(async move {
            let answer = request.send().await.expect("answers");
            answer.json().await.expect("JSON")
        })
    }

    /// A write fenced on a key of its own.
    fn write(&self, n: u32) -> JoinHandle<Value> {
        let sql = format!("INSERT INTO {} (key) VALUES ('{n}')", self.table);
        let fence = json!({ "key": format!("{}:{n}", self.table), "epoch": 1 });
        let place = json!({ "server": "target", "database": "app", "sql": sql, "fence": fence });
        self.call("run_query", place)
    }

    /// `n` writes sit in the target, waiting for the test's lock.
    async fn until_waiting(&self, n: usize) {
        let sql = format!("INSERT INTO {}", self.table);
        eventually("the writes wait in the target", || async {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity \
                 WHERE wait_event_type = 'Lock' AND starts_with(query, $1)",
            )
            .bind(&sql)
            .fetch_one(&self.target)
            .await
            .unwrap();
            usize::try_from(waiting).unwrap() == n
        })
        .await;
    }

    /// Let the writes through: every one of them lands.
    async fn unlock(self, writes: Vec<JoinHandle<Value>>) {
        self.lock.commit().await.expect("unlock");
        let sent = writes.len();
        for write in writes {
            let answer = write.await.expect("no panic");
            assert_eq!(answer["result"]["isError"], false, "{answer}");
        }
        let landed: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FROM {}",
            self.table
        )))
        .fetch_one(&self.target)
        .await
        .unwrap();
        assert_eq!(usize::try_from(landed).unwrap(), sent);
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP TABLE {}", self.table)))
            .execute(&self.target)
            .await
            .expect("drop the scratch table");
        sqlx::query("DELETE FROM write_fences WHERE starts_with(fence_key, $1)")
            .bind(&self.table)
            .execute(&self.state_db)
            .await
            .expect("drop the fences");
    }
}

/// As many slow fenced writes as the request pool has connections, each on a
/// key of its own, and another call is still served and audited at once.
/// `state`, like the others here: a process has one set of fence slots.
#[tokio::test]
#[serial_test::serial(world, state)]
async fn slow_fenced_writes_hold_up_no_other_call() {
    let slow = SlowTarget::start().await;
    let writes: Vec<_> = (0..TWO.get()).map(|n| slow.write(n)).collect();
    slow.until_waiting(writes.len()).await;

    let listed = timeout(WITHOUT_A_WAIT, slow.call("list_servers", json!({})))
        .await
        .expect("does not wait for a target")
        .expect("no panic");
    assert_eq!(listed["result"]["isError"], false, "{listed}");
    let row = latest_audit(&slow.state_db, &slow.user, "list_servers", "listed").await;
    assert_eq!(row.outcome, "success");
    slow.unlock(writes).await;
}

/// One caller starts as many slow fenced writes as there are slots. Another
/// caller can still take a unit of work over, and so can the first, whose
/// workers may share one account.
#[tokio::test]
#[serial_test::serial(world, state)]
async fn one_callers_slow_writes_leave_advance_fence_a_slot() {
    let slow = SlowTarget::start().await;
    let in_flight: Vec<_> = (0..ONE_CALLER).map(|n| slow.write(n)).collect();
    slow.until_waiting(in_flight.len()).await;
    let one_more = slow.write(ONE_CALLER);
    eventually("all four calls are let in", || async {
        let intents: i64 =
            sqlx::query_scalar("SELECT count(*) FROM audit_call_intents WHERE user_sub = $1")
                .bind(&slow.user)
                .fetch_one(&slow.state_db)
                .await
                .unwrap();
        intents == i64::from(state::FENCE_POOL_SIZE)
    })
    .await;

    let other = format!("{}-other", slow.user);
    let bearer = slow.log_in(&other).await;
    for (user, bearer) in [(&other, &bearer), (&slow.user, &slow.bearer)] {
        let fence = json!({ "key": format!("{}:{user}", slow.table), "epoch": 2 });
        let place = json!({ "server": "target", "database": "app", "fence": fence });
        let advanced = slow.call_as(bearer, "advance_fence", place);
        let advanced = timeout(WITHOUT_A_WAIT, advanced)
            .await
            .expect("does not wait for a target")
            .expect("no panic");
        assert_eq!(advanced["result"]["isError"], false, "{advanced}");
        let row = latest_audit(&slow.state_db, user, "advance_fence", "advanced").await;
        assert_eq!(row.outcome, "success");
    }
    let refused = one_more.await.expect("no panic");
    assert_eq!(refused["result"]["isError"], true, "{refused}");
    slow.unlock(in_flight).await;
}

/// One fenced write more than a caller's share is refused after its wait for a
/// slot, says why, and never reaches its target.
#[tokio::test]
#[serial_test::serial(world, state)]
async fn a_fenced_write_without_a_slot_is_refused_unsent() {
    let slow = SlowTarget::start().await;
    let writes: Vec<_> = (0..ONE_CALLER).map(|n| slow.write(n)).collect();
    slow.until_waiting(writes.len()).await;

    let refused = timeout(state::ACQUIRE_TIMEOUT * 2, slow.write(ONE_CALLER))
        .await
        .expect("refused in bounded time")
        .expect("no panic");
    assert_eq!(refused["result"]["isError"], true, "{refused}");
    let text = refused["result"]["content"][0]["text"].as_str().unwrap();
    let body: Value = serde_json::from_str(text).expect("JSON body");
    assert_eq!(body["code"], "unavailable", "{body}");
    assert_eq!(body["write"], "not_applied", "{body}");
    assert_eq!(body["retryable"], true, "{body}");
    let message = body["message"].as_str().unwrap();
    assert!(message.contains("too many fenced writes"), "{message}");
    let row = latest_audit(&slow.state_db, &slow.user, "run_query", "refused").await;
    assert_eq!(row.outcome, "unavailable");
    slow.unlock(writes).await;
}
