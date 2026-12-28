//! A caller whose own calls hold its share of a database's pool, over real
//! HTTP: its next calls wait their turn and are served, one that gets no turn
//! is told whose calls are in the way, and one whose client leaves the queue
//! leaves nothing behind but its audit row. Only reads wait that long. That
//! other callers are untouched is `caller_share_e2e`'s.

use std::time::{Duration, Instant};

use db_mcp_gateway::auth::jwt;
use futures::future::join_all;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::common::audit::calls_for_request;
use crate::common::cleanup::delete_audit_calls;
use crate::common::env::state_pool;
use crate::common::gateway::{GatewayBuilder, TestGateway};
use crate::common::pg_target::{config_yaml, ensure_read_role, owner_url};
use crate::permissions_listener_liveness_real_db::eventually;

/// Pools of two: each caller's share is one connection for reads and one for
/// writes.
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
        pool: { max_connections: 2 }
permissions:
  - group: engineers
    grants:
      - { server: target, database: app, action: query_write }
"#;

/// What an adapter waits for a connection, and a call waited for its share.
const SHORT_WAIT: Duration = Duration::from_secs(5);
/// As many of one caller's calls wait longer than that.
const PATIENT_CALLS: usize = 8;

struct Caller {
    gateway: TestGateway,
    sub: String,
    bearer: String,
}

struct Answer {
    request_id: String,
    /// The tool result or error body.
    body: Value,
    /// How many more requests this caller could have had in flight.
    places_left: u64,
    waited: Duration,
}

impl Caller {
    async fn boot() -> Self {
        ensure_read_role().await;
        let gateway = GatewayBuilder::new(&config_yaml(YAML))
            .spawn(state_pool().await)
            .await;
        let sub = format!("share-wait-{}", Uuid::new_v4().simple());
        let (groups, ttl) = (["engineers".to_owned()], Duration::from_secs(600));
        let session = gateway
            .sessions
            .create(&sub, "share-wait@example.com", &groups, ttl, None)
            .await
            .expect("create session");
        let key = &gateway.auth_config.session_signing_key;
        let bearer = jwt::issue(key, session.id, &sub, ttl).expect("issue JWT");
        Self {
            gateway,
            sub,
            bearer,
        }
    }

    fn state_db(&self) -> &PgPool {
        &self.gateway.state_db
    }

    /// Send one call; dropping the task hangs up on it.
    fn call(&self, tool: &'static str, mut arguments: Value) -> JoinHandle<Answer> {
        arguments["server"] = "target".into();
        arguments["database"] = "app".into();
        let request = reqwest::Client::new()
            .post(format!("{}/mcp", self.gateway.url))
            .bearer_auth(&self.bearer)
            .timeout(Duration::from_secs(60))
            .json(&json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "name": tool, "arguments": arguments }
            }));
        tokio::spawn(async move {
            let sent = Instant::now();
            let http = request.send().await.expect("answered");
            let header = |name: &str| http.headers()[name].to_str().expect("text").to_owned();
            let request_id = header("x-request-id");
            let places_left = header("x-dbmcp-concurrency-remaining");
            let response: Value = http.json().await.expect("JSON-RPC body");
            let text = response["result"]["content"][0]["text"].as_str();
            Answer {
                request_id,
                body: serde_json::from_str(text.expect("text content")).expect("JSON"),
                places_left: places_left.parse().expect("a number"),
                waited: sent.elapsed(),
            }
        })
    }

    fn query(&self, sql: &str) -> JoinHandle<Answer> {
        self.call("run_query", json!({ "sql": sql }))
    }

    /// Until the call that runs `sql` is about to ask for its share: its
    /// intent row is the last thing it writes before.
    async fn until_sent(&self, sql: &str) -> String {
        let find = || async {
            sqlx::query_scalar::<_, String>(
                "SELECT request_id FROM audit_call_intents WHERE user_sub = $1 AND sql = $2",
            )
            .bind(&self.sub)
            .bind(sql)
            .fetch_optional(self.state_db())
            .await
            .expect("intents are readable")
        };
        eventually("the call commits its intent", || async {
            find().await.is_some()
        })
        .await;
        find().await.expect("just seen")
    }

    /// Refused after the short wait, and told whose calls are in the way.
    async fn assert_told_of_its_share(&self, refused: &Answer) {
        let (body, waited) = (&refused.body, refused.waited);
        assert!(
            waited >= SHORT_WAIT && waited < 2 * SHORT_WAIT,
            "{waited:?}: {body}"
        );
        assert_eq!(body["code"], "unavailable", "{body}");
        assert_eq!(body["retryable"], true, "{body}");
        assert_eq!(body["retry_after_s"], 34, "{body}");
        let limit = json!({ "name": "concurrent_calls", "value": 1 });
        assert_eq!(body["limit"], limit, "{body}");
        let hint = body["hint"].as_str().expect("a hint");
        assert!(hint.starts_with("not an outage"), "{hint}");
        let message = body["message"].as_str().expect("a message");
        assert!(
            message.starts_with("the caller's share of the connection pool is in use"),
            "{message}"
        );
        assert_eq!(self.assert_audited(refused, "unavailable").await, message);
    }

    async fn assert_audited(&self, answer: &Answer, outcome: &str) -> String {
        let rows = calls_for_request(self.state_db(), &answer.request_id).await;
        assert_eq!(rows.len(), 1, "one row per call: {rows:?}");
        assert_eq!(rows[0].0, outcome, "{rows:?}");
        rows[0].1.clone().unwrap_or_default()
    }
}

/// `SELECT` a sleep of `secs` that no other call has the text of.
fn sleep(secs: u32) -> String {
    format!(
        "SELECT pg_sleep({secs}), '{}'::text AS m",
        Uuid::new_v4().simple()
    )
}

/// One slow call, and behind it more than may wait for long: those that may
/// are served when it ends, well after the 5 s at which they all used to be
/// refused. The one too many is refused then, and so is a listing of what
/// runs, and both are told the truth.
#[tokio::test]
#[serial_test::parallel(world)]
async fn calls_behind_the_callers_own_slow_one_are_served_or_told_why_not() {
    let caller = Caller::boot().await;
    let slow = sleep(12);
    let holder = caller.query(&slow);
    caller.until_sent(&slow).await;

    let mut waiting = Vec::new();
    for _ in 0..PATIENT_CALLS {
        let sql = sleep(0);
        waiting.push(caller.query(&sql));
        caller.until_sent(&sql).await;
    }
    let refused = [
        caller.query("SELECT 1"),
        caller.call("db_activity", json!({})),
    ];

    for refused in join_all(refused).await {
        caller
            .assert_told_of_its_share(&refused.expect("answered"))
            .await;
    }

    let held = holder.await.expect("answered");
    assert!(held.body["rows"][0].is_array(), "{}", held.body);
    caller.assert_audited(&held, "success").await;
    for served in join_all(waiting).await {
        let served = served.expect("answered");
        assert!(served.waited > SHORT_WAIT, "{:?}", served.waited);
        assert!(served.body["rows"][0].is_array(), "{}", served.body);
        caller.assert_audited(&served, "success").await;
    }
    delete_audit_calls(caller.state_db(), &caller.sub).await;
}

/// A read waits for as long as its request has time left for all that may
/// follow, and no longer: served later it could run to its end and be cut off
/// without its answer. It is told so, and when those calls will have ended.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_read_without_time_left_to_run_is_told_when_the_share_is_free() {
    let caller = Caller::boot().await;
    let slow = sleep(26);
    let holder = caller.query(&slow);
    caller.until_sent(&slow).await;

    let refused = caller.query(&sleep(0)).await.expect("answered");
    assert!(!holder.is_finished(), "the share came free");
    let (body, waited) = (&refused.body, refused.waited);
    let (least, most) = (Duration::from_secs(19), Duration::from_secs(25));
    assert!(waited > least && waited < most, "{waited:?}: {body}");
    assert_eq!(body["code"], "unavailable", "{body}");
    assert_eq!(body["limit"]["name"], "concurrent_calls", "{body}");
    // The longest a call holds its share: 7 s to a connection, 30.5 s for its
    // statement, 1 s to look why that was too little.
    let free = waited.as_secs_f64() + body["retry_after_s"].as_f64().expect("a number");
    assert!((38.5..45.0).contains(&free), "free after {free} s: {body}");
    caller.assert_audited(&refused, "unavailable").await;

    let held = holder.await.expect("answered");
    assert!(held.body["rows"][0].is_array(), "{}", held.body);
    caller.assert_audited(&held, "success").await;
    delete_audit_calls(caller.state_db(), &caller.sub).await;
}

/// The client of a waiting call gives up. Its row says `cancelled` while the
/// slow call still runs, the call behind it gets the turn, and neither the
/// share nor the caller's places keep anything of it.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_client_that_leaves_the_queue_leaves_its_row_and_nothing_else() {
    let caller = Caller::boot().await;
    let (slow, left, next) = (sleep(8), sleep(0), sleep(0));
    let holder = caller.query(&slow);
    caller.until_sent(&slow).await;
    let leaving = caller.query(&left);
    let left_id = caller.until_sent(&left).await;
    let behind = caller.query(&next);
    caller.until_sent(&next).await;

    leaving.abort();
    eventually("the call that was left has its row", || async {
        let rows = calls_for_request(caller.state_db(), &left_id).await;
        rows.iter().any(|(outcome, _)| outcome == "cancelled")
    })
    .await;
    assert!(!holder.is_finished(), "freed only once the share was");

    let held = holder.await.expect("answered");
    caller.assert_audited(&held, "success").await;
    let served = behind.await.expect("answered");
    assert!(served.body["rows"][0].is_array(), "{}", served.body);
    caller.assert_audited(&served, "success").await;

    let last = caller.query("SELECT 1").await.expect("answered");
    assert!(last.waited < SHORT_WAIT, "{:?}", last.waited);
    caller.assert_audited(&last, "success").await;
    let first_of_its_own = held.places_left;
    assert_eq!(last.places_left, first_of_its_own, "a place was kept");
    let rows = calls_for_request(caller.state_db(), &left_id).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    delete_audit_calls(caller.state_db(), &caller.sub).await;
}

/// A slow write holds the caller's share of the write pool. No call with write
/// access waits long for it, whatever the tool: a grant could end meanwhile.
/// What runs there cannot be listed either; the reads still are, marked
/// incomplete.
#[tokio::test]
#[serial_test::parallel(world)]
async fn calls_with_write_access_never_wait_long_for_their_share() {
    let caller = Caller::boot().await;
    let target = PgPool::connect(&owner_url()).await.expect("the target");
    let table = format!("share_wait_{}", Uuid::new_v4().simple());
    for sql in [
        format!("CREATE TABLE {table} (id int)"),
        format!("INSERT INTO {table} VALUES (1)"),
    ] {
        let sql = sqlx::AssertSqlSafe(sql);
        sqlx::query(sql).execute(&target).await.expect("a table");
    }
    let slow = format!("DELETE FROM {table} WHERE pg_sleep(12) IS NOT NULL");
    let holder = caller.query(&slow);
    eventually("the slow write runs", || async {
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
             WHERE state = 'active' AND starts_with(query, $1))",
        )
        .bind(&slow)
        .fetch_one(&target)
        .await
        .expect("activity is readable")
    })
    .await;

    let insert = format!("INSERT INTO {table} VALUES (2)");
    let listing = caller.call("db_activity", json!({}));
    let refused = [
        caller.query(&insert),
        caller.call("run_query", json!({ "sql": insert, "dry_run": true })),
        caller.call("explain", json!({ "sql": insert })),
    ];
    for refused in join_all(refused).await {
        let refused = refused.expect("answered");
        caller.assert_told_of_its_share(&refused).await;
        assert_eq!(refused.body["write"], "not_applied", "{}", refused.body);
    }
    let listed = listing.await.expect("answered");
    assert_eq!(listed.body["truncated"], true, "{}", listed.body);
    caller.assert_audited(&listed, "success").await;
    assert!(!holder.is_finished(), "nothing was in the way");

    let held = holder.await.expect("answered");
    assert_eq!(held.body["rows_affected"], 1, "{}", held.body);
    caller.assert_audited(&held, "success").await;
    let left = sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {table}"));
    let left: i64 = sqlx::query_scalar(left).fetch_one(&target).await.unwrap();
    assert_eq!(left, 0, "a refused write landed");
    let drop = sqlx::AssertSqlSafe(format!("DROP TABLE {table}"));
    sqlx::query(drop).execute(&target).await.expect("dropped");
    delete_audit_calls(caller.state_db(), &caller.sub).await;
}
