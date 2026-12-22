//! Answers share a memory budget (spec 03 §Resource safety): a caller that
//! does not read its own is refused more, and what it did is still told and
//! audited as it was.
//!
//! Needs the state DB and the target Postgres (`bin/dev up`).

use std::time::Duration;

use serde_json::{Value, json};
use sqlx::PgPool;

use crate::common::agent::boot;
use crate::common::audit::calls_for_request;
use crate::common::cleanup::delete_audit_calls;
use crate::common::cluster_stub::{ClusterStub, Seen, container_log};
use crate::common::env::{state_pool, target_db_url};
use crate::common::gateway::{GatewayBuilder, TestGateway};
use crate::common::pg_target::{config_yaml, ensure_read_role};

/// Fixture service tokens, never valid anywhere else.
const WRITER: &str = "dbmcp_svc_6666666666666666666666666666666666666666666666666666666666666666";
const OTHER: &str = "dbmcp_svc_7777777777777777777777777777777777777777777777777777777777777777";
const THIRD: &str = "dbmcp_svc_8888888888888888888888888888888888888888888888888888888888888888";

const YAML: &str = r#"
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
  - group: svc-memory-write
    grants:
      - { server: target, database: app, action: query_write }
  - group: svc-memory-read
    grants:
      - { server: target, database: app, action: query_read }

service_accounts:
  - name: memory-writer
    group: svc-memory-write
    token: dbmcp_svc_6666666666666666666666666666666666666666666666666666666666666666
  - name: memory-other
    group: svc-memory-read
    token: dbmcp_svc_7777777777777777777777777777777777777777777777777777777777777777
  - name: memory-third
    group: svc-memory-read
    token: dbmcp_svc_8888888888888888888888888888888888888888888888888888888888888888
"#;

/// Two of these are most of a caller's half of the default budget, 48 MiB,
/// and three are more.
const LARGE: usize = 20_000_000;

/// The answer to `sql`, its headers read and its body not.
async fn ask(gw: &TestGateway, token: &str, sql: &str) -> reqwest::Response {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()
        .unwrap()
        .post(format!("{}/mcp", gw.url))
        .bearer_auth(token)
        .json(&json!({
            "jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": { "name": "run_query",
                        "arguments": { "server": "target", "database": "app", "sql": sql } }
        }))
        .send()
        .await
        .unwrap()
}

/// The request id, and the tool's payload.
async fn payload(response: reqwest::Response) -> (String, Value) {
    let id = response.headers()["x-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    let body: Value = response.json().await.unwrap();
    let text = body["result"]["content"][0]["text"].as_str();
    let text = text.unwrap_or_else(|| panic!("a tool result: {body}"));
    (id, serde_json::from_str(text).unwrap())
}

/// Refused for want of memory: the outcome its row has, and no word of places.
async fn assert_refused(gw: &TestGateway, refused: reqwest::Response, code: &str) {
    let places = "x-dbmcp-concurrency-remaining";
    assert!(!refused.headers().contains_key(places), "{refused:?}");
    let body: Value = refused.json().await.unwrap();
    assert_eq!(body["id"], 7, "{body}");
    assert_eq!(body["error"]["data"]["code"], code, "{body}");
    let id = body["error"]["data"]["request_id"].as_str().unwrap();
    let rows = calls_for_request(&gw.state_db, id).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].0, "unavailable");
}

/// Three reads of 20 MB at once are more than one caller's half. The one that
/// is refused gives back what it has at once, or the other two are refused
/// for want of it: held up in the target, all three have come equally far, and
/// have less room left than one of them needs.
#[tokio::test]
#[serial_test::parallel(world)]
async fn parallel_reads_of_one_caller_do_not_all_refuse_each_other() {
    ensure_read_role().await;
    let gw = GatewayBuilder::new(&config_yaml(YAML))
        .spawn(state_pool().await)
        .await;
    let target = PgPool::connect(&target_db_url()).await.expect("target");
    let unique = uuid::Uuid::new_v4();
    let (gate, key) = (
        format!("answer_gate_{}", unique.simple()),
        i64::from(unique.as_fields().0),
    );
    let run = async |sql: String| {
        let sql = sqlx::AssertSqlSafe(sql);
        sqlx::raw_sql(sql).execute(&target).await.expect("fixture");
    };
    run(format!(
        "CREATE FUNCTION {gate}() RETURNS boolean LANGUAGE plpgsql AS \
         $$ BEGIN PERFORM pg_advisory_xact_lock_shared({key}); RETURN true; END $$"
    ))
    .await;
    let mut closed = target.begin().await.expect("a transaction");
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(key)
        .execute(&mut *closed)
        .await
        .expect("the gate");

    let sql = format!(
        "SELECT repeat(md5(g::text), 6250) FROM generate_series(1, 100) g \
         WHERE CASE g WHEN 79 THEN {gate}() ELSE true END"
    );
    let open = async {
        let waiting = "SELECT count(*) FROM pg_locks \
                       WHERE locktype = 'advisory' AND objid::bigint = $1 AND NOT granted";
        let at_the_gate = async || {
            let count = sqlx::query_scalar::<_, i64>(waiting).bind(key);
            count.fetch_one(&target).await.expect("pg_locks")
        };
        while at_the_gate().await < 3 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        closed.rollback().await.expect("opens the gate");
    };
    let open = tokio::time::timeout(Duration::from_secs(20), open);
    let read = || ask(&gw, OTHER, &sql);
    // None is read before all are answered, which would make room for others.
    let (one, two, three, opened) = tokio::join!(read(), read(), read(), open);
    opened.expect("all three come to the gate");
    run(format!("DROP FUNCTION {gate}()")).await;

    let (mut refused, answered): (Vec<_>, Vec<_>) = [one, two, three]
        .into_iter()
        .partition(|answer| answer.status() == 429);
    assert_eq!(answered.len(), 2, "refused: {refused:?}");
    let refused = refused.pop().expect("one refused");
    assert_refused(&gw, refused, "concurrency_limit_exceeded").await;
    for answer in answered {
        let (id, answer) = payload(answer).await;
        assert_eq!(answer["rows"].as_array().map(Vec::len), Some(100));
        assert_eq!(answer["truncated"], false);
        let rows = calls_for_request(&gw.state_db, &id).await;
        assert_eq!(rows, [("success".to_owned(), None)]);
    }
}

/// The budget of all callers together is the configured one, less than half
/// the default here. Two answers nobody reads leave no room for a third,
/// though its caller has nothing else.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_full_budget_refuses_a_caller_below_its_own_share() {
    ensure_read_role().await;
    let gw = GatewayBuilder::new(&config_yaml(YAML))
        .answer_memory(44 * 1024 * 1024)
        .spawn(state_pool().await)
        .await;
    let large = format!("SELECT repeat('x', {LARGE})");
    let unread = [
        ask(&gw, WRITER, &large).await,
        ask(&gw, OTHER, &large).await,
    ];
    for answer in &unread {
        assert_eq!(answer.status(), 200);
    }
    let refused = ask(&gw, THIRD, &large).await;
    assert_eq!(refused.status(), 503);
    assert_refused(&gw, refused, "service_overloaded").await;
}

/// Ten pages of 500 events, 700 KB each, most of it the short fields clusters
/// write around an event: as a tree, all of them are more than 50 MB.
fn busy(seen: &Seen) -> (u16, Value) {
    let page = |token: &str| token.strip_prefix("continue=page-")?.parse::<u32>().ok();
    let page = seen.query.split('&').find_map(page).unwrap_or(0);
    let owned: Value = (0..60).map(|n| (format!("f:{n:07}"), json!({}))).collect();
    let event = json!({
        "metadata": { "name": "web.1", "managedFields": [{ "fieldsV1": owned }] },
        "involvedObject": { "kind": "Pod", "name": "web-1" },
        "reason": "BackOff", "type": "Warning", "count": page,
        "lastTimestamp": format!("2026-01-02T03:04:{page:02}Z"),
    });
    let next = (page < 9).then(|| format!("page-{}", page + 1));
    let items = vec![event; 500];
    let list = json!({ "metadata": { "continue": next }, "items": items });
    (200, list)
}

/// A scan of events keeps a few fields of each, and is charged for those: two
/// at once are far from one caller's half.
#[tokio::test]
#[serial_test::parallel(world)]
async fn parallel_scans_of_a_busy_cluster_are_both_answered() {
    let stub = ClusterStub::spawn(busy).await;
    let grant = "      - { server: k, action: cluster_read, scope: cluster_wide }\n";
    let agent = boot(&stub.server_yaml("k", &[]), grant).await;
    let scan = async || {
        let args = json!({ "server": "k", "limit": 5 });
        // Asserts the audit row, too.
        let (code, body) = agent.call(None, "k8s_events", args).await;
        assert_eq!(code, "ok", "{body}");
        assert_eq!(body["scan_complete"], true, "{body}");
        assert_eq!(body["events"][0]["last_seen"], "2026-01-02T03:04:09Z");
    };
    tokio::join!(scan(), scan());
    assert_eq!(stub.seen().len(), 20, "ten pages for each");
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

/// A log of lines so long that it is asked for four times, 4 MiB the first
/// three. What was cut is dropped, and not charged beside the next try.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_log_asked_for_again_is_charged_once() {
    let log = format!("{}\n", "x".repeat(1_000_000)).repeat(8);
    let stub = ClusterStub::spawn(move |seen: &Seen| container_log(seen, &log)).await;
    let grant = "      - { server: k, action: cluster_read, scope: cluster_wide }\n";
    let agent = boot(&stub.server_yaml("k", &[]), grant).await;
    let end = async || {
        let args = json!({ "server": "k", "namespace": "web", "pod": "web-1", "tail_lines": 5000 });
        let (code, body) = agent.call(None, "k8s_logs", args).await;
        assert_eq!(code, "ok", "{body}");
        assert_eq!(body["truncated"], true, "{body}");
    };
    tokio::join!(end(), end(), end(), end(), end(), end(), end(), end());
    assert_eq!(stub.seen().len(), 8 * 4, "tries");
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

/// 100 ConfigMaps of 1,900 keys, of which only the names are shown: 1.5 MB of
/// text, more than an answer takes, and 19 MB as values.
fn many_keys(seen: &Seen) -> (u16, Value) {
    let limit = |pair: &str| pair.strip_prefix("limit=")?.parse::<usize>().ok();
    let limit = seen.query.split('&').find_map(limit).unwrap_or(100);
    let data: Value = (0..1900).map(|n| (format!("k{n:04}"), json!(""))).collect();
    let item = json!({ "metadata": { "name": "settings" }, "data": data });
    let next = (limit < 100).then_some("more");
    let items = vec![item; limit.min(100)];
    let list = json!({ "metadata": { "continue": next }, "items": items });
    (200, list)
}

/// A list too large for its answer is asked for again with fewer objects. The
/// first one is gone by then, and not charged beside the second.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_list_asked_for_again_is_charged_once() {
    let stub = ClusterStub::spawn(many_keys).await;
    let grant = "      - { server: k, action: cluster_read, scope: cluster_wide }\n";
    let agent = boot(&stub.server_yaml("k", &[]), grant).await;
    let get = async || {
        let args = json!({ "server": "k", "resource": "configmaps" });
        let (code, body) = agent.call(None, "k8s_get", args).await;
        assert_eq!(code, "ok", "{body}");
        assert_eq!(body["continue"], "more");
    };
    tokio::join!(get(), get());
    assert_eq!(stub.seen().len(), 2 * 2, "lists");
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn unread_answers_use_up_a_callers_share_and_nothing_it_did_is_misreported() {
    ensure_read_role().await;
    let state_db = state_pool().await;
    let gw = GatewayBuilder::new(&config_yaml(YAML))
        .spawn(state_db.clone())
        .await;
    // Alone, a caller gets the largest answer there is: 32 MiB of rows, and as
    // much text, which is more than its half if both are held at once.
    let largest = "SELECT repeat('x', 33500000)";
    let (_, answer) = payload(ask(&gw, WRITER, largest).await).await;
    assert_eq!(
        answer["rows"][0][0].as_str().map(str::len),
        Some(33_500_000)
    );
    assert_eq!(answer["truncated"], false);

    let table = format!("answer_memory_{}", uuid::Uuid::new_v4().simple());
    let target = PgPool::connect(&target_db_url()).await.expect("target");
    let run = async |sql: String| {
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(&target)
            .await
            .expect("fixture statement");
    };
    run(format!("CREATE TABLE {table} (id int)")).await;

    // The gateway gives up on an answer nobody reads after 30 s. Until these
    // are read again there are only the four calls that need them unread;
    // what they left behind is looked at later.
    let large = format!("SELECT repeat('x', {LARGE})");
    let insert = format!("INSERT INTO {table} VALUES (1) RETURNING repeat('x', {LARGE})");
    let unread = [
        ask(&gw, WRITER, &large).await,
        ask(&gw, WRITER, &large).await,
    ];
    for answer in &unread {
        assert_eq!(answer.status(), 200);
    }

    let refused = ask(&gw, WRITER, &large).await;
    let written = ask(&gw, WRITER, &insert).await;
    // Small answers of the same caller, and large ones of others, go on.
    let small = ask(&gw, WRITER, "SELECT 1").await;
    let theirs = ask(&gw, OTHER, &large).await;
    assert_eq!(refused.status(), 429);
    for answer in [&written, &small, &theirs] {
        assert_eq!(answer.status(), 200);
    }

    // Read, one answer is whole, and its room is there for the next.
    let [first, second] = unread;
    let (_, first) = payload(first).await;
    assert_eq!(first["rows"][0][0].as_str().map(str::len), Some(LARGE));
    drop(second);
    let (_, theirs) = payload(theirs).await;
    assert_eq!(theirs["rows"][0][0].as_str().map(str::len), Some(LARGE));
    let (_, small) = payload(small).await;
    assert_eq!(small["rows"], json!([[1]]));
    let retried = async {
        while ask(&gw, WRITER, &large).await.status() != 200 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(30), retried)
        .await
        .expect("room again once the answers are read or hung up on");

    // A read: refused, and its row says that it ran.
    assert_eq!(refused.headers()["retry-after"], "1");
    let body: Value = refused.json().await.unwrap();
    assert_eq!(body["id"], 7, "{body}");
    assert_eq!(body["error"]["code"], -32000, "{body}");
    let data = &body["error"]["data"];
    assert_eq!(data["code"], "concurrency_limit_exceeded", "{body}");
    assert_eq!(data["retryable"], true, "{body}");
    let rows = calls_for_request(&state_db, data["request_id"].as_str().unwrap()).await;
    let [(outcome, Some(message))] = rows.as_slice() else {
        panic!("one row with a message: {rows:?}");
    };
    assert_eq!(outcome, "unavailable");
    assert!(message.starts_with("read, then dropped"), "{message}");

    // A write: made, answered as made, and only its rows are missing.
    let (id, answer) = payload(written).await;
    let kept: i64 =
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
            .fetch_one(&target)
            .await
            .expect("count");
    run(format!("DROP TABLE {table}")).await;
    assert_eq!(kept, 1);
    assert_eq!(answer["rows_affected"], 1, "{answer}");
    assert_eq!(answer["rows"], json!([]), "{answer}");
    assert_eq!(answer["truncated_by"], "byte_cap", "{answer}");
    let hint = answer["hint"].as_str().expect("a hint");
    assert!(hint.starts_with("the statement ran, once"), "{hint}");
    let rows = calls_for_request(&state_db, &id).await;
    assert_eq!(rows, [("success".to_owned(), None)]);
}
