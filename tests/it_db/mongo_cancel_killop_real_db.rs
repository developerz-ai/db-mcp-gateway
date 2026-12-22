//! Real-mongo test for the cancel-on-drop guard (#141).
//!
//! Targets the `target-mongo` service from `docker-compose.dev.yml` (mongo:7
//! on localhost:27018).
//!
//! Property under test: dropping a `MongoAdapter::execute` future mid-query
//! (agent disconnect) causes `cancel::KillOpOnDrop` to fire `currentOp` +
//! `killOp`, and the operation actually stops running server-side — not just
//! "the client gave up on it". And the other way round: what a call answers
//! whose operation somebody else killed.
//!
//! Audit assertion intentionally skipped in the tests that drop a future or
//! complete one: they exercise the exec layer (`MongoAdapter::execute`) in
//! isolation. The `outcome: cancelled` audit row is written by the
//! backend-agnostic drop guard in `tools::audit_dispatch`, which they never
//! enter. Audit coverage for cancellation lives in the tool-dispatch
//! integration tests (see `tests/it_db/cancellation_real_db.rs`).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use mongodb::Client;
use mongodb::bson::{Document, doc};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::common::audit::latest_audit;
use crate::common::cleanup::delete_audit_calls;
use crate::common::gateway::spawn_logged_in;
use crate::common::idp::MockUser;
use crate::common::mcp::call_tool;
use crate::common::mongo_target::{
    TARGET_DB, TARGET_HOST, adapter, config_yaml, database, drop_collection, server, side_client,
    target_port, unique_collection, wire_message,
};
use db_mcp_gateway::audit::drain::DetachedTasks;
use db_mcp_gateway::config::{Database, Password};
use db_mcp_gateway::exec::{Access, DbAdapter, ExecQuery, MongoAdapter, PoolSizing};

const SERVER_NAME: &str = "mongo-cancel-test";

/// Bulk-insert `count` trivial documents, chunked under the 100k/16MB
/// per-command cap.
async fn seed(client: &Client, collection: &str, count: usize) {
    const CHUNK: usize = 20_000;
    for start in (1..=count).step_by(CHUNK) {
        let end = (start + CHUNK - 1).min(count);
        let docs: Vec<Document> = (start..=end).map(|i| doc! { "i": i as i64 }).collect();
        client
            .database(TARGET_DB)
            .run_command(doc! { "insert": collection, "documents": docs })
            .await
            .expect("seed insert");
    }
}

/// Whether `currentOp` on the admin side-channel shows an in-progress
/// operation against `collection`. Filters on `ns` (the fully-qualified
/// `db.collection` mongo stamps on every op) rather than the gateway's
/// internal `comment` marker — the test has no way to know that marker
/// ahead of time, and `ns` is a clean, collision-free proxy since each test
/// run uses a fresh UUID'd collection name.
///
/// Takes a borrowed `&Client` so the caller can reuse one connection pool
/// across the whole test — `poll_until` calls this every 50 ms, and
/// constructing a fresh `Client` per iteration would open (and never close)
/// dozens of pools per run, exhausting a constrained CI mongo container's
/// connection limit.
async fn op_running_against(client: &Client, collection: &str) -> bool {
    let ns = format!("{TARGET_DB}.{collection}");
    let admin = client.database("admin");
    let response = admin
        .run_command(doc! {
            "currentOp": 1,
            "$ownOps": false,
            "ns": &ns,
        })
        .await
        .expect("currentOp lookup");
    response
        .get_array("inprog")
        .map(|arr| !arr.is_empty())
        .unwrap_or(false)
}

/// An aggregation over `collection` that keeps the server busy for a while:
/// 500 additions a document, then a sort no index can serve.
fn slow_aggregate(collection: &str) -> String {
    format!(
        r#"{{"aggregate":"{collection}","pipeline":[{{"$addFields":{{"h":{{"$reduce":{{"input":{{"$range":[0,500]}},"initialValue":0,"in":{{"$add":["$$value","$$this"]}}}}}}}}}},{{"$sort":{{"h":-1,"i":-1}}}}],"cursor":{{}}}}"#
    )
}

/// Whether the operation against `collection` shows up in `currentOp` within
/// five seconds. Reuses the caller's `Client` — see `op_running_against` for
/// why.
///
/// 20 ms cadence — a currentOp round-trip on localhost is a couple of ms, and
/// this needs to sample fast enough that a sub-100ms aggregate on a fast CI
/// runner still gets caught in-flight. 50 ms turned out to be too coarse in
/// practice.
async fn appears(client: &Client, collection: &str) -> bool {
    let start = std::time::Instant::now();
    loop {
        let seen = op_running_against(client, collection).await;
        if seen || start.elapsed() >= Duration::from_secs(5) {
            return seen;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A command that finishes normally must NOT trigger a kill attempt — the
/// guard disarms on the normal return path in `dispatch`. Indirect check:
/// run a fast command to completion, then immediately look for any
/// in-progress op against the collection; there should be none because
/// nothing was left running AND nothing was killed (there was nothing to
/// kill — this just confirms disarm doesn't false-trigger on the DB side).
#[tokio::test]
#[serial_test::parallel(world)]
async fn completed_command_leaves_nothing_in_current_op() {
    let monitor = side_client();
    let coll = unique_collection("mongocancel");
    seed(&monitor, &coll, 10).await;

    let adapter = adapter(SERVER_NAME).await;
    let sql = format!(r#"{{"find":"{coll}","filter":{{}}}}"#);

    let result = adapter
        .execute(ExecQuery {
            sql: &sql,
            binds: &[],
            statement_timeout_ms: Some(5_000),
            row_limit: 10,
            access: Access::ReadOnly,
            dry_run: false,
            request_id: uuid::Uuid::new_v4(),
        })
        .await;

    // No polling needed — the command already completed synchronously by
    // the time `execute` returned, so any in-progress state is stale noise,
    // not a race. A single check confirms nothing lingers.
    let lingering = op_running_against(&monitor, &coll).await;

    // Cleanup first, then assert — same rationale as the sister test.
    drop_collection(&monitor, &coll).await;

    assert!(result.is_ok(), "expected the find to succeed: {result:?}");
    assert!(!lingering, "a completed command left an entry in currentOp");
}

/// The target behind a proxy that keeps its server side open after the
/// client hung up, as a connection pooler does: the server never sees the
/// disconnect, so only a `killOp` can stop the operation. With it, all that
/// the server answered, whether or not anyone was left to hear it.
async fn lingering_proxy() -> (u16, Arc<Mutex<Vec<u8>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let answers = Arc::new(Mutex::new(Vec::new()));
    let heard = Arc::clone(&answers);
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let heard = Arc::clone(&heard);
            tokio::spawn(async move {
                let Ok(target) = TcpStream::connect((TARGET_HOST, target_port())).await else {
                    return;
                };
                let (mut from_client, mut to_client) = client.into_split();
                let (mut from_target, mut to_target) = target.into_split();
                tokio::spawn(async move {
                    while let Some(answer) = wire_message(&mut from_target).await {
                        heard.lock().unwrap().extend_from_slice(&answer);
                        let _ = to_client.write_all(&answer).await;
                    }
                });
                let mut request = vec![0; 64 * 1024];
                while let Ok(n @ 1..) = from_client.read(&mut request).await {
                    if to_target.write_all(&request[..n]).await.is_err() {
                        return;
                    }
                }
                std::future::pending::<()>().await;
            });
        }
    });
    (port, answers)
}

/// Dropping a `MongoAdapter::execute` future mid-aggregation fires
/// `cancel::KillOpOnDrop`, and the operation stops for that. The driver
/// closes the connection of a dropped command, for which `mongod` ends the
/// operation too, so it is the proxy that makes this a proof. As the plain
/// `read` role the docs ask for: a user may see and kill its own operations
/// with no cluster privilege. `statement_timeout_ms` is generous (30s) so
/// `maxTimeMS` cannot be what stops it.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_read_only_role_kills_its_own_abandoned_operation() {
    const PASSWORD: &str = "cancel-dev-only";
    let monitor = side_client();
    let coll = unique_collection("mongocancelro");
    seed(&monitor, &coll, 200_000).await;
    let user = unique_collection("gw_cancel");
    monitor
        .database(TARGET_DB)
        .run_command(doc! { "createUser": &user, "pwd": PASSWORD, "roles": ["read"] })
        .await
        .expect("createUser");

    let mut via_proxy = server(SERVER_NAME);
    via_proxy.host = "127.0.0.1".to_owned();
    let (port, answers) = lingering_proxy().await;
    via_proxy.port = port;
    let database = Database {
        role: user.clone(),
        password: Password::Literal(PASSWORD.into()),
        auth_database: None,
        ..database()
    };
    let adapter = MongoAdapter::open(
        &via_proxy,
        &database,
        PoolSizing::default(),
        DetachedTasks::new(),
    )
    .await
    .expect("client builds");
    let sql = slow_aggregate(&coll);
    let task = tokio::spawn(async move {
        adapter
            .execute(ExecQuery {
                sql: &sql,
                binds: &[],
                statement_timeout_ms: Some(30_000),
                row_limit: 1,
                access: Access::ReadOnly,
                dry_run: false,
                request_id: uuid::Uuid::new_v4(),
            })
            .await
    });

    let started = appears(&monitor, &coll).await;
    task.abort();
    let join_result = task.await;
    // That it stopped is not enough: it may have come to its end. The
    // server's answer to it, which nobody waited for, tells which.
    let interrupted = || {
        let answers = answers.lock().unwrap();
        answers.windows(11).any(|text| text == b"Interrupted")
    };
    let aborted = std::time::Instant::now();
    while !interrupted() && aborted.elapsed() < Duration::from_secs(5) {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let was_interrupted = interrupted();

    let _ = monitor
        .database(TARGET_DB)
        .run_command(doc! { "dropUser": &user })
        .await;
    drop_collection(&monitor, &coll).await;

    assert!(started, "the aggregate never appeared in currentOp");
    assert!(
        matches!(&join_result, Err(e) if e.is_cancelled()),
        "the aggregate finished before it was dropped: {join_result:?}"
    );
    assert!(
        was_interrupted,
        "the server never answered the abandoned aggregate with `Interrupted`"
    );
}

/// An operator (or another tool) kills the operation while the caller still
/// waits: the server answers `Interrupted`, which is a cancellation and not
/// something wrong with the command. Neither the answer nor the audit row
/// lays it to `cancel_query`, which there is none of on Mongo.
#[tokio::test]
#[serial_test::parallel(world)]
async fn an_operation_killed_on_the_server_is_cancelled() {
    const YAML: &str = r#"
servers:
  - name: mongo
    kind: mongo
    host: localhost
    port: __MONGO_PORT__
    tls: insecure
    databases:
      - { name: app, role: app, password: app-dev-only, auth_database: admin }
permissions:
  - group: readers
    grants:
      - { server: mongo, database: app, action: query_read }
"#;
    let monitor = side_client();
    let coll = unique_collection("mongokilled");
    seed(&monitor, &coll, 200_000).await;
    let user = MockUser {
        sub: unique_collection("mongo-killed"),
        email: "mongo-killed@example.com".to_owned(),
        groups: vec!["readers".to_owned()],
    };
    let gateway = spawn_logged_in(&config_yaml(YAML), user).await;

    let arguments =
        json!({ "server": "mongo", "database": TARGET_DB, "sql": slow_aggregate(&coll) });
    let kill = async {
        let started = appears(&monitor, &coll).await;
        let admin = monitor.database("admin");
        let running = admin
            .run_command(doc! {
                "currentOp": 1,
                "$ownOps": false,
                "ns": format!("{TARGET_DB}.{coll}"),
            })
            .await
            .expect("currentOp lookup");
        for op in running.get_array("inprog").expect("inprog") {
            let opid = op.as_document().and_then(|op| op.get("opid"));
            let _ = admin
                .run_command(doc! { "killOp": 1, "op": opid.expect("opid").clone() })
                .await;
        }
        started
    };
    let (response, started) = tokio::join!(call_tool(&gateway, "run_query", arguments), kill);
    drop_collection(&monitor, &coll).await;
    let row = latest_audit(&gateway.state_db, &gateway.user_sub, "run_query", "killed").await;
    delete_audit_calls(&gateway.state_db, &gateway.user_sub).await;

    assert!(started, "the aggregate never appeared in currentOp");
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("tool result: {response}"));
    let answer: Value = serde_json::from_str(text).expect("JSON payload");
    assert_eq!(answer["code"], "cancelled", "{answer}");
    assert_eq!(answer["message"], "query was cancelled on the server");
    assert_eq!(row.outcome, "cancelled");
    let audited = row.error_message.as_deref();
    assert_eq!(audited, Some("query was cancelled on the server"));
}
