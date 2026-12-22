//! Real-mongo test for the cancel-on-drop guard (#141).
//!
//! Targets the `target-mongo` service from `docker-compose.dev.yml` (mongo:7
//! on localhost:27018). The dev container's `app` user is the Mongo root
//! user (`MONGO_INITDB_ROOT_USERNAME`), so it already holds the `killOp`
//! privilege — this test exercises the full kill path exactly as an
//! operator who has opted into the privilege documented in
//! `config-reference.md` §Mongo would see it, not just the best-effort
//! fallback. One test does it as a role holding `read` and nothing else,
//! which is what a deployment configures.
//!
//! Property under test: dropping a `MongoAdapter::execute` future mid-query
//! (agent disconnect) causes `cancel::KillOpOnDrop` to fire `currentOp` +
//! `killOp`, and the operation actually stops running server-side — not just
//! "the client gave up on it".
//!
//! Audit assertion intentionally skipped in both tests: they exercise the
//! exec layer (`MongoAdapter::execute`) in isolation. The `outcome: cancelled`
//! audit row is written by the backend-agnostic drop guard in
//! `tools::audit_dispatch`, which this file never enters. Audit coverage for
//! cancellation lives in the tool-dispatch integration tests
//! (see `tests/it_db/cancellation_real_db.rs`).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use mongodb::Client;
use mongodb::bson::{Document, doc};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::common::mongo_target::{
    TARGET_DB, TARGET_HOST, adapter, database, drop_collection, server, side_client, target_port,
    unique_collection,
};
use db_mcp_gateway::audit::drain::DetachedTasks;
use db_mcp_gateway::config::{Database, Password};
use db_mcp_gateway::exec::{Access, DbAdapter, ExecError, ExecQuery, MongoAdapter, PoolSizing};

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

/// Poll `op_running_against` until it returns `want` or the deadline passes.
/// Returns the last observed value. Reuses the caller's `Client` — see
/// `op_running_against` for why.
///
/// 20 ms cadence — a currentOp round-trip on localhost is a couple of ms, and
/// the "did the op appear" check needs to sample fast enough that a sub-100ms
/// aggregate on a fast CI runner still gets caught in-flight. 50 ms turned out
/// to be too coarse in practice.
async fn poll_until(client: &Client, collection: &str, want: bool, deadline: Duration) -> bool {
    let start = std::time::Instant::now();
    loop {
        let seen = op_running_against(client, collection).await;
        if seen == want || start.elapsed() >= deadline {
            return seen;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Dropping a `MongoAdapter::execute` future mid-aggregation fires
/// `cancel::KillOpOnDrop`, and the operation actually stops running on the
/// mongo server — not just "the driver-side future was abandoned".
///
/// An unindexed sort over enough documents runs long enough to observe it
/// in `currentOp` before the test aborts the task. `statement_timeout_ms`
/// is generous (30s) so `maxTimeMS` cannot be what stops it — only the
/// cancel guard's `killOp` can.
#[tokio::test]
#[serial_test::parallel(world)]
async fn dropped_execute_future_kills_the_mongo_op() {
    let monitor = side_client();
    let coll = unique_collection("mongocancel");
    // Enough documents that an unindexed sort on a per-doc computed field
    // takes a comfortable few hundred ms to a couple of seconds — long enough
    // to observe in currentOp before the test aborts, short enough not to
    // make CI slow. On a fast CI runner a trivial sort of a few hundred k
    // trivial docs finishes inside a single poll interval, so the pipeline
    // adds `$addFields` + `$reduce` per doc to guarantee CPU-bound work
    // regardless of runner speed.
    seed(&monitor, &coll, 200_000).await;

    let adapter = Arc::new(adapter(SERVER_NAME).await);
    // `$reduce` walks a 500-element `$range` per doc → ~100M cheap ops for
    // 200k docs, dominating the pipeline cost. Sort on the computed field
    // `h` prevents any index shortcut.
    let sql = slow_aggregate(&coll);

    let adapter_task = adapter.clone();
    let sql_task = sql.clone();
    let task = tokio::spawn(async move {
        adapter_task
            .execute(ExecQuery {
                sql: &sql_task,
                binds: &[],
                statement_timeout_ms: Some(30_000),
                row_limit: 1,
                access: Access::ReadOnly,
                dry_run: false,
                request_id: uuid::Uuid::new_v4(),
            })
            .await
    });

    // Wait until the aggregation is actually visible as running server-side
    // before we abort — otherwise the abort could race the op even starting.
    let started = poll_until(&monitor, &coll, true, Duration::from_secs(5)).await;

    // Drop the future — same mechanism as an agent disconnecting mid-query.
    // `MongoAdapter::execute`'s `tokio::time::timeout` wraps `dispatch`,
    // which owns `kill_guard`; aborting the task drops both. Safe to run
    // even if `started == false` — abort of a task that never reached the
    // DB is a no-op.
    task.abort();

    // Await the aborted handle to distinguish "truly cancelled mid-execute"
    // from "execute finished on its own before abort took effect". `abort()`
    // is non-blocking; if the aggregation completed first, the JoinHandle
    // yields `Ok(_)` and this run did NOT exercise `KillOpOnDrop` — the
    // currentOp-disappearance check would still pass but for the wrong
    // reason. Held for assertion after cleanup so drop_collection always runs.
    let join_result = task.await;

    // Poll for the op to disappear from currentOp. `killOp` is two
    // round-trips (currentOp lookup + killOp itself) on a detached spawn,
    // so give it more headroom than the pg cancellation test's single
    // `pg_cancel_backend` call.
    let still_running = poll_until(&monitor, &coll, false, Duration::from_secs(5)).await;

    // Drop the 200k-doc collection BEFORE asserting: an early panic here
    // would otherwise leave it behind on the shared dev mongo, and reruns
    // would accumulate.
    drop_collection(&monitor, &coll).await;

    assert!(
        started,
        "aggregate against {coll} never appeared in currentOp — \
         is target-mongo up? (run `bin/dev up`) or did 200k docs sort too fast?"
    );
    assert!(
        matches!(&join_result, Err(e) if e.is_cancelled()),
        "expected the spawned execute task to be cancelled mid-query, got \
         {join_result:?} — MongoAdapter::execute finished before abort took \
         effect, so this run did NOT exercise KillOpOnDrop. Increase pipeline \
         cost or seed size."
    );
    assert!(
        !still_running,
        "aggregate against {coll} still running in currentOp after abort — \
         KillOpOnDrop did not fire, or killOp lacks privilege (dev's `app` \
         user is mongo root and should have it — see side_client())"
    );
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
                    let mut answer = vec![0; 64 * 1024];
                    while let Ok(n @ 1..) = from_target.read(&mut answer).await {
                        heard.lock().unwrap().extend_from_slice(&answer[..n]);
                        let _ = to_client.write_all(&answer[..n]).await;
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

/// A user may see and kill its own operations with no cluster privilege, so
/// the plain `read` role the docs ask for cancels too.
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

    let started = poll_until(&monitor, &coll, true, Duration::from_secs(5)).await;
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
/// something wrong with the command.
#[tokio::test]
#[serial_test::parallel(world)]
async fn an_operation_killed_on_the_server_is_cancelled() {
    let monitor = side_client();
    let coll = unique_collection("mongokilled");
    seed(&monitor, &coll, 200_000).await;
    let adapter = adapter(SERVER_NAME).await;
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

    let started = poll_until(&monitor, &coll, true, Duration::from_secs(5)).await;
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
    let outcome = task.await.expect("the call returns");
    drop_collection(&monitor, &coll).await;

    assert!(started, "the aggregate never appeared in currentOp");
    assert!(matches!(outcome, Err(ExecError::Cancelled)), "{outcome:?}");
}
