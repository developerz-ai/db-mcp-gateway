//! The guard's bounds over HTTP: a statement past one, or not read to its
//! end, is `forbidden_sql` with its audit row; at the length cap, the target's
//! own answer and its audit row. Either way the same gateway serves the next
//! call, and other callers meanwhile.

use std::time::Duration;

use db_mcp_gateway::auth::jwt;
use db_mcp_gateway::exec::sql_guard::hold::hold;
use serde_json::{Value, json};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::common::audit::calls_for_request;
use crate::common::env::state_pool;
use crate::common::gateway::{GatewayBuilder, LoggedInGateway, TestGateway, spawn_logged_in};
use crate::common::idp::MockUser;
use crate::common::pg_target::config_yaml;

const YAML: &str = r#"
servers:
  - name: target
    kind: postgres
    description: E2E target DB
    host: localhost
    port: __TARGET_PORT__
    tls: insecure
    databases:
      - { name: app, role: app, password: app-dev-only }

permissions:
  - group: engineers
    grants:
      - { server: target, database: app, action: query_read }
"#;

const CAP: usize = 64 * 1024;

/// Held by a test while it holds parser threads: they are the process's, which
/// under `cargo test` is every test's.
static PARSER_THREADS: Mutex<()> = Mutex::const_new(());

async fn boot() -> LoggedInGateway {
    let user = MockUser {
        sub: format!("guardbounds-{}", Uuid::new_v4().simple()),
        email: "guard-bounds@example.com".to_string(),
        groups: vec!["engineers".to_string()],
    };
    spawn_logged_in(&config_yaml(YAML), user).await
}

/// One tool call's answer: the gateway `request_id` (the `x-request-id`
/// header, the key of this call's own audit row) and the tool result.
#[derive(Debug)]
struct Called {
    tool: &'static str,
    request_id: String,
    is_error: bool,
    body: Value,
}

async fn call(gateway: &LoggedInGateway, tool: &'static str, sql: &str) -> Called {
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .expect("client")
        .post(format!("{}/mcp", gateway.url))
        .bearer_auth(&gateway.bearer)
        .json(&json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": tool,
                        "arguments": { "server": "target", "database": "app", "sql": sql } }
        }))
        .send()
        .await
        .expect("gateway answers");
    let request_id = http.headers()["x-request-id"]
        .to_str()
        .expect("x-request-id is text")
        .to_owned();
    let response: Value = http.json().await.expect("JSON-RPC body");
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("tool result text: {response}"));
    Called {
        tool,
        request_id,
        is_error: response["result"]["isError"] == true,
        body: serde_json::from_str(text).expect("JSON body"),
    }
}

/// The one audit row of `called`, found by its own `request_id` so an earlier
/// call's row can never stand in for it, carries `outcome` and names the
/// signed-in user and the tool.
async fn assert_audited(gateway: &LoggedInGateway, called: &Called, outcome: &str) {
    let rows = calls_for_request(&gateway.state_db, &called.request_id).await;
    let outcomes: Vec<_> = rows.iter().map(|(outcome, _)| outcome.as_str()).collect();
    assert_eq!(outcomes, [outcome], "{}", called.body);
    let caller: (String, String) =
        sqlx::query_as("SELECT user_sub, tool FROM audit_calls WHERE request_id = $1")
            .bind(&called.request_id)
            .fetch_one(&gateway.state_db)
            .await
            .expect("audit row");
    let expected = (gateway.user_sub.clone(), called.tool.to_string());
    assert_eq!(caller, expected, "{}", called.body);
}

async fn assert_refused(gateway: &LoggedInGateway, called: &Called, code: &str, names: &str) {
    let body = &called.body;
    assert!(called.is_error, "{body}");
    assert_eq!(body["code"], code, "{body}");
    let message = body["message"].as_str().unwrap_or_default();
    assert!(message.contains(names), "{names:?} in {body}");
    assert_eq!(body["request_id"], called.request_id.as_str(), "{body}");
    assert_audited(gateway, called, code).await;
}

async fn assert_still_serving(gateway: &LoggedInGateway) {
    let called = call(gateway, "run_query", "SELECT 41 + 1 AS n").await;
    assert!(!called.is_error, "{}", called.body);
    assert_eq!(called.body["rows"], json!([[42]]), "{}", called.body);
    assert_audited(gateway, &called, "success").await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_statement_past_a_bound_is_refused_and_audited_and_the_next_call_runs() {
    let gateway = boot().await;
    let joins = format!("SELECT 1 FROM t{}", " JOIN t".repeat(9000));
    let selects = vec!["SELECT 1"; 2000].join(" UNION ALL ");
    for (sql, names) in [(joins, "512 joins"), (selects, "1024 SELECTs")] {
        for tool in ["run_query", "explain"] {
            let called = call(&gateway, tool, &sql).await;
            assert_refused(&gateway, &called, "forbidden_sql", names).await;
            assert_still_serving(&gateway).await;
        }
    }
}

async fn signed_in(gateway: &TestGateway) -> LoggedInGateway {
    let sub = format!("guardbudget-{}", Uuid::new_v4().simple());
    let ttl = Duration::from_secs(600);
    let session = gateway
        .sessions
        .create(
            &sub,
            "guard-budget@example.com",
            &["engineers".to_owned()],
            ttl,
            None,
        )
        .await
        .expect("session");
    let key = &gateway.auth_config.session_signing_key;
    LoggedInGateway {
        url: gateway.url.clone(),
        bearer: jwt::issue(key, session.id, &sub, ttl).expect("bearer"),
        state_db: gateway.state_db.clone(),
        user_sub: sub,
    }
}

/// Nesting the parser retries is refused at its work budget, on a runtime of
/// two workers with as many of the statements on it, short and at the length
/// cap, while another caller's statements are answered, one of them while a
/// guarded parse is held in progress.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::parallel(world)]
async fn a_statement_past_the_parser_work_budget_is_refused_and_audited_and_others_are_answered() {
    let gateway = GatewayBuilder::new(&config_yaml(YAML))
        .spawn(state_pool().await)
        .await;
    let (caller, other) = (signed_in(&gateway).await, signed_in(&gateway).await);
    let nested = [
        format!("SELECT {}x", "NOT (a).".repeat(40)),
        format!("SELECT {}x{}", "CAST(a.".repeat(40), " AS int)".repeat(40)),
    ];
    let statements = nested.iter().flat_map(|sql| {
        let padded = format!("{sql}{}", ",a".repeat((CAP - sql.len()) / 2));
        [sql.clone(), padded]
    });
    let refused = futures::future::join_all(statements.flat_map(|sql| {
        ["run_query", "explain"].map(|tool| {
            let (caller, sql) = (&caller, sql.clone());
            async move {
                let called = call(caller, tool, &sql).await;
                assert_refused(caller, &called, "forbidden_sql", "parser work budget").await;
            }
        })
    }));
    let answered = async {
        for _ in 0..10 {
            assert_still_serving(&other).await;
        }
    };
    let both = async { tokio::join!(refused, answered) };
    tokio::time::timeout(Duration::from_secs(60), both)
        .await
        .expect("every call is answered");
    assert_still_serving(&caller).await;

    // As many held in their guarded parse as there are workers: the other
    // caller is answered meanwhile.
    let _alone = PARSER_THREADS.lock().await;
    let third = signed_in(&gateway).await;
    let (holds, held): (Vec<_>, Vec<_>) = [&caller, &third]
        .map(|caller| {
            let marker = format!("m{}", Uuid::new_v4().simple());
            let held = format!("SELECT {marker}, {}x", "NOT (a).".repeat(40));
            let held = format!("{held}{}", ",a".repeat((CAP - held.len()) / 2));
            (hold(&marker), (caller, held))
        })
        .into_iter()
        .unzip();
    let in_guard = futures::future::join_all(held.iter().map(|(caller, sql)| async move {
        let called = call(caller, "run_query", sql).await;
        assert_refused(caller, &called, "forbidden_sql", "parser work budget").await;
    }));
    let meanwhile = async {
        let entered = tokio::task::spawn_blocking(move || {
            let wait = Duration::from_secs(20);
            let entered = holds
                .iter()
                .all(|hold| hold.entered.recv_timeout(wait).is_ok());
            (entered, holds)
        });
        let (entered, holds) = entered.await.expect("waits");
        assert!(entered, "the statements are held in the guard");
        tokio::time::timeout(Duration::from_secs(20), assert_still_serving(&other))
            .await
            .expect("answered while the other statements are held");
        drop(holds);
    };
    let both = async { tokio::join!(in_guard, meanwhile) };
    tokio::time::timeout(Duration::from_secs(60), both)
        .await
        .expect("all answered");
}

/// `sql` at the length cap: guarded on the threads kept for long statements.
fn long(sql: &str) -> String {
    format!("{sql}{}", " ".repeat(CAP - sql.len()))
}

/// One caller's long statements never keep another caller's waiting for more
/// than one of them.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_callers_long_statements_leave_room_for_another_callers() {
    let _alone = PARSER_THREADS.lock().await;
    let gateway = GatewayBuilder::new(&config_yaml(YAML))
        .spawn(state_pool().await)
        .await;
    let (caller, other) = (signed_in(&gateway).await, signed_in(&gateway).await);
    let markers =
        ["run_query", "explain"].map(|tool| (tool, format!("m{}", Uuid::new_v4().simple())));
    let holds = markers.clone().map(|(_, marker)| hold(&marker));
    let own = futures::future::join_all(markers.iter().map(|(tool, marker)| {
        let (caller, sql) = (&caller, long(&format!("SELECT 1 AS {marker}")));
        async move { call(caller, tool, &sql).await }
    }));
    let others = async {
        let mut started = 0;
        while started == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            started = holds
                .iter()
                .filter(|hold| hold.entered.try_recv().is_ok())
                .count();
        }
        let called = call(&other, "run_query", &long("SELECT 41 + 1 AS n")).await;
        assert_eq!(called.body["rows"], json!([[42]]), "{}", called.body);
        assert_audited(&other, &called, "success").await;
        let more = holds.iter().any(|hold| hold.entered.try_recv().is_ok());
        assert!(started == 1 && !more, "one caller had every thread");
        drop(holds);
    };
    let both = async { tokio::join!(own, others) };
    let (own, ()) = tokio::time::timeout(Duration::from_secs(50), both)
        .await
        .expect("all answered");
    for called in own {
        assert!(!called.is_error, "{}", called.body);
        assert_audited(&caller, &called, "success").await;
    }
}

/// `SHOW` runs, but has no plan: refused before the target is asked for one.
#[tokio::test]
#[serial_test::parallel(world)]
async fn show_is_answered_by_run_query_and_refused_by_explain() {
    let gateway = boot().await;
    let shown = call(&gateway, "run_query", "SHOW server_version").await;
    assert!(!shown.is_error, "{}", shown.body);
    assert_audited(&gateway, &shown, "success").await;
    for sql in ["SHOW server_version", "EXPLAIN SHOW server_version"] {
        let called = call(&gateway, "explain", sql).await;
        assert_refused(&gateway, &called, "forbidden_sql", "a setting has no plan").await;
    }
}

/// More of them than there are threads: none is lost to a panic.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_panic_in_the_guard_fails_its_own_call_and_is_audited_and_the_next_call_runs() {
    let _alone = PARSER_THREADS.lock().await;
    let gateway = boot().await;
    for _ in 0..4 {
        let marker = format!("m{}", Uuid::new_v4().simple());
        let held = hold(&marker);
        let panics = tokio::task::spawn_blocking(move || {
            let entered = held.entered.recv_timeout(Duration::from_secs(20));
            held.panics();
            entered
        });
        let called = call(&gateway, "run_query", &long(&format!("SELECT {marker}"))).await;
        panics.await.expect("waits").expect("held in the guard");
        assert_refused(&gateway, &called, "internal", "internal error").await;
        assert_still_serving(&gateway).await;
    }
    let called = call(&gateway, "run_query", &long("SELECT 41 + 1 AS n")).await;
    assert_eq!(called.body["rows"], json!([[42]]), "{}", called.body);
    assert_audited(&gateway, &called, "success").await;
}

/// What the target makes of a chain the guard admitted.
#[derive(Debug, Clone, Copy)]
enum Target {
    Answers(bool),
    /// With this SQLSTATE, never one of the guard's codes.
    Rejects(&'static str),
}

/// `(opening, repeated part, the target's decision)`.
const CHAINS: &[(&str, &str, Target)] = &[
    ("SELECT true", " AND true", Target::Answers(true)),
    ("SELECT false", " OR false", Target::Answers(false)),
    ("SELECT 1", "+1", Target::Rejects("54001")),
    ("SELECT 'x'", "||'x'", Target::Rejects("54001")),
    ("SELECT 1", "::int", Target::Rejects("54001")),
    ("SELECT (ARRAY[1])", "[1]", Target::Rejects("54000")),
];

/// Long operator chains pass the guard; the target decides.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_chain_at_the_length_cap_is_answered_and_audited_and_the_next_call_runs() {
    let gateway = boot().await;
    for (opening, part, target) in CHAINS {
        let links = part.repeat((CAP - opening.len()) / part.len());
        let mut sql = format!("{opening}{links}");
        sql.push_str(&" ".repeat(CAP - sql.len()));
        for tool in ["run_query", "explain"] {
            let called = call(&gateway, tool, &sql).await;
            match target {
                Target::Answers(value) => {
                    assert!(!called.is_error, "{part:?} {tool}: {}", called.body);
                    if tool == "run_query" {
                        assert_eq!(called.body["rows"], json!([[value]]), "{part:?}");
                    }
                    assert_audited(&gateway, &called, "success").await;
                }
                Target::Rejects(sqlstate) => {
                    let names = format!("the target DB rejected the SQL: {sqlstate} ");
                    assert_refused(&gateway, &called, "syntax_error", &names).await;
                }
            }
            assert_still_serving(&gateway).await;
        }
    }
}

/// `(sql, what the message names)`.
const REFUSED: &[(&str, &str)] = &[
    ("SELECT 1 END", "could not parse SQL at line 1, column 10"),
    ("SELECT 1 END, pg_notify('c', 'p')", "column 10"),
    ("SELECT 1 END FROM pg_class FOR UPDATE", "column 10"),
    (
        "SELECT 1 end; SELECT 2",
        "a second statement at line 1, column 15",
    ),
    ("SELECT TREAT(1 AS pg_advisory_lock)", "`treat`"),
    ("SELECT a AND FOR UPDATE", "`FOR UPDATE`"),
    ("SELECT * FROM (TABLE cron.job) j", "`cron.*`"),
];

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_statement_not_read_to_its_end_is_refused_and_audited_and_the_next_call_runs() {
    let gateway = boot().await;
    for (sql, names) in REFUSED {
        for tool in ["run_query", "explain"] {
            let called = call(&gateway, tool, sql).await;
            assert_refused(&gateway, &called, "forbidden_sql", names).await;
            assert_still_serving(&gateway).await;
        }
    }
}

/// The same words as labels and columns reach the target and its answer.
#[tokio::test]
#[serial_test::parallel(world)]
async fn labels_named_like_keywords_are_answered_and_audited() {
    let gateway = boot().await;
    for (sql, rows) in [
        ("SELECT 1 AS end, 2 AS \"END\"", json!([[1, 2]])),
        (
            "SELECT CASE WHEN true THEN 1 END AS end, s.schedule FROM (VALUES (2)) AS s(schedule)",
            json!([[1, 2]]),
        ),
        (
            "SELECT s.\"end\" AS into FROM (SELECT 3 AS end) s;",
            json!([[3]]),
        ),
    ] {
        let called = call(&gateway, "run_query", sql).await;
        assert!(!called.is_error, "{sql}: {}", called.body);
        assert_eq!(called.body["rows"], rows, "{sql}");
        assert_audited(&gateway, &called, "success").await;
    }
}
