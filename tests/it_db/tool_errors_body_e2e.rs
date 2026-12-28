//! E2E for the spec 03 tool error body over real MCP calls: besides
//! `request_id` / `code` / `message`, every error says whether the same
//! call may succeed again (`retryable`), what to do next (`hint`), how long
//! it ran (`elapsed_ms`) and, when a gateway cap stopped it, which (`limit`).

use serde_json::json;

use crate::agent_walk_support::{Agent, Fixture, GRANT_TIMEOUT_MS};
use crate::common::pg_target::owner_url;

#[tokio::test]
#[serial_test::parallel(world)]
async fn timeout_body_names_the_budget_and_points_at_explain() {
    let agent = Agent::boot().await;
    let args = json!({"server": "target", "database": "app", "sql": "SELECT pg_sleep(2)"});
    let called = agent.call("run_query", args).await;

    assert!(called.is_error(), "{:?}", called.response);
    let body = &called.payload;
    assert_eq!(body["code"], "timeout", "{body}");
    assert_eq!(body["request_id"], called.request_id.as_str());
    assert_eq!(body["retryable"], false);
    assert!(body["hint"].as_str().unwrap().contains("explain"), "{body}");
    assert_eq!(
        body["limit"],
        json!({"name": "statement_timeout_ms", "value": GRANT_TIMEOUT_MS})
    );
    let elapsed = body["elapsed_ms"].as_u64().expect("elapsed_ms is a number");
    assert!(elapsed >= GRANT_TIMEOUT_MS, "{body}");
    let message = body["message"].as_str().unwrap();
    assert!(message.contains("(1000 ms)"), "{message}");
    assert!(message.contains("explain"), "{message}");
    // A read carries no `write`.
    assert!(body.get("write").is_none(), "{body}");

    let (outcome, audited) = agent.audit_of(&called).await;
    assert_eq!(outcome, "timeout");
    assert_eq!(
        audited.as_deref(),
        Some(message),
        "the audit row keeps the text sent"
    );
}

/// The next statement is written from what took this one its time: the table
/// it read from end to end, and what a filter there could use.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_timed_out_read_is_told_which_table_took_its_time() {
    let agent = Agent::boot().await;
    let fixture = Fixture::create(20_000).await;
    let table = format!("\"{}\".items", fixture.schema);
    let owner = sqlx::PgPool::connect(&owner_url()).await.unwrap();
    let index = format!("CREATE INDEX ON {table} (label, id); ANALYZE {table}");
    sqlx::raw_sql(sqlx::AssertSqlSafe(index))
        .execute(&owner)
        .await
        .unwrap();
    // A row takes a millisecond, and there are 20 000.
    let sql = format!("SELECT count(*) FROM {table} WHERE pg_sleep(0.001) IS NOT NULL AND id > $1");
    let args = json!({"server": "target", "database": "app", "sql": sql, "params": [0]});
    let wanted = format!(
        "it reads all of {}.items (about 20 thousand rows); filter on an indexed column, the \
         first of any of these: (id), (label, id)",
        fixture.schema
    );
    // The plan has a second to come, which a busy box can need.
    let mut called = agent.call("run_query", args.clone()).await;
    for _ in 0..10 {
        if called.payload["hint"] == wanted.as_str() {
            break;
        }
        called = agent.call("run_query", args.clone()).await;
    }
    fixture.drop_schema().await;

    let body = &called.payload;
    assert_eq!(body["code"], "timeout", "{body}");
    assert_eq!(body["hint"], wanted.as_str(), "{body}");
    // All else is what it is without the plan.
    assert_eq!(
        body["limit"],
        json!({"name": "statement_timeout_ms", "value": GRANT_TIMEOUT_MS})
    );
    assert_eq!(body["retryable"], false);
    let message = body["message"].as_str().unwrap();
    let (outcome, audited) = agent.audit_of(&called).await;
    assert_eq!(outcome, "timeout");
    assert_eq!(audited.as_deref(), Some(message));
    assert!(!message.contains("items"), "{message}");
}

/// An unknown server, an unknown database and a denied one answer the same
/// message and hint, so a caller cannot probe for names; the hint names what
/// the caller has.
#[tokio::test]
#[serial_test::parallel(world)]
async fn forbidden_reads_the_same_for_unknown_and_denied() {
    let agent = Agent::boot().await;
    let mut bodies = Vec::new();
    for (server, database) in [("hidden", "app"), ("nosuch", "app"), ("target", "nosuch")] {
        let args = json!({"server": server, "database": database, "sql": "SELECT 1"});
        let called = agent.call("run_query", args).await;
        assert!(called.is_error(), "{:?}", called.response);
        assert_eq!(called.payload["code"], "forbidden");
        assert_eq!(called.payload["retryable"], false);
        agent.assert_audited(&called, "forbidden").await;
        bodies.push(called.payload);
    }
    let hint = bodies[0]["hint"].as_str().unwrap();
    assert!(
        hint.contains("target (postgres: app)") && hint.contains("whoami"),
        "{hint}"
    );
    for body in &bodies[1..] {
        assert_eq!(body["message"], bodies[0]["message"]);
        assert_eq!(body["hint"], bodies[0]["hint"]);
    }
}

/// Postgres refuses a function it does not have and one called with other
/// types by one code. A cast mends only the second.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_misspelled_function_is_sent_to_its_name_not_to_a_cast() {
    let agent = Agent::boot().await;
    let run = async |sql: &str| {
        let args = json!({"server": "target", "database": "app", "sql": sql});
        agent.call("run_query", args).await
    };
    let called = run("SELECT ruond(1)").await;
    agent.assert_audited(&called, "syntax_error").await;
    let body = &called.payload;
    let near = body["near_misses"].as_array().expect("near misses");
    assert!(near.contains(&json!("round")), "{body}");
    let hint = body["hint"].as_str().unwrap();
    assert!(hint.contains("`near_misses`"), "{hint}");
    assert!(!hint.contains("cast"), "{hint}");

    let called = run("SELECT round('1'::text)").await;
    agent.assert_audited(&called, "syntax_error").await;
    let hint = called.payload["hint"].as_str().unwrap();
    assert!(hint.contains("cast"), "{hint}");
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_wrong_name_points_at_describe_schema() {
    let agent = Agent::boot().await;
    let args = json!({
        "server": "target",
        "database": "app",
        "sql": "SELECT * FROM no_such_table_for_hints"
    });
    let called = agent.call("run_query", args).await;

    let body = &called.payload;
    assert_eq!(body["code"], "undefined_object", "{body}");
    assert_eq!(body["retryable"], false);
    assert!(
        body["hint"].as_str().unwrap().contains("describe_schema"),
        "{body}"
    );
    assert!(body.get("limit").is_none(), "no cap was hit: {body}");
    agent.assert_audited(&called, "undefined_object").await;
}
