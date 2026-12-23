//! End-to-end test for `explain`: login via mock OIDC, call `tools/call
//! explain` with a SELECT (success), with a DELETE under a read grant
//! (`forbidden_sql`), with DML under a write grant (planned, not run), and
//! with `analyze: true` (reads only). Asserts the audit row in each case.

use crate::common;
use std::time::Duration;

use crate::common::audit::assert_audit_outcome;
use crate::common::gateway::{LoggedInGateway, spawn_logged_in};
use crate::common::idp::MockUser;
use serde_json::{Value, json};

/// Same `target` server as the run_query e2e but no constraints — `explain`
/// shouldn't need a row cap and we want any timeout out of the way.
const E2E_YAML: &str = r#"
servers:
  - name: target
    kind: postgres
    description: E2E target DB
    host: localhost
    port: __TARGET_PORT__
    tls: insecure
    databases:
      - name: app
        role: app
        password: app-dev-only

permissions:
  - group: engineers
    grants:
      - { server: target, database: app, action: query_read }
"#;

/// The two-tier database: reads as the provisioned read role, `query_write`
/// as `app`.
const WRITE_YAML: &str = r#"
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
"#;

async fn boot_gateway() -> LoggedInGateway {
    boot_gateway_with(E2E_YAML, "engineers").await
}

async fn boot_gateway_with(yaml: &str, group: &str) -> LoggedInGateway {
    let user = MockUser {
        sub: format!("test-user-{}", uuid::Uuid::new_v4().simple()),
        email: "explain-e2e@example.com".to_string(),
        groups: vec![group.to_string()],
    };
    spawn_logged_in(&crate::common::pg_target::config_yaml(yaml), user).await
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .build()
        .unwrap()
}

async fn call_explain(url: &str, bearer: &str, sql: &str) -> Value {
    call_explain_with(url, bearer, json!({ "sql": sql })).await
}

/// `explain` on `target/app` with `extra` merged into the arguments.
async fn call_explain_with(url: &str, bearer: &str, extra: Value) -> Value {
    let mut arguments = json!({ "server": "target", "database": "app" });
    for (key, value) in extra.as_object().expect("object") {
        arguments[key] = value.clone();
    }
    client()
        .post(format!("{url}/mcp"))
        .bearer_auth(bearer)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "explain",
                "arguments": arguments
            }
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
        .expect("explain result is JSON-stringified text content");
    serde_json::from_str(text).expect("payload is valid JSON")
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn explain_full_acceptance() {
    let booted = boot_gateway().await;
    let (url, bearer, pool, sub) = (
        booted.url.as_str(),
        booted.bearer.as_str(),
        &booted.state_db,
        booted.user_sub.as_str(),
    );

    // 1. Happy path: EXPLAIN of a SELECT returns a plan with a Node Type.
    let resp = call_explain(url, bearer, "SELECT 1").await;
    assert_eq!(resp["result"]["isError"], false, "{resp}");
    let body = payload(&resp);
    assert!(
        body["plan"][0]["Plan"]["Node Type"].is_string(),
        "plan shape unexpected: {body}"
    );
    assert_audit_outcome(pool, sub, "explain", "success", "EXPLAIN SELECT 1").await;

    // 2. AST guard: EXPLAIN of a DELETE needs a `query_write` grant; under a
    //    read grant it is rejected pre-DB. Audit records the rejection.
    let resp = call_explain(url, bearer, "DELETE FROM users").await;
    assert_eq!(resp["result"]["isError"], true, "{resp}");
    assert_eq!(payload(&resp)["code"], "forbidden_sql");
    assert_audit_outcome(pool, sub, "explain", "forbidden_sql", "EXPLAIN DELETE").await;

    // 3. Forbidden when caller has no grant on the (server, database).
    let resp = client()
        .post(format!("{url}/mcp"))
        .bearer_auth(bearer)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "explain",
                "arguments": { "server": "nonexistent", "database": "app", "sql": "SELECT 1" }
            }
        }))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(resp["result"]["isError"], true);
    assert_eq!(payload(&resp)["code"], "forbidden");
    assert_audit_outcome(
        pool,
        sub,
        "explain",
        "forbidden",
        "EXPLAIN forbidden server",
    )
    .await;
}

/// `analyze: true` runs a read for real timings; DML is never analyzed.
#[tokio::test]
#[serial_test::parallel(world)]
async fn explain_analyze_runs_reads_only() {
    common::pg_target::ensure_read_role().await;
    let booted = boot_gateway_with(WRITE_YAML, "writers").await;
    let (url, bearer, pool, sub) = (
        booted.url.as_str(),
        booted.bearer.as_str(),
        &booted.state_db,
        booted.user_sub.as_str(),
    );

    let resp = call_explain_with(url, bearer, json!({ "sql": "SELECT 1", "analyze": true })).await;
    assert_eq!(resp["result"]["isError"], false, "{resp}");
    let plan = &payload(&resp)["plan"][0];
    assert!(plan["Plan"]["Actual Total Time"].is_number(), "{plan}");
    assert_audit_outcome(pool, sub, "explain", "success", "EXPLAIN ANALYZE SELECT").await;

    let resp = call_explain_with(
        url,
        bearer,
        json!({ "sql": "DELETE FROM pg_class_nonexistent", "analyze": true }),
    )
    .await;
    assert_eq!(resp["result"]["isError"], true, "{resp}");
    let body = payload(&resp);
    assert_eq!(body["code"], "forbidden_sql");
    // The grant covers a DELETE: what is wrong is only that it would run.
    let hint = body["hint"].as_str().unwrap();
    assert!(hint.contains("without `analyze: true`"), "{hint}");
    assert_audit_outcome(
        pool,
        sub,
        "explain",
        "forbidden_sql",
        "EXPLAIN ANALYZE DELETE",
    )
    .await;
}

/// Under `query_write`, plain EXPLAIN of DML returns the plan and changes
/// nothing.
#[tokio::test]
#[serial_test::parallel(world)]
async fn explain_plans_dml_under_a_write_grant() {
    common::pg_target::ensure_read_role().await;
    let booted = boot_gateway_with(WRITE_YAML, "writers").await;
    let (url, bearer, pool, sub) = (
        booted.url.as_str(),
        booted.bearer.as_str(),
        &booted.state_db,
        booted.user_sub.as_str(),
    );
    let target = sqlx::PgPool::connect(&crate::common::env::target_db_url())
        .await
        .expect("target-db reachable; run `bin/dev up`");
    let table = format!("explain_dml_{}", uuid::Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE TABLE \"{table}\" (id bigint PRIMARY KEY)"
    )))
    .execute(&target)
    .await
    .expect("create scratch table");
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO \"{table}\" VALUES (1)"
    )))
    .execute(&target)
    .await
    .expect("seed scratch row");

    let sql = format!("DELETE FROM \"{table}\" WHERE id = 1");
    let resp = call_explain(url, bearer, &sql).await;
    assert_eq!(resp["result"]["isError"], false, "{resp}");
    assert!(payload(&resp)["plan"][0]["Plan"]["Node Type"].is_string());
    assert_audit_outcome(
        pool,
        sub,
        "explain",
        "success",
        "EXPLAIN DELETE under write",
    )
    .await;

    let left: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM \"{table}\""
    )))
    .fetch_one(&target)
    .await
    .unwrap();
    assert_eq!(left, 1, "plain EXPLAIN must not execute the DELETE");
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP TABLE \"{table}\"")))
        .execute(&target)
        .await
        .expect("drop scratch table");
}

/// Agents hand over the `EXPLAIN` they would have typed themselves. It is
/// planned like the bare statement, keeps the position of an error, and never
/// becomes a way to run a write.
#[tokio::test]
#[serial_test::parallel(world)]
async fn the_callers_own_explain_is_taken_off() {
    common::pg_target::ensure_read_role().await;
    let booted = boot_gateway_with(WRITE_YAML, "writers").await;
    let (url, bearer, pool, sub) = (
        booted.url.as_str(),
        booted.bearer.as_str(),
        &booted.state_db,
        booted.user_sub.as_str(),
    );

    for (sql, analyzed) in [
        ("EXPLAIN SELECT 1", false),
        ("EXPLAIN (FORMAT JSON, COSTS) SELECT 1", false),
        ("explain analyze SELECT 1", true),
        ("EXPLAIN (ANALYZE, BUFFERS) SELECT 1", true),
    ] {
        let resp = call_explain(url, bearer, sql).await;
        assert_eq!(resp["result"]["isError"], false, "{sql}: {resp}");
        let body = payload(&resp);
        let timed = body["plan"][0]["Plan"]["Actual Total Time"].is_number();
        assert_eq!(timed, analyzed, "{sql}: {body}");
        assert!(body["note"].as_str().is_some_and(|n| n.contains("EXPLAIN")));
        assert!(body["data_notice"].is_string(), "{sql}: {body}");
        assert_audit_outcome(pool, sub, "explain", "success", sql).await;
    }

    let resp = call_explain(url, bearer, "EXPLAIN ANALYZE DELETE FROM users").await;
    assert_eq!(payload(&resp)["code"], "forbidden_sql", "{resp}");
    assert_audit_outcome(pool, sub, "explain", "forbidden_sql", "ANALYZE DELETE").await;

    let sql = "EXPLAIN SELECT no_such_column FROM pg_class";
    let body = payload(&call_explain(url, bearer, sql).await);
    assert_eq!(body["code"], "undefined_object", "{body}");
    let at = sql.find("no_such_column").unwrap() + 1;
    assert_eq!(body["position"], at, "{body}");
    assert_audit_outcome(pool, sub, "explain", "undefined_object", sql).await;
}

/// Whether `sql`, sent to Postgres as it stands, is an `EXPLAIN`, and one that
/// ran its statement. `None` for what Postgres refuses.
async fn as_postgres_reads(target: &sqlx::PgPool, sql: &str) -> Option<(bool, bool)> {
    use sqlx::{Column, Row};
    let rows = sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_owned()))
        .fetch_all(target)
        .await
        .ok()?;
    let explained = rows.first()?.columns()[0].name() == "QUERY PLAN";
    let mut plan = String::new();
    for row in rows.iter().filter(|_| explained) {
        plan += row.try_get_unchecked::<&str, _>(0).expect("plan text");
    }
    let ran = plan.to_lowercase().contains("actual");
    Some((explained, ran))
}

/// The audit row holds the text as it came, so what the gateway takes from it
/// is what Postgres would, or nothing: each text is put to both. The options
/// and their values were checked with 16.16. Those a later version brought are
/// refused whatever the target is.
#[tokio::test]
#[serial_test::parallel(world)]
async fn an_explain_is_read_as_postgres_reads_it() {
    let booted = boot_gateway().await;
    let target = sqlx::PgPool::connect(&crate::common::env::target_db_url())
        .await
        .expect("target-db reachable; run `bin/dev up`");
    let mut wrong = Vec::new();
    let mut cases = Vec::new();
    for (option, with) in [
        ("ANALYZE", ""),
        ("ANALYSE", ""),
        ("VERBOSE", ""),
        ("COSTS", ""),
        ("SETTINGS", ""),
        ("BUFFERS", ""),
        ("SUMMARY", ""),
        ("WAL", "ANALYZE, "),
        ("TIMING", "ANALYZE, "),
    ] {
        for value in ["", "TRUE", "on", "1", "false", "OFF", "0"] {
            cases.push((format!("EXPLAIN ({with}{option} {value}) SELECT 1"), true));
        }
        for value in ["2", "yes", "'1'", "''"] {
            cases.push((format!("EXPLAIN ({with}{option} {value}) SELECT 1"), false));
        }
    }
    for (sql, taken) in [
        (
            "EXPLAIN (FORMAT TEXT, FORMAT xml, FORMAT json, FORMAT yaml) SELECT 1",
            true,
        ),
        ("EXPLAIN (FORMAT bogus) SELECT 1", false),
        ("EXPLAIN (ANALYZE, FORMAT bogus) SELECT 1", false),
        ("EXPLAIN (ANALYZE, FORMAT) SELECT 1", false),
        ("EXPLAIN (ANALYZE, BOGUS) SELECT 1", false),
        ("EXPLAIN (GENERIC_PLAN) SELECT 1", false),
        ("EXPLAIN (ANALYZE, SERIALIZE) SELECT 1", false),
        ("EXPLAIN (MEMORY) SELECT 1", false),
        ("EXPLAIN (ANALYZE, WAL, ANALYZE off) SELECT 1", false),
        ("EXPLAIN (TIMING) SELECT 1", false),
        ("EXPLAIN (VERBOSE) VERBOSE SELECT 1", false),
        ("EXPLAIN ANALYSE VERBOSE SELECT 1", true),
        ("EXPLAIN VERBOSE ANALYZE SELECT 1", false),
        ("EXPLAIN ANALYZE ANALYZE SELECT 1", false),
        ("EXPLAIN ANALYZE off SELECT 1", false),
        ("EXPLAIN ANALYZE VERBOSE BUFFERS SELECT 1", false),
        ("EXPLAIN ANALYZE FORMAT json SELECT 1", false),
        ("EXPLAIN ANALYZE, VERBOSE SELECT 1", false),
        ("EXPLAIN ANALYZE (VERBOSE) SELECT 1", false),
        ("EXPLAIN VERBOSE (ANALYZE) SELECT 1", false),
        ("EXPLAIN ANALYZE; SELECT 1", false),
        ("EXPLAIN (ANALYZE 'off') SELECT 1", false),
        ("EXPLAIN (ANALYZE, ANALYZE off) SELECT 1", true),
        ("EXPLAIN (ANALYZE /* on, ) */ off) SELECT 1", true),
        ("/* a /* b */ c */ EXPLAIN ANALYZE SELECT 1", true),
        (
            "/* /* */ EXPLAIN ANALYZE SELECT relname FROM pg_class -- */ SELECT 1",
            true,
        ),
        ("-- a\rEXPLAIN SELECT 1", true),
        ("EXPLAIN (ANALYZE \"off\") SELECT 1", false),
        ("EXPLAIN (ANALYZE $$off$$) SELECT 1", false),
        ("EXPLAIN (ANALYZE 'o'\n'ff') SELECT 1", false),
        ("EXPLAIN (ANALYZE 00) SELECT 1", false),
        ("EXPLAIN (ANALYZE perhaps) SELECT 1", false),
        ("EXPLAIN (\"analyze\") SELECT 1", false),
        ("EXPLAIN (ANALYZE /*) SELECT 1 -- */ off) SELECT 2", true),
        (
            "-- a\r SELECT 1 --\nEXPLAIN ANALYZE SELECT relname FROM pg_class",
            false,
        ),
    ] {
        cases.push((sql.to_owned(), taken));
    }
    for (sql, taken) in cases {
        let sql = sql.as_str();
        let theirs = as_postgres_reads(&target, sql).await;
        let resp = call_explain(&booted.url, &booted.bearer, sql).await;
        let body = payload(&resp);
        let ours = (resp["result"]["isError"] == false).then(|| {
            let ran = body["plan"][0]["Plan"]["Actual Total Time"].is_number();
            (body["note"].is_string(), ran)
        });
        let outcome = body["code"].as_str().unwrap_or("success");
        assert_audit_outcome(&booted.state_db, &booted.user_sub, "explain", outcome, sql).await;
        // That a statement is missing before the `;` is left to Postgres.
        let code = match sql {
            "EXPLAIN ANALYZE; SELECT 1" => "syntax_error",
            _ => "forbidden_sql",
        };
        let right = if taken {
            ours.is_some() && ours == theirs
        } else {
            ours.is_none() && outcome == code
        };
        if !right {
            wrong.push(format!("{sql:?}: {theirs:?}, taken as {ours:?}: {body}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A placeholder nobody bound is the other way an agent's `explain` fails:
/// the hint names `params`, not a table to look up.
#[tokio::test]
#[serial_test::parallel(world)]
async fn an_unbound_placeholder_points_at_params() {
    let booted = boot_gateway().await;
    let (url, bearer) = (booted.url.as_str(), booted.bearer.as_str());
    let sql = "SELECT * FROM pg_class WHERE oid = $1::int";
    let body = payload(&call_explain(url, bearer, sql).await);
    assert_eq!(body["code"], "syntax_error", "{body}");
    assert!(
        body["hint"].as_str().unwrap().contains("`params`"),
        "{body}"
    );
    assert_audit_outcome(
        &booted.state_db,
        &booted.user_sub,
        "explain",
        "syntax_error",
        sql,
    )
    .await;
}
