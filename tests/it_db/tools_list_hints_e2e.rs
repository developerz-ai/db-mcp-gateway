//! `tools/list` hints follow the service account (spec 03 §Handshake and tool
//! metadata): one running gateway answers a read-only account read-only
//! `run_query` / `explain` hints, and a writing one or a signed-in person the
//! static list. Hints only: the refusal of a write is asserted beside them.
//! `reason` follows the grants in the same way: required where every grant
//! demands one.
//!
//! Needs the state DB and the target Postgres (`bin/dev up`).

use std::time::Duration;

use crate::common::audit::assert_audit_outcome;
use crate::common::env::{state_pool, target_db_url};
use crate::common::gateway::{GatewayBuilder, TestGateway, login};
use crate::common::idp::{MockUser, spawn_mock_idp};
use crate::common::pg_target::{config_yaml, ensure_read_role};
use serde_json::{Value, json};
use sqlx::PgPool;

/// Fixture service tokens, never valid anywhere else.
const READER_TOKEN: &str =
    "dbmcp_svc_4444444444444444444444444444444444444444444444444444444444444444";
const WRITER_TOKEN: &str =
    "dbmcp_svc_5555555555555555555555555555555555555555555555555555555555555555";
const REASON_TOKEN: &str =
    "dbmcp_svc_6666666666666666666666666666666666666666666666666666666666666666";
const MIXED_TOKEN: &str =
    "dbmcp_svc_7777777777777777777777777777777777777777777777777777777777777777";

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
  - name: casual
    kind: postgres
    description: never reached
    host: casual.example.invalid
    databases:
      - { name: app, role: ro, password: x }

permissions:
  - group: svc-hints-read
    grants:
      - { server: target, database: app, action: query_read }
  - group: svc-hints-write
    grants:
      - { server: target, database: app, action: query_write }
  - group: svc-hints-reason
    grants:
      - { server: target, database: app, action: query_read, constraints: { require_reason: true } }
  - group: svc-hints-mixed
    grants:
      - { server: target, database: app, action: query_read, constraints: { require_reason: true } }
      - { server: casual, database: app, action: query_read }

service_accounts:
  - name: hints-reader
    group: svc-hints-read
    token: dbmcp_svc_4444444444444444444444444444444444444444444444444444444444444444
  - name: hints-writer
    group: svc-hints-write
    token: dbmcp_svc_5555555555555555555555555555555555555555555555555555555555555555
  - name: hints-reason
    group: svc-hints-reason
    token: dbmcp_svc_6666666666666666666666666666666666666666666666666666666666666666
  - name: hints-mixed
    group: svc-hints-mixed
    token: dbmcp_svc_7777777777777777777777777777777777777777777777777777777777777777
"#;

/// The reviewed static list, what every other caller is answered.
fn static_list() -> Value {
    serde_json::from_str(include_str!("../data/mcp/tools_list.json")).expect("fixture is JSON")
}

async fn post(url: &str, bearer: &str, method: &str, params: Value) -> Value {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .build()
        .unwrap()
        .post(format!("{url}/mcp"))
        .bearer_auth(bearer)
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

async fn tools_list(url: &str, bearer: &str) -> Value {
    post(url, bearer, "tools/list", json!({})).await["result"].clone()
}

fn hints(list: &Value, tool: &str) -> Value {
    list["tools"]
        .as_array()
        .unwrap_or_else(|| panic!("tools array: {list}"))
        .iter()
        .find(|t| t["name"] == tool)
        .unwrap_or_else(|| panic!("{tool} is listed"))["annotations"]
        .clone()
}

fn assert_read_only(list: &Value, label: &str) {
    let read_only = json!({ "readOnlyHint": true, "openWorldHint": false });
    for tool in ["run_query", "explain"] {
        assert_eq!(hints(list, tool), read_only, "{label}: {tool}");
    }
}

/// `tools/call` of `tool` on the target with `sql`; the payload text as JSON.
async fn call_sql(gw: &TestGateway, bearer: &str, tool: &str, sql: &str) -> Value {
    let params = json!({
        "name": tool,
        "arguments": { "server": "target", "database": "app", "sql": sql }
    });
    let body = post(&gw.url, bearer, "tools/call", params).await;
    let text = body["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("text content: {body}"));
    serde_json::from_str(text).expect("payload is JSON")
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn reader_and_writer_get_their_own_hints_and_the_reader_still_cannot_write() {
    ensure_read_role().await;
    let gw = GatewayBuilder::new(&config_yaml(YAML))
        .spawn(state_pool().await)
        .await;
    let target = PgPool::connect(&target_db_url())
        .await
        .expect("target-db reachable; run `bin/dev up`");
    let table = format!("hints_e2e_{}", uuid::Uuid::new_v4().simple());
    let owner = async |sql: String| {
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(&target)
            .await
            .expect("scratch table")
    };
    owner(format!("CREATE TABLE \"{table}\" AS SELECT 1 AS id")).await;

    let reader = tools_list(&gw.url, READER_TOKEN).await;
    assert_read_only(&reader, "reader");
    let expected = static_list();
    for tool in ["cancel_query", "advance_fence"] {
        assert_eq!(hints(&reader, tool), hints(&expected, tool), "{tool}");
    }
    assert_eq!(tools_list(&gw.url, WRITER_TOKEN).await, expected);

    // What the reader's hint promises, enforced per call and not by the hint.
    let read = format!("SELECT id FROM \"{table}\"");
    let body = call_sql(&gw, READER_TOKEN, "run_query", &read).await;
    assert_eq!(body["rows"], json!([[1]]), "{body}");
    let (state, reader_sub) = (&gw.state_db, "service:hints-reader");
    assert_audit_outcome(state, reader_sub, "run_query", "success", "read").await;

    let write = format!("DELETE FROM \"{table}\"");
    for tool in ["run_query", "explain"] {
        let body = call_sql(&gw, READER_TOKEN, tool, &write).await;
        assert_eq!(body["code"], "forbidden_sql", "{tool}: {body}");
        assert_audit_outcome(state, reader_sub, tool, "forbidden_sql", "refused write").await;
    }
    // The same statement is a real write for the caller whose hint says so.
    let body = call_sql(&gw, WRITER_TOKEN, "run_query", &write).await;
    assert_eq!(body["rows_affected"], 1, "{body}");
    assert_audit_outcome(
        state,
        "service:hints-writer",
        "run_query",
        "success",
        "write",
    )
    .await;

    owner(format!("DROP TABLE \"{table}\"")).await;
}

/// The `inputSchema` of `tool` in `list`.
fn schema<'a>(list: &'a Value, tool: &str) -> &'a Value {
    let tools = list["tools"].as_array().expect("tools array");
    let entry = tools.iter().find(|entry| entry["name"] == tool);
    &entry.unwrap_or_else(|| panic!("{tool} is listed"))["inputSchema"]
}

/// Whoever is refused without a `reason` everywhere reads so before the first
/// call; whoever is refused on one server reads which.
#[tokio::test]
#[serial_test::parallel(world)]
async fn reason_is_required_in_the_schema_where_every_call_needs_one() {
    ensure_read_role().await;
    let gw = GatewayBuilder::new(&config_yaml(YAML))
        .spawn(state_pool().await)
        .await;
    let always = tools_list(&gw.url, REASON_TOKEN).await;
    let mixed = tools_list(&gw.url, MIXED_TOKEN).await;
    for tool in ["run_query", "describe_schema", "sample_table", "explain"] {
        let required = |list| schema(list, tool)["required"].as_array().expect(tool);
        assert!(required(&always).contains(&json!("reason")), "{tool}");
        assert!(!required(&mixed).contains(&json!("reason")), "{tool}");
        let said = &schema(&mixed, tool)["properties"]["reason"]["description"];
        let said = said.as_str().expect("described");
        assert!(said.contains("target"), "{tool}: {said}");
        assert!(!said.contains("casual"), "{tool}: {said}");
    }

    // What the schema says is what the call is held to.
    let body = call_sql(&gw, REASON_TOKEN, "run_query", "SELECT 1").await;
    assert_eq!(body["code"], "reason_required", "{body}");
    let (state, subject) = (&gw.state_db, "service:hints-reason");
    assert_audit_outcome(state, subject, "run_query", "reason_required", "bare").await;
}

/// DB grants can widen an SSO caller and the list does not read them, so a
/// signed-in reader keeps the static list, `reason` included, though every
/// YAML grant of theirs demands one. Not a tool call: no audit row.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_signed_in_reader_is_answered_the_static_list() {
    let sub = format!("hints-{}", uuid::Uuid::new_v4().simple());
    let user = MockUser {
        sub: sub.clone(),
        email: "hints@example.com".into(),
        groups: vec!["svc-hints-reason".into()],
    };
    let idp = spawn_mock_idp("test-client", "test-secret", user).await;
    let gw = GatewayBuilder::new(&config_yaml(YAML))
        .idp(&idp)
        .spawn(state_pool().await)
        .await;
    let bearer = login(&gw.url).await;

    assert_eq!(tools_list(&gw.url, &bearer).await, static_list());

    let audited: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_calls WHERE user_sub = $1")
        .bind(&sub)
        .fetch_one(&gw.state_db)
        .await
        .expect("count audit rows");
    assert_eq!(audited, 0);
}
