//! `tools/list` hints follow the caller's grants (spec 03 §Handshake and tool
//! metadata): one running gateway answers a read-only caller read-only
//! `run_query` / `explain` hints and a writing one the static list, a grant
//! change shows in the next list, and a permissions store that cannot be read
//! falls back to the static list. Hints only: the refusal of a write is
//! asserted beside them.
//!
//! Needs the state DB and the target Postgres (`bin/dev up`).

use std::sync::Arc;
use std::time::Duration;

use crate::common::audit::assert_audit_outcome;
use crate::common::cleanup::{delete_permissions_grant, delete_permissions_user};
use crate::common::env::{state_pool, target_db_url};
use crate::common::gateway::{GatewayBuilder, TestGateway, login};
use crate::common::idp::{MockUser, spawn_mock_idp};
use crate::common::pg_target::{config_yaml, ensure_read_role};
use db_mcp_gateway::authz::PermissionsCache;
use db_mcp_gateway::state::permissions::pg::PgPermissionsRepo;
use db_mcp_gateway::state::permissions::{
    GrantAction, GrantTarget, PermissionsChange, PermissionsSeed,
};
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

/// Fixture service tokens, never valid anywhere else.
const READER_TOKEN: &str =
    "dbmcp_svc_4444444444444444444444444444444444444444444444444444444444444444";
const WRITER_TOKEN: &str =
    "dbmcp_svc_5555555555555555555555555555555555555555555555555555555555555555";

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
  - group: svc-hints-read
    grants:
      - { server: target, database: app, action: query_read }
  - group: svc-hints-write
    grants:
      - { server: target, database: app, action: query_write }

service_accounts:
  - name: hints-reader
    group: svc-hints-read
    token: dbmcp_svc_4444444444444444444444444444444444444444444444444444444444444444
  - name: hints-writer
    group: svc-hints-write
    token: dbmcp_svc_5555555555555555555555555555555555555555555555555555555555555555
"#;

/// The reviewed static list, what every caller who can write is answered.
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

/// A gateway with `cache`, and the bearer and `sub` of a logged-in user whose
/// group only reads.
async fn spawn_with_reader(cache: PermissionsCache) -> (TestGateway, String, String) {
    let sub = format!("hints-{}", uuid::Uuid::new_v4().simple());
    let user = MockUser {
        sub: sub.clone(),
        email: "hints@example.com".into(),
        groups: vec!["svc-hints-read".into()],
    };
    let idp = spawn_mock_idp("test-client", "test-secret", user).await;
    let gw = GatewayBuilder::new(&config_yaml(YAML))
        .idp(&idp)
        .cache(cache)
        .spawn(state_pool().await)
        .await;
    let bearer = login(&gw.url).await;
    (gw, bearer, sub)
}

/// Nothing is remembered per session: a grant given, then expired, shows in
/// the next list. `tools/list` is not a tool call, so it leaves no audit row.
#[tokio::test]
#[serial_test::parallel(world)]
async fn the_next_list_reflects_a_grant_change() {
    let repo = PgPermissionsRepo::new(state_pool().await);
    let cache = PermissionsCache::new(Arc::new(repo.clone()), Duration::from_secs(60));
    let (gw, bearer, sub) = spawn_with_reader(cache.clone()).await;
    // What an admin commit announces to every replica.
    let changed = PermissionsChange::User(sub.clone());

    assert_read_only(&tools_list(&gw.url, &bearer).await, "no write grant");

    let user = repo
        .upsert_user(&sub, "hints@example.com", &[])
        .await
        .expect("seed user");
    let grant = repo
        .create_grant(
            user.id,
            GrantTarget::Wildcard {
                server: "target".into(),
            },
            GrantAction::QueryWrite,
            json!({}),
        )
        .await
        .expect("seed grant");
    cache.apply(&changed).await;
    assert_eq!(tools_list(&gw.url, &bearer).await, static_list());

    sqlx::query(
        "UPDATE permissions_grants SET expires_at = now() - interval '1 second' WHERE id = $1",
    )
    .bind(grant.id)
    .execute(&gw.state_db)
    .await
    .expect("expire the grant");
    cache.apply(&changed).await;
    assert_read_only(&tools_list(&gw.url, &bearer).await, "expired write grant");

    let audited: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_calls WHERE user_sub = $1")
        .bind(&sub)
        .fetch_one(&gw.state_db)
        .await
        .expect("count audit rows");
    assert_eq!(audited, 0);

    delete_permissions_grant(&gw.state_db, grant.id).await;
    delete_permissions_user(&gw.state_db, &sub).await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn an_unreadable_permissions_store_answers_the_static_list() {
    let dead = PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(200))
        .connect_lazy_with(PgConnectOptions::new().host("offline.invalid"));
    let cache = PermissionsCache::new(
        Arc::new(PgPermissionsRepo::new(dead)),
        Duration::from_secs(60),
    );
    let (gw, bearer, _) = spawn_with_reader(cache).await;

    assert_eq!(tools_list(&gw.url, &bearer).await, static_list());
}
