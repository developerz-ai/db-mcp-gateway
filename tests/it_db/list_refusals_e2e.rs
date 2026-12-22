//! A database tool called on a kubernetes server, or on a name that was
//! guessed: the answer must carry the caller to the right call, and must not
//! tell a server it holds nothing on from one that does not exist. The stub
//! cluster counts requests, so a refusal is known to have sent none.

use serde_json::{Value, json};

use crate::common::agent::{AgentGateway, boot};
use crate::common::cleanup::delete_audit_calls;
use crate::common::cluster_stub::ClusterStub;

const DB_SERVER: &str = "  - { name: db, kind: postgres, host: db.invalid, databases: \
                         [{ name: app, role: ro, password: x }] }\n";
const DB_GRANT: &str = "      - { server: db, database: app, action: query_read }\n";
const CLUSTER_GRANT: &str =
    "      - { server: k, action: cluster_read, scope: { namespaces: [web, api] } }\n";

/// Every tool that takes a database server, called on `server`.
fn database_calls(server: &str) -> Vec<(&'static str, Value)> {
    let on = |extra: Value| {
        let mut args = json!({ "server": server, "database": "web" });
        for (key, value) in extra.as_object().expect("object") {
            args[key] = value.clone();
        }
        args
    };
    vec![
        ("list_databases", json!({ "server": server })),
        ("describe_schema", on(json!({}))),
        ("run_query", on(json!({ "sql": "SELECT 1" }))),
        ("explain", on(json!({ "sql": "SELECT 1" }))),
        ("sample_table", on(json!({ "table": "t" }))),
        ("table_stats", on(json!({}))),
        ("db_activity", on(json!({}))),
        ("get_query_history", on(json!({}))),
        (
            "cancel_query",
            on(json!({ "request_id": uuid::Uuid::new_v4().to_string() })),
        ),
        (
            "advance_fence",
            on(json!({ "fence": { "key": "k", "epoch": 1 } })),
        ),
    ]
}

/// Two clusters exist, `k` and `other`; no grant ever names `other`.
async fn booted(stub: &ClusterStub, grants: &str) -> AgentGateway {
    let servers = stub.server_yaml("k", &[]) + &stub.server_yaml("other", &[]) + DB_SERVER;
    boot(&servers, grants).await
}

async fn stub() -> ClusterStub {
    ClusterStub::spawn(|_| (404, json!({}))).await
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_database_tool_on_a_granted_cluster_names_its_kind_and_tools() {
    let stub = stub().await;
    let agent = booted(&stub, &format!("{CLUSTER_GRANT}{DB_GRANT}")).await;
    for (tool, args) in database_calls("k") {
        // `call` also asserts the one audit row and that it tells the same.
        let (code, body) = agent.call(None, tool, args).await;
        assert_eq!(code, "unsupported_backend", "{tool}: {body}");
        let message = body["message"].as_str().unwrap();
        assert!(message.contains("kubernetes"), "{tool}: {message}");
        let hint = body["hint"].as_str().unwrap();
        for wanted in ["k8s_get", "web or api", "db (postgres: app)"] {
            assert!(hint.contains(wanted), "{tool} {wanted}: {hint}");
        }
    }
    assert!(stub.seen().is_empty(), "{:?}", stub.seen());
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn an_ungranted_cluster_answers_like_a_name_nobody_configured() {
    let stub = stub().await;
    for grants in [DB_GRANT, CLUSTER_GRANT] {
        let agent = booted(&stub, grants).await;
        let unknown = database_calls("no-such-server");
        for ((tool, real), (_, unknown)) in database_calls("other").into_iter().zip(unknown) {
            let (code, mut real) = agent.call(None, tool, real).await;
            assert_eq!(code, "forbidden", "{tool}: {real}");
            let (_, mut unknown) = agent.call(None, tool, unknown).await;
            for body in [&mut real, &mut unknown] {
                body.as_object_mut().unwrap().remove("request_id");
            }
            assert_eq!(real, unknown, "{tool}");
        }
        delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
    }
    assert!(stub.seen().is_empty(), "{:?}", stub.seen());
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_guessed_server_is_answered_with_the_callers_own() {
    let stub = stub().await;
    let agent = booted(&stub, &format!("{CLUSTER_GRANT}{DB_GRANT}")).await;
    for (tool, args) in database_calls("primary") {
        let (code, body) = agent.call(None, tool, args).await;
        assert_eq!(code, "forbidden", "{tool}: {body}");
        let hint = body["hint"].as_str().unwrap();
        for wanted in ["db (postgres: app)", "k (kubernetes)", "whoami"] {
            assert!(hint.contains(wanted), "{tool} {wanted}: {hint}");
        }
        assert!(!body.to_string().contains("other"), "{tool}: {body}");
    }
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

/// `list_databases` shows no database that is open to `history_read` alone, so
/// its refusal names the one tool that reads it, and does not lead back.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_history_grant_leads_to_the_history() {
    let stub = stub().await;
    let grant = "      - { server: db, database: app, action: history_read }\n";
    let agent = booted(&stub, grant).await;
    let (code, body) = agent
        .call(None, "list_databases", json!({ "server": "db" }))
        .await;
    assert_eq!(code, "forbidden", "{body}");
    let hint = body["hint"].as_str().unwrap();
    let step = "history_read on app, which unlocks get_query_history";
    assert!(hint.contains(step), "{hint}");
    let there = json!({ "server": "db", "database": "app" });
    let (code, body) = agent.call(None, "get_query_history", there).await;
    assert_eq!(code, "ok", "{body}");
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}
