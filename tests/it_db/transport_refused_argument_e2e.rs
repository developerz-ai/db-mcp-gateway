//! A refused argument is a JSON-RPC error, not a tool error body, and still
//! tells a headless agent what a tool error does (spec 03 §Errors): the code,
//! whether to send it again, and the request id the operator finds it by.
//!
//! Needs the target Postgres (`bin/dev up`).

use serde_json::json;

use crate::common::audit::{assert_audit_outcome, calls_for_request};
use crate::common::gateway::spawn_logged_in;
use crate::common::idp::MockUser;
use crate::common::mcp::call_tool;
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
  - group: readers
    grants:
      - { server: target, database: app, action: query_read }
"#;

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_misspelt_argument_names_its_code_and_its_audit_row() {
    let user = MockUser {
        sub: format!("refused-argument-{}", uuid::Uuid::new_v4().simple()),
        email: "refused-argument@example.com".into(),
        groups: vec!["readers".into()],
    };
    let gw = spawn_logged_in(&config_yaml(YAML), user).await;
    let arguments = json!({ "server": "target", "database": "app", "query": "SELECT 1" });

    let response = call_tool(&gw, "run_query", arguments).await;

    let error = &response["error"];
    assert_eq!(error["code"], -32602, "{response}");
    assert_eq!(error["data"]["code"], "invalid_arguments", "{response}");
    assert_eq!(error["data"]["retryable"], false, "{response}");
    let request_id = error["data"]["request_id"].as_str().expect("a request id");
    let rows = calls_for_request(&gw.state_db, request_id).await;
    assert_eq!(rows.len(), 1, "the id names one audit row: {rows:?}");
    assert_audit_outcome(
        &gw.state_db,
        &gw.user_sub,
        "run_query",
        "invalid_arguments",
        "misspelt argument",
    )
    .await;
}
