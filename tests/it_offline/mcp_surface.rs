//! Snapshot of the agent-facing surface: the `initialize` result and the
//! `tools/list` payload, as served over HTTP, against committed fixtures in
//! `tests/data/mcp/`. A change to a tool's name, title, description, schema
//! or annotations, or to the instructions, shows up as a fixture diff in
//! review. `tools_list.json` is what a caller is answered of whom nothing is
//! known for certain; `tools_list_read_only_hints.json` the annotations a
//! read-only service account gets in their place. Regenerate with `UPDATE_MCP_FIXTURES=1 cargo test --test
//! it_offline mcp_surface::`.

use std::path::PathBuf;
use std::time::Duration;

use crate::common::gateway::{
    SERVICE_TOKEN, SERVICE_YAML, authless_state, bind, serve, spawn_offline,
};
use db_mcp_gateway::config::Config;
use db_mcp_gateway::transport;
use serde_json::{Value, json};

use crate::json_schema::accepts;

const UPDATE_ENV: &str = "UPDATE_MCP_FIXTURES";
/// Stands in for `serverInfo.version`, which moves with every release.
const VERSION_PLACEHOLDER: &str = "<crate version>";

async fn call(method: &str) -> Value {
    let (listener, addr) = bind().await;
    let config = Config {
        bind: addr,
        ..Config::default()
    };
    serve(listener, transport::test_router(&config, authless_state()));
    post(&format!("http://{addr}"), "", method).await
}

/// `method` as `bearer` (ignored by the auth-less router); its `result`.
async fn post(url: &str, bearer: &str, method: &str) -> Value {
    let body: Value = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap()
        .post(format!("{url}/mcp"))
        .bearer_auth(bearer)
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": {}}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    body["result"].clone()
}

fn assert_matches_fixture(name: &str, actual: &Value) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/mcp")
        .join(name);
    let rendered = format!("{}\n", serde_json::to_string_pretty(actual).unwrap());
    if std::env::var_os(UPDATE_ENV).is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, rendered).unwrap();
        return;
    }
    let committed = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e}; run with {UPDATE_ENV}=1", path.display()));
    let expected: Value = serde_json::from_str(&committed).unwrap();
    assert_eq!(
        actual,
        &expected,
        "{name} drifted from {}; if intended, rerun with {UPDATE_ENV}=1 and review the diff.\n\
         actual:\n{rendered}",
        path.display()
    );
}

#[tokio::test]
async fn initialize_matches_fixture() {
    let mut result = call("initialize").await;
    assert_eq!(
        result["serverInfo"]["version"],
        env!("CARGO_PKG_VERSION"),
        "{result}"
    );
    result["serverInfo"]["version"] = json!(VERSION_PLACEHOLDER);
    assert_matches_fixture("initialize.json", &result);
}

#[tokio::test]
async fn tools_list_matches_fixture() {
    let result = call("tools/list").await;
    assert_matches_fixture("tools_list.json", &result);
}

/// A service account with no write grant reads the same tools with other hints: what
/// differs from the list above is the fixture, and it is annotations only.
/// No state DB is reachable here, and a service account's list needs none.
#[tokio::test]
async fn read_only_caller_hints_match_fixture() {
    let shared = call("tools/list").await;
    let url = spawn_offline(Config::default(), SERVICE_YAML).await;
    let mut own = post(&url, SERVICE_TOKEN, "tools/list").await;

    let mut hints = serde_json::Map::new();
    let own_tools = own["tools"].as_array_mut().expect("tools array");
    for (tool, reference) in own_tools
        .iter_mut()
        .zip(shared["tools"].as_array().expect("tools array"))
    {
        if tool["annotations"] != reference["annotations"] {
            let name = tool["name"].as_str().expect("tool name").to_owned();
            hints.insert(name, tool["annotations"].clone());
            tool["annotations"] = reference["annotations"].clone();
        }
    }
    assert_eq!(own, shared, "without a grant only annotations differ");
    assert_matches_fixture("tools_list_read_only_hints.json", &Value::Object(hints));
}

/// The list of a service account holding `grants` on the cluster `k` and the
/// Postgres server `db`, which has the databases `app` and `billing`.
async fn list_of_a_caller_with(grants: &str) -> Value {
    let servers = format!(
        "servers:\n  - name: k\n    kind: kubernetes\n    host: k8s.invalid\n    \
         kubernetes:\n      ca_file: {}/tests/data/test_ca.pem\n      \
         token_file: /run/token\n      loki_url: http://loki.invalid\n      \
         prometheus_url: http://prometheus.invalid\n      \
         job_run: [{{ namespace: web, cronjob: report }}]\n      \
         mint_service_accounts: [{{ namespace: web, name: reader }}]\n  \
         - name: db\n    kind: postgres\n    host: db.invalid\n    databases:\n      \
         - {{ name: app, role: ro, password: x }}\n      \
         - {{ name: billing, role: ro, password: x }}\n",
        env!("CARGO_MANIFEST_DIR")
    );
    let yaml = SERVICE_YAML
        .replace("servers: []\n", &servers)
        .replace("    grants: []\n", &format!("    grants:\n{grants}"));
    let url = spawn_offline(Config::default(), &yaml).await;
    post(&url, SERVICE_TOKEN, "tools/list").await
}

/// The matcher that stands for a missing `namespace` (spec 15 §Reading).
fn on_web() -> Value {
    json!({ "label": "namespace", "value": "web" })
}

/// Whether a client that checks its calls would send `args` to `name`.
fn takes(tools: &[Value], name: &str, args: &Value) -> bool {
    let tool = tools.iter().find(|tool| tool["name"] == name).expect(name);
    accepts(&tool["inputSchema"], args)
}

/// Every byte of the list is in an agent's context for its whole session. This
/// caller, reads on two databases and one namespace of a cluster, is a usual
/// one. Raise the bound only for text that saves more than it costs.
#[tokio::test]
async fn a_usual_callers_list_stays_small() {
    let list = list_of_a_caller_with(
        "      - { server: db, database: app, action: query_read }\n      \
         - { server: db, database: billing, action: query_read }\n      \
         - { server: k, action: cluster_read, scope: { namespaces: [web] } }\n",
    )
    .await;
    // Before the bound, so that a fall through the schema is not hidden by it.
    let tools = list["tools"].as_array().expect("tools array");
    for (args, for_logs, for_metrics) in [
        (json!({ "server": "k" }), false, false),
        (json!({ "server": "k", "metric": "up" }), false, false),
        // No matcher at all stands for no namespace.
        (
            json!({ "server": "k", "matchers": [], "metric": "up" }),
            false,
            false,
        ),
        (json!({ "server": "k", "namespace": "web" }), true, false),
        (
            json!({ "server": "k", "namespace": "web", "metric": "up" }),
            true,
            true,
        ),
        (
            json!({ "server": "k", "matchers": [on_web()] }),
            true,
            false,
        ),
        (
            json!({ "server": "k", "matchers": [on_web()], "metric": "up" }),
            true,
            true,
        ),
    ] {
        assert_eq!(takes(tools, "logs_query", &args), for_logs, "logs {args}");
        let metrics = takes(tools, "metrics_query", &args);
        assert_eq!(metrics, for_metrics, "metrics {args}");
    }
    let size = list.to_string().len();
    assert_eq!(list["tools"].as_array().map(Vec::len), Some(19));
    assert!(size <= 23_000, "{size} bytes");
}

/// What cluster and mint grants add to the list above, and that they only add.
/// One grant per action on one server; the tools come in the actions' order.
#[tokio::test]
async fn cluster_caller_additions_match_fixture() {
    let grants = ["cluster_read", "cluster_act", "mint"]
        .map(|action| format!("      - {{ server: k, action: {action}, scope: cluster_wide }}\n"))
        .concat();
    let mut own = list_of_a_caller_with(&grants).await;
    let own_tools = own["tools"].as_array_mut().expect("tools array");

    let plain = spawn_offline(Config::default(), SERVICE_YAML).await;
    let shared = post(&plain, SERVICE_TOKEN, "tools/list").await;
    let shared_tools = shared["tools"].as_array().expect("tools array");
    let added = own_tools.split_off(shared_tools.len());
    assert_eq!(own_tools, shared_tools, "the database tools are unchanged");
    for tool in &added {
        let name = tool["name"].as_str().expect("tool name");
        let reads = tool["annotations"]["readOnlyHint"] == true;
        let expected = matches!(
            name,
            "k8s_get"
                | "k8s_logs"
                | "k8s_events"
                | "k8s_top"
                | "rollout_status"
                | "logs_query"
                | "metrics_query"
        );
        assert_eq!(reads, expected, "{name}");
    }
    for tool in &added {
        let schema = &tool["inputSchema"];
        // Some clients refuse a whole tool list for one of these.
        for keyword in ["oneOf", "anyOf", "allOf"] {
            assert!(schema.get(keyword).is_none(), "{}", tool["name"]);
        }
    }
    for (args, for_logs, for_metrics) in [
        (json!({ "server": "k" }), false, false),
        (json!({ "server": "k", "query": "q" }), true, true),
        (
            json!({ "server": "k", "query": "q", "since_seconds": 60, "limit": 1 }),
            true,
            true,
        ),
        (
            json!({ "server": "k", "query": "q", "matchers": [] }),
            false,
            false,
        ),
        (
            json!({ "server": "k", "query": "q", "namespace": "web" }),
            false,
            false,
        ),
        (json!({ "server": "k", "namespace": "web" }), true, false),
        (json!({ "server": "k", "metric": "up" }), false, false),
        // No matcher at all stands for no namespace.
        (
            json!({ "server": "k", "matchers": [], "metric": "up" }),
            false,
            false,
        ),
        (
            json!({ "server": "k", "namespace": "web", "metric": "up" }),
            true,
            true,
        ),
        (
            json!({ "server": "k", "matchers": [on_web()] }),
            true,
            false,
        ),
        (
            json!({ "server": "k", "matchers": [on_web()], "metric": "up" }),
            true,
            true,
        ),
    ] {
        assert_eq!(takes(&added, "logs_query", &args), for_logs, "logs {args}");
        let metrics = takes(&added, "metrics_query", &args);
        assert_eq!(metrics, for_metrics, "metrics {args}");
    }
    assert_matches_fixture(
        "tools_list_cluster_additions.json",
        &json!({ "tools": added }),
    );
}

/// The hints describe enforcement, so for a caller who may write (or who is
/// unknown, as here) the tools that can change something must never
/// claim to be read-only.
#[tokio::test]
async fn only_pure_reads_are_annotated_read_only() {
    let result = call("tools/list").await;
    let tools = result["tools"].as_array().expect("tools array");
    for tool in tools {
        let name = tool["name"].as_str().expect("tool name");
        let hints = &tool["annotations"];
        let mutating = matches!(
            name,
            "run_query" | "explain" | "cancel_query" | "advance_fence"
        );
        assert_eq!(hints["readOnlyHint"], !mutating, "{name}: {hints}");
        assert_eq!(hints["openWorldHint"], false, "{name}: {hints}");
        let destructive = mutating.then(|| json!(name == "run_query"));
        assert_eq!(
            hints["destructiveHint"],
            destructive.unwrap_or(Value::Null),
            "{name}: {hints}"
        );
        assert!(tool["title"].is_string(), "{name} has a title");
    }
}
