//! What the cluster tools refuse, against a stub cluster: an argument that
//! would be dropped is named instead, and no next step leads back to the same
//! refusal.

use serde_json::{Value, json};

use crate::common::agent::{AgentGateway, boot};
use crate::common::cleanup::delete_audit_calls;
use crate::common::cluster_stub::{ClusterStub, Seen};

const RUN: Option<&str> = Some("run-1");

fn cluster(seen: &Seen) -> (u16, Value) {
    match seen.path.as_str() {
        "/moved/loki/api/v1/query_range" => (302, json!({ "location": "/login" })),
        "/locked/loki/api/v1/query_range" => (401, json!({})),
        "/loki/loki/api/v1/query_range" => (200, long_lines(&seen.query)),
        // Every object, whatever `limit` says.
        path if path.starts_with("/apis/metrics.k8s.io/") => {
            (200, json!("x".repeat(9 * 1024 * 1024)))
        }
        _ => (200, json!({})),
    }
}

/// As many lines of 4 KiB as asked for.
fn long_lines(query: &str) -> Value {
    let mut pairs = url::form_urlencoded::parse(query.as_bytes());
    let (_, limit) = pairs.find(|(key, _)| key == "limit").expect("a limit");
    let line = "x".repeat(4 * 1024);
    let values: Vec<Value> = (0..limit.parse::<u32>().expect("a number"))
        .map(|n| json!([(9000 - n).to_string(), line]))
        .collect();
    let streams = json!([{ "stream": { "pod": "a" }, "values": values }]);
    json!({ "data": { "resultType": "streams", "result": streams } })
}

/// Server `k` with every grant on all of it, and its two backends.
async fn booted() -> (ClusterStub, AgentGateway) {
    let stub = ClusterStub::spawn(cluster).await;
    let loki = format!("loki_url: https://{}/loki", stub.addr);
    let prometheus = format!("prometheus_url: https://{}/prom", stub.addr);
    let grants: String = ["cluster_read", "mint"]
        .map(|action| grant("k", action))
        .concat();
    let agent = boot(&stub.server_yaml("k", &[&loki, &prometheus]), &grants).await;
    (stub, agent)
}

fn grant(server: &str, action: &str) -> String {
    format!("      - {{ server: {server}, action: {action}, scope: cluster_wide }}\n")
}

/// By name, so that the caller knows what to change, and before the cluster is
/// asked anything.
#[tokio::test]
#[serial_test::parallel(world)]
async fn an_argument_the_call_cannot_use_is_named() {
    let (stub, agent) = booted().await;
    let up = |more: Value| {
        let mut args = json!({ "namespace": "web", "metric": "up" });
        args.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        ("metrics_query", args)
    };
    let pod = |argument: &str| {
        let mut args = json!({ "namespace": "web", "resource": "pods", "name": "a" });
        args[argument] = "app=db".into();
        ("k8s_get", args)
    };
    let mint = |namespace: &str, secret: &str| {
        let args = json!({ "namespace": namespace, "secret": secret, "key": "password" });
        ("mint_secret", args)
    };
    for ((tool, mut args), named) in [
        (up(json!({ "window_seconds": 300 })), "`function`"),
        (up(json!({ "step_seconds": 60 })), "`since_seconds`"),
        (
            (
                "metrics_query",
                json!({ "query": "up", "step_seconds": 60 }),
            ),
            "`since_seconds`",
        ),
        (up(json!({ "aggregate": "sum", "by": [""] })), "`by`"),
        (pod("label_selector"), "`label_selector`"),
        (pod("field_selector"), "`field_selector`"),
        (pod("continue"), "`continue`"),
        (mint("*", "db"), "`namespace`"),
        (mint("web", "not a name"), "`secret`"),
    ] {
        args["server"] = "k".into();
        let (code, body) = agent.call(RUN, tool, args.clone()).await;
        assert_eq!(code, "invalid_arguments", "{tool} {args}: {body}");
        let message = body["message"].as_str().unwrap();
        assert!(message.contains(named), "{tool} {args}: {message}");
    }
    assert!(stub.seen().is_empty(), "{:?}", stub.seen());
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

/// A login page in front of Loki answers every call alike.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_backend_only_the_operator_can_mend_is_not_called_transient() {
    let stub = ClusterStub::spawn(cluster).await;
    let server = |name: &str| {
        let loki = format!("loki_url: https://{}/{name}", stub.addr);
        stub.server_yaml(name, &[&loki])
    };
    let servers = ["moved", "locked"].map(server).concat();
    let grants = ["moved", "locked"].map(|name| grant(name, "cluster_read"));
    let agent = boot(&servers, &grants.concat()).await;
    for (server, expected) in [("moved", "not_found"), ("locked", "permission_denied")] {
        let args = json!({ "server": server, "namespace": "web" });
        let (code, body) = agent.call(None, "logs_query", args).await;
        assert_eq!(code, expected, "{body}");
        assert_eq!(body["retryable"], false, "{body}");
        assert!(
            body["hint"].as_str().unwrap().contains("operator"),
            "{body}"
        );
        // What a Loki with tenants answers a request that names none.
        let names_the_key = body["message"].as_str().unwrap().contains("`loki_tenant`");
        assert_eq!(names_the_key, server == "locked", "{body}");
    }
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

/// LogQL takes a log query in parentheses too.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_log_query_in_parentheses_is_asked_again_for_fewer_lines() {
    let (stub, agent) = booted().await;
    let args = json!({ "server": "k", "query": "({app=\"web\"} |= \"x\")", "limit": 1200 });
    let (code, body) = agent.call(None, "logs_query", args).await;
    assert_eq!(code, "ok", "{}", body["message"]);
    assert_eq!(body["truncated"], true);
    assert_eq!(body["lines"][0]["ts_ns"], "9000");
    assert_eq!(stub.seen().len(), 2);
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

/// "Pass one `namespace`" helps only a call about the pods of all of them.
#[tokio::test]
#[serial_test::parallel(world)]
async fn too_much_usage_is_not_answered_with_the_call_just_made() {
    let (_stub, agent) = booted().await;
    for (args, narrower) in [
        (json!({ "server": "k" }), true),
        (json!({ "server": "k", "namespace": "web" }), false),
        (json!({ "server": "k", "resource": "nodes" }), false),
    ] {
        let (code, body) = agent.call(None, "k8s_top", args.clone()).await;
        assert_eq!(code, "invalid_arguments", "{args}: {body}");
        let message = body["message"].as_str().unwrap();
        assert_eq!(
            message.contains("`namespace`"),
            narrower,
            "{args}: {message}"
        );
    }
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn the_servers_that_have_a_backend_are_cut_and_counted() {
    let stub = ClusterStub::spawn(cluster).await;
    let mut servers = stub.server_yaml("bare", &[]);
    let mut grants = grant("bare", "cluster_read");
    for n in 0..23 {
        let loki = format!("loki_url: https://{}/loki-{n}", stub.addr);
        servers.push_str(&stub.server_yaml(&format!("k-{n}"), &[&loki]));
        grants.push_str(&grant(&format!("k-{n}"), "cluster_read"));
    }
    let agent = boot(&servers, &grants).await;
    let args = json!({ "server": "bare", "namespace": "web" });
    let (code, body) = agent.call(None, "logs_query", args).await;
    assert_eq!(code, "unsupported_backend", "{body}");
    let message = body["message"].as_str().unwrap();
    assert!(message.ends_with("k-19 and 3 more"), "{message}");
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}
