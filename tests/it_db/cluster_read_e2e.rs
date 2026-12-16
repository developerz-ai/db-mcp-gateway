//! The read tools against a stub cluster: no Secret value comes back by any
//! road, no text the cluster wrote about a refusal does, and the gateway's
//! token goes where it belongs.

use base64::Engine;
use serde_json::{Value, json};

use crate::common::agent::{AgentGateway, boot};
use crate::common::cleanup::delete_audit_calls;
use crate::common::cluster_stub::{ClusterStub, GATEWAY_TOKEN, Seen, status};

const VALUE: &str = "canary-9f1c-secret-value";
const GRANT: &str = "      - { server: k, action: cluster_read, scope: cluster_wide }\n";

fn encoded() -> String {
    base64::engine::general_purpose::STANDARD.encode(VALUE)
}

fn secret() -> Value {
    json!({
        "apiVersion": "v1", "kind": "Secret", "type": "Opaque",
        "metadata": {
            "name": "db", "namespace": "web",
            "annotations": { "kubectl.kubernetes.io/last-applied-configuration":
                format!("{{\"data\":{{\"password\":\"{}\"}}}}", encoded()) },
            "managedFields": [{ "fieldsV1": { "f:stringData": VALUE } }],
        },
        "data": { "password": encoded() },
    })
}

fn objects(seen: &Seen) -> (u16, Value) {
    match seen.path.as_str() {
        "/api/v1/namespaces/web/secrets/db" => (200, secret()),
        // A list's items carry no `kind` of their own.
        "/api/v1/namespaces/web/secrets" => {
            let mut item = secret();
            item.as_object_mut().unwrap().remove("kind");
            (200, json!({ "kind": "SecretList", "items": [item] }))
        }
        // An object of another kind that carries a Secret inside.
        "/api/v1/namespaces/web/configmaps" => {
            let bundle = json!({
                "kind": "ConfigMap",
                "metadata": { "name": "bundle" },
                "embedded": { "kind": "List", "items": [secret()] },
            });
            (
                200,
                json!({ "items": [bundle], "metadata": { "continue": "more" } }),
            )
        }
        // A server that pays no attention to `limit`, as the metrics API.
        "/api/v1/namespaces/web/pods" => {
            let pod = json!({ "metadata": { "name": "p" } });
            (200, json!({ "items": [pod, pod, pod] }))
        }
        "/api/v1/namespaces/web/pods/a" => status(403, VALUE),
        "/api/v1/namespaces/web/pods/b" => status(500, VALUE),
        "/api/v1/namespaces/web/pods/c" => (200, json!(format!("not json {VALUE}"))),
        "/api/v1/namespaces/web/pods/d" => status(401, VALUE),
        "/api/v1/namespaces/web/pods/e" => (302, json!({ "location": "/api/v1/moved" })),
        "/api/v1/namespaces/web/pods/a/log" => (200, json!("one\ntwo\n")),
        "/loki/loki/api/v1/query_range" => (
            200,
            json!({ "data": { "resultType": "streams", "result": [
                { "stream": { "pod": "a" }, "values": [["1", "hello"]] },
            ]}}),
        ),
        "/prom/api/v1/query" => (
            200,
            json!({ "data": { "resultType": "vector", "result": [{ "value": [1, "2"] }] } }),
        ),
        _ => (404, json!({})),
    }
}

async fn booted(grant: &str) -> (ClusterStub, AgentGateway) {
    let stub = ClusterStub::spawn(objects).await;
    let loki = format!("loki_url: https://{}/loki", stub.addr);
    let prometheus = format!("prometheus_url: https://{}/prom/", stub.addr);
    let agent = boot(&stub.server_yaml("k", &[&loki, &prometheus]), grant).await;
    (stub, agent)
}

fn get(resource: &str, name: Option<&str>) -> Value {
    json!({ "server": "k", "namespace": "web", "resource": resource, "name": name })
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn no_road_returns_a_secret_value() {
    let (_stub, agent) = booted(GRANT).await;
    for (resource, name) in [
        ("secrets", Some("db")),
        ("secrets", None),
        ("configmaps", None),
    ] {
        let (code, body) = agent.call(None, "k8s_get", get(resource, name)).await;
        assert_eq!(code, "ok", "{body}");
        let text = body.to_string();
        assert!(
            !text.contains(VALUE) && !text.contains(&encoded()),
            "{resource}: {text}"
        );
        assert!(
            text.contains("data_keys") && text.contains("password"),
            "{text}"
        );
    }
    let stored = agent.stored_text().await;
    assert!(!stored.contains(VALUE) && !stored.contains(&encoded()));
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

/// The API server's refusals quote what they refuse.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_failure_answers_its_code_and_none_of_the_clusters_words() {
    let (stub, agent) = booted(GRANT).await;
    for (pod, expected) in [
        ("a", "permission_denied"),
        ("b", "unavailable"),
        ("c", "internal"),
        ("d", "unavailable"),
        ("e", "unavailable"),
        ("missing", "not_found"),
    ] {
        let (code, body) = agent.call(None, "k8s_get", get("pods", Some(pod))).await;
        assert_eq!(code, expected, "{pod}: {body}");
        assert!(!body.to_string().contains(VALUE), "{body}");
        assert!(body["hint"].is_string(), "{body}");
    }
    assert!(
        stub.seen().iter().all(|s| s.path != "/api/v1/moved"),
        "a redirect was followed"
    );
    let stored = agent.stored_text().await;
    assert!(!stored.contains(VALUE) && !stored.contains(GATEWAY_TOKEN));
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_rotated_token_is_used_at_once() {
    let (stub, agent) = booted(GRANT).await;
    let logs = json!({ "server": "k", "namespace": "web", "pod": "a" });
    agent.call(None, "k8s_logs", logs.clone()).await;
    stub.set_token("gateway-own-token-2");
    let (code, body) = agent.call(None, "k8s_logs", logs).await;
    assert_eq!((code.as_str(), &body["log"]), ("ok", &json!("one\ntwo\n")));
    let sent: Vec<_> = stub
        .seen()
        .into_iter()
        .filter_map(|s| s.authorization)
        .collect();
    assert_eq!(
        sent,
        ["Bearer gateway-own-token-1", "Bearer gateway-own-token-2"]
    );
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

/// Another CA: the handshake fails, so the token is never sent.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_server_of_another_ca_gets_nothing() {
    let (stub, agent) = booted(GRANT).await;
    let other = ClusterStub::spawn(objects).await;
    std::fs::copy(other.ca_file(), stub.ca_file()).unwrap();
    let (code, body) = agent.call(None, "k8s_get", get("pods", None)).await;
    assert_eq!(code, "unavailable", "{body}");
    assert!(stub.seen().is_empty());
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

/// The namespace is in the query the backend gets, and the cluster token is
/// not in the request.
#[tokio::test]
#[serial_test::parallel(world)]
async fn backend_queries_are_confined_and_carry_no_token() {
    let grant = "      - { server: k, action: cluster_read, scope: { namespaces: [web] }, \
                 constraints: { row_limit: 7 } }\n";
    let (stub, agent) = booted(grant).await;
    let logs = json!({
        "server": "k", "namespace": "web", "contains": ["x\"} or {namespace=\"other"],
        "limit": 5000,
    });
    let (code, body) = agent.call(None, "logs_query", logs).await;
    assert_eq!(
        (code.as_str(), &body["lines"][0]["line"]),
        ("ok", &json!("hello")),
        "{body}"
    );
    let metrics = json!({ "server": "k", "namespace": "web", "metric": "up", "function": "rate" });
    let (code, body) = agent.call(None, "metrics_query", metrics).await;
    assert_eq!(code, "ok", "{body}");
    assert_eq!(
        body["query"],
        r#"rate(up{namespace="web",exported_namespace=~"|web"}[300s])"#
    );

    let seen = stub.seen();
    assert_eq!(seen.len(), 2);
    assert!(seen.iter().all(|s| s.authorization.is_none()), "{seen:?}");
    let query: Vec<(String, String)> = url::form_urlencoded::parse(seen[0].query.as_bytes())
        .into_owned()
        .collect();
    let param = |name: &str| query.iter().find(|(k, _)| k == name).unwrap().1.clone();
    assert_eq!(
        param("query"),
        r#"{namespace="web"} |= "x\"} or {namespace=\"other""#
    );
    assert_eq!(param("limit"), "7", "the grant's row_limit");
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_list_says_when_there_is_more() {
    let (stub, agent) = booted(GRANT).await;
    let mut args = get("configmaps", None);
    args["limit"] = json!(3);
    args["label_selector"] = json!("app=web");
    let (_, body) = agent.call(None, "k8s_get", args).await;
    assert_eq!(body["truncated"], true, "{body}");
    assert_eq!(stub.seen()[1].query, "limit=3&labelSelector=app%3Dweb");
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

/// To the API server `limit=0` means no limit.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_zero_limit_is_refused_and_no_answer_passes_the_limit() {
    let (stub, agent) = booted(GRANT).await;
    let mut sent = Vec::new();
    for (tool, key, args) in [
        ("k8s_get", "limit", json!({ "resource": "pods" })),
        ("k8s_events", "limit", json!({})),
        ("k8s_top", "limit", json!({})),
        ("k8s_logs", "tail_lines", json!({ "pod": "a" })),
        ("logs_query", "limit", json!({})),
        ("metrics_query", "limit", json!({ "metric": "up" })),
        (
            "metrics_query",
            "step_seconds",
            json!({ "metric": "up", "since_seconds": 60 }),
        ),
    ] {
        let mut args = args;
        args["server"] = "k".into();
        args["namespace"] = "web".into();
        args[key] = json!(0);
        let (code, _) = agent.call(None, tool, args).await;
        if code != "invalid_arguments" {
            sent.push(format!("{tool} {key}: {code}"));
        }
    }
    assert!(sent.is_empty(), "{sent:?}");
    assert!(stub.seen().is_empty());

    let mut args = get("pods", None);
    args["limit"] = json!(2);
    let (_, body) = agent.call(None, "k8s_get", args).await;
    assert_eq!(body["items"].as_array().unwrap().len(), 2, "{body}");
    assert_eq!(body["truncated"], true);
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}
