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
        // Manifest text in a spelling of its own, and values that are plain.
        "/api/v1/namespaces/web/configmaps" => {
            let text = format!("kind: >-\n  Secret\nstringData:\n  password: {VALUE}\n");
            let data = json!({ "all.yaml": text, "password": VALUE });
            let map = json!({ "metadata": { "name": "c" }, "data": data });
            (200, json!({ "items": [map] }))
        }
        // Objects of another kind that carry Secrets inside.
        "/apis/apps/v1/namespaces/web/deployments" => {
            let mut bare = secret();
            bare.as_object_mut().unwrap().remove("kind");
            let nested =
                json!({ "kind": "List", "metadata": { "copy": secret() }, "items": [bare] });
            let object = json!({ "metadata": { "name": "bundle" }, "spec": nested });
            (200, json!({ "items": [object] }))
        }
        "/api/v1/namespaces/web/events" => events(&seen.query),
        "/apis/apps/v1/namespaces/web/daemonsets/surging" => (
            200,
            json!({
                "metadata": { "uid": "ds", "generation": 1 },
                "spec": { "selector": { "matchLabels": { "app": "surging" } },
                          "updateStrategy": { "rollingUpdate": { "maxSurge": 1 } } },
                "status": { "observedGeneration": 1, "desiredNumberScheduled": 1,
                            "updatedNumberScheduled": 1, "numberAvailable": 1 },
            }),
        ),
        "/api/v1/namespaces/web/pods" if seen.query.contains("surging") => {
            let pod = json!({ "metadata": { "ownerReferences": [{ "uid": "ds" }] } });
            (200, json!({ "items": [pod, pod] }))
        }
        "/api/v1/namespaces/web/pods" if seen.query.contains("paged") => paged_pods(&seen.query),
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
        "/prom/api/v1/query" if seen.query.contains("misconfigured") => (200, json!({})),
        "/prom/api/v1/query" | "/prom/api/v1/query_range" => {
            let series = json!({ "metric": {}, "value": [1, "2"] });
            (
                200,
                json!({ "data": { "resultType": "vector", "result": [series, series] } }),
            )
        }
        _ => (404, json!({})),
    }
}

/// 501 events in two pages; the newest is the last, half a second after one
/// whose time has no fraction.
fn events(query: &str) -> (u16, Value) {
    let event = |at: &str, reason: &str| json!({ "lastTimestamp": at, "reason": reason });
    if query.contains("continue=page-2") {
        let newest = event("2026-01-02T12:00:00.500000Z", "newest");
        return (200, json!({ "items": [newest] }));
    }
    let mut page = vec![event("2026-01-01T00:00:00Z", "old"); 499];
    page.push(event("2026-01-02T12:00:00Z", "second"));
    (
        200,
        json!({ "items": page, "metadata": { "continue": "page-2" } }),
    )
}

/// Three pods, two to a page whatever the limit.
fn paged_pods(query: &str) -> (u16, Value) {
    let pod = |name: &str| json!({ "metadata": { "name": name } });
    if query.contains("heavy") {
        let heavy = json!({ "metadata": { "name": "h" }, "status": "x".repeat(600 * 1024) });
        (
            200,
            json!({ "items": [heavy, heavy], "metadata": { "continue": "past-both" } }),
        )
    } else if query.contains("continue=expired") {
        status(410, VALUE)
    } else if query.contains("continue=next") {
        (200, json!({ "items": [pod("c")] }))
    } else {
        (
            200,
            json!({ "items": [pod("a"), pod("b")], "metadata": { "continue": "next" } }),
        )
    }
}

/// The value of `name` in the query string of `seen`.
fn param(seen: &Seen, name: &str) -> Option<String> {
    url::form_urlencoded::parse(seen.query.as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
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
        ("deployments", None),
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
    assert_eq!(
        param(&seen[0], "query").as_deref(),
        Some(r#"{namespace="web"} |= "x\"} or {namespace=\"other""#)
    );
    // The grant's row_limit; one more series tells whether any was left out.
    assert_eq!(param(&seen[0], "limit").as_deref(), Some("7"));
    assert_eq!(param(&seen[1], "limit").as_deref(), Some("8"));
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

/// 200 with another shape is not "no match", and a query of both modes would
/// run without half of what was asked.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_metrics_query_is_one_mode_and_its_answer_a_real_one() {
    let (stub, agent) = booted(GRANT).await;
    let call = |mut args: Value| {
        args["server"] = "k".into();
        agent.call(None, "metrics_query", args)
    };
    let matchers = json!([{ "label": "job", "value": "web" }]);
    for part in [
        json!({ "matchers": matchers }),
        json!({ "function": "rate" }),
        json!({ "window_seconds": 60 }),
        json!({ "aggregate": "sum" }),
        json!({ "by": ["pod"] }),
        json!({ "metric": "up" }),
    ] {
        let mut args = part.clone();
        args["query"] = "up".into();
        let (code, body) = call(args).await;
        assert_eq!(code, "invalid_arguments", "{part}: {body}");
    }
    assert!(stub.seen().is_empty(), "{:?}", stub.seen());

    let (code, body) = call(json!({ "query": "misconfigured" })).await;
    assert_eq!(code, "internal", "{body}");
    let range = json!({ "query": "up", "since_seconds": 500, "step_seconds": 1, "limit": 1 });
    let (code, body) = call(range).await;
    assert_eq!(
        (code.as_str(), &body["truncated"]),
        ("ok", &json!(true)),
        "{body}"
    );
    assert_eq!(body["series"].as_array().unwrap().len(), 1);
    let sent = stub.seen().pop().unwrap();
    assert_eq!(param(&sent, "step").as_deref(), Some("2"));
    assert_eq!(param(&sent, "limit").as_deref(), Some("2"));
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

/// The API pages by name, so the newest event may be on any page.
#[tokio::test]
#[serial_test::parallel(world)]
async fn the_newest_event_is_found_on_a_later_page() {
    let (_stub, agent) = booted(GRANT).await;
    let args = json!({ "server": "k", "namespace": "web", "limit": 2 });
    let (code, body) = agent.call(None, "k8s_events", args).await;
    assert_eq!(code, "ok", "{body}");
    let reasons: Vec<_> = body["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| &e["reason"])
        .collect();
    assert_eq!(reasons, ["newest", "second"]);
    assert_eq!(
        (&body["truncated"], &body["scan_complete"]),
        (&json!(true), &json!(true))
    );
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_surge_is_not_complete_while_both_pods_are_there() {
    let (_stub, agent) = booted(GRANT).await;
    let args = json!({ "server": "k", "namespace": "web", "kind": "daemonset", "name": "surging" });
    let (code, body) = agent.call(None, "rollout_status", args).await;
    assert_eq!(
        (code.as_str(), &body["complete"]),
        ("ok", &json!(false)),
        "{body}"
    );
    assert_eq!(body["total"], 2);
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_list_is_read_to_its_end_call_by_call() {
    let (stub, agent) = booted(GRANT).await;
    let names = |body: &Value| -> Vec<String> {
        let items = body["items"].as_array().unwrap().iter();
        items
            .map(|i| i["metadata"]["name"].as_str().unwrap().to_owned())
            .collect()
    };
    let mut args = get("pods", None);
    args["limit"] = json!(2);
    args["label_selector"] = json!("app=paged");
    let (_, first) = agent.call(None, "k8s_get", args.clone()).await;
    assert_eq!(names(&first), ["a", "b"]);
    assert_eq!(
        (&first["truncated"], &first["continue"]),
        (&json!(true), &json!("next"))
    );
    assert_eq!(stub.seen()[1].query, "limit=2&labelSelector=app%3Dpaged");

    args["continue"] = first["continue"].clone();
    let (_, rest) = agent.call(None, "k8s_get", args.clone()).await;
    assert_eq!(names(&rest), ["c"]);
    assert_eq!(
        (&rest["truncated"], rest.get("continue")),
        (&json!(false), None)
    );

    // A short page is not the end of the list.
    args.as_object_mut().unwrap().remove("continue");
    args["limit"] = json!(3);
    let (_, whole) = agent.call(None, "k8s_get", args.clone()).await;
    assert_eq!(names(&whole), ["a", "b", "c"]);

    // The token leads past what did not fit in the answer, so it is no use.
    let mut heavy = args.clone();
    heavy["field_selector"] = "heavy".into();
    heavy["limit"] = json!(2);
    let (_, body) = agent.call(None, "k8s_get", heavy).await;
    assert_eq!((names(&body).len(), &body["truncated"]), (1, &json!(true)));
    assert!(body.get("continue").is_none());
    assert_eq!(body["hint"], "1 MiB holds 1 of these; send that as `limit`");

    args["continue"] = "expired".into();
    let (code, body) = agent.call(None, "k8s_get", args).await;
    assert_eq!(code, "invalid_arguments", "{body}");
    assert!(
        body["message"].as_str().unwrap().contains("expired"),
        "{body}"
    );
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
