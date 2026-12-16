use serde_json::json;

use crate::cluster::{RUN, gateway, ok, settled, until, web, web_pods};

const VALUE: &str = "k3s-canary-secret-value";
const ENCODED: &str = "azNzLWNhbmFyeS1zZWNyZXQtdmFsdWU=";

#[tokio::test]
#[ignore = "needs a cluster: bin/test-k8s"]
async fn secrets_and_config_maps_answer_key_names_only() {
    let agent = gateway("cluster_wide").await;
    let one = web(json!({ "resource": "secrets", "name": "db" }));
    let every = json!({ "server": "k", "resource": "secrets" });
    let map = web(json!({ "resource": "configmaps", "name": "settings" }));
    for args in [one, web(json!({ "resource": "secrets" })), every, map] {
        let text = ok(&agent, "k8s_get", args).await.to_string();
        assert!(text.contains("\"password\""), "{text}");
        assert!(!text.contains(VALUE) && !text.contains(ENCODED), "{text}");
        assert!(!text.contains("managedFields"), "{text}");
    }
}

#[tokio::test]
#[ignore = "needs a cluster: bin/test-k8s"]
async fn a_workload_can_be_followed() {
    let agent = gateway("{ namespaces: [web] }").await;
    settled(&agent).await;
    let pod = web_pods(&agent).await.remove(0);
    let logs = ok(&agent, "k8s_logs", web(json!({ "pod": pod }))).await;
    assert!(
        logs["log"]
            .as_str()
            .unwrap()
            .trim_end()
            .ends_with("started"),
        "{logs}"
    );
    let events = ok(&agent, "k8s_events", web(json!({}))).await;
    assert!(!events["events"].as_array().unwrap().is_empty(), "{events}");
    // metrics-server starts after the workload and samples every 15 s.
    let top = until(&agent, "k8s_top", web(json!({})), |body| {
        !body["usage"].as_array().unwrap().is_empty()
    })
    .await;
    assert!(
        top["usage"][0]["containers"][0]["usage"]["memory"].is_string(),
        "{top}"
    );
}

#[tokio::test]
#[ignore = "needs a cluster: bin/test-k8s"]
async fn discovery_decides_what_a_resource_is() {
    let agent = gateway("cluster_wide").await;
    let nodes = ok(
        &agent,
        "k8s_get",
        json!({ "server": "k", "resource": "nodes" }),
    )
    .await;
    assert_eq!(nodes["kind"], "Node");
    for (args, expected) in [
        (web(json!({ "resource": "nodes" })), "invalid_arguments"),
        (web(json!({ "resource": "widgets" })), "not_found"),
        (
            web(json!({ "resource": "pods", "name": "nope" })),
            "not_found",
        ),
        (
            json!({ "server": "k", "resource": "pods", "name": "bare" }),
            "invalid_arguments",
        ),
        // The gateway's RBAC does not cover it.
        (
            web(json!({ "resource": "roles", "api_version": "rbac.authorization.k8s.io/v1" })),
            "permission_denied",
        ),
    ] {
        let (code, body) = agent.call(RUN, "k8s_get", args.clone()).await;
        assert_eq!(code, expected, "{args}: {body}");
    }
}

/// Page by page, every pod once: the token the API server gave is the one it
/// takes back.
#[tokio::test]
#[ignore = "needs a cluster: bin/test-k8s"]
async fn a_list_is_read_to_its_end_call_by_call() {
    let agent = gateway("cluster_wide").await;
    let mut args = json!({ "server": "k", "resource": "namespaces", "limit": 2 });
    let mut names = Vec::new();
    loop {
        let page = ok(&agent, "k8s_get", args.clone()).await;
        let items = page["items"].as_array().unwrap();
        assert!((1..=2).contains(&items.len()), "{page}");
        names.extend(items.iter().map(|i| i["metadata"]["name"].to_string()));
        assert_eq!(page["truncated"], page.get("continue").is_some(), "{page}");
        match page.get("continue") {
            Some(next) => args["continue"] = next.clone(),
            None => break,
        }
    }
    let all = ok(
        &agent,
        "k8s_get",
        json!({ "server": "k", "resource": "namespaces" }),
    )
    .await;
    assert_eq!(names.len(), all["items"].as_array().unwrap().len());
    assert!(
        names.len() > 4 && names.contains(&"\"web\"".to_owned()),
        "{names:?}"
    );
}

#[tokio::test]
#[ignore = "needs a cluster: bin/test-k8s"]
async fn a_partitioned_and_a_daemon_rollout_are_judged_by_their_own_rules() {
    let agent = gateway("{ namespaces: [web] }").await;
    for (kind, name, to_update) in [("statefulset", "parted", 1), ("daemonset", "surging", 1)] {
        let args = web(json!({ "kind": kind, "name": name }));
        let body = until(&agent, "rollout_status", args, |b| b["complete"] == true).await;
        assert_eq!(body["to_update"], to_update, "{body}");
        assert_eq!(body["total"], body["desired"], "{body}");
    }
}

/// `get` on a proxy subresource reaches into pods and nodes.
#[tokio::test]
#[ignore = "needs a cluster: bin/test-k8s"]
async fn the_gateways_own_token_opens_no_tunnel() {
    let token = std::fs::read_to_string(std::env::var("TARGET_K8S_TOKEN_FILE").unwrap()).unwrap();
    let agent = gateway("cluster_wide").await;
    let nodes = ok(
        &agent,
        "k8s_get",
        json!({ "server": "k", "resource": "nodes" }),
    )
    .await;
    let node = nodes["items"][0]["metadata"]["name"].as_str().unwrap();
    for path in [
        format!("/api/v1/nodes/{node}/proxy/metrics"),
        "/api/v1/namespaces/web/pods/bare/proxy/".to_owned(),
        "/api/v1/namespaces/web/pods/bare/portforward".to_owned(),
        "/api/v1/namespaces/default/services/https:kubernetes:443/proxy/".to_owned(),
    ] {
        let status = crate::mint::as_token(token.trim(), &path).await;
        assert_eq!(status, 403, "{path}");
    }
}
