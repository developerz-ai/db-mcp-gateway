use serde_json::json;

use crate::cluster::{RUN, gateway, ok, settled, until, web, web_pods};

const VALUE: &str = "k3s-canary-secret-value";
const ENCODED: &str = "azNzLWNhbmFyeS1zZWNyZXQtdmFsdWU=";

#[tokio::test]
#[ignore = "needs a cluster: bin/test-k8s"]
async fn secrets_answer_key_names_only() {
    let agent = gateway("cluster_wide").await;
    let one = web(json!({ "resource": "secrets", "name": "db" }));
    let every = json!({ "server": "k", "resource": "secrets" });
    for args in [one, web(json!({ "resource": "secrets" })), every] {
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
    let page = ok(
        &agent,
        "k8s_get",
        json!({ "server": "k", "resource": "pods", "limit": 1 }),
    )
    .await;
    assert_eq!(
        (page["items"].as_array().unwrap().len(), &page["truncated"]),
        (1, &json!(true))
    );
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
