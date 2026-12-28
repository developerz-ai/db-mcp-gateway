use serde_json::json;

use crate::cluster::{RUN, gateway, ok, settled, until, web, web_pods};

const VALUE: &str = "k3s-canary-secret-value";
const ENCODED: &str = "azNzLWNhbmFyeS1zZWNyZXQtdmFsdWU=";

#[tokio::test]
#[ignore = "needs a cluster: bin/test-k8s"]
async fn secrets_and_config_maps_answer_key_names_only() {
    let agent = gateway("cluster_wide").await;
    let one = web(json!({ "resource": "secrets", "name": "db" }));
    let map = web(json!({ "resource": "configmaps", "name": "settings" }));
    for args in [one, map] {
        let text = ok(&agent, "k8s_get", args).await.to_string();
        assert!(text.contains("\"password\""), "{text}");
        assert!(!text.contains(VALUE) && !text.contains(ENCODED), "{text}");
        assert!(!text.contains("managedFields"), "{text}");
    }
    let every = json!({ "server": "k", "resource": "secrets" });
    for args in [web(json!({ "resource": "secrets" })), every] {
        let (code, body) = agent.call(RUN, "k8s_get", args).await;
        assert_eq!(code, "invalid_arguments", "{body}");
    }
}

/// A Deployment's command and annotation values are on no allowlist; its
/// image and its annotations' names are.
#[tokio::test]
#[ignore = "needs a cluster: bin/test-k8s"]
async fn what_is_off_the_allowlist_is_absent() {
    let agent = gateway("{ namespaces: [web] }").await;
    let args = web(json!({ "resource": "deployments", "name": "web" }));
    let object = ok(&agent, "k8s_get", args).await["object"].clone();
    let container = &object["spec"]["template"]["spec"]["containers"][0];
    assert!(container.get("command").is_none(), "{container}");
    assert!(container["image"].as_str().unwrap().starts_with("busybox"));
    let metadata = &object["metadata"];
    assert!(metadata.get("annotations").is_none(), "{metadata}");
    assert!(metadata["annotation_keys"].is_array(), "{metadata}");
    assert!(metadata["generation"].is_number(), "{metadata}");
    assert!(object["status"]["replicas"].is_number(), "{object}");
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
async fn only_the_served_kinds_are_read() {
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
        (web(json!({ "resource": "widgets" })), "invalid_arguments"),
        (web(json!({ "resource": "roles" })), "invalid_arguments"),
        (
            web(json!({ "resource": "pods", "name": "nope" })),
            "not_found",
        ),
        (
            json!({ "server": "k", "resource": "pods", "name": "bare" }),
            "invalid_arguments",
        ),
    ] {
        let (code, body) = agent.call(RUN, "k8s_get", args.clone()).await;
        assert_eq!(code, expected, "{args}: {body}");
    }
}

/// The API server answers a list of names alone when asked for one.
#[tokio::test]
#[ignore = "needs a cluster: bin/test-k8s"]
async fn a_name_that_is_not_there_is_answered_with_those_like_it() {
    let agent = gateway("{ namespaces: [web] }").await;
    for (tool, args, near) in [
        (
            "k8s_get",
            json!({ "resource": "pods", "name": "chaty" }),
            json!(["chatty"]),
        ),
        (
            "rollout_status",
            json!({ "name": "stalledd" }),
            json!(["stalled"]),
        ),
        (
            "k8s_get",
            json!({ "resource": "secrets", "name": "dbs" }),
            json!(null),
        ),
    ] {
        let (code, body) = agent.call(RUN, tool, web(args.clone())).await;
        assert_eq!(code, "not_found", "{tool} {args}: {body}");
        assert_eq!(body["near_misses"], near, "{tool} {args}: {body}");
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

/// The controller gave the Deployment five seconds and stopped trying: a
/// verdict as final as `complete`.
#[tokio::test]
#[ignore = "needs a cluster: bin/test-k8s"]
async fn a_rollout_past_its_deadline_has_failed() {
    let agent = gateway("{ namespaces: [web] }").await;
    let status = web(json!({ "name": "stalled" }));
    let failed = until(&agent, "rollout_status", status, |b| b["failed"] == true).await;
    assert_eq!(failed["complete"], false, "{failed}");
}

/// The API server answers each of these 400 with words the gateway does not
/// pass on, so its own have to name the argument.
#[tokio::test]
#[ignore = "needs a cluster: bin/test-k8s"]
async fn a_request_the_api_refuses_is_answered_with_what_to_check() {
    let agent = gateway("{ namespaces: [web] }").await;
    settled(&agent).await;
    let pod = web_pods(&agent).await.remove(0);
    for (tool, args, named) in [
        (
            "k8s_get",
            json!({ "resource": "pods", "label_selector": "app in (" }),
            "`label_selector`",
        ),
        (
            "k8s_get",
            json!({ "resource": "pods", "field_selector": "spec.nope=1" }),
            "`field_selector`",
        ),
        (
            "k8s_get",
            json!({ "resource": "pods", "continue": "not-a-token" }),
            "`continue`",
        ),
        (
            "k8s_logs",
            json!({ "pod": pod, "previous": true }),
            "`previous`",
        ),
        (
            "k8s_logs",
            json!({ "pod": pod, "container": "nope" }),
            "`container`",
        ),
    ] {
        let (code, body) = agent.call(RUN, tool, web(args.clone())).await;
        assert_eq!(code, "invalid_arguments", "{tool} {args}: {body}");
        let message = body["message"].as_str().unwrap();
        assert!(message.contains(named), "{tool} {args}: {message}");
    }
}

/// The kind in the caller's words, and the notice that what it reads is data.
#[tokio::test]
#[ignore = "needs a cluster: bin/test-k8s"]
async fn a_kind_is_read_by_its_own_name_and_marked_as_data() {
    let agent = gateway("cluster_wide").await;
    let every = json!({ "server": "k", "resource": "Pod", "namespace": "*" });
    let body = ok(&agent, "k8s_get", every).await;
    let namespaces: std::collections::BTreeSet<_> = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|pod| pod["metadata"]["namespace"].to_string())
        .collect();
    assert!(namespaces.len() > 1, "{namespaces:?}");
    assert!(body["data_notice"].is_string(), "{body}");
}

/// The kubelet stops at its byte limit from the old end of a tail, and counts
/// 16 KiB of a long line as a line (`common::cluster_stub::container_log` does
/// as it does here). The last line written is in the answer all the same, and
/// what is left out is said.
#[tokio::test]
#[ignore = "needs a cluster: bin/test-k8s"]
async fn a_log_ends_with_its_last_line_and_says_what_it_leaves_out() {
    let agent = gateway("{ namespaces: [web] }").await;
    for (container, tail_lines, last, cut_by) in [
        ("long", None, " line-300 xxx", Some("byte_cap")),
        ("long", Some(5), " line-300 xxx", Some("limit")),
        ("short", None, " line-300", Some("limit")),
        ("short", Some(300), " line-300", None),
        ("huge", None, "x TAIL", Some("byte_cap")),
        ("huge", Some(5), "x TAIL", Some("limit")),
    ] {
        let args = web(json!({
            "pod": "chatty", "container": container, "tail_lines": tail_lines,
        }));
        // It writes this line last, and then nothing more.
        let body = until(&agent, "k8s_logs", args.clone(), |body| {
            let newest = body["log"].as_str().unwrap().lines().last();
            newest.is_some_and(|line| line.contains(last))
        })
        .await;
        let log = body["log"].as_str().unwrap();
        assert!(log.len() <= 256 * 1024, "{args}: {}", log.len());
        assert_eq!(body["truncated"], cut_by.is_some(), "{args}");
        assert_eq!(body["truncated_by"].as_str(), cut_by, "{args}");
    }
}
