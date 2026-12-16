use serde_json::{Value, json};

use crate::cluster::{RUN, gateway, ok, settled, until, web, web_pods};

fn deployment(extra: Value) -> Value {
    let mut args = web(json!({ "kind": "deployment", "name": "web" }));
    args.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    args
}

/// One test, in order: the steps share the one deployment.
#[tokio::test]
#[ignore = "needs a cluster: bin/test-k8s"]
async fn a_workload_is_restarted_scaled_and_healed() {
    let agent = gateway("{ namespaces: [web] }").await;
    settled(&agent).await;
    let before = web_pods(&agent).await;

    ok(
        &agent,
        "k8s_restart",
        deployment(json!({ "dry_run": true })),
    )
    .await;
    ok(
        &agent,
        "k8s_scale",
        deployment(json!({ "replicas": 2, "dry_run": true })),
    )
    .await;
    ok(
        &agent,
        "k8s_delete_pod",
        web(json!({ "pod": before[0], "dry_run": true })),
    )
    .await;
    assert_eq!(
        web_pods(&agent).await,
        before,
        "a dry run changed the cluster"
    );

    ok(&agent, "k8s_restart", deployment(json!({}))).await;
    settled(&agent).await;
    let restarted = web_pods(&agent).await;
    assert_ne!(restarted, before);

    let body = ok(&agent, "k8s_scale", deployment(json!({ "replicas": 2 }))).await;
    assert_eq!((&body["from"], &body["to"]), (&json!(1), &json!(2)));
    settled(&agent).await;
    assert_eq!(web_pods(&agent).await.len(), 2);
    ok(&agent, "k8s_scale", deployment(json!({ "replicas": 1 }))).await;
    settled(&agent).await;

    let pod = web_pods(&agent).await.remove(0);
    ok(&agent, "k8s_delete_pod", web(json!({ "pod": pod }))).await;
    settled(&agent).await;
    assert!(!web_pods(&agent).await.contains(&pod));

    let (code, body) = agent
        .call(RUN, "k8s_delete_pod", web(json!({ "pod": "bare" })))
        .await;
    assert_eq!(code, "unsafe_operation", "{body}");
}

#[tokio::test]
#[ignore = "needs a cluster: bin/test-k8s"]
async fn exec_returns_both_streams_and_the_exit_code() {
    let agent = gateway("{ namespaces: [web] }").await;
    let exec = |script: &str| {
        web(json!({ "pod": "bare", "container": "main", "command": ["sh", "-c", script] }))
    };
    let body = ok(&agent, "k8s_exec", exec("echo out; echo err >&2; exit 3")).await;
    let expected =
        json!({ "stdout": "out\n", "stderr": "err\n", "exit_code": 3, "truncated": false });
    assert_eq!(body, expected);
    let body = ok(&agent, "k8s_exec", exec("true")).await;
    assert_eq!(body["exit_code"], 0);
    let body = ok(&agent, "k8s_exec", exec("yes | head -c 1000000")).await;
    assert_eq!(body["truncated"], true);
    assert_eq!(body["stdout"].as_str().unwrap().len(), 256 * 1024);
    // The argv is one: no shell reads it.
    let plain = web(json!({ "pod": "bare", "command": ["echo", "$(id)", "a b", "&"] }));
    assert_eq!(
        ok(&agent, "k8s_exec", plain).await["stdout"],
        "$(id) a b &\n"
    );
    // Stdin is closed, so a command that reads it ends.
    assert_eq!(ok(&agent, "k8s_exec", exec("cat")).await["exit_code"], 0);
}

#[tokio::test]
#[ignore = "needs a cluster: bin/test-k8s"]
async fn a_listed_cronjob_runs_once() {
    let agent = gateway("{ namespaces: [web] }").await;
    ok(
        &agent,
        "job_run",
        web(json!({ "cronjob": "report", "dry_run": true })),
    )
    .await;
    let job = ok(&agent, "job_run", web(json!({ "cronjob": "report" }))).await["job"].clone();
    let get = web(json!({ "resource": "jobs", "name": job }));
    let done = until(&agent, "k8s_get", get, |b| {
        b["object"]["status"]["succeeded"] == 1
    })
    .await;
    assert_eq!(
        done["object"]["metadata"]["ownerReferences"][0]["name"],
        "report"
    );
}

#[tokio::test]
#[ignore = "needs a cluster: bin/test-k8s"]
async fn a_namespaced_grant_cannot_sync_an_application() {
    let args = json!({ "server": "k", "application": "shop", "reason": "r" });
    let agent = gateway("{ namespaces: [web, argocd] }").await;
    assert_eq!(
        agent.call(RUN, "argocd_sync", args.clone()).await.0,
        "forbidden"
    );
    // No such Application: the path and the RBAC are right, the object is not there.
    let agent = gateway("cluster_wide").await;
    assert_eq!(agent.call(RUN, "argocd_sync", args).await.0, "not_found");
}
