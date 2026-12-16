use serde_json::{Value, json};

use crate::cluster::{RUN, gateway, ok, settled, until, web, web_pods};
use crate::common::agent::AgentGateway;

/// Object `name` as the API server holds it right now.
async fn read(agent: &AgentGateway, resource: &str, name: &str) -> Value {
    let args = web(json!({ "resource": resource, "name": name }));
    ok(agent, "k8s_get", args).await["object"].clone()
}

/// One test, in order: the steps share the one deployment.
#[tokio::test]
#[ignore = "needs a cluster: bin/test-k8s"]
async fn a_workload_is_restarted() {
    let agent = gateway("{ namespaces: [web] }").await;
    settled(&agent).await;
    let before = web_pods(&agent).await;
    let template = read(&agent, "deployments", "web").await["spec"]["template"].clone();

    let mut restart = web(json!({ "kind": "deployment", "name": "web", "dry_run": true }));
    ok(&agent, "k8s_restart", restart.clone()).await;
    // Read at once: the controller may not have acted on a change yet.
    let after = read(&agent, "deployments", "web").await;
    assert_eq!(after["spec"]["template"], template, "stored by a dry run");

    restart["dry_run"] = false.into();
    ok(&agent, "k8s_restart", restart).await;
    settled(&agent).await;
    assert_ne!(web_pods(&agent).await, before);
}

/// The template of `scratchy` names no claim; one of its pods owns one.
#[tokio::test]
#[ignore = "needs a cluster: bin/test-k8s"]
async fn a_restart_that_loses_a_claim_or_replaces_nothing_is_refused() {
    let agent = gateway("{ namespaces: [web] }").await;
    read(&agent, "pods", "scratchy-earlier").await;
    for (kind, name) in [("deployment", "scratchy"), ("daemonset", "manual")] {
        let args = web(json!({ "kind": kind, "name": name }));
        let (code, body) = agent.call(RUN, "k8s_restart", args).await;
        assert_eq!(code, "unsafe_operation", "{name}: {body}");
    }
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
