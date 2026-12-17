use serde_json::{Value, json};

use crate::cluster::{RUN, gateway, ok, settled, until, web, web_pods};
use crate::common::agent::AgentGateway;
use crate::mint::as_gateway;

const IMAGE: &str =
    "busybox:1.37@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028";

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

    let mut restart = web(json!({ "name": "web", "dry_run": true }));
    ok(&agent, "k8s_restart", restart.clone()).await;
    // Read at once: the controller may not have acted on a change yet.
    let after = read(&agent, "deployments", "web").await;
    assert_eq!(after["spec"]["template"], template, "stored by a dry run");

    restart["dry_run"] = false.into();
    ok(&agent, "k8s_restart", restart).await;
    settled(&agent).await;
    assert_ne!(web_pods(&agent).await, before);
}

/// A new revision of `scratchy` names no claim and never becomes ready, so
/// the pod of its first revision stays, owning one; the controller gives the
/// revision five seconds, then says it failed.
#[tokio::test]
#[ignore = "needs a cluster: bin/test-k8s"]
async fn a_restart_that_loses_a_claim_or_replaces_nothing_is_refused() {
    let agent = gateway("{ namespaces: [web] }").await;
    let revised = json!({ "spec": { "progressDeadlineSeconds": 5, "template": { "spec": {
        "volumes": null,
        "containers": [{
            "name": "main", "image": IMAGE, "command": ["sleep", "86400"],
            "readinessProbe": { "exec": { "command": ["false"] }, "periodSeconds": 1 },
        }],
    }}}});
    let path = "/apis/apps/v1/namespaces/web/deployments/scratchy";
    assert_eq!(as_gateway(path, &revised).await, 200);
    // Both revisions have a pod: the earlier one is still there.
    let args = web(json!({ "resource": "pods", "label_selector": "app=scratchy" }));
    let pods = until(&agent, "k8s_get", args, |b| {
        b["items"].as_array().unwrap().len() == 2
    });
    let pods = pods.await;
    let template = read(&agent, "deployments", "scratchy").await["spec"]["template"].clone();
    assert!(template["spec"].get("volumes").is_none(), "{template}");
    assert!(pods.to_string().contains("ephemeral"), "{pods}");
    for name in ["scratchy", "idle"] {
        let args = web(json!({ "name": name }));
        let (code, body) = agent.call(RUN, "k8s_restart", args).await;
        assert_eq!(code, "unsafe_operation", "{name}: {body}");
    }
    let status = web(json!({ "name": "scratchy" }));
    let failed = until(&agent, "rollout_status", status, |b| b["failed"] == true).await;
    assert_eq!(failed["complete"], false, "{failed}");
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
