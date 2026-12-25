use serde_json::{Value, json};

use crate::cluster::{RUN, gateway, ok, settled, until, web};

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

fn restart(namespace: &str, deployment: &str) -> Value {
    let mut args = web(json!({ "deployment": deployment }));
    args["namespace"] = namespace.into();
    args
}

/// A safe Deployment restarts: restartedAt is set on the template and its own
/// strategy replaces a pod. `web` holds no pod-owned claim.
#[tokio::test]
#[ignore = "needs a cluster: bin/test-k8s"]
async fn a_restart_replaces_a_stateless_deployments_pods() {
    let agent = gateway("{ namespaces: [web] }").await;
    let before = crate::cluster::web_pods(&agent).await;
    let answer = ok(&agent, "k8s_restart", restart("web", "web")).await;
    assert_eq!(answer["dry_run"], false);
    // k8s_get redacts annotation values, so the annotation is visible by name.
    let get = web(json!({ "resource": "deployments", "name": "web" }));
    until(&agent, "k8s_get", get, |b| {
        b["object"]["spec"]["template"]["metadata"]["annotation_keys"]
            .as_array()
            .is_some_and(|keys| {
                keys.iter()
                    .any(|key| key == "kubectl.kubernetes.io/restartedAt")
            })
    })
    .await;
    settled(&agent).await;
    let after = crate::cluster::web_pods(&agent).await;
    assert!(!after.is_empty());
    assert_ne!(before, after, "no pod was replaced");
}

/// Helper: a restart must refuse unsafe_operation and send no patch, so the
/// template keeps no restartedAt annotation.
async fn refused(namespace: &str, deployment: &str, why: &str) {
    let agent = gateway(&format!("{{ namespaces: [{namespace}] }}")).await;
    let (code, body) = agent
        .call(RUN, "k8s_restart", restart(namespace, deployment))
        .await;
    assert_eq!(code, "unsafe_operation", "{why}: {body}");
    assert_eq!(body["write"], "not_applied", "{why}: {body}");
}

/// Traps 1 and 2: an ephemeral volumeClaimTemplate claim and a plain PVC with
/// a pod owner reference both delete data with the pod. Trap 5 (an orphan the
/// current ReplicaSet adopts) and trap 3 (pods of an older ReplicaSet) are
/// covered by the same namespace-wide check: a pod-owned claim anywhere in the
/// namespace refuses the restart, whatever pod holds it. Trap 4's race cannot
/// occur: the decision reads the PVCs the API server holds, not a pod scan.
#[tokio::test]
#[ignore = "needs a cluster: bin/test-k8s"]
async fn claims_owned_by_pods_refuse_a_restart() {
    // The same healthy Deployment in `claims` is refused because of the
    // namespace's pod-owned claims.
    refused("claims", "web", "pod-owned claim").await;
}

/// Trap 6: a Deployment held in deletion accepts a patch but never rolls out.
/// `kubectl apply` cannot set `metadata.deletionTimestamp` (it is server-set),
/// so delete the fixture with its finalizer: the API server keeps the object
/// with a deletionTimestamp until that finalizer is removed.
#[tokio::test]
#[ignore = "needs a cluster: bin/test-k8s"]
async fn a_deployment_being_deleted_refuses_a_restart() {
    let ca = std::fs::read(crate::cluster::ca_file()).unwrap();
    // Setup-only credential: the gateway's act role has no `delete` verb.
    let fixture_token_file = std::env::var("TARGET_K8S_FIXTURE_TOKEN_FILE")
        .unwrap_or_else(|_| panic!("TARGET_K8S_FIXTURE_TOKEN_FILE is unset; run bin/test-k8s"));
    let token = std::fs::read_to_string(fixture_token_file).unwrap();
    let client = reqwest::Client::builder()
        .tls_certs_only([reqwest::Certificate::from_pem(&ca).unwrap()])
        .build()
        .unwrap();
    let url = format!(
        "https://127.0.0.1:{}/apis/apps/v1/namespaces/web/deployments/deleting",
        crate::cluster::port()
    );
    // The finalizer on the fixture holds the object, so this answer says the
    // delete was accepted rather than that the object vanished.
    let response = client
        .delete(&url)
        .bearer_auth(token.trim())
        .send()
        .await
        .unwrap();
    assert!(
        response.status().is_success(),
        "delete deleting: {}",
        response.status()
    );
    let agent = crate::cluster::gateway("{ namespaces: [web] }").await;
    let get = crate::cluster::web(json!({
        "resource": "deployments", "name": "deleting",
    }));
    // Wait for the API server to set the timestamp on the held object.
    crate::cluster::until(&agent, "k8s_get", get, |b| {
        b["object"]["metadata"]["deletionTimestamp"].is_string()
    })
    .await;
    refused("web", "deleting", "deletionTimestamp").await;
}

/// Trap 7: a paused Deployment and one scaled to zero replace no pod.
#[tokio::test]
#[ignore = "needs a cluster: bin/test-k8s"]
async fn a_restart_that_would_replace_nothing_is_refused() {
    refused("web", "paused", "paused").await;
    refused("web", "scaled-zero", "zero replicas").await;
}

/// Trap 8: a StatefulSet partition and a DaemonSet OnDelete replace fewer pods
/// than a restart claims to.
#[tokio::test]
#[ignore = "needs a cluster: bin/test-k8s"]
async fn other_workload_kinds_are_refused() {
    refused("web", "ordered", "StatefulSet partition").await;
    refused("web", "nodes", "DaemonSet OnDelete").await;
}
