use serde_json::json;

use crate::cluster::{gateway, ok, until, web};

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
