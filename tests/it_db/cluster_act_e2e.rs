//! The act tools against a stub cluster: what is sent, what is refused before
//! anything is, and what a failure says about the change.

use serde_json::{Value, json};
use sqlx::PgPool;

use crate::common::agent::{AgentGateway, boot};
use crate::common::audit::latest_audit;
use crate::common::cleanup::delete_audit_calls;
use crate::common::cluster_stub::{ClusterStub, Seen, status};

const RUN: Option<&str> = Some("run-1");

fn objects(seen: &Seen) -> (u16, Value) {
    let owner = |version: &str, kind: &str| json!([{ "controller": true, "apiVersion": version, "kind": kind }]);
    let owned = owner("apps/v1", "ReplicaSet");
    let workload = |spec: Value| json!({ "metadata": { "resourceVersion": "7", "generation": 1 }, "spec": spec });
    let pod = |owners: Value, volumes: Value| {
        json!({ "metadata": { "uid": "u-1", "ownerReferences": owners },
                "spec": { "volumes": volumes } })
    };
    if seen.method != "GET" {
        return match seen.path.as_str() {
            path if path.contains("broken") => status(500, "boom"),
            path if path.contains("changed") => status(409, "changed"),
            _ => (200, json!({})),
        };
    }
    match seen.path.rsplit_once('/').unwrap_or_default().1 {
        "web" | "broken" | "changed" => (200, workload(json!({ "replicas": 3 }))),
        "volatile" => {
            let policy = json!({ "whenScaled": "Delete" });
            let spec = json!({ "replicas": 3, "persistentVolumeClaimRetentionPolicy": policy });
            (200, workload(spec))
        }
        "scratchy" => {
            let pod = json!({ "spec": { "volumes": [{ "ephemeral": {} }] } });
            (200, workload(json!({ "replicas": 3, "template": pod })))
        }
        "owned" => (200, pod(owned, json!([]))),
        "of-a-job" => (200, pod(owner("batch/v1", "Job"), json!([]))),
        "of-an-operator" => (200, pod(owner("example.com/v1", "ReplicaSet"), json!([]))),
        "bare" => (200, pod(Value::Null, json!([]))),
        "claims" => (200, pod(owned, json!([{ "ephemeral": {} }]))),
        "report" => (
            200,
            json!({ "metadata": { "uid": "u-2" },
                    "spec": { "jobTemplate": { "spec": { "template": { "a": 1 } } } } }),
        ),
        "shop" => (200, json!({ "metadata": { "resourceVersion": "9" } })),
        "busy" => (
            200,
            json!({ "status": { "operationState": { "phase": "Running" } } }),
        ),
        _ => (404, json!({})),
    }
}

async fn booted() -> (ClusterStub, AgentGateway) {
    let stub = ClusterStub::spawn(objects).await;
    let lists = [
        "exec: [{ namespace: web, commands: [[bin/status]] }]",
        "job_run: [{ namespace: web, cronjob: report }]",
    ];
    let grant = "      - { server: k, action: cluster_act, scope: cluster_wide }\n";
    let agent = boot(&stub.server_yaml("k", &lists), grant).await;
    (stub, agent)
}

fn on_web(mut args: Value) -> Value {
    args["server"] = "k".into();
    args["namespace"] = "web".into();
    args["reason"] = "incident 1".into();
    args
}

fn deployment(name: &str) -> Value {
    on_web(json!({ "kind": "deployment", "name": name }))
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn each_tool_sends_its_one_change() {
    let (stub, agent) = booted().await;
    let mut scale = deployment("web");
    scale["replicas"] = json!(1);
    let sync = json!({ "server": "k", "application": "shop", "reason": "r" });
    for (tool, args, method, path) in [
        (
            "k8s_restart",
            deployment("web"),
            "PATCH",
            "/apis/apps/v1/namespaces/web/deployments/web",
        ),
        (
            "k8s_scale",
            scale,
            "PATCH",
            "/apis/apps/v1/namespaces/web/deployments/web/scale",
        ),
        (
            "k8s_delete_pod",
            on_web(json!({ "pod": "owned" })),
            "DELETE",
            "/api/v1/namespaces/web/pods/owned",
        ),
        (
            "job_run",
            on_web(json!({ "cronjob": "report" })),
            "POST",
            "/apis/batch/v1/namespaces/web/jobs",
        ),
        (
            "argocd_sync",
            sync,
            "PATCH",
            "/apis/argoproj.io/v1alpha1/namespaces/argocd/applications/shop",
        ),
    ] {
        for dry_run in [true, false] {
            let mut args = args.clone();
            args["dry_run"] = dry_run.into();
            let before = stub.writes().len();
            let (code, body) = agent.call(RUN, tool, args).await;
            assert_eq!(code, "ok", "{tool}: {body}");
            let writes = stub.writes();
            assert_eq!(writes.len(), before + 1, "{tool}");
            let sent = writes.last().unwrap();
            assert_eq!((sent.method.as_str(), sent.path.as_str()), (method, path));
            assert_eq!(
                sent.query,
                if dry_run { "dryRun=All" } else { "" },
                "{tool}"
            );
            if method == "DELETE" {
                // The API server reads a delete's flag here, not in the query.
                let expected = if dry_run { json!(["All"]) } else { Value::Null };
                assert_eq!(sent.body["dryRun"], expected);
            }
            let row = latest_audit(&agent.gw.state_db, &agent.subject, tool, tool).await;
            assert_eq!(row.outcome, if dry_run { "dry_run" } else { "success" });
            assert_eq!(row.upstream_run_id.as_deref(), RUN);
        }
    }
    // Each write is tied to the object that was judged.
    let writes = stub.writes();
    assert_eq!(writes[0].body["metadata"]["resourceVersion"], "7");
    assert_eq!(
        writes[3].body,
        json!({ "metadata": { "resourceVersion": "7" }, "spec": { "replicas": 1 } })
    );
    assert_eq!(writes[5].body["preconditions"]["uid"], "u-1");
    assert_eq!(writes[7].body["spec"], json!({ "template": { "a": 1 } }));
    assert_eq!(writes[9].body["operation"]["sync"]["prune"], false);
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_change_that_would_lose_data_is_refused_unsent() {
    let (stub, agent) = booted().await;
    let scale = |name: &str, replicas: u32| {
        on_web(json!({ "kind": "statefulset", "name": name, "replicas": replicas }))
    };
    for (tool, args) in [
        ("k8s_scale", scale("volatile", 2)),
        ("k8s_scale", scale("scratchy", 0)),
        ("k8s_restart", deployment("scratchy")),
        ("k8s_delete_pod", on_web(json!({ "pod": "bare" }))),
        ("k8s_delete_pod", on_web(json!({ "pod": "of-a-job" }))),
        ("k8s_delete_pod", on_web(json!({ "pod": "of-an-operator" }))),
        ("k8s_delete_pod", on_web(json!({ "pod": "claims" }))),
    ] {
        let (code, body) = agent.call(RUN, tool, args.clone()).await;
        assert_eq!(code, "unsafe_operation", "{tool} {args}: {body}");
        assert_eq!(body["write"], json!("not_applied"), "{body}");
    }
    assert!(stub.writes().is_empty(), "{:?}", stub.writes());
    // Scaling up deletes nothing.
    let (code, body) = agent.call(RUN, "k8s_scale", scale("volatile", 4)).await;
    assert_eq!(code, "ok", "{body}");
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_refused_argument_or_command_is_never_sent() {
    let (stub, agent) = booted().await;
    let mut many = deployment("web");
    many["replicas"] = json!(101);
    let exec = |argv: Value| on_web(json!({ "pod": "owned", "command": argv }));
    let busy = json!({ "server": "k", "application": "busy", "reason": "r" });
    for (tool, args, expected) in [
        ("k8s_scale", many, "invalid_arguments"),
        ("k8s_exec", exec(json!([])), "invalid_arguments"),
        ("k8s_exec", exec(json!(["env"])), "forbidden"),
        ("k8s_exec", exec(json!(["bin/status", "x"])), "forbidden"),
        (
            "job_run",
            on_web(json!({ "cronjob": "other" })),
            "forbidden",
        ),
        ("argocd_sync", busy, "conflict"),
    ] {
        let (code, body) = agent.call(RUN, tool, args.clone()).await;
        assert_eq!(code, expected, "{tool} {args}: {body}");
    }
    assert!(stub.writes().is_empty(), "{:?}", stub.writes());
    assert!(stub.seen().iter().all(|s| !s.path.ends_with("/exec")));
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_failed_change_says_whether_it_may_have_happened() {
    let (_stub, agent) = booted().await;
    for (name, expected, write) in [
        ("broken", "unavailable", "unknown"),
        ("changed", "conflict", "not_applied"),
        ("missing", "not_found", "not_applied"),
    ] {
        let (code, body) = agent.call(RUN, "k8s_restart", deployment(name)).await;
        assert_eq!(
            (code.as_str(), &body["write"]),
            (expected, &json!(write)),
            "{body}"
        );
    }
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

/// The intent row is the record of a change whose completion never comes: no
/// row, no change. One act, one mint, and the release.
#[tokio::test]
#[serial_test::serial(world)]
async fn without_an_intent_row_nothing_is_sent() {
    let stub = ClusterStub::spawn(objects).await;
    let grants = "      - { server: k, action: cluster_act, scope: cluster_wide }\n      \
                  - { server: k, action: mint, scope: cluster_wide }\n";
    let lists = ["mint_service_accounts: [{ namespace: web, name: reader }]"];
    let agent = boot(&stub.server_yaml("k", &lists), grants).await;
    let pool = agent.gw.state_db.clone();
    let trigger = format!("refuse_{}", uuid::Uuid::new_v4().simple());
    execute(
        &pool,
        format!(
            "CREATE FUNCTION {trigger}() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN RAISE EXCEPTION 'intent refused by test'; END $$"
        ),
    )
    .await;
    execute(
        &pool,
        format!(
            "CREATE TRIGGER {trigger} BEFORE INSERT ON audit_call_intents FOR EACH ROW \
         WHEN (NEW.user_sub = '{}') EXECUTE FUNCTION {trigger}()",
            agent.subject
        ),
    )
    .await;
    let mut codes = Vec::new();
    for (tool, args) in [
        ("k8s_restart", deployment("web")),
        ("k8s_delete_pod", on_web(json!({ "pod": "owned" }))),
        (
            "mint_kube_token",
            on_web(json!({ "service_account": "reader" })),
        ),
        ("mint_secret", on_web(json!({ "secret": "s", "key": "k" }))),
        ("release_mints", json!({})),
    ] {
        codes.push(agent.call(RUN, tool, args).await.0);
    }
    execute(
        &pool,
        format!("DROP TRIGGER {trigger} ON audit_call_intents"),
    )
    .await;
    execute(&pool, format!("DROP FUNCTION {trigger}()")).await;
    assert_eq!(codes, ["audit_unavailable"; 5]);
    assert!(stub.seen().is_empty(), "{:?}", stub.seen());
    delete_audit_calls(&pool, &agent.subject).await;
}

async fn execute(pool: &PgPool, sql: String) {
    sqlx::query(sqlx::AssertSqlSafe(sql.clone()))
        .execute(pool)
        .await
        .unwrap_or_else(|err| panic!("{sql}: {err}"));
}
