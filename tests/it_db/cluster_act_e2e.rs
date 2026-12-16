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
    if seen.method != "GET" {
        return match seen.path.as_str() {
            path if path.contains("broken") => status(500, "boom"),
            path if path.contains("changed") => status(409, "changed"),
            _ => (200, json!({})),
        };
    }
    let scratch = json!({ "volumes": [{ "name": "a" }, { "ephemeral": {} }] });
    let name = seen.path.rsplit_once('/').unwrap_or_default().1;
    let mut spec = json!({ "replicas": 3, "selector": { "matchLabels": { "app": name } } });
    match name {
        "pods" => {
            let pod = |spec: &Value| json!({ "metadata": { "name": "p" }, "spec": spec });
            let mut pods = vec![pod(&json!({}))];
            if seen.query.contains("app%3Dearlier") {
                pods.push(pod(&scratch));
            }
            if seen.query.contains("app%3Dleaving") {
                let mut leaving = pod(&scratch);
                leaving["metadata"]["deletionTimestamp"] = "2026-01-01T00:00:00Z".into();
                pods.push(leaving);
            }
            let more = seen.query.contains("app%3Dendless");
            let metadata = json!({ "continue": if more { "more" } else { "" } });
            return (200, json!({ "items": pods, "metadata": metadata }));
        }
        "report" => {
            let template = json!({ "spec": { "template": { "a": 1 } } });
            let spec = json!({ "jobTemplate": template });
            return (200, json!({ "metadata": { "uid": "u-2" }, "spec": spec }));
        }
        "web" | "broken" | "changed" | "earlier" | "leaving" | "endless" => {}
        "scratchy" => spec["template"] = json!({ "spec": scratch }),
        "manual" => spec["updateStrategy"] = json!({ "type": "OnDelete" }),
        "paused" => spec["paused"] = true.into(),
        _ => return (404, json!({})),
    }
    let metadata = json!({ "resourceVersion": "7", "generation": 1 });
    (200, json!({ "metadata": metadata, "spec": spec }))
}

async fn booted() -> (ClusterStub, AgentGateway) {
    let stub = ClusterStub::spawn(objects).await;
    let lists = ["job_run: [{ namespace: web, cronjob: report }]"];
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
    let job = on_web(json!({ "cronjob": "report" }));
    for (tool, args, method, path) in [
        (
            "k8s_restart",
            deployment("web"),
            "PATCH",
            "/apis/apps/v1/namespaces/web/deployments/web",
        ),
        ("job_run", job, "POST", "/apis/batch/v1/namespaces/web/jobs"),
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
            let query = if dry_run { "dryRun=All" } else { "" };
            assert_eq!(sent.query, query, "{tool}");
            let row = latest_audit(&agent.gw.state_db, &agent.subject, tool, tool).await;
            assert_eq!(row.outcome, if dry_run { "dry_run" } else { "success" });
            assert_eq!(row.upstream_run_id.as_deref(), RUN);
        }
    }
    // The restart is tied to the object that was judged, the job to its template.
    let writes = stub.writes();
    assert_eq!(writes[0].body["metadata"]["resourceVersion"], "7");
    assert_eq!(writes[2].body["spec"], json!({ "template": { "a": 1 } }));
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

/// The live pods count, not the template alone: those of an earlier revision
/// may own claims that the template no longer names.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_restart_that_loses_a_claim_or_replaces_nothing_is_refused_unsent() {
    let (stub, agent) = booted().await;
    let of = |kind: &str, name: &str| on_web(json!({ "kind": kind, "name": name }));
    for (args, why) in [
        (deployment("scratchy"), "PersistentVolumeClaims"),
        (deployment("earlier"), "PersistentVolumeClaims"),
        (deployment("endless"), "PersistentVolumeClaims"),
        (of("statefulset", "manual"), "OnDelete"),
        (of("daemonset", "manual"), "OnDelete"),
        (deployment("paused"), "paused"),
    ] {
        let (code, body) = agent.call(RUN, "k8s_restart", args.clone()).await;
        assert_eq!(code, "unsafe_operation", "{args}: {body}");
        assert_eq!(body["write"], json!("not_applied"), "{body}");
        assert!(body["message"].as_str().unwrap().contains(why), "{body}");
    }
    assert!(stub.writes().is_empty(), "{:?}", stub.writes());
    let (code, body) = agent.call(RUN, "k8s_restart", deployment("leaving")).await;
    assert_eq!(code, "ok", "a pod on its way out does not count: {body}");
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
        let unknown = write == "unknown";
        let hint = body["hint"].as_str().unwrap();
        assert_eq!(hint.contains("check the target state"), unknown, "{hint}");
        assert!(!(unknown && body["retryable"] == true), "{body}");
        let pool = &agent.gw.state_db;
        let row = latest_audit(pool, &agent.subject, "k8s_restart", name).await;
        let recorded = row.error_message.unwrap();
        assert_eq!(
            recorded.contains("may have committed"),
            unknown,
            "{recorded}"
        );
    }
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

/// The intent row is the record of a change whose completion never comes: no
/// row, no change.
#[tokio::test]
#[serial_test::serial(world)]
async fn without_an_intent_row_nothing_is_sent() {
    let stub = ClusterStub::spawn(objects).await;
    let grants = "      - { server: k, action: cluster_act, scope: cluster_wide }\n      \
                  - { server: k, action: mint, scope: cluster_wide }\n";
    let lists = [
        "job_run: [{ namespace: web, cronjob: report }]",
        "mint_service_accounts: [{ namespace: web, name: reader }]",
    ];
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
        ("job_run", on_web(json!({ "cronjob": "report" }))),
        (
            "mint_kube_token",
            on_web(json!({ "service_account": "reader" })),
        ),
        ("mint_secret", on_web(json!({ "secret": "s", "key": "k" }))),
    ] {
        codes.push(agent.call(RUN, tool, args).await.0);
    }
    execute(
        &pool,
        format!("DROP TRIGGER {trigger} ON audit_call_intents"),
    )
    .await;
    execute(&pool, format!("DROP FUNCTION {trigger}()")).await;
    assert_eq!(codes, ["audit_unavailable"; 4]);
    assert!(stub.seen().is_empty(), "{:?}", stub.seen());
    delete_audit_calls(&pool, &agent.subject).await;
}

async fn execute(pool: &PgPool, sql: String) {
    sqlx::query(sqlx::AssertSqlSafe(sql.clone()))
        .execute(pool)
        .await
        .unwrap_or_else(|err| panic!("{sql}: {err}"));
}
