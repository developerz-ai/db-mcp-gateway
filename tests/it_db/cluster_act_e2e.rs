//! The act tools against a stub cluster: what is sent, what is refused before
//! anything is, and what a failure says about the change.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::common::agent::{AgentGateway, boot};
use crate::common::audit::{calls_for_request, find_intent, latest_audit};
use crate::common::cleanup::delete_audit_calls;
use crate::common::cluster_stub::{ClusterStub, Seen, status};

const RUN: Option<&str> = Some("run-1");

fn objects(seen: &Seen) -> (u16, Value) {
    if seen.method != "GET" {
        let job = seen.body["metadata"]["name"].as_str().unwrap_or_default();
        return match seen.path.as_str() {
            path if path.contains("broken") => status(500, "boom"),
            path if path.contains("changed") => status(409, "changed"),
            // The create reached the server; its answer did not come back.
            _ if job.starts_with("lost-") => status(504, "gone"),
            path if path.ends_with("/token") => {
                let claims = URL_SAFE_NO_PAD.encode(json!({ "iat": 0, "exp": 600 }).to_string());
                (
                    201,
                    json!({ "status": { "token": format!("h.{claims}.s") } }),
                )
            }
            _ => (200, json!({})),
        };
    }
    let name = seen.path.rsplit_once('/').unwrap_or_default().1;
    let mut spec = json!({ "replicas": 3, "selector": { "matchLabels": { "app": name } } });
    // Every replica of the current template, as after a finished rollout.
    let mut status = json!({ "observedGeneration": 4, "replicas": 3, "updatedReplicas": 3 });
    let mut metadata = json!({ "uid": "u-1", "resourceVersion": "7", "generation": 4 });
    let volumes = |volume: Value| json!({ "spec": { "volumes": [{ "name": "a" }, volume] } });
    match name {
        "report" | "lost" => {
            let template = json!({ "spec": { "template": { "a": 1 } } });
            let spec = json!({ "jobTemplate": template });
            return (200, json!({ "metadata": { "uid": "u-2" }, "spec": spec }));
        }
        "web" | "broken" | "changed" => {}
        "scratchy" => spec["template"] = volumes(json!({ "name": "s", "ephemeral": {} })),
        "claimed" => {
            let claim = json!({ "name": "d", "persistentVolumeClaim": { "claimName": "data" } });
            spec["template"] = volumes(claim);
        }
        "deleting" => metadata["deletionTimestamp"] = "2026-01-01T00:00:00Z".into(),
        "rolling" => status["updatedReplicas"] = 1.into(),
        "unseen" => status["observedGeneration"] = 3.into(),
        "zero" => spec["replicas"] = 0.into(),
        "paused" => spec["paused"] = true.into(),
        _ => return (404, json!({})),
    }
    (
        200,
        json!({ "metadata": metadata, "spec": spec, "status": status }),
    )
}

async fn booted() -> (ClusterStub, AgentGateway) {
    let stub = ClusterStub::spawn(objects).await;
    let lists =
        ["job_run: [{ namespace: web, cronjob: report }, { namespace: web, cronjob: lost }]"];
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
    on_web(json!({ "name": name }))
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

/// A pod replaced can take its claim with it, and the template is the one
/// judged only once no pod of an earlier one is left.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_restart_that_loses_a_claim_or_replaces_nothing_is_refused_unsent() {
    let (stub, agent) = booted().await;
    for (name, why) in [
        ("scratchy", "PersistentVolumeClaims"),
        ("claimed", "PersistentVolumeClaims"),
        ("rolling", "earlier template"),
        ("unseen", "earlier template"),
        ("deleting", "being deleted"),
        ("zero", "scaled to zero"),
        ("paused", "paused"),
    ] {
        let (code, body) = agent.call(RUN, "k8s_restart", deployment(name)).await;
        assert_eq!(code, "unsafe_operation", "{name}: {body}");
        assert_eq!(body["write"], json!("not_applied"), "{body}");
        assert!(body["message"].as_str().unwrap().contains(why), "{body}");
    }
    assert!(stub.writes().is_empty(), "{:?}", stub.writes());
    // The Deployment is all that was read: no pod scan stands in for it.
    assert!(stub.seen().iter().all(|s| s.path.contains("/deployments/")));
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

/// Two runs of one CronJob: the one whose answer was lost knows its own Job,
/// from the intent row written before the create was sent, and from the answer.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_job_whose_answer_is_lost_is_named_before_it_is_sent() {
    let (stub, agent) = booted().await;
    let params = json!({ "name": "job_run", "arguments": on_web(json!({ "cronjob": "lost" })) });
    let (request_id, answer) = agent.send(RUN, "tools/call", params).await;
    let text = answer["result"]["content"][0]["text"].as_str().unwrap();
    let body: Value = serde_json::from_str(text).unwrap();
    assert_eq!(body["write"], "unknown", "{body}");
    let sent = stub.writes().pop().unwrap();
    let job = sent.body["metadata"]["name"].as_str().unwrap().to_owned();
    assert!(job.starts_with("lost-m"), "{job}");
    assert!(body["message"].as_str().unwrap().contains(&job), "{body}");
    let pool = &agent.gw.state_db;
    let intent: Option<String> =
        sqlx::query_scalar("SELECT sql FROM audit_call_intents WHERE request_id = $1")
            .bind(&request_id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert!(intent.unwrap().contains(&format!("job/{job}")), "{job}");
    let rows = calls_for_request(pool, &request_id).await;
    let [(outcome, Some(message))] = &rows[..] else {
        panic!("{rows:?}")
    };
    assert_eq!(outcome, "timeout");
    assert!(message.contains(&job), "{message}");
    delete_audit_calls(pool, &agent.subject).await;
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

/// A gateway with every act and mint tool, and one good call for each.
async fn able() -> (ClusterStub, AgentGateway, Vec<(&'static str, Value)>) {
    let stub = ClusterStub::spawn(objects).await;
    let grants = "      - { server: k, action: cluster_act, scope: cluster_wide }\n      \
                  - { server: k, action: mint, scope: cluster_wide }\n";
    let lists = [
        "job_run: [{ namespace: web, cronjob: report }]",
        "mint_service_accounts: [{ namespace: web, name: reader }]",
    ];
    let agent = boot(&stub.server_yaml("k", &lists), grants).await;
    let account = json!({ "service_account": "reader" });
    let calls = vec![
        ("k8s_restart", deployment("web")),
        ("job_run", on_web(json!({ "cronjob": "report" }))),
        ("mint_kube_token", on_web(account)),
        ("mint_secret", on_web(json!({ "secret": "s", "key": "k" }))),
    ];
    (stub, agent, calls)
}

/// The intent row is the record of a change whose completion never comes: no
/// row, no change.
#[tokio::test]
#[serial_test::serial(world)]
async fn without_an_intent_row_nothing_is_sent() {
    let (stub, agent, calls) = able().await;
    let pool = &agent.gw.state_db;
    let trigger = refuse_rows(pool, "audit_call_intents", &agent.subject).await;
    let mut answers = Vec::new();
    for (tool, args) in calls {
        answers.push(agent.call(RUN, tool, args).await);
    }
    accept_rows(pool, "audit_call_intents", &trigger).await;
    for (code, body) in answers {
        assert_eq!(code, "audit_unavailable", "{body}");
        assert_eq!(body["write"], "not_applied", "{body}");
    }
    assert!(stub.seen().is_empty(), "{:?}", stub.seen());
    delete_audit_calls(pool, &agent.subject).await;
}

/// Made, but its outcome could not be recorded: the same code as for a change
/// refused before it was made, and the rest of the answer tells the two apart.
#[tokio::test]
#[serial_test::serial(world)]
async fn a_change_made_but_not_recorded_says_so() {
    let (stub, agent, calls) = able().await;
    let pool = &agent.gw.state_db;
    let trigger = refuse_rows(pool, "audit_calls", &agent.subject).await;
    let mut answers = Vec::new();
    for (tool, arguments) in calls {
        let params = json!({ "name": tool, "arguments": arguments });
        answers.push(agent.send(RUN, "tools/call", params).await);
    }
    accept_rows(pool, "audit_calls", &trigger).await;
    for (request_id, answer) in &answers {
        // The record of the change is its intent row; the completion row
        // could not be written, and none says it went well.
        let intent = find_intent(pool, request_id).await;
        assert_eq!(intent.as_deref(), Some("write"), "{request_id}");
        let rows = calls_for_request(pool, request_id).await;
        assert!(
            rows.iter()
                .all(|(outcome, _)| outcome == "audit_unavailable"),
            "{rows:?}"
        );
        let text = answer["result"]["content"][0]["text"].as_str().unwrap();
        let body: Value = serde_json::from_str(text).unwrap();
        assert_eq!(body["code"], "audit_unavailable", "{body}");
        assert_eq!(
            (&body["write"], &body["retryable"]),
            (&json!("applied"), &json!(false)),
            "{body}"
        );
        let hint = body["hint"].as_str().unwrap();
        assert!(hint.contains("do not resend"), "{hint}");
        assert!(!text.contains("token\":"), "{text}");
    }
    assert_eq!((answers.len(), stub.writes().len()), (4, 4));
    delete_audit_calls(pool, &agent.subject).await;
}

/// Make every insert into `table` for `subject` fail; the trigger's name.
async fn refuse_rows(pool: &PgPool, table: &str, subject: &str) -> String {
    let trigger = format!("refuse_{}", uuid::Uuid::new_v4().simple());
    execute(
        pool,
        format!(
            "CREATE FUNCTION {trigger}() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN RAISE EXCEPTION 'row refused by test'; END $$"
        ),
    )
    .await;
    execute(
        pool,
        format!(
            "CREATE TRIGGER {trigger} BEFORE INSERT ON {table} FOR EACH ROW \
             WHEN (NEW.user_sub = '{subject}') EXECUTE FUNCTION {trigger}()"
        ),
    )
    .await;
    trigger
}

async fn accept_rows(pool: &PgPool, table: &str, trigger: &str) {
    execute(pool, format!("DROP TRIGGER {trigger} ON {table}")).await;
    execute(pool, format!("DROP FUNCTION {trigger}()")).await;
}

async fn execute(pool: &PgPool, sql: String) {
    sqlx::query(sqlx::AssertSqlSafe(sql.clone()))
        .execute(pool)
        .await
        .unwrap_or_else(|err| panic!("{sql}: {err}"));
}
