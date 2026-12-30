//! Who may use the cluster and minting tools, and that a refusal reaches no
//! cluster: the stub counts every request.

use serde_json::{Value, json};

use crate::common::agent::{AgentGateway, boot};
use crate::common::audit::latest_audit;
use crate::common::cleanup::delete_audit_calls;
use crate::common::cluster_stub::ClusterStub;

const RUN: Option<&str> = Some("run-1");

/// Every act and mint tool with arguments that would pass for a grant holder.
fn changes() -> Vec<(&'static str, Value)> {
    let mut calls = vec![
        ("job_run", json!({ "cronjob": "report" })),
        ("k8s_restart", json!({ "deployment": "web" })),
        ("mint_kube_token", json!({ "service_account": "reader" })),
        ("mint_secret", json!({ "secret": "s", "key": "k" })),
    ];
    for (_, args) in &mut calls {
        args["server"] = "k".into();
        args["namespace"] = "web".into();
        args["reason"] = "incident".into();
    }
    calls
}

async fn stub() -> ClusterStub {
    ClusterStub::spawn(|_| (404, json!({}))).await
}

async fn booted(stub: &ClusterStub, grants: &str) -> AgentGateway {
    let allowlists = [
        "loki_url: http://127.0.0.1:9",
        "prometheus_url: http://127.0.0.1:9",
        "job_run: [{ namespace: web, cronjob: report }]",
        "mint_service_accounts: [{ namespace: web, name: reader }]",
    ];
    boot(&stub.server_yaml("k", &allowlists), grants).await
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_cluster_read_token_is_refused_every_act_and_mint_tool() {
    let stub = stub().await;
    let grant = "      - { server: k, action: cluster_read, scope: cluster_wide }\n";
    let agent = booted(&stub, grant).await;
    let calls = changes();
    assert_eq!(calls.len(), 4);
    for (tool, args) in calls {
        let (code, body) = agent.call(RUN, tool, args).await;
        assert_eq!(code, "forbidden", "{tool}: {body}");
    }
    assert!(stub.seen().is_empty(), "{:?}", stub.seen());
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

/// All four database actions on every server and database.
#[tokio::test]
#[serial_test::parallel(world)]
async fn wildcard_grants_cover_none_of_the_three_actions() {
    let stub = stub().await;
    let mut servers = stub.server_yaml("k", &[]);
    servers.push_str(
        "  - { name: db, kind: postgres, host: db.invalid, databases: [{ name: app, role: ro, \
         password: x, write_role: rw, write_password: y }] }\n",
    );
    let grants = "      - { server: \"*\", database: \"*\", action: query_read }\n      \
                  - { server: \"*\", database: \"*\", action: schema_read }\n      \
                  - { server: \"*\", database: \"*\", action: history_read }\n      \
                  - { server: \"*\", database: \"*\", action: query_write }\n";
    let agent = boot(&servers, grants).await;
    let mut calls = changes();
    let pods = json!({ "server": "k", "resource": "pods", "namespace": "web" });
    calls.push(("k8s_get", pods));
    for (tool, args) in calls {
        let (code, body) = agent.call(RUN, tool, args).await;
        assert_eq!(code, "forbidden", "{tool}: {body}");
    }
    assert!(stub.seen().is_empty(), "{:?}", stub.seen());
    // Nor are the tools offered.
    let listed = tool_names(&agent).await;
    assert!(
        !listed
            .iter()
            .any(|n| n.starts_with("k8s_") || n.starts_with("mint_"))
    );
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_namespaced_read_grant_cannot_look_outside_its_namespace() {
    let stub = stub().await;
    let grant = "      - { server: k, action: cluster_read, scope: { namespaces: [web] } }\n";
    let agent = booted(&stub, grant).await;
    let outside = [
        (
            "k8s_get",
            json!({ "resource": "pods", "namespace": "other" }),
        ),
        ("k8s_get", json!({ "resource": "pods" })),
        ("k8s_get", json!({ "resource": "nodes" })),
        // The grant is on the namespace, which nodes are not in.
        (
            "k8s_get",
            json!({ "resource": "nodes", "name": "n1", "namespace": "web" }),
        ),
        (
            "k8s_top",
            json!({ "resource": "nodes", "namespace": "web" }),
        ),
        (
            "k8s_get",
            json!({ "resource": "namespaces", "name": "web" }),
        ),
        ("k8s_get", json!({ "resource": "pods", "namespace": "*" })),
        ("k8s_logs", json!({ "namespace": "other", "pod": "a" })),
        ("k8s_events", json!({})),
        ("k8s_events", json!({ "namespace": "other" })),
        ("k8s_top", json!({ "resource": "nodes" })),
        ("k8s_top", json!({})),
        (
            "rollout_status",
            json!({ "namespace": "other", "name": "a" }),
        ),
        ("logs_query", json!({ "namespace": "other" })),
        ("logs_query", json!({ "query": "{namespace=\"web\"}" })),
        (
            "logs_query",
            json!({ "namespace": "web", "query": "{namespace=\"web\"}" }),
        ),
        (
            "metrics_query",
            json!({ "namespace": "other", "metric": "up" }),
        ),
        ("metrics_query", json!({ "query": "up{namespace=\"web\"}" })),
        (
            "metrics_query",
            json!({ "namespace": "web", "query": "up" }),
        ),
    ];
    for (tool, mut args) in outside {
        args["server"] = "k".into();
        let (code, body) = agent.call(RUN, tool, args.clone()).await;
        assert_eq!(code, "forbidden", "{tool} {args}: {body}");
    }
    assert!(stub.seen().is_empty(), "{:?}", stub.seen());

    // Inside the namespace, a name that tries to leave it is no name.
    for (tool, mut args) in [
        (
            "k8s_get",
            json!({ "resource": "pods", "name": "../../other/pods/a" }),
        ),
        ("k8s_get", json!({ "resource": "pods/../secrets" })),
        ("k8s_get", json!({ "resource": "widgets" })),
        ("k8s_get", json!({ "resource": "roles" })),
        ("k8s_logs", json!({ "pod": "../../other/pods/a" })),
        (
            "logs_query",
            json!({ "matchers": [{ "label": "namespace", "op": "=~", "value": ".*" }] }),
        ),
        ("metrics_query", json!({ "metric": "up or up" })),
    ] {
        args["server"] = "k".into();
        args["namespace"] = "web".into();
        let (code, body) = agent.call(RUN, tool, args.clone()).await;
        assert_eq!(code, "invalid_arguments", "{tool} {args}: {body}");
    }
    assert!(stub.seen().is_empty(), "{:?}", stub.seen());
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

/// A namespace said as a matcher is judged as the argument is: it opens none
/// the caller holds nothing on, and the audit row names the one asked for.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_namespace_said_as_a_matcher_is_judged_by_the_grant() {
    let stub = stub().await;
    let grant = "      - { server: k, action: cluster_read, scope: { namespaces: [web] } }\n";
    let agent = booted(&stub, grant).await;
    for (tool, metric) in [("logs_query", None), ("metrics_query", Some("up"))] {
        let call = |namespace: Value, matchers: Value| {
            let mut args = json!({ "server": "k", "matchers": matchers });
            if !namespace.is_null() {
                args["namespace"] = namespace;
            }
            if let Some(metric) = metric {
                args["metric"] = metric.into();
            }
            agent.call(RUN, tool, args)
        };
        let other = json!([{ "label": "namespace", "value": "other" }]);
        let (code, matched) = call(Value::Null, other).await;
        assert_eq!(code, "forbidden", "{tool}: {matched}");
        let row = latest_audit(&agent.gw.state_db, &agent.subject, tool, "matched").await;
        assert_eq!(row.outcome, "forbidden", "{tool}");
        assert_eq!(row.database.as_deref(), Some("other"), "{tool}");
        // The same words as for the argument.
        let (_, argued) = call(json!("other"), json!([])).await;
        assert_eq!(matched["message"], argued["message"], "{tool}");
        assert_eq!(matched["hint"], argued["hint"], "{tool}");
        // A matcher does not lend its namespace to one the grant lacks.
        let web = json!([{ "label": "namespace", "value": "web" }]);
        let (code, body) = call(json!("other"), web).await;
        assert_eq!(code, "forbidden", "{tool}: {body}");
    }
    // Beside free text it confines nothing, and so opens nothing.
    for (tool, query) in [("logs_query", "{app=\"a\"}"), ("metrics_query", "up")] {
        let args = json!({ "server": "k", "query": query,
                           "matchers": [{ "label": "namespace", "value": "web" }] });
        let (code, body) = agent.call(RUN, tool, args).await;
        assert_eq!(code, "forbidden", "{tool}: {body}");
        let row = latest_audit(&agent.gw.state_db, &agent.subject, tool, "free").await;
        assert_eq!(row.database.as_deref(), Some("*"), "{tool}");
    }
    assert!(stub.seen().is_empty(), "{:?}", stub.seen());
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

/// A refusal is enough to make the next call right: it names the namespaces of
/// the caller's own grant, whether it asked for another one, for all of them or
/// for a free query. A server without a grant and one that does not exist read
/// the same.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_refusal_names_what_the_callers_grant_covers() {
    let stub = stub().await;
    let servers = stub.server_yaml("k", &["loki_url: http://127.0.0.1:9"])
        + &stub.server_yaml("bare", &[])
        + &stub.server_yaml("hidden", &[]);
    let grants = "      - { server: k, action: cluster_read, scope: { namespaces: [web, api] } }\n      \
                  - { server: bare, action: cluster_read, scope: { namespaces: [web] } }\n";
    let agent = boot(&servers, grants).await;
    for (tool, args, next) in [
        ("k8s_get", json!({ "resource": "pods" }), "`namespace`"),
        (
            "k8s_get",
            json!({ "resource": "pods", "namespace": "*" }),
            "`namespace`",
        ),
        (
            "k8s_get",
            json!({ "resource": "pods", "namespace": "other" }),
            "one of those",
        ),
        ("k8s_get", json!({ "resource": "nodes" }), "does not help"),
        // Nor does one the grant covers: that call is refused as well.
        (
            "k8s_get",
            json!({ "resource": "nodes", "namespace": "other" }),
            "does not help",
        ),
        (
            "k8s_top",
            json!({ "resource": "nodes", "namespace": "other" }),
            "does not help",
        ),
        ("k8s_events", json!({}), "`namespace`"),
        ("logs_query", json!({ "query": "{app=\"a\"}" }), "parts"),
        // Another namespace would not help while there is a `query`.
        (
            "logs_query",
            json!({ "namespace": "other", "query": "{app=\"a\"}" }),
            "drop `query`",
        ),
        (
            "metrics_query",
            json!({ "namespace": "other", "query": "up" }),
            "drop `query`",
        ),
    ] {
        let mut args = args;
        args["server"] = "k".into();
        let (code, body) = agent.call(RUN, tool, args.clone()).await;
        assert_eq!(code, "forbidden", "{tool} {args}: {body}");
        let message = body["message"].as_str().unwrap();
        assert!(message.ends_with("web, api"), "{tool} {args}: {message}");
        assert!(body["hint"].as_str().unwrap().contains(next), "{body}");
        assert!(!body.to_string().contains("other"), "{body}");
    }

    let on = |server: &str| {
        let args = json!({ "server": server, "resource": "pods", "namespace": "web" });
        agent.call(RUN, "k8s_get", args)
    };
    let (_, hidden) = on("hidden").await;
    let (_, unknown) = on("no-such-server").await;
    assert_eq!(hidden["message"], unknown["message"]);
    let message = unknown["message"].as_str().unwrap();
    assert!(message.ends_with("on: k, bare"), "{message}");
    assert!(stub.seen().is_empty(), "{:?}", stub.seen());

    // Nor does a server without the backend leave the caller guessing.
    let args = json!({ "server": "bare", "namespace": "web" });
    let (code, body) = agent.call(RUN, "logs_query", args).await;
    assert_eq!(code, "unsupported_backend", "{body}");
    let message = body["message"].as_str().unwrap();
    assert!(message.ends_with("logs_query works on: k"), "{message}");
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

/// What reaches further than a namespace check can see has the operator's
/// list; a grant alone opens neither.
#[tokio::test]
#[serial_test::parallel(world)]
async fn jobs_and_tokens_need_more_than_a_grant() {
    let stub = stub().await;
    let grants = "      - { server: k, action: cluster_act, scope: { namespaces: [web] } }\n      \
                  - { server: k, action: mint, scope: { namespaces: [web] } }\n";
    let agent = boot(&stub.server_yaml("k", &[]), grants).await;
    for (tool, args) in changes() {
        if !matches!(tool, "job_run" | "mint_kube_token") {
            continue;
        }
        let (code, body) = agent.call(RUN, tool, args).await;
        assert_eq!(code, "forbidden", "{tool}: {body}");
    }
    assert!(stub.seen().is_empty(), "{:?}", stub.seen());
    // Nor are they offered.
    let listed = tool_names(&agent).await;
    let offered = |name: &str| listed.iter().any(|n| n == name);
    assert!(
        !offered("job_run") && !offered("mint_kube_token"),
        "{listed:?}"
    );
    assert!(offered("mint_secret"), "{listed:?}");
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_change_needs_a_run_and_an_act_a_reason() {
    let stub = stub().await;
    let grants = "      - { server: k, action: cluster_act, scope: cluster_wide }\n      \
                  - { server: k, action: mint, scope: cluster_wide }\n";
    let agent = booted(&stub, grants).await;
    for (tool, mut args) in changes() {
        let (code, body) = agent.call(None, tool, args.clone()).await;
        assert_eq!(code, "invalid_arguments", "{tool}: {body}");
        let message = body["message"].as_str().unwrap();
        assert!(message.contains("x-dbmcp-run-id"), "{tool}: {message}");
        // A mint needs one where its grant says so, which these do not.
        let expected = if tool.contains("mint") {
            "not_found"
        } else {
            "reason_required"
        };
        for reason in [Value::Null, json!("  ")] {
            args["reason"] = reason;
            let (code, body) = agent.call(RUN, tool, args.clone()).await;
            assert_eq!(code, expected, "{tool}: {body}");
        }
    }
    let strict: String = ["cluster_read", "cluster_act", "mint"].into_iter().map(|action| {
        format!("      - {{ server: k, action: {action}, scope: cluster_wide, constraints: {{ reason_pattern: 'TASK-[0-9]+' }} }}\n")
    }).collect();
    let strict = booted(&stub, &strict).await;
    let before = stub.seen().len();
    let mut patterned_calls = changes();
    patterned_calls.push(("k8s_get", json!({ "server": "k", "resource": "pods", "namespace": "web" })));
    for (tool, mut args) in patterned_calls {
        for reason in [Value::Null, json!("does not match")] {
            args["reason"] = reason;
            let (code, body) = strict.call(RUN, tool, args.clone()).await;
            assert_eq!(code, "reason_required", "{tool}: {body}");
        }
    }
    assert_eq!(stub.seen().len(), before);
    delete_audit_calls(&strict.gw.state_db, &strict.subject).await;
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

/// What discovery shows follows the grants, and a database-only caller sees
/// no trace of clusters.
#[tokio::test]
#[serial_test::parallel(world)]
async fn tools_and_capabilities_follow_the_grants() {
    let stub = stub().await;
    let grant = "      - { server: k, action: cluster_read, scope: { namespaces: [web] } }\n";
    let agent = booted(&stub, grant).await;
    let listed = tool_names(&agent).await;
    assert!(listed.contains(&"k8s_get".into()) && listed.contains(&"logs_query".into()));
    assert!(!listed.contains(&"job_run".into()) && !listed.contains(&"mint_secret".into()));

    let (_, body) = agent.call(RUN, "list_servers", json!({})).await;
    let expected = json!([{
        "server": "k", "action": "cluster_read", "scope": { "namespaces": ["web"] },
        "tools": ["k8s_get", "k8s_logs", "k8s_events", "k8s_top", "rollout_status",
                  "logs_query", "metrics_query"],
        "require_reason": false,
    }]);
    assert_eq!(body["servers"][0]["capabilities"], expected, "{body}");
    let (_, body) = agent.call(RUN, "whoami", json!({})).await;
    assert_eq!(body["capabilities"], expected, "{body}");
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

/// The same grants on two clusters: what the operator set up behind each one
/// decides which tools it has.
#[tokio::test]
#[serial_test::parallel(world)]
async fn capabilities_name_the_tools_the_operator_enabled() {
    let stub = stub().await;
    let full = [
        "loki_url: http://127.0.0.1:9",
        "prometheus_url: http://127.0.0.1:9",
        "job_run: [{ namespace: web, cronjob: report }]",
        "mint_service_accounts: [{ namespace: web, name: reader }]",
    ];
    let servers = stub.server_yaml("bare", &[]) + &stub.server_yaml("full", &full);
    let mut grants = String::new();
    for server in ["bare", "full"] {
        for action in ["cluster_read", "cluster_act", "mint"] {
            grants +=
                &format!("      - {{ server: {server}, action: {action}, scope: cluster_wide }}\n");
        }
    }
    let agent = boot(&servers, &grants).await;
    let (_, body) = agent.call(RUN, "whoami", json!({})).await;
    let tools = body["capabilities"].as_array().unwrap().iter();
    let read = [
        "k8s_get",
        "k8s_logs",
        "k8s_events",
        "k8s_top",
        "rollout_status",
    ];
    assert_eq!(
        tools.map(|c| c["tools"].clone()).collect::<Vec<_>>(),
        [
            json!(read),
            // No CronJob listed, but a restart needs no allowlist.
            json!(["k8s_restart"]),
            json!(["mint_secret"]),
            json!([&read[..], &["logs_query", "metrics_query"]].concat()),
            json!(["job_run", "k8s_restart"]),
            json!(["mint_kube_token", "mint_secret"]),
        ],
        "{body}"
    );
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

async fn tool_names(agent: &AgentGateway) -> Vec<String> {
    let answer = agent.rpc(RUN, "tools/list", json!({})).await;
    let tools = answer["result"]["tools"].as_array().unwrap();
    tools
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect()
}
