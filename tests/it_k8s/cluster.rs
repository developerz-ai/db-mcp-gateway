//! A gateway in front of the cluster `bin/test-k8s` booted.

use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::common::agent::{AgentGateway, boot};
use crate::common::env::compose_port;

pub const RUN: Option<&str> = Some("run-k8s");

fn file(var: &str) -> String {
    std::env::var(var).unwrap_or_else(|_| panic!("{var} is unset; run bin/test-k8s"))
}

pub fn port() -> u16 {
    compose_port("TARGET_K3S_PORT", 6444)
}

pub fn ca_file() -> String {
    file("TARGET_K8S_CA_FILE")
}

/// Server `k` with `scope` granted for all three actions.
pub async fn gateway(scope: &str) -> AgentGateway {
    let server = format!(
        "  - name: k\n    kind: kubernetes\n    host: 127.0.0.1\n    port: {}\n    kubernetes:\n      \
         ca_file: {}\n      token_file: {}\n      exec: [{{ namespace: web, any_command: true }}]\n      \
         job_run: [{{ namespace: web, cronjob: report }}]\n      \
         mint_service_accounts: [{{ namespace: web, name: reader }}]\n",
        port(),
        ca_file(),
        file("TARGET_K8S_TOKEN_FILE"),
    );
    let grants: String = ["cluster_read", "cluster_act", "mint"]
        .iter()
        .map(|action| format!("      - {{ server: k, action: {action}, scope: {scope} }}\n"))
        .collect();
    boot(&server, &grants).await
}

/// Arguments for a call on namespace `web`, with a reason.
pub fn web(mut args: Value) -> Value {
    args["server"] = "k".into();
    args["namespace"] = "web".into();
    args["reason"] = "it_k8s".into();
    args
}

pub async fn ok(agent: &AgentGateway, tool: &str, args: Value) -> Value {
    let (code, body) = agent.call(RUN, tool, args.clone()).await;
    assert_eq!(code, "ok", "{tool} {args}: {body}");
    body
}

/// Repeat a read until `done`: controllers act after the API has answered.
pub async fn until(
    agent: &AgentGateway,
    tool: &str,
    args: Value,
    done: impl Fn(&Value) -> bool,
) -> Value {
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        let (code, body) = agent.call(RUN, tool, args.clone()).await;
        if code == "ok" && done(&body) {
            return body;
        }
        assert!(
            Instant::now() < deadline,
            "{tool} {args} still: {code} {body}"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Names of the running pods of the `web` deployment.
pub async fn web_pods(agent: &AgentGateway) -> Vec<String> {
    let args = web(json!({
        "resource": "pods", "label_selector": "app=web", "field_selector": "status.phase=Running",
    }));
    let body = ok(agent, "k8s_get", args).await;
    body["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|pod| pod["metadata"]["deletionTimestamp"].is_null())
        .map(|pod| pod["metadata"]["name"].as_str().unwrap().to_owned())
        .collect()
}

pub async fn settled(agent: &AgentGateway) {
    let args = web(json!({ "kind": "deployment", "name": "web" }));
    until(agent, "rollout_status", args, |body| {
        body["complete"] == true
    })
    .await;
}
