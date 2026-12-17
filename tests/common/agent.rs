//! A gateway whose callers are service accounts acting for a run, the only
//! kind the cluster-act and mint tools serve.

use serde_json::{Value, json};
use uuid::Uuid;

use super::audit::calls_for_request;
use super::env::state_pool;
use super::gateway::{GatewayBuilder, TestGateway};

/// A booted gateway and its one service account, in group `svc-agents`.
pub struct AgentGateway {
    pub gw: TestGateway,
    /// The account's audit subject; unique per test, as the state DB is shared.
    pub subject: String,
    token: String,
}

/// Boot with `servers` (entries under `servers:`) and `grants` (entries under
/// the group's `grants:`), each line already indented for its place.
pub async fn boot(servers: &str, grants: &str) -> AgentGateway {
    let account = format!("agent-{}", Uuid::new_v4().simple());
    let token = format!(
        "dbmcp_svc_{}{}",
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple()
    );
    let yaml = format!(
        "servers:\n{servers}permissions:\n  - group: svc-agents\n    grants:\n{grants}\
         service_accounts:\n  - name: {account}\n    group: svc-agents\n    token: {token}\n"
    );
    let gw = GatewayBuilder::new(&yaml).spawn(state_pool().await).await;
    AgentGateway {
        gw,
        subject: format!("service:{account}"),
        token,
    }
}

impl AgentGateway {
    /// One JSON-RPC request, claiming `run` when given.
    pub async fn rpc(&self, run: Option<&str>, method: &str, params: Value) -> Value {
        self.send(run, method, params).await.1
    }

    /// The answer, after the id the gateway gave the request.
    pub async fn send(&self, run: Option<&str>, method: &str, params: Value) -> (String, Value) {
        let mut request = reqwest::Client::new()
            .post(format!("{}/mcp", self.gw.url))
            .bearer_auth(&self.token)
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }));
        if let Some(run) = run {
            request = request.header("x-dbmcp-run-id", run);
        }
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        let request_id = response.headers()["x-request-id"].to_str().unwrap();
        let request_id = request_id.to_owned();
        (request_id, response.json().await.unwrap())
    }

    /// Call `tool` for `run`: `(code, payload)`, `code` being `ok`, a tool
    /// error's, or `invalid_arguments` for a JSON-RPC refusal. Asserts that
    /// this very request has one audit row, which tells the same, and that a
    /// refusal says what to do next.
    pub async fn call(&self, run: Option<&str>, tool: &str, args: Value) -> (String, Value) {
        let params = json!({ "name": tool, "arguments": args });
        let (request_id, answer) = self.send(run, "tools/call", params).await;
        let (code, payload) = read_answer(&answer);
        if code != "ok" {
            let hint = payload["hint"]
                .as_str()
                .or(payload["data"]["hint"].as_str());
            assert!(
                hint.is_some_and(|hint| !hint.is_empty()),
                "{tool}: {payload}"
            );
        }
        let rows = calls_for_request(&self.gw.state_db, &request_id).await;
        let [(outcome, _)] = &rows[..] else {
            panic!("{tool} {request_id}: {} audit rows", rows.len());
        };
        let expected = match outcome.as_str() {
            "success" | "dry_run" => "ok",
            refused => refused,
        };
        assert_eq!(code, expected, "{tool}: its audit row says {outcome}");
        (code, payload)
    }

    /// Everything the state DB holds about this account, as text: what a
    /// minted value must never appear in.
    pub async fn stored_text(&self) -> String {
        let mut out = String::new();
        for table in ["audit_calls", "audit_call_intents"] {
            let rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT row_to_json(t)::text FROM {table} t WHERE user_sub = $1"
            )))
            .bind(&self.subject)
            .fetch_all(&self.gw.state_db)
            .await
            .expect("state rows");
            out.extend(rows);
        }
        out
    }
}

fn read_answer(answer: &Value) -> (String, Value) {
    if answer["error"]["code"] == -32602 {
        return ("invalid_arguments".into(), answer["error"].clone());
    }
    let text = answer["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("no content in {answer}"));
    let payload: Value = serde_json::from_str(text).unwrap();
    if answer["result"]["isError"] == true {
        let error = payload.get("error").unwrap_or(&payload).clone();
        return (error["code"].as_str().unwrap().into(), error);
    }
    ("ok".into(), payload)
}
