//! A gateway whose callers are service accounts acting for a run, the only
//! kind the cluster-act and mint tools serve.

use serde_json::{Value, json};
use uuid::Uuid;

use super::audit::latest_audit;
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
        let mut request = reqwest::Client::new()
            .post(format!("{}/mcp", self.gw.url))
            .bearer_auth(&self.token)
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }));
        if let Some(run) = run {
            request = request.header("x-dbmcp-run-id", run);
        }
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        response.json().await.unwrap()
    }

    /// Call `tool` for `run`: `(code, payload)`, `code` being `ok`, a tool
    /// error's, or `invalid_arguments` for a JSON-RPC refusal. Asserts that
    /// the call's audit row tells the same.
    pub async fn call(&self, run: Option<&str>, tool: &str, args: Value) -> (String, Value) {
        let (code, payload) = self.dispatch_tool(run, tool, args).await;
        let row = latest_audit(&self.gw.state_db, &self.subject, tool, tool).await;
        let agrees = match row.outcome.as_str() {
            "success" | "dry_run" => code == "ok",
            outcome => code == outcome,
        };
        assert!(
            agrees,
            "{tool} answered {code}, its audit row says {}",
            row.outcome
        );
        (code, payload)
    }

    async fn dispatch_tool(&self, run: Option<&str>, tool: &str, args: Value) -> (String, Value) {
        let answer = self
            .rpc(
                run,
                "tools/call",
                json!({ "name": tool, "arguments": args }),
            )
            .await;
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

    /// Everything the state DB holds about this account, as text: what a
    /// minted value must never appear in.
    pub async fn stored_text(&self) -> String {
        let mut out = String::new();
        for table in ["audit_calls", "audit_call_intents", "minted_credentials"] {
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
