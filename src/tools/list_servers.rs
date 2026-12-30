//! `list_servers` — the caller's visible servers, sans connection info.
//!
//! Per spec 03: returns logical name, kind, human description, and the
//! databases the caller sees there (the `list_databases` view, so one call
//! answers "where can I go and what may I do"). No host, port, role or
//! password. The output goes through a
//! `Serialize`-able view type that doesn't even have a `password` field —
//! leaking credentials is structurally impossible, not "remembered to strip".
//!
//! Audits every dispatch through `audit_dispatch` (spec 07: "every tool call
//! writes one row"). The audit row has `server`/`database`/`sql` all `None`
//! because `list_servers` doesn't address a target.

use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::auth::Identity;
use crate::authz;
use crate::config::{ConfigFile, Grant};
use crate::mcp::jsonrpc::Response;

use super::ToolCtx;
use super::args::parse_arguments;
use super::audit_dispatch::{
    AuditHeader, Outcome, OutcomeCode, elapsed_ms_since, error_outcome, reject_arguments,
    run_audited, success_outcome,
};
use super::capabilities::{Capability, capabilities_on_with};
use super::list_databases::{SafeDatabaseView, visible_databases};

const TOOL_NAME: &str = "list_servers";

/// Any other argument is ignored: this is the first call an agent makes, and
/// there is no target it could get wrong.
#[derive(Debug, Deserialize)]
struct Arguments {
    #[serde(default)]
    reason: Option<String>,
}

/// Credential-free server view returned over the wire.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct SafeServerView {
    pub name: String,
    pub kind: &'static str,
    pub description: String,
    pub databases: Vec<SafeDatabaseView>,
    /// What cluster and mint grants allow here; absent without any.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<Capability>,
}

#[derive(Debug, Serialize)]
struct ListServersResult {
    servers: Vec<SafeServerView>,
}

pub async fn run(ctx: ToolCtx<'_>, id: Value, arguments: Option<Value>) -> Response {
    let args: Arguments = match parse_arguments(arguments) {
        Ok(args) => args,
        Err(message) => return reject_arguments(ctx, id, TOOL_NAME, &message).await,
    };
    let header = AuditHeader {
        reason: args.reason.as_deref(),
        ..AuditHeader::untargeted(TOOL_NAME)
    };
    run_audited(ctx, id, header, |id, grants| async move {
        compute_outcome(id, ctx.identity, ctx.config, &grants)
    })
    .await
}

fn compute_outcome(
    id: Value,
    identity: &Identity,
    config: &ConfigFile,
    db_grants: &[Grant],
) -> Outcome {
    let started = Instant::now();
    let servers: Vec<SafeServerView> = config
        .servers
        .iter()
        .filter(|server| {
            let mut visible = false;
            for grant in
                authz::live_grants(identity, &config.permissions, db_grants, chrono::Utc::now())
            {
                if authz::grant_can_see(grant.grant, server) {
                    visible = true;
                    super::audit_dispatch::decision::contribute(
                        super::audit_dispatch::decision::reference(config, db_grants, grant),
                    );
                }
            }
            visible
        })
        .map(|server| SafeServerView {
            name: server.name.clone(),
            kind: super::db_type_label(server.kind),
            description: server.description.clone(),
            databases: visible_databases(identity, config, db_grants, server),
            capabilities: capabilities_on_with(identity, config, server, true),
        })
        .collect();
    let row_count = i64::try_from(servers.len()).unwrap_or(i64::MAX);
    super::audit_dispatch::decision::approve_discovery(config);

    let payload = match serde_json::to_string(&ListServersResult { servers }) {
        Ok(t) => t,
        Err(_) => {
            // Serialization of our safe-view types is infallible in practice,
            // but `expect` on the request path is banned (CLAUDE.md): degrade
            // to a typed internal error instead of panicking.
            return error_outcome(
                OutcomeCode::Internal,
                "tool.list_servers.serialization_failed",
            );
        }
    };

    let elapsed = Some(elapsed_ms_since(started));
    success_outcome(id, payload, elapsed, Some(row_count), Some(false))
}

#[cfg(test)]
#[path = "list_servers_tests.rs"]
mod tests;
