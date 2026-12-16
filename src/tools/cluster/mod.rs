//! The cluster and minting tools (spec 15). Read: `k8s_get`, `k8s_logs`,
//! `k8s_events`, `k8s_top`, `rollout_status`, `logs_query`, `metrics_query`.
//! Act: `k8s_restart`, `k8s_scale`, `k8s_delete_pod`, `argocd_sync`,
//! `job_run`, `k8s_exec`. Mint: `mint_kube_token`,
//! `mint_secret`, `release_mints`.
//!
//! Every one runs the same steps in the same order: authorize on the named
//! server and namespace, check what the action demands (a run, a reason, an
//! allowlist), commit the intent row, and only then call the cluster. There
//! is no tool that applies a manifest, and none that deletes a claim, a
//! namespace, a database or a backup.

mod argocd_sync;
mod call;
mod delete_pod;
mod events;
mod exec;
mod failure;
mod get;
mod job_run;
mod logs;
mod logs_query;
mod metrics_query;
mod mint_kube_token;
mod mint_secret;
mod minting;
mod release_mints;
mod restart;
mod rollout;
mod scale;
mod top;
mod workload;

use std::pin::Pin;

use serde_json::Value;

use crate::mcp::jsonrpc::Response;
use crate::mcp::protocol as names;

use super::ToolCtx;

/// Tools a `cluster_read` grant unlocks.
pub const READ_TOOLS: [&str; 7] = [
    names::K8S_GET_TOOL,
    names::K8S_LOGS_TOOL,
    names::K8S_EVENTS_TOOL,
    names::K8S_TOP_TOOL,
    names::ROLLOUT_STATUS_TOOL,
    names::LOGS_QUERY_TOOL,
    names::METRICS_QUERY_TOOL,
];
/// Tools a `cluster_act` grant unlocks.
pub const ACT_TOOLS: [&str; 6] = [
    names::K8S_RESTART_TOOL,
    names::K8S_SCALE_TOOL,
    names::K8S_DELETE_POD_TOOL,
    names::ARGOCD_SYNC_TOOL,
    names::JOB_RUN_TOOL,
    names::K8S_EXEC_TOOL,
];
/// Tools a `mint` grant unlocks.
pub const MINT_TOOLS: [&str; 3] = [
    names::MINT_KUBE_TOKEN_TOOL,
    names::MINT_SECRET_TOOL,
    names::RELEASE_MINTS_TOOL,
];

type Running<'a> = Pin<Box<dyn Future<Output = Response> + Send + 'a>>;

/// Start `name` when it is one of the three lists above, else give `id` back.
/// Boxed here, outside
/// any `async` frame: seventeen tools' futures held side by side by the
/// dispatcher would overflow a worker's stack in a debug build.
pub(super) fn start<'a>(
    name: &str,
    ctx: ToolCtx<'a>,
    id: Value,
    args: Option<Value>,
) -> Result<Running<'a>, Value> {
    Ok(match name {
        names::K8S_GET_TOOL => Box::pin(get::run(ctx, id, args)),
        names::K8S_LOGS_TOOL => Box::pin(logs::run(ctx, id, args)),
        names::K8S_EVENTS_TOOL => Box::pin(events::run(ctx, id, args)),
        names::K8S_TOP_TOOL => Box::pin(top::run(ctx, id, args)),
        names::ROLLOUT_STATUS_TOOL => Box::pin(rollout::run(ctx, id, args)),
        names::LOGS_QUERY_TOOL => Box::pin(logs_query::run(ctx, id, args)),
        names::METRICS_QUERY_TOOL => Box::pin(metrics_query::run(ctx, id, args)),
        names::K8S_RESTART_TOOL => Box::pin(restart::run(ctx, id, args)),
        names::K8S_SCALE_TOOL => Box::pin(scale::run(ctx, id, args)),
        names::K8S_DELETE_POD_TOOL => Box::pin(delete_pod::run(ctx, id, args)),
        names::ARGOCD_SYNC_TOOL => Box::pin(argocd_sync::run(ctx, id, args)),
        names::JOB_RUN_TOOL => Box::pin(job_run::run(ctx, id, args)),
        names::K8S_EXEC_TOOL => Box::pin(exec::run(ctx, id, args)),
        names::MINT_KUBE_TOKEN_TOOL => Box::pin(mint_kube_token::run(ctx, id, args)),
        names::MINT_SECRET_TOOL => Box::pin(mint_secret::run(ctx, id, args)),
        names::RELEASE_MINTS_TOOL => Box::pin(release_mints::run(ctx, id, args)),
        _ => return Err(id),
    })
}

/// The tool of this family `name` is, if it is one.
pub(super) fn find(name: &str) -> Option<&'static str> {
    READ_TOOLS
        .iter()
        .chain(&ACT_TOOLS)
        .chain(&MINT_TOOLS)
        .find(|tool| **tool == name)
        .copied()
}
