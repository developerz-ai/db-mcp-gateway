//! `advance_fence` — record a holder's write-fence epoch without writing
//! (spec 03 §Write fences). A new holder calls it when it takes over a unit
//! of work, so the old holder's late `run_query` write is refused
//! `stale_fence` even before the new holder writes anything.
//!
//! Action: `QueryWrite` on the database — only a caller who may write there
//! can move its fences; checked again once its turn on the key has come. Never
//! reaches the target database. An epoch below the recorded one is refused
//! `stale_fence`; an equal one succeeds unchanged.

use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::{Action, Grant};
use crate::exec::Access;
use crate::mcp::jsonrpc::Response;
use crate::state::fences::Fence;

use super::ToolCtx;
use super::args::parse_arguments;
use super::audit_dispatch::{
    AuditHeader, Outcome, OutcomeCode, audit_outcome, elapsed_ms_since, error_outcome,
    invalid_arguments, reject_arguments, run_audited, success_outcome,
};
use super::fence::{self, FenceArg};
use super::target::{ensure_reason, record_authorized_intent_on, refuse_target, resolve_target};

const TOOL_NAME: &str = super::ADVANCE_FENCE;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Arguments {
    pub server: String,
    pub database: String,
    pub fence: FenceArg,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Serialize)]
struct SuccessPayload<'a> {
    key: &'a str,
    /// The epoch now recorded for `key`: the one this call holds.
    epoch: u64,
}

pub async fn run(ctx: ToolCtx<'_>, id: Value, arguments: Option<Value>) -> Response {
    let args: Arguments = match parse_arguments(arguments) {
        Ok(args) => args,
        Err(message) => return reject_arguments(ctx, id, TOOL_NAME, &message).await,
    };
    let header = AuditHeader {
        tool: TOOL_NAME,
        server: Some(&args.server),
        database: Some(&args.database),
        sql: None,
        reason: args.reason.as_deref(),
        db_type: super::db_type_for_server(ctx.config, &args.server),
    };
    let fence = match args.fence.validate() {
        Ok(fence) => fence,
        Err(err) => {
            let outcome = invalid_arguments(id.clone(), &err.to_string());
            return audit_outcome(ctx, id, header, outcome).await;
        }
    };
    // The audit row's `sql` names the fence this call moves.
    let label = format!("epoch {} key {}", fence.epoch, fence.key.as_str());
    let header = AuditHeader {
        sql: Some(&label),
        ..header
    };
    let (args, fence) = (&args, &fence);
    run_audited(ctx, id, header, |id, grants| async move {
        compute_outcome(ctx, id, &grants, &header, args, fence).await
    })
    .await
}

async fn compute_outcome(
    ctx: ToolCtx<'_>,
    id: Value,
    db_grants: &[Grant],
    header: &AuditHeader<'_>,
    args: &Arguments,
    fence: &Fence,
) -> Outcome {
    let Some(target) = resolve_target(
        ctx,
        db_grants,
        Action::QueryWrite,
        &args.server,
        &args.database,
    ) else {
        return refuse_target(ctx, db_grants, TOOL_NAME, &args.server, &args.database);
    };
    if let Err(rejected) = ensure_reason(&target.constraints, args.reason.as_deref()) {
        return *rejected;
    }
    let started = Instant::now();
    // The initial lookup is provisional. `advance` records the authorization
    // from the snapshot checked under the fence turn, before releasing it.
    // The reaper needs an intent to find that checkpoint if completion is lost.
    if let Err(refused) = record_authorized_intent_on(
        ctx,
        header,
        target.server,
        &target.database.name,
        Access::ReadOnly,
        None,
        None,
    )
    .await
    {
        return fence::timed(*refused, started);
    }
    if let Err(refused) = fence::advance(ctx, &target, fence).await {
        return fence::timed(*refused, started);
    }
    let payload = SuccessPayload {
        key: fence.key.as_str(),
        epoch: fence.epoch.get(),
    };
    let Ok(text) = serde_json::to_string(&payload) else {
        return error_outcome(OutcomeCode::Internal, "failed to serialize result");
    };
    success_outcome(id, text, Some(elapsed_ms_since(started)), None, None)
}
