//! `release_mints`: end every credential this run was minted, now. The run
//! comes from the request's `x-dbmcp-run-id` and cannot be named in the
//! arguments: a call can only ever release its own.
//!
//! Values written by `mint_secret` are not credentials of a run and stay.

use futures::StreamExt;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::audit::{self, CallIntent};
use crate::authz::{CLUSTER_WIDE_TARGET, subject_matches};
use crate::config::Action;
use crate::exec::Access;
use crate::mcp::jsonrpc::Response;
use crate::mint;
use crate::state::mints::{self, Mint};
use crate::tools::ToolCtx;
use crate::tools::args::parse_arguments;
use crate::tools::audit_dispatch::{
    AuditHeader, OutcomeCode, WriteState, error_outcome, reject_arguments,
};

use super::call::{Answer, Call, Refused, audited};
use super::failure::{no_grant, refused, with_state};

/// Releases under way at once.
const AT_ONCE: usize = 4;

/// What this ends, as the answer and the audit row name it.
const KIND: &str = "kube_token";

const TOOL: &str = crate::mcp::protocol::RELEASE_MINTS_TOOL;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    #[serde(default)]
    reason: Option<String>,
}

pub(super) async fn run(ctx: ToolCtx<'_>, id: Value, arguments: Option<Value>) -> Response {
    let arguments = Some(arguments.unwrap_or_else(|| json!({})));
    let args: Arguments = match parse_arguments(arguments) {
        Ok(args) => args,
        Err(message) => return reject_arguments(ctx, id, TOOL, &message).await,
    };
    let header = AuditHeader {
        sql: Some("release the run's minted credentials"),
        reason: args.reason.as_deref(),
        ..AuditHeader::untargeted(TOOL)
    };
    audited(ctx, id, header, compute).await
}

async fn compute(call: Call<'_>) -> Answer {
    if !holds_mint(call.ctx) {
        return Err(no_grant());
    }
    let run_id = call.run_id()?;
    record_intent(&call).await?;
    let user_sub = &call.ctx.identity.user_sub;
    let live = mints::request_release(call.ctx.state_db, user_sub, run_id)
        .await
        .map_err(|err| call.store_failed(&err, WriteState::Unknown))?;
    let ended: Vec<bool> = futures::stream::iter(live.clone())
        .map(|mint| end(&call, mint))
        .buffered(AT_ONCE)
        .collect()
        .await;
    let left: Vec<String> = live
        .iter()
        .zip(&ended)
        .filter(|(_, ended)| !**ended)
        .map(|(mint, _)| {
            format!(
                "{KIND} {}/{} ({})",
                mint.server_name, mint.namespace, mint.service_account
            )
        })
        .collect();
    if !left.is_empty() {
        // Not a success: the caller must not go on believing nothing is live.
        let (count, of, names) = (left.len(), live.len(), left.join(", "));
        let mut outcome = refused(
            OutcomeCode::Unavailable,
            &format!("{count} of {of} credentials could not be ended yet: {names}"),
            "the gateway keeps trying; call again to see whether any is left",
        );
        with_state(&mut outcome, WriteState::Unknown);
        return Err(outcome);
    }
    let released: Vec<Value> = live
        .iter()
        .map(|mint| {
            json!({
                "kind": KIND,
                "server": mint.server_name,
                "scope": mint.namespace,
                "subject": mint.service_account,
                "ended": true,
            })
        })
        .collect();
    let rows = released.len();
    let mut outcome = call.changed(&json!({ "released": released }), false);
    outcome.row_count = i64::try_from(rows).ok();
    Ok(outcome)
}

/// Any `mint` grant at all: what a call releases is chosen by who minted it,
/// not by a server it names.
fn holds_mint(ctx: ToolCtx<'_>) -> bool {
    ctx.config
        .permissions
        .iter()
        .filter(|permission| subject_matches(&permission.subject, ctx.identity))
        .flat_map(|permission| &permission.grants)
        .any(|grant| grant.action == Action::Mint && grant.server != "*" && grant.scope.is_some())
}

/// `false` leaves the row for the sweep, which was asked to end it.
async fn end(call: &Call<'_>, mint: Mint) -> bool {
    if let Err(err) = mint::release(call.ctx.config, &mint).await {
        tracing::error!(
            %err,
            request_id = %call.ctx.request.request_id,
            server = %mint.server_name,
            handle = %mint.handle,
            "minted credential could not be ended"
        );
        return false;
    }
    // A mint of this run that is still under way, or was cut off, leaves its
    // row live for the sweep. It counts as ended here: its release was asked
    // for first, so its value is never handed out.
    mints::mark_released(call.ctx.state_db, mint.id)
        .await
        .is_ok()
}

/// The intent of a call that spans servers names none.
async fn record_intent(call: &Call<'_>) -> Result<(), Refused> {
    let (ctx, header) = (call.ctx, &call.header);
    let intent = CallIntent {
        request_id: ctx.request.request_id,
        user_sub: &ctx.identity.user_sub,
        user_email: &ctx.identity.user_email,
        tool: TOOL,
        server: CLUSTER_WIDE_TARGET,
        database: CLUSTER_WIDE_TARGET,
        db_type: None,
        access: Access::ReadWrite,
        sql: header.sql,
        reason: header.reason,
        upstream_actor: ctx.request.upstream.actor(),
        upstream_run_id: ctx.request.upstream.run_id(),
    };
    audit::intent::record(ctx.state_db, &intent)
        .await
        .map_err(|err| {
            tracing::error!(
                %err,
                class = %err.class(),
                request_id = %ctx.request.request_id,
                tool = TOOL,
                "audit intent write failed; refusing the release"
            );
            Box::new(error_outcome(
                OutcomeCode::AuditUnavailable,
                "audit log unavailable; request refused",
            ))
        })
}
