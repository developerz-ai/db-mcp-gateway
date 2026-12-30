//! Entry points that hand a tool's work the caller's DB grants.
//!
//! Loading them can wait on the permissions store, so it is part of the
//! audited work and never comes before it: a failed load leaves its own
//! row, and a caller that hangs up while the store stalls a `cancelled` one.
//! Only a tool's own work calls [`load_grants`] again, after a wait long
//! enough for a grant to end.

use std::future::Future;
use std::sync::Arc;

use serde_json::Value;

use crate::authz::{LoadError, loader::GrantSnapshot};
use crate::config::Grant;
use crate::mcp::jsonrpc::Response;
use crate::state::permissions::RepoError;
use crate::tools::ToolCtx;

use super::later::own_store_failed;
use super::{AuditHeader, LateRead, Outcome, OutcomeCode, dispatch_in, error_outcome};

/// Run `work` through the chokepoint with the caller's DB grants.
pub async fn run_audited<W, Fut>(
    ctx: ToolCtx<'_>,
    id: Value,
    header: AuditHeader<'_>,
    work: W,
) -> Response
where
    W: FnOnce(Value, Arc<Vec<Grant>>) -> Fut,
    Fut: Future<Output = Outcome>,
{
    run_audited_with_params(ctx, id, header, None, work).await
}

/// [`run_audited`] for a call that binds positional `params`: the audit row
/// stores them (capped, see [`crate::audit::cap_stored_params`]) beside `sql`.
pub(in crate::tools) async fn run_audited_with_params<W, Fut>(
    ctx: ToolCtx<'_>,
    id: Value,
    header: AuditHeader<'_>,
    params: Option<&[Value]>,
    work: W,
) -> Response
where
    W: FnOnce(Value, Arc<Vec<Grant>>) -> Fut,
    Fut: Future<Output = Outcome>,
{
    let audited = granted(ctx, id.clone(), work);
    dispatch_in(ctx, id, header, params, LateRead::default(), audited).await
}

/// [`run_audited`] for a tool whose grants decide what it reads: the work
/// names that through the [`LateRead`] before it commits its intent.
pub(in crate::tools) async fn run_audited_naming_read<W, Fut>(
    ctx: ToolCtx<'_>,
    id: Value,
    header: AuditHeader<'_>,
    work: W,
) -> Response
where
    W: FnOnce(Value, Arc<Vec<Grant>>, LateRead) -> Fut,
    Fut: Future<Output = Outcome>,
{
    let read = LateRead::default();
    let named = read.clone();
    let audited = granted(ctx, id.clone(), |id, grants| work(id, grants, named));
    dispatch_in(ctx, id, header, None, read, audited).await
}

/// `work` once the caller's grants are loaded.
async fn granted<W, Fut>(ctx: ToolCtx<'_>, id: Value, work: W) -> Outcome
where
    W: FnOnce(Value, Arc<Vec<Grant>>) -> Fut,
    Fut: Future<Output = Outcome>,
{
    match ctx.permissions_cache.snapshot_for(ctx.identity).await {
        Ok(snapshot) => {
            let grants = snapshot.grants.clone();
            super::decision::SNAPSHOT
                .scope(snapshot, work(id, grants))
                .await
        }
        Err(err) => {
            tracing::error!(%err, "permissions cache load failed");
            load_failed(&err)
        }
    }
}

pub(in crate::tools) async fn load_grants(
    ctx: ToolCtx<'_>,
) -> Result<Arc<GrantSnapshot>, Box<Outcome>> {
    ctx.permissions_cache
        .snapshot_for(ctx.identity)
        .await
        .map_err(|err| {
            tracing::error!(%err, "permissions cache load failed");
            Box::new(load_failed(&err))
        })
}

fn load_failed(err: &LoadError) -> Outcome {
    const FAULT: &str = "permissions_cache_load_failed";
    match err {
        LoadError::Repo(RepoError::Sqlx(err)) => own_store_failed(err, FAULT),
        _ => error_outcome(OutcomeCode::Internal, FAULT),
    }
}

/// Run `work` audited with `grants` that needed no load: none, for a tool
/// whose authority the store cannot hold.
pub(in crate::tools) async fn run_with_grants<W, Fut>(
    ctx: ToolCtx<'_>,
    id: Value,
    header: AuditHeader<'_>,
    grants: Arc<Vec<Grant>>,
    work: W,
) -> Response
where
    W: FnOnce(Value, Arc<Vec<Grant>>) -> Fut,
    Fut: Future<Output = Outcome>,
{
    let work = work(id.clone(), grants);
    dispatch_in(ctx, id, header, None, LateRead::default(), work).await
}
