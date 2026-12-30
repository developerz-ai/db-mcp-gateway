//! The write fence a caller may put on `run_query` and moves with
//! `advance_fence` (spec 03 §Write fences): parsing it at the tool edge, and
//! turning the state store's verdict into a tool outcome.

use std::time::{Duration, Instant};

use serde::Deserialize;

use crate::config::{Action, Grant};
use crate::exec::DEFAULT_STATEMENT_TIMEOUT_MS;
use crate::mcp::request_clock;
use crate::state::fences::{
    self, Fence, FenceEpoch, FenceError, FenceKey, FenceScope, FenceTurn, Patience, TurnError,
};
use crate::state::{FENCE_POOL_SIZE, FENCE_SHARE};
use crate::transport::MCP_TIMEOUT;

use super::ToolCtx;
use super::audit_dispatch::decision;
use super::audit_dispatch::{
    Outcome, OutcomeCode, Reply, WriteEffect, WriteState, elapsed_ms_since, error_outcome,
    load_grants,
};
use super::target::{Target, resolve_target};

/// The longest a fenced write takes from its turn on the key to its answer:
/// the statement ceiling, 10 s for a place in the caller's share of the
/// target's connections and for one of them, and 5 s for the round trips
/// around the statement and the audit row. A state DB that takes longer than
/// that for the row costs the answer: the row then says what may have happened.
const LONGEST_SEND: Duration = Duration::from_millis(DEFAULT_STATEMENT_TIMEOUT_MS as u64 + 15_000);
/// How far into its request a fenced call may wait before its write is sent.
/// One sent later could be cut off with the request, its outcome unknown.
const PATIENCE: Duration = MCP_TIMEOUT.saturating_sub(LONGEST_SEND);

const GRANT_ENDED: &str = "your query_write grant on this database ended while the call waited \
                           for its turn on the fence key; nothing was sent";
const GRANT_ENDED_HINT: &str = "list_databases says what you may do there now; the gateway \
                                operator grants access";
const GRANT_CHANGED: &str = "your grant on this database changed while the call waited for its \
                             turn on the fence key: call again; nothing was sent";

/// `fence` as the caller sends it; [`FenceArg::validate`] makes it a [`Fence`].
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FenceArg {
    pub key: String,
    pub epoch: u64,
}

/// `#[serde(default, deserialize_with = "present")]` for an optional
/// `fence`: an omitted one is `None`, an explicit `null` is refused rather
/// than read as "no fence" — a caller that meant to fence must not write
/// unfenced by mistake.
pub(super) fn present<'de, D>(deserializer: D) -> Result<Option<FenceArg>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    FenceArg::deserialize(deserializer).map(Some)
}

impl FenceArg {
    pub(super) fn validate(&self) -> Result<Fence, FenceError> {
        Ok(Fence {
            key: FenceKey::parse(&self.key)?,
            epoch: FenceEpoch::try_from(self.epoch)?,
        })
    }
}

/// One call's wait for its turns on the key.
struct Wait<'a> {
    /// Whose share of the fence pool a held connection counts against.
    caller: Option<&'a str>,
    /// The action whose constraints the call was checked against.
    checked: Action,
    patience: Patience,
}

impl<'a> Wait<'a> {
    fn begin(caller: Option<&'a str>, checked: Action) -> Self {
        Self {
            caller,
            checked,
            patience: Patience::until(send_by()),
        }
    }
}

/// [`PATIENCE`], from when the request began and not from this wait: reading
/// the body, the grants, the intent row and opening the target are out of the
/// same 75 s.
fn send_by() -> tokio::time::Instant {
    request_clock::began() + PATIENCE
}

/// Record the fence's epoch and reach no target. `Err` is the outcome to
/// answer. Not counted against the caller's share of the fence pool: workers
/// often share one service account, and a new holder's call then has to get
/// past the slow writes of an old one under the same name.
pub(super) async fn advance(
    ctx: ToolCtx<'_>,
    target: &Target<'_>,
    fence: &Fence,
) -> Result<(), Box<Outcome>> {
    let mut wait = Wait::begin(None, Action::QueryWrite);
    Box::pin(record_epoch(ctx, target, fence, &mut wait)).await
}

/// Take the fence's row lock for a write about to reach `target`. `Err` is
/// the outcome to answer, and the write MUST NOT be sent.
pub(super) async fn hold_for_write(
    ctx: ToolCtx<'_>,
    target: &Target<'_>,
    fence: &Fence,
) -> Result<FenceTurn, Box<Outcome>> {
    let caller = ctx.identity.user_sub.as_str();
    let mut wait = Wait::begin(Some(caller), Action::QueryRead);
    // On the heap: every call's future has room for this one, and few calls
    // carry a fence.
    let held = Box::pin(async {
        record_epoch(ctx, target, fence, &mut wait).await?;
        // A higher epoch may land in between: this turn checks again, under
        // the lock it keeps.
        take_turn(ctx, target, fence, &mut wait).await
    });
    held.await
        .map_err(|refused: Box<Outcome>| Box::new(not_applied(*refused)))
}

/// Commit the fence's epoch.
async fn record_epoch(
    ctx: ToolCtx<'_>,
    target: &Target<'_>,
    fence: &Fence,
    wait: &mut Wait<'_>,
) -> Result<(), Box<Outcome>> {
    let turn = take_turn(ctx, target, fence, wait).await.inspect_err(|_| {
        decision::clear();
    })?;
    turn.release()
        .await
        .map_err(|err| Box::new(refused(ctx, &TurnError::Unconfirmed(err))))
}

/// The call's turn on the key, unless its grant ended while it waited: a
/// caller that may no longer write must not shut others out, nor learn from a
/// stale epoch where the holder who took over is.
async fn take_turn(
    ctx: ToolCtx<'_>,
    target: &Target<'_>,
    fence: &Fence,
    wait: &mut Wait<'_>,
) -> Result<FenceTurn, Box<Outcome>> {
    let scope = FenceScope {
        server: &target.server.name,
        database: &target.database.name,
    };
    let (pool, patience) = (ctx.fence_db, &mut wait.patience);
    let turn = fences::take_turn(pool, wait.caller, scope, fence, patience).await;
    let turn = turn.map_err(|err| Box::new(refused(ctx, &err)))?;
    // Dropping the turn on a refusal rolls it back.
    let phase = if wait.caller.is_none() {
        "advance"
    } else {
        "fence"
    };
    if let Err(stale) = &turn {
        current_decision(ctx, target, wait.checked).await?;
        return Err(Box::new(stale_outcome(fence, stale.recorded)));
    }
    checkpoint_current(ctx, target, wait.checked, phase, None).await?;
    turn.map_err(|stale| Box::new(stale_outcome(fence, stale.recorded)))
}

/// Prove, immediately before the target send, that the caller may still write
/// and that the hold still holds. On `Err` the write MUST NOT be sent.
pub(super) async fn confirm(
    ctx: ToolCtx<'_>,
    target: &Target<'_>,
    hold: Option<&mut FenceTurn>,
) -> Result<(), Box<Outcome>> {
    let Some(hold) = hold else {
        return Ok(());
    };
    let unsent = |refused: Box<Outcome>| Box::new(not_applied(*refused));
    checkpoint_current(ctx, target, Action::QueryRead, "send_candidate", Some(hold))
        .await
        .map_err(unsent)
}

async fn current_decision(
    ctx: ToolCtx<'_>,
    target: &Target<'_>,
    checked: Action,
) -> Result<decision::Decision, Box<Outcome>> {
    let snapshot = load_grants(ctx).await?;
    decision::SNAPSHOT.sync_scope(snapshot.clone(), || {
        still_granted(ctx, target, checked, &snapshot.grants)
    })
}

async fn checkpoint_current(
    ctx: ToolCtx<'_>,
    target: &Target<'_>,
    checked: Action,
    phase: &str,
    mut hold: Option<&mut FenceTurn>,
) -> Result<(), Box<Outcome>> {
    let mut candidate = current_decision(ctx, target, checked).await?;
    let mut saved: Option<(decision::Decision, decision::Decision)> = None;
    // Churning policy must not turn one call into an unbounded audit writer.
    for _ in 0..3 {
        if saved
            .as_ref()
            .is_none_or(|(previous, _)| previous != &candidate)
        {
            let persisted = persist_checkpoint(ctx, candidate.clone(), phase).await?;
            saved = Some((candidate.clone(), persisted));
        }
        // Durable audit writes are outside the freshness window. The final
        // hold proof follows the read, so losing the hold during it fails closed.
        let (changes, asked) = (ctx.permissions_cache.changes(), Instant::now());
        let fresh = current_decision(ctx, target, checked).await?;
        if let Some(hold) = hold.as_deref_mut() {
            hold.confirm()
                .await
                .map_err(|err| Box::new(refused(ctx, &err)))?;
        }
        if changes == ctx.permissions_cache.changes()
            && asked.elapsed() < Duration::from_secs(1)
            && fresh == candidate
            && tokio::time::Instant::now() < send_by()
        {
            if let Some((_, mut persisted)) = saved {
                if hold.is_some() {
                    persisted.version["send_approval_index"] = serde_json::json!(
                        persisted.version["phases"]
                            .as_array()
                            .map_or(0, |p| p.len().saturating_sub(1))
                    );
                }
                decision::approve(persisted);
            }
            return Ok(());
        }
        candidate = fresh;
    }
    Err(Box::new(error_outcome(
        OutcomeCode::Unavailable,
        GRANT_CHANGED,
    )))
}

/// A call can wait for its turn on the key for [`PATIENCE`], and the grant
/// that let it in can be revoked, expire or change meanwhile. It may go on
/// only under the constraints it was `checked` against, those of `target`.
fn still_granted(
    ctx: ToolCtx<'_>,
    target: &Target<'_>,
    checked: Action,
    grants: &[Grant],
) -> Result<decision::Decision, Box<Outcome>> {
    let (server, database) = (&target.server.name, &target.database.name);
    let now = |action| resolve_target(ctx, grants, action, server, database);
    let (Some(write), Some(mut now)) = (now(Action::QueryWrite), now(checked)) else {
        let mut refused = error_outcome(OutcomeCode::Forbidden, GRANT_ENDED);
        refused.reply = Reply::Hinted(GRANT_ENDED_HINT);
        return Err(Box::new(refused));
    };
    if now.constraints != target.constraints {
        let changed = error_outcome(OutcomeCode::Unavailable, GRANT_CHANGED);
        return Err(Box::new(changed));
    }
    now.authorization.merge(&write.authorization);
    Ok(now.authorization)
}

async fn persist_checkpoint(
    ctx: ToolCtx<'_>,
    approval: decision::Decision,
    phase: &str,
) -> Result<decision::Decision, Box<Outcome>> {
    let (approval, step, durable) = decision::checkpoint(approval, phase);
    let written = tokio::time::timeout_at(
        send_by(),
        crate::audit::intent::record_fence_decision(
            ctx.state_db,
            ctx.request.request_id,
            step,
            &approval.grants,
            &durable,
        ),
    )
    .await;
    let failure = match written {
        Ok(Ok(())) => None,
        Ok(Err(err)) => Some(err.class()),
        Err(_) => Some("timeout".to_owned()),
    };
    if let Some(class) = failure {
        tracing::error!(%class, request_id = %ctx.request.request_id,
            tool = if phase == "advance" { "advance_fence" } else { "run_query" },
            "fence approval audit write failed; request refused");
        return Err(Box::new(error_outcome(
            OutcomeCode::AuditUnavailable,
            "audit log unavailable; request refused",
        )));
    }
    decision::approve(approval.clone());
    Ok(approval)
}

/// Release a hold once the target call is over. The write's outcome stands
/// either way: a failed commit only ends the lock early, and the epoch was
/// committed before the send. So the call does not wait for it, and the
/// completion row of a write in the target is not late for a silent session.
pub(super) fn release(ctx: ToolCtx<'_>, hold: FenceTurn) {
    let request_id = ctx.request.request_id;
    ctx.detached.spawn(async move {
        if let Err(err) = hold.release().await {
            tracing::warn!(
                class = %crate::state::connect_error_class(&err),
                %request_id,
                "write fence release failed; the lock ended with the transaction"
            );
        }
    });
}

/// `stale_fence`: a newer holder recorded `recorded`.
fn stale_outcome(fence: &Fence, recorded: FenceEpoch) -> Outcome {
    error_outcome(
        OutcomeCode::StaleFence,
        &format!(
            "write fence is stale: key {:?} is at epoch {recorded}, this call holds {}",
            fence.key.as_str(),
            fence.epoch
        ),
    )
}

/// The call got no turn, or lost it: transient, and nothing was sent.
fn refused(ctx: ToolCtx<'_>, err: &TurnError) -> Outcome {
    let request_id = &ctx.request.request_id;
    match err {
        TurnError::State(source) | TurnError::Unconfirmed(source) => tracing::error!(
            class = %crate::state::connect_error_class(source),
            %request_id,
            "write fence state call failed; fenced call refused"
        ),
        // Its text names no host and no caller.
        busy => tracing::warn!(reason = %busy, %request_id, "fenced call refused"),
    }
    error_outcome(OutcomeCode::Unavailable, &refusal(err))
}

fn refusal(err: &TurnError) -> String {
    let what = match err {
        TurnError::KeyBusy => format!(
            "waited {} s for a turn on the fence key, counted from the start of the call, and \
             other calls held it to the end",
            PATIENCE.as_secs()
        ),
        TurnError::NoSlot => format!(
            "too many fenced writes are waiting for their targets ({FENCE_POOL_SIZE} in all, or \
             {FENCE_SHARE} of yours if this call is a write), and none finished within 5 s"
        ),
        TurnError::TooLate => "too little of this call's time is left: waiting for the fence \
                               key, the target or the gateway's own database took the rest"
            .to_owned(),
        TurnError::State(_) => "write fence store unavailable, or the hold on the key lost".into(),
        TurnError::Unconfirmed(_) => "the write fence store did not confirm the epoch, which may \
                                      be recorded: call again with the same one"
            .into(),
    };
    format!("{what}; nothing was sent")
}

/// `refused`, with how long the call waited since `asked`: callers queued on a
/// busy key would otherwise show in none of the operator's numbers.
pub(super) fn timed(mut refused: Outcome, asked: Instant) -> Outcome {
    refused.elapsed_ms = Some(elapsed_ms_since(asked));
    refused
}

/// A refused write's body says so: `write: not_applied`.
fn not_applied(mut outcome: Outcome) -> Outcome {
    outcome.write = Some(WriteEffect {
        rows_affected: None,
        state: WriteState::NotApplied,
    });
    outcome
}

#[cfg(test)]
#[path = "fence_tests.rs"]
mod tests;
