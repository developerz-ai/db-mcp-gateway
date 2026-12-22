//! The write fence a caller may put on `run_query` and moves with
//! `advance_fence` (spec 03 §Write fences): parsing it at the tool edge, and
//! turning the state store's verdict into a tool outcome.

use serde::Deserialize;

use crate::config::Action;
use crate::state::fences::{self, Fence, FenceEpoch, FenceError, FenceKey, FenceScope, FenceTurn};
use crate::state::{FENCE_POOL_SIZE, FENCE_SHARE};

use super::ToolCtx;
use super::audit_dispatch::{
    Outcome, OutcomeCode, Reply, WriteEffect, WriteState, error_outcome, load_grants,
};
use super::target::{Target, resolve_target};

const GRANT_ENDED: &str = "your query_write grant on this database ended while the call waited \
                           for its turn on the fence key; nothing was sent";
const GRANT_ENDED_HINT: &str = "list_databases says what you may do there now; the gateway \
                                operator grants access";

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

/// Record the fence's epoch and reach no target. `Err` is the outcome to
/// answer. Not counted against the caller's share of the fence pool: workers
/// often share one service account, and a new holder's call then has to get
/// past the slow writes of an old one under the same name.
pub(super) async fn advance(
    ctx: ToolCtx<'_>,
    target: &Target<'_>,
    fence: &Fence,
) -> Result<(), Box<Outcome>> {
    Box::pin(record_epoch(ctx, target, fence, None)).await
}

/// Take the fence's row lock for a write about to reach `target`. `Err` is
/// the outcome to answer, and the write MUST NOT be sent.
pub(super) async fn hold_for_write(
    ctx: ToolCtx<'_>,
    target: &Target<'_>,
    fence: &Fence,
) -> Result<FenceTurn, Box<Outcome>> {
    let caller = Some(ctx.identity.user_sub.as_str());
    // On the heap: every call's future has room for this one, and few calls
    // carry a fence.
    let held = Box::pin(async {
        record_epoch(ctx, target, fence, caller).await?;
        // A higher epoch may land in between: this turn checks again, under
        // the lock it keeps.
        take_turn(ctx, target, fence, caller).await
    });
    held.await
        .map_err(|refused: Box<Outcome>| Box::new(not_applied(*refused)))
}

/// Commit the fence's epoch, unless the grant ended while the call waited its
/// turn: a caller that may no longer write must not shut others out.
async fn record_epoch(
    ctx: ToolCtx<'_>,
    target: &Target<'_>,
    fence: &Fence,
    caller: Option<&str>,
) -> Result<(), Box<Outcome>> {
    let turn = take_turn(ctx, target, fence, caller).await?;
    // Dropping the turn on a refusal rolls it back.
    still_granted(ctx, target).await?;
    turn.release()
        .await
        .map_err(|err| Box::new(state_failed(ctx, &err)))
}

async fn take_turn(
    ctx: ToolCtx<'_>,
    target: &Target<'_>,
    fence: &Fence,
    caller: Option<&str>,
) -> Result<FenceTurn, Box<Outcome>> {
    let scope = FenceScope {
        server: &target.server.name,
        database: &target.database.name,
    };
    let refused = match fences::take_turn(ctx.fence_db, caller, scope, fence).await {
        Ok(Ok(turn)) => return Ok(turn),
        Ok(Err(stale)) => stale_outcome(fence, stale.recorded),
        Err(err) => state_failed(ctx, &err),
    };
    Err(Box::new(refused))
}

/// Prove, immediately before the target send, that the caller may still write
/// and that the hold still holds. `Err` is the refusal to answer, and the
/// write MUST NOT be sent.
pub(super) async fn confirm(
    ctx: ToolCtx<'_>,
    target: &Target<'_>,
    hold: Option<&mut FenceTurn>,
) -> Result<(), Box<Outcome>> {
    let Some(hold) = hold else {
        return Ok(());
    };
    still_granted(ctx, target)
        .await
        .map_err(|refused| Box::new(not_applied(*refused)))?;
    hold.confirm().await.map_err(|err| {
        tracing::error!(
            class = %crate::state::connect_error_class(&err),
            request_id = %ctx.request.request_id,
            "write fence hold lost before the send; write refused"
        );
        Box::new(not_applied(error_outcome(
            OutcomeCode::Unavailable,
            "write fence hold lost; nothing was sent",
        )))
    })
}

/// A call can wait for its turn on the key as long as a request may last,
/// and the grant that let it in can be revoked or expire meanwhile. It is
/// held to what a new call would be; grants that cannot be read allow nothing.
async fn still_granted(ctx: ToolCtx<'_>, target: &Target<'_>) -> Result<(), Box<Outcome>> {
    let grants = load_grants(ctx).await?;
    let (server, database) = (&target.server.name, &target.database.name);
    if resolve_target(ctx, &grants, Action::QueryWrite, server, database).is_some() {
        return Ok(());
    }
    let mut refused = error_outcome(OutcomeCode::Forbidden, GRANT_ENDED);
    refused.reply = Reply::Hinted(GRANT_ENDED_HINT);
    Err(Box::new(refused))
}

/// Release a hold once the target call is over. The write's outcome stands
/// either way: a failed commit only ends the lock early, and the epoch was
/// already committed by the advance before the send.
pub(super) async fn release(ctx: ToolCtx<'_>, hold: FenceTurn) {
    if let Err(err) = hold.release().await {
        tracing::warn!(
            class = %crate::state::connect_error_class(&err),
            request_id = %ctx.request.request_id,
            "write fence release failed; the lock ended with the transaction"
        );
    }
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

/// The fence store could not answer: transient, nothing was sent. No free slot
/// nearly always means other fenced writes: this call's audit row went through
/// the same server a moment ago.
fn state_failed(ctx: ToolCtx<'_>, err: &sqlx::Error) -> Outcome {
    if matches!(err, sqlx::Error::PoolTimedOut) {
        tracing::warn!(
            request_id = %ctx.request.request_id,
            slots = FENCE_POOL_SIZE,
            per_caller = FENCE_SHARE,
            "no write-fence slot came free; fenced call refused"
        );
        let message = format!(
            "too many fenced writes are waiting for their targets (at most {FENCE_SHARE} of one \
             caller's and {FENCE_POOL_SIZE} in all), and none finished within 5 s; nothing was sent"
        );
        return error_outcome(OutcomeCode::Unavailable, &message);
    }
    tracing::error!(
        class = %crate::state::connect_error_class(err),
        request_id = %ctx.request.request_id,
        "write fence state call failed"
    );
    error_outcome(
        OutcomeCode::Unavailable,
        "write fence store unavailable; nothing was sent",
    )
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
mod tests {
    use super::*;

    #[test]
    fn validate_parses_into_the_newtypes() {
        let arg = FenceArg {
            key: "work:7".into(),
            epoch: 3,
        };
        let fence = arg.validate().unwrap();
        assert_eq!(fence.key.as_str(), "work:7");
        assert_eq!(fence.epoch.get(), 3);

        let empty = FenceArg {
            key: String::new(),
            epoch: 1,
        };
        assert_eq!(empty.validate(), Err(FenceError::EmptyKey));
        let huge = FenceArg {
            key: "k".into(),
            epoch: fences::FENCE_EPOCH_MAX + 1,
        };
        assert_eq!(huge.validate(), Err(FenceError::EpochTooLarge));
    }

    #[test]
    fn stale_names_both_epochs_and_the_code() {
        let fence = FenceArg {
            key: "work:7".into(),
            epoch: 3,
        }
        .validate()
        .unwrap();
        let outcome = not_applied(stale_outcome(&fence, FenceEpoch::try_from(5).unwrap()));
        assert_eq!(outcome.code, OutcomeCode::StaleFence);
        let message = outcome.error_message.unwrap_or_default();
        assert!(message.contains("epoch 5"), "{message}");
        assert!(message.contains("holds 3"), "{message}");
        assert_eq!(outcome.write.map(|w| w.state), Some(WriteState::NotApplied));
    }
}
