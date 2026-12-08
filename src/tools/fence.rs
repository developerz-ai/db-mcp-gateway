//! The write fence a caller may put on `run_query` and moves with
//! `advance_fence` (spec 03 §Write fences): parsing it at the tool edge, and
//! turning the state store's verdict into a tool outcome.

use serde::Deserialize;

use crate::state::fences::{self, Fence, FenceEpoch, FenceError, FenceHold, FenceKey, FenceScope};

use super::ToolCtx;
use super::audit_dispatch::{Outcome, OutcomeCode, WriteEffect, WriteState, error_outcome};
use super::target::Target;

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

/// The fence's row on the target the call resolved to.
pub(super) fn scope<'a>(target: &'a Target<'_>) -> FenceScope<'a> {
    FenceScope {
        server: &target.server.name,
        database: &target.database.name,
    }
}

/// Take the fence's row lock for a write about to reach `target`. `Err` is
/// the outcome to answer, and the write MUST NOT be sent.
pub(super) async fn hold_for_write(
    ctx: ToolCtx<'_>,
    target: &Target<'_>,
    fence: &Fence,
) -> Result<FenceHold, Box<Outcome>> {
    let held = fences::hold(ctx.state_db, scope(target), fence).await;
    let refused = match held {
        Ok(Ok(hold)) => return Ok(hold),
        Ok(Err(stale)) => stale_outcome(fence, stale.recorded),
        Err(err) => state_failed(ctx, &err),
    };
    Err(Box::new(not_applied(refused)))
}

/// Prove the hold still holds, immediately before the target send. `Err` is
/// the refusal to answer, and the write MUST NOT be sent.
pub(super) async fn confirm(
    ctx: ToolCtx<'_>,
    hold: Option<&mut FenceHold>,
) -> Result<(), Box<Outcome>> {
    let Some(hold) = hold else {
        return Ok(());
    };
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

/// Release a hold once the target call is over. The write's outcome stands
/// either way: a failed commit only ends the lock early, and the epoch was
/// already committed by the advance before the send.
pub(super) async fn release(ctx: ToolCtx<'_>, hold: FenceHold) {
    if let Err(err) = hold.release().await {
        tracing::warn!(
            class = %crate::state::connect_error_class(&err),
            request_id = %ctx.request.request_id,
            "write fence release failed; the lock ended with the transaction"
        );
    }
}

/// `stale_fence`: a newer holder recorded `recorded`.
pub(super) fn stale_outcome(fence: &Fence, recorded: FenceEpoch) -> Outcome {
    error_outcome(
        OutcomeCode::StaleFence,
        &format!(
            "write fence is stale: key {:?} is at epoch {recorded}, this call holds {}",
            fence.key.as_str(),
            fence.epoch
        ),
    )
}

/// The fence store could not answer: transient, nothing was sent.
pub(super) fn state_failed(ctx: ToolCtx<'_>, err: &sqlx::Error) -> Outcome {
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
