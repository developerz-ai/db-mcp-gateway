//! When a call that failed for no fault of its own is worth sending again:
//! the body's `retry_after_s`, on every `retryable` error.

use std::time::Duration;

use crate::exec::{DEFAULT_STATEMENT_TIMEOUT_MS, ExecError};
use crate::state::stall::is_transient;

use super::{HitLimit, Outcome, OutcomeCode, Reply, error_outcome};

/// Seconds to leave whatever is out of reach alone. A failed open of a target
/// is answered from memory for that long (`exec::registry`), and the
/// transport's own `503` for a lost state DB asks for the same.
const OUTAGE_S: u64 = 5;

/// A cause that knows better than its code when to call again, and what else
/// to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Later {
    /// Something the call needs is out of reach.
    Outage,
    /// The caller's own calls hold its share of the target's connections.
    ShareInUse { share: usize, waited: Duration },
}

impl Later {
    pub(super) fn of(err: &ExecError) -> Option<Self> {
        match err {
            ExecError::Connection => Some(Self::Outage),
            ExecError::ShareInUse { share, waited } => Some(Self::ShareInUse {
                share: *share,
                waited: *waited,
            }),
            _ => None,
        }
    }

    /// For the share: by then each call that held it when this one came has
    /// ended, or has met the statement ceiling.
    fn retry_after_s(self) -> u64 {
        match self {
            Self::Outage => OUTAGE_S,
            Self::ShareInUse { waited, .. } => {
                let ceiling = Duration::from_millis(DEFAULT_STATEMENT_TIMEOUT_MS.into());
                whole_seconds(ceiling.saturating_sub(waited)).max(OUTAGE_S)
            }
        }
    }

    pub(super) fn limit(self) -> Option<HitLimit> {
        match self {
            Self::Outage => None,
            Self::ShareInUse { share, .. } => Some(HitLimit {
                name: "concurrent_calls",
                value: u64::try_from(share).unwrap_or(u64::MAX),
            }),
        }
    }

    pub(super) fn hint(self) -> Option<&'static str> {
        match self {
            Self::Outage => None,
            Self::ShareInUse { .. } => Some(
                "not an outage: wait `retry_after_s` seconds for one of those calls to end, then \
                 call again, with fewer calls at once. Under a shared service account they may be \
                 another run's; cancel_query stops one of your own by its `request_id`",
            ),
        }
    }
}

/// What a caller at its share is told, and its audit row with it. The cause
/// comes first and no time is named: operators search for this text, and group
/// refusals by it.
pub(super) fn share_in_use(share: usize) -> String {
    let calls = match share {
        1 => "1 call".to_owned(),
        more => format!("{more} calls"),
    };
    format!(
        "the caller's share of the connection pool is in use: your identity already has {calls} \
         running on this database, as many as it may have at once, and this one got no turn; the \
         database is not the problem"
    )
}

/// A read of the gateway's own stores failed. One that did not answer may the
/// next time; anything else, `fault`, is for the operator.
pub(in crate::tools) fn own_store_failed(err: &sqlx::Error, fault: &str) -> Outcome {
    if !is_transient(err) {
        return error_outcome(OutcomeCode::Internal, fault);
    }
    Outcome {
        reply: Reply::Later(Later::Outage),
        ..error_outcome(
            OutcomeCode::Unavailable,
            "the gateway's own database did not answer, so this call could not be completed; the \
             target is not the problem",
        )
    }
}

/// The seconds a retryable error asks for. A cause that is not known better
/// is judged by how long it has just held the call up: a target that did not
/// answer for 5 s is not back at once, a transaction it rolled back can be
/// sent again right away.
pub(super) fn retry_after_s(
    code: OutcomeCode,
    later: Option<Later>,
    elapsed_ms: Option<i64>,
) -> u64 {
    if let Some(later) = later {
        return later.retry_after_s();
    }
    match code {
        OutcomeCode::AuditUnavailable => OUTAGE_S,
        OutcomeCode::Unavailable => {
            let held_up = u64::try_from(elapsed_ms.unwrap_or(0)).unwrap_or(0);
            whole_seconds(Duration::from_millis(held_up)).clamp(1, OUTAGE_S)
        }
        // Stopped on purpose: nothing has to recover first.
        _ => 1,
    }
}

/// `time` in seconds, rounded up.
fn whole_seconds(time: Duration) -> u64 {
    time.as_secs() + u64::from(time.subsec_nanos() > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn share(waited: u64) -> Option<Later> {
        Later::of(&ExecError::ShareInUse {
            share: 2,
            waited: Duration::from_secs(waited),
        })
    }

    #[test]
    fn each_cause_has_its_own_wait() {
        let after = |code, later, elapsed_ms| retry_after_s(code, later, elapsed_ms);
        let outage = Later::of(&ExecError::Connection);
        for (what, asked, expected) in [
            (
                "a failed open, from memory",
                after(OutcomeCode::Unavailable, outage, Some(0)),
                5,
            ),
            (
                "the target did not answer",
                after(OutcomeCode::Unavailable, None, Some(5_001)),
                5,
            ),
            (
                "a rolled back transaction",
                after(OutcomeCode::Unavailable, None, Some(12)),
                1,
            ),
            (
                "a grant that changed",
                after(OutcomeCode::Unavailable, None, None),
                1,
            ),
            (
                "the state DB",
                after(OutcomeCode::AuditUnavailable, None, Some(3)),
                5,
            ),
            (
                "stopped by cancel_query",
                after(OutcomeCode::Cancelled, None, Some(20_000)),
                1,
            ),
            (
                "the share, after the short wait",
                after(OutcomeCode::Unavailable, share(5), Some(5_000)),
                25,
            ),
            (
                "the share, after the long one",
                after(OutcomeCode::Unavailable, share(32), Some(32_000)),
                5,
            ),
        ] {
            assert_eq!(asked, expected, "{what}");
        }
    }

    #[test]
    fn an_own_store_that_does_not_answer_is_no_fault_of_the_gateway() {
        for (err, code) in [
            (sqlx::Error::PoolTimedOut, OutcomeCode::Unavailable),
            (crate::state::stall::gave_up(), OutcomeCode::Unavailable),
            (sqlx::Error::RowNotFound, OutcomeCode::Internal),
        ] {
            let failed = own_store_failed(&err, "read failed");
            assert_eq!(failed.code, code, "{err:?}");
        }
    }

    #[test]
    fn a_caller_at_its_share_is_not_told_of_an_outage() {
        let said = share_in_use(2);
        for part in [
            "the caller's share of the connection pool is in use",
            "your identity already has 2 calls running",
        ] {
            assert!(said.contains(part), "{part}: {said}");
        }
        assert!(share_in_use(1).contains("has 1 call running"));
        let hint = share(5).and_then(Later::hint).expect("a hint of its own");
        for part in [
            "not an outage",
            "`retry_after_s`",
            "another run's",
            "cancel_query",
        ] {
            assert!(hint.contains(part), "{part}: {hint}");
        }
    }
}
