//! How a `run_query` result becomes its outcome: the write fields beside the
//! shared row-result ones, and the note on a write that may have committed.

use serde::Serialize;
use serde_json::Value;

use crate::audit::intent::WRITE_MAY_HAVE_COMMITTED;
use crate::exec::ExecResult;
use crate::tools::audit_dispatch::{Outcome, OutcomeCode};
use crate::tools::tabular::{RowShaping, rows_outcome};

/// `run_query`'s fields beside the shared row-result ones.
#[derive(Debug, Serialize)]
struct WriteFields {
    /// Rows the write changed; absent for a read.
    #[serde(skip_serializing_if = "Option::is_none")]
    rows_affected: Option<u64>,
    /// The write was rolled back.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    dry_run: bool,
}

/// A write cut off by the deadline or `cancel_query` may have been cut off
/// mid-commit: say so in the client message and the audit row instead of
/// implying nothing happened. A `dry_run` write is exempt — it rolls the
/// transaction back and cannot commit, so its outcome is never
/// indeterminate.
pub(super) fn note_indeterminate_write(outcome: &mut Outcome, dry_run: bool) {
    if dry_run || !matches!(outcome.code, OutcomeCode::Timeout | OutcomeCode::Cancelled) {
        return;
    }
    if let Some(message) = outcome.error_message.as_mut() {
        message.push_str(&format!(" ({WRITE_MAY_HAVE_COMMITTED})"));
    }
}

pub(super) fn result_outcome(
    id: Value,
    result: ExecResult,
    shaping: RowShaping,
    dry_run: bool,
) -> Outcome {
    let fields = WriteFields {
        rows_affected: result.rows_affected,
        dry_run,
    };
    let committed = result.rows_affected.is_some() && !dry_run;
    let mut outcome = rows_outcome(id, result, shaping, committed, fields);
    if dry_run && outcome.code == OutcomeCode::Success {
        outcome.code = OutcomeCode::DryRun;
    }
    outcome
}
