//! How a `run_query` statement ended, as its outcome: the write fields beside
//! the shared row-result ones, and what every answer to a write has to say of
//! the change.

use std::time::Instant;

use serde::Serialize;
use serde_json::Value;

use crate::audit::intent::WRITE_MAY_HAVE_COMMITTED;
use crate::exec::{Access, ExecError, ExecResult};
use crate::tools::audit_dispatch::{
    Outcome, OutcomeCode, Reply, WriteEffect, note_timeout_limit, outcome_from_exec_error,
    write_state,
};
use crate::tools::tabular::caps::Effect;
use crate::tools::tabular::{RowShaping, rows_outcome};

use super::ERROR_MESSAGES;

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

/// The statement as it was sent.
#[derive(Debug, Clone, Copy)]
pub(in crate::tools) struct Sent {
    pub access: Access,
    pub dry_run: bool,
    pub timeout_ms: Option<u32>,
    pub started: Instant,
}

impl Sent {
    /// What it does to the target, if it succeeds.
    fn effect(self) -> Effect {
        match (self.access, self.dry_run) {
            (Access::ReadOnly, _) => Effect::Nothing,
            (Access::ReadWrite, true) => Effect::RolledBack,
            (Access::ReadWrite, false) => Effect::Committed,
        }
    }
}

/// The outcome of what was `sent`. Whatever became of a write, its answer says
/// so, and none that may be in the target is told to send it again.
pub(in crate::tools) fn ended(
    id: Value,
    executed: Result<ExecResult, ExecError>,
    shaping: RowShaping,
    sent: Sent,
) -> Outcome {
    let state = write_state(&executed, sent.dry_run);
    let (mut outcome, rows_affected) = match executed {
        Ok(result) => {
            let rows_affected = result.rows_affected;
            let outcome = result_outcome(id, result, shaping, sent.effect());
            (outcome, rows_affected)
        }
        Err(err) => {
            let outcome = outcome_from_exec_error(err, sent.started, &ERROR_MESSAGES);
            (outcome, None)
        }
    };
    if sent.access == Access::ReadWrite {
        outcome.write = Some(WriteEffect {
            rows_affected: rows_affected.map(|rows| i64::try_from(rows).unwrap_or(i64::MAX)),
            state,
        });
    }
    note_timeout_limit(&mut outcome, sent.timeout_ms);
    if sent.access == Access::ReadWrite {
        note_indeterminate_write(&mut outcome, sent.dry_run);
    }
    outcome
}

/// The `hint` of a read that ran out of its time says what took it, when that
/// is known. Not the message, which the audit row keeps: it says what the
/// caller asked and what became of it, and no more.
pub(super) fn note_why_slow(outcome: &mut Outcome, why: Option<String>) {
    if let (Reply::LimitHit(_, hint), Some(_)) = (&mut outcome.reply, &why) {
        *hint = why;
    }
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

fn result_outcome(id: Value, result: ExecResult, shaping: RowShaping, effect: Effect) -> Outcome {
    let dry_run = effect == Effect::RolledBack;
    let fields = WriteFields {
        rows_affected: result.rows_affected,
        dry_run,
    };
    let mut outcome = rows_outcome(id, result, shaping, effect, fields);
    if dry_run && outcome.code == OutcomeCode::Success {
        outcome.code = OutcomeCode::DryRun;
    }
    outcome
}
