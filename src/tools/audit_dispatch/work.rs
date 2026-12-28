//! Running a dispatch's work so that a panic inside it still ends in an
//! audited answer.

use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::time::Duration;

use futures::FutureExt;
use sqlx::PgPool;

use crate::audit::AUDIT_WRITE_TIMEOUT;
use crate::exec::{LONGEST_READ, patient_until};
use crate::mcp::protocol::DB_ACTIVITY_TOOL;
use crate::mcp::request_clock;
use crate::transport::MCP_TIMEOUT;

use super::cancel_guard::access_note;
use super::metric_names::HANDLER_PANICS;
use super::{Outcome, OutcomeCode, RequestContext, WriteEffect, WriteState, error_outcome};

/// How far into its request a read may wait for its caller's share of a pool:
/// what the request's own limit leaves when the longest read that can follow,
/// its answer and its outcome row are set aside. One served later could run to
/// its end and be cut off without its answer. 20 s, so not every read is
/// served: one behind calls that run to the statement ceiling can be told to
/// come back when they have ended.
const SHARE_WAIT: Duration = MCP_TIMEOUT
    .saturating_sub(LONGEST_READ)
    .saturating_sub(MAKING_THE_ANSWER)
    .saturating_sub(AUDIT_WRITE_TIMEOUT);
/// The text made of the rows, and what the scheduler takes in between.
const MAKING_THE_ANSWER: Duration = Duration::from_millis(1_500);
/// The subtraction stops at zero: a limit too low for all of it shows here.
const _: () = assert!(
    SHARE_WAIT.as_millis()
        + LONGEST_READ.as_millis()
        + MAKING_THE_ANSWER.as_millis()
        + AUDIT_WRITE_TIMEOUT.as_millis()
        <= MCP_TIMEOUT.as_millis()
);

/// What the client and the row are told; the panic payload never is.
const PANICKED: &str = "internal error";

/// Await the tool's work. A panic inside it — a defect, e.g. a decoder that
/// meets a value it cannot represent — becomes an `internal` outcome, so the
/// call is still audited as completed and answered, not reported as
/// `cancelled` with the connection dropped. A write may have committed
/// before the panic, so its row says so, as a dropped write's does. The work
/// future is discarded after the panic and never polled again, so unwind
/// safety is moot.
pub(super) async fn run_work<Fut>(
    work: Fut,
    request_ctx: &RequestContext,
    tool: &'static str,
    state_db: &PgPool,
) -> Outcome
where
    Fut: Future<Output = Outcome>,
{
    // For reads alone: a pool of writes keeps nobody waiting for longer than
    // its own bound. A listing of what runs is asked for when the share is
    // full. It says so soon, rather than queue behind the calls it is to show.
    let patience = match tool {
        DB_ACTIVITY_TOOL => Duration::ZERO,
        _ => SHARE_WAIT,
    };
    let work = patient_until(request_clock::began() + patience, work);
    match AssertUnwindSafe(work).catch_unwind().await {
        Ok(outcome) => outcome,
        Err(_) => {
            // The panic payload is not logged: it may quote target data.
            tracing::error!(
                request_id = %request_ctx.request_id,
                tool,
                "tool work panicked; answering internal"
            );
            metrics::counter!(HANDLER_PANICS, "layer" => "tool_work").increment(1);
            let request_id = request_ctx.request_id.to_string();
            let Some(note) = access_note(state_db, &request_id).await else {
                return error_outcome(OutcomeCode::Internal, PANICKED);
            };
            let mut outcome = error_outcome(OutcomeCode::Internal, &format!("{PANICKED} ({note})"));
            outcome.write = Some(WriteEffect {
                rows_affected: None,
                state: WriteState::Unknown,
            });
            outcome
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The docs name the 20 s, and each part of what follows them.
    #[test]
    fn a_read_served_last_has_time_for_its_answer_and_its_row() {
        assert_eq!(SHARE_WAIT, Duration::from_secs(20));
        let (dead, new) = (Duration::from_secs(2), Duration::from_secs(5));
        let (statement, look) = (Duration::from_millis(30_500), Duration::from_secs(1));
        assert_eq!(LONGEST_READ, dead + new + statement + look);
        assert!(SHARE_WAIT + LONGEST_READ + AUDIT_WRITE_TIMEOUT < MCP_TIMEOUT);
    }
}
