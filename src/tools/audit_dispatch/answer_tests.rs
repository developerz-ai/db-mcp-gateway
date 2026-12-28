//! Every way a write can end, and the words its caller gets. One that is or
//! may be in the target is never told to send the statement again.

use std::time::Instant;

use serde_json::json;

use super::*;
use crate::config::ServerKind;
use crate::exec::answer_memory::{AnswerBudget, MIN_ANSWER_MEMORY_BYTES};
use crate::exec::{Access, ExecError, ExecResult};
use crate::tools::audit_dispatch::{WriteEffect, WriteState, error_outcome};
use crate::tools::run_query::{Sent, ended};
use crate::tools::tabular::RowShaping;
use crate::tools::tabular::caps::{ByteCaps, MaxBytes, RowLimit};

const COMMITTED: &str = "the statement ran, once: `rows_affected` says what it changed. Not \
                         everything it returned is shown; a SELECT reads what is still there. Do \
                         not send the statement again: it would run again";
const APPLIED: &str =
    "the write committed: do not resend it; check the target state for what it did";
const UNKNOWN: &str = "the write may have committed: do not resend it unless you check the target \
                       state and find that it is not there";

/// An `UPDATE … RETURNING` that changed three rows and returned what `cut`
/// leaves of them.
#[derive(Debug, Clone, Copy)]
enum Cut {
    Nothing,
    Limit,
    Grant,
    Bytes,
    Cell,
    /// There was none for the rows, so they are gone.
    Memory,
}

fn returned(cut: Cut) -> (ExecResult, RowShaping) {
    let limited = matches!(cut, Cut::Limit | Cut::Grant);
    let kept = match cut {
        Cut::Limit | Cut::Grant => 2,
        Cut::Memory => 0,
        Cut::Nothing | Cut::Bytes | Cut::Cell => 3,
    };
    let result = ExecResult {
        columns: vec!["note".into()],
        column_types: Vec::new(),
        rows: vec![vec![json!("a value")]; kept],
        truncated: kept < 3,
        elapsed_ms: 1,
        rows_affected: Some(3),
    };
    let caps = ByteCaps {
        max_bytes: matches!(cut, Cut::Bytes).then(|| MaxBytes::try_from(20).expect("valid")),
        max_cell_bytes: matches!(cut, Cut::Cell).then(|| 3.try_into().expect("not zero")),
    };
    let limit = RowLimit {
        effective: if limited { 2 } else { 10 },
        asked: if matches!(cut, Cut::Limit) { 2 } else { 10 },
    };
    let kind = ServerKind::Postgres;
    (result, RowShaping { limit, caps, kind })
}

fn outcome(executed: Result<ExecResult, ExecError>, shaping: RowShaping, sent: Sent) -> Outcome {
    ended(Value::from(1), executed, shaping, sent)
}

fn write(dry_run: bool) -> Sent {
    Sent {
        access: Access::ReadWrite,
        dry_run,
        timeout_ms: Some(200),
        started: Instant::now(),
    }
}

fn text_of(response: &Response) -> Value {
    let value = serde_json::to_value(response).unwrap();
    let text = value["result"]["content"][0]["text"].as_str().unwrap();
    serde_json::from_str(text).unwrap()
}

fn told(outcome: Outcome) -> Value {
    text_of(&audited(Value::from(1), Uuid::new_v4(), outcome))
}

fn failed(err: ExecError, dry_run: bool) -> Value {
    let (_, shaping) = returned(Cut::Nothing);
    told(outcome(Err(err), shaping, write(dry_run)))
}

fn succeeded(cut: Cut, dry_run: bool) -> Value {
    let (result, shaping) = returned(cut);
    told(outcome(Ok(result), shaping, write(dry_run)))
}

/// Advice that has the statement sent once more.
fn assert_never_sends_again(body: &Value) {
    let text = body.to_string();
    for advice in ["call again", "raise", "page", "narrow", "backoff", "larger"] {
        assert!(!text.contains(advice), "{advice}: {text}");
    }
    assert_ne!(body["retryable"], true, "{text}");
}

#[test]
fn a_committed_write_with_something_missing_is_never_sent_again() {
    for cut in [Cut::Limit, Cut::Grant, Cut::Bytes, Cut::Cell] {
        let body = succeeded(cut, false);
        assert_eq!(body["hint"], COMMITTED, "{cut:?}: {body}");
        assert_eq!(body["rows_affected"], 3, "{cut:?}: {body}");
        assert_never_sends_again(&body);
    }
    let whole = succeeded(Cut::Nothing, false);
    assert!(whole.get("hint").is_none(), "{whole}");
}

#[tokio::test]
async fn nor_is_one_whose_rows_found_no_memory() {
    let budget = AnswerBudget::new(MIN_ANSWER_MEMORY_BYTES);
    let memory = budget.call(&budget.share());
    let others = budget.call(&budget.share());
    others.hold(usize::MAX).expect("one full answer fits");
    memory.hold(usize::MAX).expect("and so does another");
    let third = budget.call(&budget.share());
    assert!(third.hold(usize::MAX).is_err(), "no room for a third");
    let body = third.scope(async { succeeded(Cut::Memory, false) }).await;
    assert_eq!(body["hint"], COMMITTED, "{body}");
    assert_eq!(body["truncated"], true, "{body}");
    assert_never_sends_again(&body);
}

#[test]
fn a_write_cut_off_near_its_commit_is_to_be_checked_first() {
    for (err, code, message) in [
        (
            ExecError::Timeout,
            "timeout",
            "query exceeded the configured statement_timeout (200 ms) (",
        ),
        (
            ExecError::Cancelled,
            "cancelled",
            "query was cancelled on the server (",
        ),
        (
            ExecError::CommitIndeterminate,
            "unavailable",
            "the commit was not confirmed; the write may or may not have been applied (",
        ),
    ] {
        let body = failed(err, false);
        assert_eq!(body["code"], code, "{body}");
        assert_eq!(body["write"], "unknown", "{body}");
        assert_eq!(body["hint"], UNKNOWN, "{body}");
        let said = body["message"].as_str().unwrap();
        assert!(said.starts_with(message), "{said}");
        assert_never_sends_again(&body);
    }
}

#[test]
fn a_write_whose_answer_was_lost_in_the_gateway_says_what_it_did() {
    let ended_with = |code, state| Outcome {
        write: Some(WriteEffect {
            rows_affected: None,
            state,
        }),
        ..error_outcome(code, "internal error")
    };
    for (state, hint) in [
        (WriteState::Applied, APPLIED),
        (WriteState::Unknown, UNKNOWN),
    ] {
        let answered = ended_with(OutcomeCode::Internal, state);
        let unaudited = unaudited(Value::from(1), Uuid::new_v4(), &answered);
        for body in [text_of(&unaudited), told(answered)] {
            assert_eq!(body["hint"], hint, "{body}");
            assert_never_sends_again(&body);
        }
    }
}

/// Nothing is in the target: what may help is said, sending it again included.
#[test]
fn a_write_that_is_not_in_the_target_may_be_sent_again() {
    for err in [ExecError::Connection, ExecError::Unavailable] {
        let body = failed(err, false);
        assert_eq!(body["write"], "not_applied", "{body}");
        assert_eq!(body["retryable"], true, "{body}");
        assert_eq!(
            body["hint"],
            "transient: wait `retry_after_s` seconds, then call again"
        );
        assert!(body["retry_after_s"].is_u64(), "{body}");
    }
    let refused = failed(ExecError::Sql, false);
    assert_eq!(refused["write"], "not_applied", "{refused}");
    assert_eq!(refused["retryable"], false, "{refused}");
    let (_, shaping) = returned(Cut::Nothing);
    let rolled_back = outcome(Err(ExecError::Unavailable), shaping, write(false));
    let body = text_of(&unaudited(Value::from(1), Uuid::new_v4(), &rolled_back));
    assert_eq!(body["retryable"], true, "{body}");
}

/// A dry run changed nothing, so it may be sent again; but its rows are not a
/// table's, to be read a page at a time.
#[test]
fn a_dry_run_says_what_shows_more() {
    for (cut, more) in [
        (
            Cut::Limit,
            "a larger `limit` shows more of those it would return",
        ),
        (Cut::Grant, "your grant caps how many of them are shown"),
        (
            Cut::Bytes,
            "RETURNING fewer or narrower columns, or a larger `max_bytes` where you set one, shows \
             more of what it would return",
        ),
        (
            Cut::Cell,
            "a larger `max_cell_bytes` shows the cut cells whole",
        ),
    ] {
        let body = succeeded(cut, true);
        let hint = format!(
            "the statement was rolled back: `rows_affected` says how many rows it would change; \
             {more}. Every run, this one too, advances sequences for good, and what its triggers do \
             outside the transaction stays done"
        );
        assert_eq!(body["hint"], hint, "{cut:?}: {body}");
        assert_eq!(body["dry_run"], true, "{body}");
    }
    let body = failed(ExecError::Timeout, true);
    assert_eq!(body["write"], "not_applied", "{body}");
    let message = body["message"].as_str().unwrap();
    assert!(message.contains("narrow the query"), "{message}");
    assert!(body["hint"].as_str().unwrap().starts_with("ask for less"));
}

/// A read keeps the way to its rest.
#[test]
fn a_cut_read_still_pages() {
    let (mut result, shaping) = returned(Cut::Limit);
    result.rows_affected = None;
    let sent = Sent {
        access: Access::ReadOnly,
        ..write(false)
    };
    let body = told(outcome(Ok(result), shaping, sent));
    let hint = body["hint"].as_str().unwrap();
    assert!(
        hint.starts_with("more rows match: raise `limit`, or page"),
        "{hint}"
    );
}
