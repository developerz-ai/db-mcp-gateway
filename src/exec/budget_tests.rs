use serde_json::json;

use super::*;
use crate::exec::answer_memory::{AnswerBudget, Full};

const NODE: usize = size_of::<Value>();
const MIB: usize = 1024 * 1024;

#[test]
fn row_cap_runs_out_first() {
    let mut b = ResultBudget::with_bytes(2, 1_000);
    assert!(b.push(vec![json!(1)]));
    assert!(b.push(vec![json!(2)]));
    assert!(!b.has_row_left());
    assert!(!b.push(vec![json!(3)]));
    assert_eq!(b.into_rows(), [[json!(1)], [json!(2)]]);
}

#[test]
fn byte_cap_rejects_the_row_that_would_overflow() {
    let mut b = ResultBudget::with_bytes(100, 2 * NODE + 30);
    assert!(b.push(vec![json!("0123456789")])); // leaves NODE + 20
    assert!(!b.push(vec![json!("012345678901234567890")])); // NODE + 21
    // A smaller row still fits: the refused one charged nothing.
    assert!(b.push(vec![json!("01234567890123456789")])); // NODE + 20
    assert_eq!(b.into_rows().len(), 2);
}

#[test]
fn a_row_past_the_budget_on_the_wire_does_not_fit() {
    let mut b = ResultBudget::with_bytes(10, 200);
    assert!(b.fits_wire(200));
    assert!(!b.fits_wire(201));
    assert!(b.push(vec![json!("0123456789")]));
    assert!(!b.fits_wire(200));
}

#[test]
fn zero_row_limit_admits_nothing() {
    let mut b = ResultBudget::new(0);
    assert!(!b.has_row_left());
    assert!(!b.push(Vec::new()));
}

/// A megabyte in one cell.
fn row() -> Vec<Value> {
    vec![Value::String("x".repeat(MIB))]
}

/// Out of the memory all answers share, a row is refused like one past the
/// byte cap, and the call can tell afterwards. The rows before it are gone
/// and their share is free while the statement is still being ended: other
/// calls of the caller refuse each other for as long as it is not.
#[tokio::test]
async fn a_refused_result_goes_at_once_with_its_share() {
    let budget = AnswerBudget::new(6 * MIB);
    let share = budget.share();
    let call = budget.call(&share);
    let memory = call.clone();
    let collect = async {
        let mut b = ResultBudget::new(10);
        assert!(b.reserve(MIB) && b.push(row()));
        assert!(b.reserve(MIB) && b.push(row()));
        assert_eq!(memory.refused(), None);
        assert!(!b.reserve(2 * MIB), "past the caller's half");
        b.stop();
        assert_eq!(memory.refused(), Some(Full::Caller));

        let other = budget.call(&share);
        assert_eq!(other.hold(5 * MIB / 2), Ok(()), "the share is still held");
        assert!(b.into_rows().is_empty());
    };
    call.scope(collect).await;
}

/// A row that fits its caller's half does so without the eighth that is
/// reserved ahead, and one that does not is refused as before.
#[tokio::test]
async fn a_row_is_not_refused_for_what_is_reserved_ahead() {
    let budget = AnswerBudget::new(6 * MIB);
    let call = budget.call(&budget.share());
    let memory = call.clone();
    let collect = async {
        let mut b = ResultBudget::new(10);
        assert!(b.push(row()));
        assert!(b.fits_decoded(1, 13 * MIB / 8), "2.6 of 3 MiB");
        assert_eq!(memory.refused(), None);
        assert!(memory.held() < 11 * MIB / 4, "only what it takes");
        assert!(!b.fits_decoded(1, 2 * MIB));
        assert_eq!(memory.refused(), Some(Full::Caller));
        b.stop();
        assert_eq!(memory.held(), 0);
    };
    call.scope(collect).await;
}

/// The same without a row being decoded first, as Mongo and Redis collect.
#[tokio::test]
async fn a_row_without_memory_takes_the_rows_before_it_along() {
    let budget = AnswerBudget::new(6 * MIB);
    let share = budget.share();
    let collect = async {
        let mut b = ResultBudget::new(10);
        assert!(b.push(row()) && b.push(row()) && !b.push(row()));
        let other = budget.call(&share);
        assert_eq!(other.hold(5 * MIB / 2), Ok(()), "the share is still held");
        assert!(b.into_rows().is_empty());
    };
    budget.call(&share).scope(collect).await;
}

/// Past the byte cap the rows stay, and only what was held for the row that
/// did not fit is given back.
#[tokio::test]
async fn a_result_cut_at_its_cap_keeps_its_rows_and_their_charge() {
    let budget = AnswerBudget::new(80 * MIB);
    let share = budget.share();
    let collect = async {
        let mut b = ResultBudget::with_bytes(10, 2 * MIB);
        assert!(b.reserve(MIB) && b.push(row()));
        assert!(b.reserve(30 * MIB));
        b.stop();
        let other = budget.call(&share);
        assert_eq!(other.hold(37 * MIB), Ok(()));
        assert_eq!(budget.call(&share).hold(2 * MIB), Err(Full::Caller));
        assert_eq!(b.into_rows().len(), 1);
    };
    budget.call(&share).scope(collect).await;
}

/// One that failed, or ran out of time, is dropped with its rows, and the
/// statement still has to be ended then.
#[tokio::test]
async fn a_result_that_is_dropped_gives_its_share_back() {
    let budget = AnswerBudget::new(6 * MIB);
    let share = budget.share();
    let call = budget.call(&share);
    let memory = call.clone();
    let failed = async {
        memory.hold(MIB / 2).unwrap();
        let mut b = ResultBudget::new(10);
        assert!(b.push(row()) && b.reserve(MIB / 2));
        drop(b);
        assert_eq!(memory.held(), MIB / 2, "what was held before stays");
        // Kept, the rows are charged for as long as the call.
        let mut b = ResultBudget::new(10);
        assert!(b.push(row()));
        assert_eq!(b.into_rows().len(), 1);
        assert!(memory.held() > 3 * MIB / 2);
    };
    call.scope(failed).await;
}

/// A read that is a step on the way to a result is not charged beside it.
#[tokio::test]
async fn digested_rows_are_no_longer_charged() {
    let budget = AnswerBudget::new(6 * MIB);
    let share = budget.share();
    let steps = async {
        for _ in 0..10 {
            let mut b = ResultBudget::new(10);
            assert!(b.push(row()) && b.push(row()));
            assert_eq!(digested(b.into_rows(), |rows| rows.len()), 2);
        }
    };
    budget.call(&share).scope(steps).await;
}
