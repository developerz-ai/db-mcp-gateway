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

/// A write that got its turn at the last moment, and then met every wait a
/// send can meet, has its answer from the target inside its request.
#[test]
fn the_longest_send_fits_behind_the_longest_wait() {
    let statement = Duration::from_millis(u64::from(DEFAULT_STATEMENT_TIMEOUT_MS) + 500);
    let share = Duration::from_secs(5);
    let connection = Duration::from_secs(5);
    assert!(PATIENCE + share + connection + statement < MCP_TIMEOUT);
    // And a call that waits behind one ordinary slow write gets its turn.
    assert!(PATIENCE >= Duration::from_millis(u64::from(DEFAULT_STATEMENT_TIMEOUT_MS)));
}

#[test]
fn a_refusal_says_what_the_call_waited_for_and_that_nothing_was_sent() {
    for (err, says) in [
        (
            TurnError::KeyBusy,
            "waited 30 s for a turn on the fence key",
        ),
        // An `advance_fence` takes no part of its caller's share.
        (TurnError::NoSlot, "3 of yours if this call is a write"),
        (TurnError::TooLate, "too little of this call's time"),
        (
            TurnError::State(sqlx::Error::PoolTimedOut),
            "write fence store unavailable",
        ),
        (
            TurnError::Unconfirmed(sqlx::Error::PoolTimedOut),
            "which may be recorded: call again with the same one",
        ),
    ] {
        let message = refusal(&err);
        assert!(message.contains(says), "{message}");
        assert!(message.ends_with("; nothing was sent"), "{message}");
    }
}

/// What the request spent before the wait is gone from the wait, or a write
/// could be sent with too little left.
#[tokio::test]
async fn the_wait_is_counted_from_the_start_of_the_request() {
    let began = tokio::time::Instant::now() - Duration::from_secs(20);
    let by = request_clock::since(began, async { send_by() }).await;
    assert_eq!(by, began + PATIENCE);
    // No more than an advance and a wait that both begin now.
    assert!(send_by() > by);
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
