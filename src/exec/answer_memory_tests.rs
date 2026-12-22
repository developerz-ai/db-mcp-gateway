use super::*;

/// What a call that holds this is charged is the same and 192 KiB more: past
/// 64 KiB, which are free, also for the 256 KiB of its answer on their way.
const LARGE: usize = 10 * MIB;
const CHARGED: usize = LARGE + SENT_AHEAD_BYTES - UNCOUNTED_BYTES;

fn taken(pool: &Pool) -> usize {
    pool.taken.load(Ordering::Acquire)
}

#[test]
fn a_caller_gets_half_and_leaves_the_rest_to_the_others() {
    let budget = AnswerBudget::new(2 * CHARGED);
    let (greedy, other) = (budget.share(), budget.share());
    let first = budget.call(&greedy);
    first.hold(LARGE).expect("its half");
    let second = budget.call(&greedy);
    assert_eq!(second.hold(UNCOUNTED_BYTES + 1), Err(Full::Caller));
    assert_eq!(second.refused(), Some(Full::Caller));

    let theirs = budget.call(&other);
    theirs.hold(LARGE).expect("the other half");
    let third = budget.call(&budget.share());
    assert_eq!(third.hold(UNCOUNTED_BYTES + 1), Err(Full::Process));
    // Taken from the share, then not to be had from the process.
    assert_eq!(taken(&third.0.caller), 0);
}

#[test]
fn a_small_answer_fits_whoever_holds_the_rest() {
    let budget = AnswerBudget::new(0);
    let call = budget.call(&budget.share());
    call.hold(UNCOUNTED_BYTES).expect("not counted");
    assert_eq!(call.refused(), None);
}

#[test]
fn everything_is_given_back_with_the_last_clone() {
    let budget = AnswerBudget::new(4 * CHARGED);
    let share = budget.share();
    let call = budget.call(&share);
    call.grow(LARGE).expect("room");
    call.grow(30).expect("room");
    call.shrink(10);
    assert_eq!(taken(&budget.0), CHARGED + 20);

    let answer = call.clone();
    drop(call);
    assert_eq!(taken(&budget.0), CHARGED + 20);
    drop(answer);
    assert_eq!((taken(&budget.0), taken(&share.0)), (0, 0));
}

/// Two calls that refuse each other must not both fail for it.
#[test]
fn a_refused_call_holds_nothing_any_more() {
    let budget = AnswerBudget::new(6 * CHARGED);
    let share = budget.share();
    let (one, two) = (budget.call(&share), budget.call(&share));
    one.hold(LARGE).expect("room");
    two.hold(LARGE).expect("room");
    assert_eq!(one.grow(2 * LARGE), Err(Full::Caller));
    assert_eq!(taken(&share.0), CHARGED);
    two.grow(LARGE)
        .expect("room that the refused call gave back");
}

/// Whatever one call comes to hold: alone, its caller is never refused.
#[test]
fn a_caller_with_nothing_else_in_flight_is_never_refused() {
    let budget = AnswerBudget::new(MIN_ANSWER_MEMORY_BYTES);
    let share = budget.share();
    for bytes in [LARGEST_ANSWER_BYTES, 10 * LARGEST_ANSWER_BYTES] {
        let call = budget.call(&share);
        call.hold(bytes).expect("fits its half");
        let second = budget.call(&share);
        assert_eq!(second.hold(MIB), Err(Full::Caller));
    }
    assert_eq!(taken(&budget.0), 0);
}

/// The charge falls with the answer, but not below what is on its way.
#[test]
fn an_answer_being_sent_is_charged_for_what_is_left_of_it() {
    let budget = AnswerBudget::new(4 * CHARGED);
    let call = budget.call(&budget.share());
    call.hold(LARGE).expect("room");
    call.sending(LARGE / 2);
    assert_eq!(taken(&budget.0), CHARGED - LARGE / 2);
    call.sending(0);
    assert_eq!(taken(&budget.0), SENT_AHEAD_BYTES + 1);

    let small = budget.call(&budget.share());
    small.hold(UNCOUNTED_BYTES).expect("not counted");
    small.sending(0);
    assert_eq!(taken(&budget.0), SENT_AHEAD_BYTES + 1, "still not counted");
}

#[tokio::test]
async fn a_read_that_was_dropped_or_cut_down_is_charged_for_what_is_left() {
    let budget = AnswerBudget::new(6 * CHARGED);
    let share = budget.share();
    let call = budget.call(&share);
    let memory = call.clone();
    let reads = async {
        memory.grow(LARGE).expect("room");
        let before = Checkpoint::here();
        memory.grow(LARGE).expect("room");
        before.keep(100).expect("less than is held");
        assert_eq!(taken(&share.0), CHARGED + 100);
        before.restore();
        assert_eq!(taken(&share.0), CHARGED);
        // A refused call gave it all back, and does not take it again.
        assert_eq!(memory.grow(3 * LARGE), Err(Full::Caller));
        before.restore();
        assert_eq!(taken(&share.0), 0);
    };
    call.scope(reads).await;
}

/// The table above, as far as a pod of 512 MiB goes.
#[test]
fn the_default_fits_a_pod_of_512_mib() {
    let rows = 4 * MAX_RESULT_BYTES;
    let all = BESIDE_ANSWERS_BYTES + rows + DEFAULT_ANSWER_MEMORY_BYTES;
    assert!(all <= 512 * MIB, "{} MiB", all / MIB);
    const { assert!(DEFAULT_ANSWER_MEMORY_BYTES >= MIN_ANSWER_MEMORY_BYTES) };
}
