use super::*;

/// What a call that holds this is charged is the same and 192 KiB more: past
/// 64 KiB, which are free, also for the 256 KiB of its answer on their way.
const LARGE: usize = 10 * MIB;
const CHARGED: usize = LARGE + SENT_AHEAD_BYTES - UNCOUNTED_BYTES;

fn taken(pool: &Pool) -> usize {
    pool.taken()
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

/// However closely the two meet, and whichever budget is short: their caller's
/// share, or the process's for what others hold.
#[test]
fn two_calls_never_refuse_each_other() {
    for (room, others) in [(5, 0), (6, LARGE + 3 * LARGE / 4)] {
        let budget = AnswerBudget::new(room * CHARGED);
        let held = [(); 2].map(|()| budget.call(&budget.share()));
        for call in &held {
            call.hold(others).expect("room");
        }
        race_for_the_room_left(&budget);
    }
}

fn race_for_the_room_left(budget: &AnswerBudget) {
    let share = budget.share();
    let others = taken(&budget.0);
    for round in 0..10_000 {
        let (one, two) = (budget.call(&share), budget.call(&share));
        one.hold(LARGE).expect("room");
        two.hold(LARGE).expect("room");
        let asking = AtomicUsize::new(0);
        let ask = |call: &AnswerMemory| {
            asking.fetch_add(1, Ordering::AcqRel);
            while asking.load(Ordering::Acquire) < 2 {
                std::hint::spin_loop();
            }
            call.grow(LARGE)
        };
        let (first, second) = std::thread::scope(|threads| {
            let first = threads.spawn(|| ask(&one));
            let second = ask(&two);
            (first.join().expect("asks"), second)
        });
        let one_is_answered = first.is_ok() || second.is_ok();
        assert!(one_is_answered, "neither in round {round}, others {others}");
    }
    assert_eq!((taken(&budget.0), taken(&share.0)), (others, 0));
}

#[test]
fn asking_for_more_than_there_is_room_for_can_be_no_refusal() {
    let budget = AnswerBudget::new(3 * CHARGED);
    let (greedy, other) = (budget.share(), budget.share());
    let (one, two) = (budget.call(&greedy), budget.call(&other));
    one.hold(LARGE).expect("room");
    assert!(!one.grow_if_room(LARGE), "past its half");
    two.hold(LARGE).expect("room");
    let three = budget.call(&budget.share());
    three.hold(LARGE).expect("room");
    assert!(!three.grow_if_room(LARGE / 4), "past the whole");
    for call in [&one, &two, &three] {
        assert_eq!((call.refused(), call.held()), (None, LARGE));
    }
    assert_eq!(taken(&budget.0), 3 * CHARGED);
    assert_eq!(taken(&three.0.caller), CHARGED);
    drop(two);
    assert!(three.grow_if_room(LARGE / 4));
    assert_eq!(three.held(), LARGE + LARGE / 4);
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

/// Nothing else bounds an admin's export.
#[test]
fn an_uncapped_answer_is_charged_all_it_is() {
    let budget = AnswerBudget::new(DEFAULT_ANSWER_MEMORY_BYTES);
    let call = budget.uncapped(&budget.share());
    let held = LARGEST_ANSWER_BYTES + 5 * MIB;
    call.hold(held).expect("less than half");
    let charged = held + SENT_AHEAD_BYTES - UNCOUNTED_BYTES;
    assert_eq!(taken(&budget.0), charged);
    assert_eq!(call.hold(60 * MIB), Err(Full::Caller));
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
