use std::sync::TryLockError;

use super::*;

/// Two calls of one caller that grow, in every small state: refused, the first
/// holds nothing of either budget, and the second is refused only for what is
/// held by those that go on.
#[test]
fn of_two_calls_that_grow_the_second_is_never_refused_for_the_first() {
    const CAP: usize = 8;
    let share = CAP / 2;
    let mut refused_by = [0, 0];
    for others in 0..=CAP {
        for (one, two) in (0..=share).flat_map(|one| (0..=share - one).map(move |two| (one, two))) {
            for grown in one.max(two)..=share {
                if others + one + two > CAP {
                    continue;
                }
                let state = format!("others {others}, {one} and {two} to {grown}");
                let (caller, process) = (Pool::new(share), Pool::new(CAP));
                *caller.lock() = one + two;
                *process.lock() = others + one + two;

                let first = swap(&caller, &process, one, grown, 0);
                let left = if first.is_ok() { grown } else { 0 };
                assert_eq!(caller.taken(), left + two, "{state}");
                assert_eq!(process.taken(), others + left + two, "{state}");
                match first {
                    Ok(()) => {}
                    Err(Full::Caller) => refused_by[0] += 1,
                    Err(Full::Process) => refused_by[1] += 1,
                }

                let fits = left + grown <= share && others + left + grown <= CAP;
                let second = swap(&caller, &process, two, grown, 0);
                assert_eq!(second.is_ok(), fits, "{state}");
            }
        }
    }
    assert!(refused_by.iter().all(|times| *times > 10), "{refused_by:?}");
}

/// The first is stopped in the middle of its decision: its caller's share has
/// room, whether the process has is still to be looked at. Nothing of it is to
/// be seen until it is refused, and then the second has the room of both.
#[test]
fn a_decision_is_not_to_be_seen_before_it_is_made() {
    let (caller, process) = (Pool::new(48), Pool::new(96));
    *caller.lock() = 30;
    *process.lock() = 55 + 30;
    let grow = || swap(&caller, &process, 15, 28, 0);
    std::thread::scope(|threads| {
        let stopped = process.lock();
        let first = threads.spawn(grow);
        // Decided in one step, it keeps the share locked for as long as
        // `stopped` is held. In two, the share is free again between them, so
        // finding it locked once says nothing yet.
        let mut locked = 0;
        while locked < 10_000 {
            match caller.taken.try_lock() {
                Ok(taken) => {
                    assert_eq!(*taken, 30, "seen before it is decided");
                    locked = 0;
                }
                Err(TryLockError::WouldBlock) => locked += 1,
                Err(TryLockError::Poisoned(_)) => panic!("the first call panicked"),
            }
            std::thread::yield_now();
        }
        let second = threads.spawn(grow);
        drop(stopped);
        assert_eq!(first.join().expect("decides"), Err(Full::Process));
        assert_eq!(second.join().expect("decides"), Ok(()));
    });
    assert_eq!((caller.taken(), process.taken()), (28, 55 + 28));
}
