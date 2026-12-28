use futures::FutureExt;
use futures::future::join_all;

use super::super::super::adapter::{TOKIO_TIMEOUT_SLACK_MS, for_caller};
use super::*;
use crate::config::Config;
use crate::transport::MCP_TIMEOUT;

fn pool(max_connections: u32) -> PoolSizing {
    PoolSizing {
        max_connections,
        ..PoolSizing::default()
    }
}

fn slots(max_connections: u32) -> CallerSlots {
    CallerSlots::for_reads(pool(max_connections))
}

const SHORT: Duration = Duration::from_millis(20);
const LONG: Duration = Duration::from_millis(400);

fn a() -> Caller {
    Caller::new("a")
}

#[tokio::test]
async fn a_caller_holds_all_but_one_connection_at_most() {
    let slots = slots(3);
    for_caller(a(), async {
        let _first = slots.take(SHORT).await.expect("first slot");
        let _second = slots.take(SHORT).await.expect("second slot");
        let third = slots.take(SHORT).await;
        assert!(
            matches!(third, Err(ExecError::ShareInUse { share: 2, waited }) if waited >= SHORT),
            "{third:?}"
        );
        // Another caller's share is its own.
        let other = for_caller(Caller::new("b"), slots.take(SHORT)).await;
        assert!(matches!(other, Ok(Some(_))), "{other:?}");
    })
    .await;
    // Released with its holder.
    let again = for_caller(a(), slots.take(SHORT)).await;
    assert!(matches!(again, Ok(Some(_))), "{again:?}");
}

#[tokio::test]
async fn a_pool_of_one_is_left_whole_and_unscoped_work_is_not_counted() {
    let slots = slots(1);
    let held = for_caller(a(), slots.take(SHORT)).await;
    assert!(matches!(held, Ok(Some(_))), "{held:?}");
    assert!(matches!(slots.take(SHORT).await, Ok(None)));
}

/// A wait that is over before it began leaves the adapter's own.
#[tokio::test]
async fn a_patient_call_waits_until_its_time_and_never_less_than_any_other() {
    let slots = slots(2);
    let _held = for_caller(a(), slots.take(SHORT)).await.expect("slot");
    for (until, least) in [(LONG, LONG), (Duration::ZERO, SHORT)] {
        let asked = Instant::now();
        let call = patient_until(asked + until, slots.take(SHORT));
        let refused = for_caller(a(), call).await;
        let waited = asked.elapsed();
        assert!(matches!(refused, Err(ExecError::ShareInUse { .. })));
        assert!(waited >= least, "{until:?}: {waited:?}");
    }
}

/// Whatever its call was allowed: the pool decides, not the tool.
#[tokio::test]
async fn nobody_waits_long_for_a_pool_of_writes() {
    let slots = CallerSlots::for_writes(pool(2));
    let _held = for_caller(a(), slots.take(SHORT)).await.expect("slot");
    let asked = Instant::now();
    let call = patient_until(asked + Duration::from_secs(60), slots.take(SHORT));
    let refused = for_caller(a(), call).await;
    assert!(matches!(refused, Err(ExecError::ShareInUse { share: 1, waited }) if waited >= SHORT));
    assert!(asked.elapsed() < Duration::from_secs(30));
}

/// The rest wait as before, or one database would take every place the caller
/// has for its requests.
#[tokio::test]
async fn only_so_many_calls_of_one_caller_wait_long() {
    let slots = slots(2);
    let _held = for_caller(a(), slots.take(SHORT)).await.expect("slot");
    let asked = Instant::now();
    let calls = (0..PATIENT_CALLS + 3).map(|_| async {
        let refused = patient_until(asked + LONG, slots.take(SHORT)).await;
        assert!(matches!(refused, Err(ExecError::ShareInUse { .. })));
        asked.elapsed() >= LONG
    });
    let waited_long = for_caller(a(), join_all(calls)).await;
    let waited_long = waited_long.into_iter().filter(|long| *long).count();
    assert_eq!(waited_long, PATIENT_CALLS);
    assert!(2 * PATIENT_CALLS <= Config::default().max_concurrent_per_identity);
}

/// A call dropped in the queue leaves neither its turn nor its place behind,
/// and those after it keep their order.
#[tokio::test]
async fn a_call_that_gives_up_waiting_passes_its_turn_on() {
    let slots = slots(2);
    let until = Instant::now() + Duration::from_secs(60);
    let take = || for_caller(a(), patient_until(until, slots.take(SHORT))).boxed();
    let held = take().await.expect("slot");
    let (mut dropped, mut second, mut third) = (take(), take(), take());
    for waiting in [&mut dropped, &mut second, &mut third] {
        assert!(futures::poll!(waiting).is_pending());
    }
    drop(dropped);
    drop(held);
    let got = second.await.expect("the next in line");
    assert!(futures::poll!(&mut third).is_pending(), "one at a time");
    drop(got);
    drop(third.await.expect("then the last"));
    let share = slots.share_of(a()).await;
    assert_eq!(share.running.available_permits(), 1);
    assert_eq!(share.patient.available_permits(), PATIENT_CALLS);
}

/// The wait comes out of a request's own time: what follows it still fits, a
/// connection, a statement up to the ceiling and the round trips around them.
#[test]
fn a_call_that_waited_its_longest_has_time_to_run() {
    let connection = Duration::from_secs(5);
    let statement =
        Duration::from_millis(u64::from(DEFAULT_STATEMENT_TIMEOUT_MS) + TOKIO_TIMEOUT_SLACK_MS);
    let around = Duration::from_secs(5);
    assert!(SHARE_WAIT + connection + statement + around <= MCP_TIMEOUT);
}
