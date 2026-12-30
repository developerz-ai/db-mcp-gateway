//! Many calls of one subject at once, over a store that is slow or failing:
//! who may take the outcome of the load they queued behind.

use super::*;

type Call = tokio::task::JoinHandle<Result<Arc<Vec<Grant>>, Arc<LoadError>>>;

/// Far beyond what any wait here takes, so a broken cache fails, not hangs.
const PATIENCE: Duration = Duration::from_secs(20);

fn call(cache: &PermissionsCache) -> Call {
    let cache = cache.clone();
    tokio::spawn(async move { cache.get_for(&identity("alice")).await })
}

/// Which load answered `call`.
async fn answered_from(call: Call) -> Option<u32> {
    let answer = tokio::time::timeout(PATIENCE, call).await;
    let grants = answer.expect("still waiting").expect("no panic");
    grants.expect("the load succeeds")[0].constraints.row_limit
}

/// Poll `reached` until it holds.
async fn wait_for(what: &str, mut reached: impl AsyncFnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !reached().await {
        assert!(Instant::now() < deadline, "never happened: {what}");
        tokio::task::yield_now().await;
    }
}

async fn loads_reach(repo: &CountingRepo, count: usize) {
    let what = format!("load {count}");
    wait_for(&what, async || repo.loads.load(Ordering::SeqCst) >= count).await;
}

/// Until `count` calls hold the subject's flight: one loading, the rest
/// queued behind it.
async fn calls_in_flight(cache: &PermissionsCache, count: usize) {
    wait_for("the calls queue up", async || {
        let slots = cache.slots.read().await;
        // The slot's own handle is not a call's.
        slots
            .get("alice")
            .is_some_and(|slot| Arc::strong_count(&slot.flight) > count)
    })
    .await;
}

/// One after the other, ten calls would take ten seconds here, and at the
/// store's read deadline longer than a request may last: a 504 that says a
/// write may have happened, for calls that never got to run.
#[tokio::test]
async fn a_failed_load_fails_every_call_that_waited_for_it() {
    let repo = Arc::new(CountingRepo {
        takes: Duration::from_secs(1),
        fails: true,
        ..CountingRepo::default()
    });
    let cache = cache_over(&repo, Duration::from_secs(60));
    let calls: Vec<Call> = (0..10).map(|_| call(&cache)).collect();
    for call in calls {
        assert!(call.await.unwrap().is_err(), "a failed load denies");
    }
    assert_eq!(repo.loads.load(Ordering::SeqCst), 1);

    // It stands for those who waited, not for whoever comes next.
    assert!(call(&cache).await.unwrap().is_err());
    assert_eq!(repo.loads.load(Ordering::SeqCst), 2);
}

/// Callers that give up one after the other cost the one behind them nothing:
/// the load they started goes on, and it is the only one.
#[tokio::test]
async fn a_caller_that_leaves_does_not_take_the_load_with_it() {
    let gate = Arc::new(Notify::new());
    let repo = Arc::new(CountingRepo {
        gate: Some(gate.clone()),
        ..CountingRepo::default()
    });
    let cache = cache_over(&repo, Duration::from_secs(60));
    let impatient: Vec<Call> = (0..3).map(|_| call(&cache)).collect();
    loads_reach(&repo, 1).await;
    calls_in_flight(&cache, 3).await;
    let patient = call(&cache);
    calls_in_flight(&cache, 4).await;
    for call in impatient {
        call.abort();
        assert!(call.await.is_err_and(|end| end.is_cancelled()));
    }

    gate.notify_one();
    assert_eq!(answered_from(patient).await, Some(1));
    assert_eq!(repo.loads.load(Ordering::SeqCst), 1);
}

/// With nothing cached for long enough to share (here: no TTL at all), the
/// calls queued behind a load need one more between them, not one each.
#[tokio::test]
async fn calls_waiting_for_a_load_share_the_next_one() {
    let gate = Arc::new(Notify::new());
    let repo = Arc::new(CountingRepo {
        gate: Some(gate.clone()),
        ..CountingRepo::default()
    });
    let cache = cache_over(&repo, Duration::ZERO);
    let first = call(&cache);
    loads_reach(&repo, 1).await;
    let waiting: Vec<Call> = (0..9).map(|_| call(&cache)).collect();
    calls_in_flight(&cache, 10).await;
    // Ample: a call that loads for itself never waits here for its turn.
    for _ in 0..10 {
        gate.notify_one();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(answered_from(first).await, Some(1));
    for call in waiting {
        assert_eq!(answered_from(call).await, Some(2));
    }
    assert_eq!(repo.loads.load(Ordering::SeqCst), 2);
}

/// A load that a revoke overtook answers only the call that ran it, which came
/// before the revoke. Every other call gets a load that began after it came:
/// were the overtaken answer shared, a call made after the revoke would still
/// be let in.
#[tokio::test]
async fn an_answer_from_before_a_revoke_reaches_no_call_after_it() {
    let gate = Arc::new(Notify::new());
    let repo = Arc::new(CountingRepo {
        gate: Some(gate.clone()),
        // Too slow to be worth repeating, so the answer goes out uncached.
        takes: RETRY_WITHIN,
        ..CountingRepo::default()
    });
    let cache = cache_over(&repo, Duration::from_secs(60));
    let loading = call(&cache);
    loads_reach(&repo, 1).await;
    let before = call(&cache);
    calls_in_flight(&cache, 2).await;
    cache.apply(&PermissionsChange::User("alice".into())).await;
    let after = call(&cache);
    calls_in_flight(&cache, 3).await;

    gate.notify_one();
    assert_eq!(answered_from(loading).await, Some(1));
    loads_reach(&repo, 2).await;
    gate.notify_one();
    assert_eq!(answered_from(before).await, Some(2));
    assert_eq!(answered_from(after).await, Some(2));
    assert_eq!(repo.loads.load(Ordering::SeqCst), 2, "the two shared one");
    assert!(cache.fresh("alice").await.is_some(), "and it was cached");
}
