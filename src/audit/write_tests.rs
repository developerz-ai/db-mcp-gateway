use std::sync::atomic::{AtomicU32, Ordering};

use super::*;

fn reset() -> sqlx::Error {
    sqlx::Error::Io(std::io::ErrorKind::ConnectionReset.into())
}

/// A write whose first `failures` tries fail with `err`.
struct Flaky {
    failures: u32,
    err: fn() -> sqlx::Error,
    tries: AtomicU32,
}

impl Flaky {
    fn new(failures: u32, err: fn() -> sqlx::Error) -> Self {
        Self {
            failures,
            err,
            tries: AtomicU32::new(0),
        }
    }

    async fn insert(&self) -> Result<(), sqlx::Error> {
        if self.tries.fetch_add(1, Ordering::SeqCst) < self.failures {
            return Err((self.err)());
        }
        Ok(())
    }

    fn tries(&self) -> u32 {
        self.tries.load(Ordering::SeqCst)
    }
}

#[tokio::test]
async fn an_intent_gets_three_tries_on_a_lost_connection() {
    let once = Flaky::new(1, reset);
    assert!(commit_intent(|| once.insert()).await.is_ok());
    assert_eq!(once.tries(), 2);

    let always = Flaky::new(u32::MAX, reset);
    let refused = commit_intent(|| always.insert()).await;
    assert!(matches!(refused, Err(AuditError::Write(_))));
    assert_eq!(always.tries(), INTENT_TRIES);
}

/// An intent is refused after one wait for the pool, a completion is not.
#[tokio::test]
async fn only_a_completion_waits_for_the_pool_again() {
    let intent = Flaky::new(1, || sqlx::Error::PoolTimedOut);
    assert!(commit_intent(|| intent.insert()).await.is_err());
    assert_eq!(intent.tries(), 1);

    let completion = Flaky::new(1, || sqlx::Error::PoolTimedOut);
    assert!(persist("test", || completion.insert()).await.is_ok());
    assert_eq!(completion.tries(), 2);
}

/// A server that refuses at once uses up tries, not time: a completion is not
/// counted out by them.
#[tokio::test]
async fn a_completion_outlasts_more_refusals_than_an_intent() {
    let completion = Flaky::new(INTENT_TRIES + 1, reset);
    assert!(persist("test", || completion.insert()).await.is_ok());
    assert_eq!(completion.tries(), INTENT_TRIES + 2);
}

#[tokio::test]
async fn a_failure_no_wait_can_cure_is_final() {
    let closed = Flaky::new(u32::MAX, || sqlx::Error::PoolClosed);
    let failed = persist("test", || closed.insert()).await;
    assert!(matches!(failed, Err(AuditError::Write(_))));
    assert_eq!(closed.tries(), 1);
}
