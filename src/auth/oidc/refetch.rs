//! One fetch at a time for an IdP document, its failure shared.
//!
//! `/authorize` and `/auth/login` are unauthenticated and need the discovery
//! document. While the IdP does not answer, each caller queued behind a fetch
//! would start its own after it, 10 s apiece, holding an OAuth permit until
//! the route deadline; `/token` draws on the same permits, so refreshes that
//! need no IdP would be shed too.

use std::future::Future;
use std::time::Instant;

use tokio::sync::{Mutex, MutexGuard};

use crate::auth::errors::AuthError;

/// When the last fetch failed, if it did.
#[derive(Debug, Default)]
pub(super) struct RefetchLock(Mutex<Option<Instant>>);

/// A caller's turn. Re-check the cache before [`Self::run`]: the fetch it
/// queued behind may have filled it.
pub(super) struct Refetch<'a> {
    last_failure: MutexGuard<'a, Option<Instant>>,
    queued_at: Instant,
}

impl<'a> Refetch<'a> {
    pub(super) async fn queue(lock: &'a RefetchLock) -> Self {
        let queued_at = Instant::now();
        Self {
            last_failure: lock.0.lock().await,
            queued_at,
        }
    }

    /// Fetch, unless a fetch failed while this caller was queued: that is the
    /// answer it was waiting for. A later caller fetches again.
    pub(super) async fn run<T>(
        &mut self,
        fetch: impl Future<Output = Result<T, AuthError>>,
    ) -> Result<T, AuthError> {
        if self.last_failure.is_some_and(|at| at >= self.queued_at) {
            return Err(AuthError::Discovery);
        }
        let fetched = fetch.await;
        if fetched.is_err() {
            *self.last_failure = Some(Instant::now());
        }
        fetched
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use futures::future::join_all;

    use super::*;

    async fn failing_fetch(lock: &RefetchLock, fetches: &AtomicUsize) -> Result<(), AuthError> {
        let mut turn = Refetch::queue(lock).await;
        turn.run(async {
            fetches.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(50)).await;
            Err(AuthError::Discovery)
        })
        .await
    }

    #[tokio::test]
    async fn callers_queued_behind_a_failed_fetch_share_its_failure() {
        let (lock, fetches) = (RefetchLock::default(), AtomicUsize::new(0));
        let answers = join_all((0..8).map(|_| failing_fetch(&lock, &fetches))).await;
        assert!(answers.iter().all(Result::is_err));
        assert_eq!(fetches.load(Ordering::SeqCst), 1);

        assert!(failing_fetch(&lock, &fetches).await.is_err());
        assert_eq!(
            fetches.load(Ordering::SeqCst),
            2,
            "a caller that arrives after the failure asks the IdP again"
        );
    }
}
