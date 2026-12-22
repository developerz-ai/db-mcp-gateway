//! Each caller's share of the fence pool: all but one of its connections, so
//! that one caller's slow writes always leave a connection to everyone else.
//! `advance_fence` is how a new holder shuts an old one out, and must not have
//! to wait for the old one's targets.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Weak};

use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;

use crate::state::{ACQUIRE_TIMEOUT, FENCE_SHARE};

/// One place in a caller's share, given back when dropped.
pub(super) type Place = OwnedSemaphorePermit;

/// The callers with a place taken or waited for; a place keeps its caller's
/// entry alive. One map per process, like the pool it shares out.
static SHARES: LazyLock<Mutex<HashMap<String, Weak<Semaphore>>>> = LazyLock::new(Mutex::default);

/// A place in `caller`'s share, waited for as long as a connection is. A
/// caller at its share for all that time fails as at a full pool.
pub(super) async fn take(caller: &str) -> Result<Place, sqlx::Error> {
    let share = share_of(caller).await;
    match timeout(ACQUIRE_TIMEOUT, share.acquire_owned()).await {
        Ok(Ok(place)) => Ok(place),
        // Timed out; the semaphore is never closed.
        Ok(Err(_)) | Err(_) => Err(sqlx::Error::PoolTimedOut),
    }
}

async fn share_of(caller: &str) -> Arc<Semaphore> {
    let mut shares = SHARES.lock().await;
    if let Some(share) = shares.get(caller).and_then(Weak::upgrade) {
        return share;
    }
    shares.retain(|_, share| share.strong_count() > 0);
    let share = Arc::new(Semaphore::new(FENCE_SHARE as usize));
    shares.insert(caller.to_owned(), Arc::downgrade(&share));
    share
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_share_is_one_callers_and_ends_with_its_last_place() {
        let mut held = Vec::new();
        for _ in 0..FENCE_SHARE {
            held.push(take("share-a").await.expect("within the share"));
        }
        assert_eq!(share_of("share-a").await.available_permits(), 0);
        let other = take("share-b").await.expect("a share of its own");

        held.pop();
        drop(take("share-a").await.expect("a place given back"));
        drop((held, other));
        drop(take("share-c").await.expect("a new caller"));
        let shares = SHARES.lock().await;
        assert!(!shares.contains_key("share-a") && !shares.contains_key("share-b"));
    }
}
