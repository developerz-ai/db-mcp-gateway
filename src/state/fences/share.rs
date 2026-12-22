//! The places for fenced calls, one for each connection of the fence pool, and
//! each caller's share of them: all but one, so that one caller's slow writes
//! always leave a connection to everyone else. `advance_fence` is how a new
//! holder shuts an old one out, and must not have to wait for the old one's
//! targets.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Weak};

use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, SemaphorePermit};

use crate::state::{FENCE_POOL_SIZE, FENCE_SHARE};

/// One place, given back when dropped.
#[derive(Debug)]
pub(super) struct Place {
    _slot: Option<SemaphorePermit<'static>>,
    _share: Option<OwnedSemaphorePermit>,
}

/// One place for each connection of the pool. A call with a place finds one
/// there, so waiting for the pool itself means that the state DB is slow.
static SLOTS: Semaphore = Semaphore::const_new(FENCE_POOL_SIZE as usize);

/// The callers with a place taken or waited for; a place keeps its caller's
/// entry alive. One map per process, like the pool it shares out.
static SHARES: LazyLock<Mutex<HashMap<String, Weak<Semaphore>>>> = LazyLock::new(Mutex::default);

/// Wait for a place, one of `caller`'s share when one is named. The share
/// comes first: a call waiting for its own caller keeps no slot from others.
pub(super) async fn take(caller: Option<&str>) -> Place {
    // Neither semaphore is ever closed, which is all that `ok` leaves out.
    let share = match caller {
        Some(caller) => share_of(caller).await.acquire_owned().await.ok(),
        None => None,
    };
    Place {
        _slot: SLOTS.acquire().await.ok(),
        _share: share,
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
    use futures::FutureExt;

    use super::*;

    #[tokio::test]
    async fn a_share_is_one_callers_and_ends_with_its_last_place() {
        let mut held = Vec::new();
        for _ in 0..FENCE_SHARE {
            held.push(take(Some("share-a")).await);
        }
        assert_eq!(share_of("share-a").await.available_permits(), 0);
        assert!(take(Some("share-a")).now_or_never().is_none(), "one more");
        let other = take(Some("share-b")).await;
        assert!(take(None).now_or_never().is_none(), "every slot is taken");

        held.pop();
        drop(take(Some("share-a")).await);
        drop((held, other));
        drop(take(Some("share-c")).await);
        let shares = SHARES.lock().await;
        assert!(!shares.contains_key("share-a") && !shares.contains_key("share-b"));
    }
}
