//! Where a statement is guarded: a short one where it is, a long one in turn
//! with the others on threads kept for them.

use std::collections::BTreeMap;
use std::panic::resume_unwind;
use std::sync::{Arc, OnceLock};

use tokio::runtime::{Builder, Runtime};
use tokio::sync::{Mutex, OwnedMutexGuard};
use tokio_util::task::AbortOnDropHandle;

/// A longer statement is guarded off the async worker: one at the length cap
/// takes 40 ms as a matter of course and 150 ms at the end of its work budget,
/// one this long at most 15 ms. It can also take 4 MiB, which on a host
/// with many cores that many workers can hold at once.
const MAX_BYTES_ON_WORKER: usize = 2 * 1024;

/// Long statements guarded at once. Fixed, not one per core: a statement at
/// the length cap can take a hundred megabytes to parse, so this is what
/// bounds the gateway's memory, and a container sees every core of its host.
///
/// Always the same threads, because the allocator keeps for a thread much of
/// what it frees: whichever worker had a turn would come to hold as much.
pub(super) const PARSER_THREADS: usize = 2;

/// Run `f` for a statement of `bytes` bytes, a long one on the parser threads.
///
/// One caller's long statements take one thread at a time, so another
/// caller's waits for one of them at most. The rest wait their turn
/// asynchronously: a caller that goes away while waiting leaves the queue and
/// its statement is never parsed, and once `f` starts there is nothing to
/// cancel. The wait needs no deadline of its own: at most the gateway's
/// concurrent requests wait, each for turns of under a second.
pub(super) async fn off_the_worker<T: Send + 'static>(
    caller: Option<&str>,
    bytes: usize,
    f: impl FnOnce() -> T + Send + 'static,
) -> T {
    if bytes <= MAX_BYTES_ON_WORKER {
        return f();
    }
    let share = match caller {
        Some(caller) => Some(share_of(caller).await),
        None => None,
    };
    let Some(threads) = parser_threads() else {
        return f();
    };
    let span = tracing::Span::current();
    let task = threads.spawn(async move {
        // Until `f` returns, even for a caller that went away.
        let _share = share;
        span.in_scope(f)
    });
    match AbortOnDropHandle::new(task).await {
        Ok(done) => done,
        // Aborted only by the drop above, so it panicked: the caller's panic.
        Err(err) => resume_unwind(err.into_panic()),
    }
}

/// The caller's place on the parser threads, once no other statement of its
/// own has it.
async fn share_of(caller: &str) -> OwnedMutexGuard<()> {
    static SHARES: Mutex<BTreeMap<String, Arc<Mutex<()>>>> = Mutex::const_new(BTreeMap::new());
    let share = {
        let mut shares = SHARES.lock().await;
        // Whoever holds or awaits a share has a reference of their own.
        shares.retain(|_, share| Arc::strong_count(share) > 1);
        Arc::clone(shares.entry(caller.to_owned()).or_default())
    };
    share.lock_owned().await
}

/// A runtime for its queue: first come, first served, and a waiting task can
/// be aborted. `None` when the system cannot provide one.
fn parser_threads() -> Option<&'static Runtime> {
    static THREADS: OnceLock<Option<Runtime>> = OnceLock::new();
    let built = THREADS.get_or_init(|| {
        let mut threads = Builder::new_multi_thread();
        threads
            .worker_threads(PARSER_THREADS)
            .thread_name("sql-guard");
        #[cfg(test)]
        threads.on_thread_start(crate::exec::counting_allocator::count_this_thread);
        threads
            .build()
            .inspect_err(|err| tracing::error!(%err, "no threads for long statements"))
            .ok()
    });
    built.as_ref()
}
