//! `state_db_pool_*`: the gateway's own pools (request, background, fence,
//! MySQL permissions store), sampled on a timer like the target pools.
//!
//! The gauges say how full a pool is, not what that costs a request, and a
//! pool with room is slow too when the state DB is slow to open or answer for
//! a connection. So each sample also takes one, as a request would, and
//! records the wait. A password that no longer works or a name that no longer
//! resolves is refused in milliseconds: that is no short wait but a failure,
//! and counted as one.

use std::time::{Duration, Instant};

use metrics::{counter, gauge, histogram};
use sqlx::{Database, Pool};
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;

/// Same cadence as the target pool samplers, well inside the idle timeout.
pub(crate) const SAMPLE_EVERY: Duration = Duration::from_secs(15);

/// Sample `pool` as `pool="<name>"` until `shutdown` or the pool closes.
pub(crate) fn spawn_state_pool_sampler<DB: Database>(
    name: &'static str,
    pool: Pool<DB>,
    shutdown: CancellationToken,
) {
    tokio::spawn(sample(name, pool, Probe::Acquire, shutdown));
}

/// The same without the wait, for a pool that opens no connection before it
/// is needed: a probe would open one in every gateway that never needs it.
pub(crate) fn spawn_lazy_pool_sampler<DB: Database>(
    name: &'static str,
    pool: Pool<DB>,
    shutdown: CancellationToken,
) {
    tokio::spawn(sample(name, pool, Probe::None, shutdown));
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Probe {
    Acquire,
    None,
}

async fn sample<DB: Database>(
    name: &'static str,
    pool: Pool<DB>,
    probe: Probe,
    shutdown: CancellationToken,
) {
    let mut ticker = tokio::time::interval(SAMPLE_EVERY);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = ticker.tick() => {
                if pool.is_closed() {
                    return;
                }
                publish(name, &pool);
                if probe == Probe::Acquire {
                    probe_wait(name, &pool).await;
                }
            }
        }
    }
}

fn publish<DB: Database>(name: &'static str, pool: &Pool<DB>) {
    let open = pool.size();
    let idle = u32::try_from(pool.num_idle()).unwrap_or(u32::MAX);
    gauge!("state_db_pool_size", "pool" => name)
        .set(f64::from(pool.options().get_max_connections()));
    gauge!("state_db_pool_connections_in_use", "pool" => name)
        .set(f64::from(open.saturating_sub(idle)));
    gauge!("state_db_pool_connections_idle", "pool" => name).set(f64::from(idle));
}

/// Bounded by the pool's own acquire timeout. A wait that ends there is one
/// like any other and a failure as well; one refused before it is only that.
/// A pool closed meanwhile was not waited for.
async fn probe_wait<DB: Database>(name: &'static str, pool: &Pool<DB>) {
    let started = Instant::now();
    let acquired = pool.acquire().await;
    let waited = started.elapsed();
    let (to_the_end, failed) = match acquired {
        Ok(_) => (true, false),
        Err(sqlx::Error::PoolTimedOut) => (true, true),
        Err(sqlx::Error::PoolClosed) => return,
        Err(_) => (false, true),
    };
    if to_the_end {
        histogram!("state_db_pool_acquire_wait_seconds", "pool" => name)
            .record(waited.as_secs_f64());
    }
    if failed {
        counter!("state_db_pool_acquire_failures_total", "pool" => name).increment(1);
    }
}

#[cfg(test)]
#[path = "state_pools_tests.rs"]
mod tests;
