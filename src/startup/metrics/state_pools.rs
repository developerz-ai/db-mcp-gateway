//! `state_db_pool_*`: the gateway's own pools (request, background, MySQL
//! permissions store), sampled on a timer like the target pools.
//!
//! The gauges say how full a pool is, not what that costs a request, and a
//! pool with room is slow too when the state DB is slow to open or answer for
//! a connection. So each sample also takes one, as a request would, and
//! records the wait.

use std::time::{Duration, Instant};

use metrics::{gauge, histogram};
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
    tokio::spawn(async move {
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
                    probe_wait(name, &pool).await;
                }
            }
        }
    });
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

/// Bounded by the pool's own acquire timeout; a wait that ends there counts
/// like any other. A pool closed meanwhile was not waited for.
async fn probe_wait<DB: Database>(name: &'static str, pool: &Pool<DB>) {
    let started = Instant::now();
    let acquired = pool.acquire().await;
    if matches!(acquired, Err(sqlx::Error::PoolClosed)) {
        return;
    }
    histogram!("state_db_pool_acquire_wait_seconds", "pool" => name)
        .record(started.elapsed().as_secs_f64());
}

#[cfg(test)]
mod tests {
    use metrics_exporter_prometheus::PrometheusBuilder;
    use sqlx::postgres::PgPoolOptions;

    use super::*;

    /// Nothing answers at the address: the probe waits out the acquire timeout
    /// and that wait is what the histogram shows.
    #[test]
    fn a_wait_that_times_out_is_recorded_and_a_closed_pool_is_not() {
        let recorder = PrometheusBuilder::new().build_recorder();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        metrics::with_local_recorder(&recorder, || {
            runtime.block_on(async {
                let pool = PgPoolOptions::new()
                    .acquire_timeout(Duration::from_millis(50))
                    .connect_lazy("postgres://app@127.0.0.1:1/app")
                    .unwrap();
                probe_wait("request", &pool).await;
                pool.close().await;
                probe_wait("closed", &pool).await;
            });
        });
        let body = recorder.handle().render();
        assert!(
            body.contains(r#"state_db_pool_acquire_wait_seconds_count{pool="request"} 1"#),
            "{body}"
        );
        assert!(!body.contains(r#"pool="closed""#), "{body}");
    }
}
