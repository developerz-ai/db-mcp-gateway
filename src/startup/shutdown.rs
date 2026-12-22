//! The stages of a shutdown, and the sequence that runs them once the server
//! has stopped.

use std::future::Future;
use std::time::Duration;

use db_mcp_gateway::audit::drain::{DRAIN_TIMEOUT, DetachedTasks};
use sqlx::PgPool;
use tokio::runtime::Runtime;
use tokio_util::sync::CancellationToken;

/// Bounds every pool close together, so a wedged connection cannot hold the
/// pod past its termination grace period.
const POOL_CLOSE_BOUND: Duration = Duration::from_secs(10);

/// One token per stage, cancelled in field order. What a task still has to
/// see decides which one it follows.
#[derive(Debug, Clone, Default)]
pub(crate) struct Shutdown {
    /// The signal arrived: probes go 503, and the background loops and the
    /// SIGHUP loop end.
    pub(crate) stop: CancellationToken,
    /// In-flight requests are drained. Work they still depend on runs until
    /// then: the permissions listener keeps applying revocations.
    pub(crate) drained: CancellationToken,
    /// Detached audit work is drained and the pools are closed. Metrics run
    /// until then — listener, recorder upkeep, samplers — so an audit write
    /// that fails during the drain can still be scraped.
    pub(crate) finished: CancellationToken,
}

impl Shutdown {
    /// Run after `serve` returned, i.e. once the drain window closed: let
    /// detached audit writes finish (bounded), then close the pools so
    /// in-flight state-DB statements complete instead of being cut at exit.
    /// The pools close at the same time: each waits on its own statements, and
    /// the grace period has to cover the sum of these stages.
    /// `stop` is cancelled here too, in case `serve` returned on an error.
    pub(crate) async fn finish(
        &self,
        detached: &DetachedTasks,
        pools: impl IntoIterator<Item = (&'static str, PgPool)>,
    ) {
        self.stop.cancel();
        self.drained.cancel();
        if let Err(error) = detached.drain(DRAIN_TIMEOUT).await {
            tracing::error!(%error, "detached audit work still running at shutdown; the reaper will mark it abandoned");
        }
        let closes = pools
            .into_iter()
            .map(|(name, pool)| (name, async move { pool.close().await }));
        close_all(closes, POOL_CLOSE_BOUND).await;
        self.finished.cancel();
    }

    /// End `runtime`. Dropping it waits for its blocking threads, and a name
    /// lookup that hangs keeps one for as long as it likes: a boot that failed
    /// or was told to stop has nothing to wait for. Once [`Self::finish`] ran
    /// the runtime is dropped as usual.
    pub(crate) fn end(&self, runtime: Runtime) {
        if !self.finished.is_cancelled() {
            runtime.shutdown_background();
        }
    }
}

/// Run every close at once, giving up on each after `bound`.
async fn close_all<F>(closes: impl IntoIterator<Item = (&'static str, F)>, bound: Duration)
where
    F: Future<Output = ()>,
{
    let bounded = closes.into_iter().map(|(name, close)| async move {
        if tokio::time::timeout(bound, close).await.is_err() {
            tracing::warn!(
                pool = name,
                bound_secs = bound.as_secs(),
                "state DB pool still busy at shutdown; its last statements were cut"
            );
        }
    });
    futures::future::join_all(bounded).await;
}

#[cfg(test)]
mod tests {
    use tokio::time::Instant;

    use super::super::serve::DRAIN_WINDOW;
    use super::*;

    /// What is left of the grace period for the Sentry flush (2 s), the log
    /// queue and the scheduler.
    const EXIT_MARGIN: Duration = Duration::from_secs(5);

    #[tokio::test]
    async fn pools_close_together_and_within_the_bound() {
        // Three of them one by one take 6 s, a slow machine has 2 to spare.
        let bound = Duration::from_secs(2);
        let started = Instant::now();
        let wedged = ["a", "b", "c"].map(|name| (name, std::future::pending()));
        close_all(wedged, bound).await;
        let elapsed = started.elapsed();
        assert!(elapsed >= bound, "{elapsed:?}");
        assert!(elapsed < bound * 2, "closed one by one: {elapsed:?}");
    }

    #[test]
    fn a_boot_that_never_served_does_not_wait_for_a_blocking_thread() {
        let runtime = Runtime::new().expect("runtime");
        let (started, starts) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        runtime.spawn_blocking(move || {
            started.send(()).expect("the test waits");
            released.recv_timeout(Duration::from_secs(10))
        });
        starts.recv().expect("starts");
        Shutdown::default().end(runtime);
        release.send(()).expect("the thread still runs");
    }

    /// Every stage at its bound, plus the preStop sleep, still ends before
    /// the kubelet's SIGKILL.
    #[test]
    fn the_whole_sequence_fits_the_grace_period_deploy_asks_for() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/deploy/helm/db-mcp-gateway/values.yaml"
        );
        let values: serde_json::Value =
            serde_saphyr::from_str(&std::fs::read_to_string(path).expect("chart values"))
                .expect("chart values parse");
        let seconds = |key: &str| Duration::from_secs(values[key].as_u64().expect("whole seconds"));
        let after_sigterm =
            seconds("terminationGracePeriodSeconds") - seconds("preStopSleepSeconds");
        let worst_case = DRAIN_WINDOW + DRAIN_TIMEOUT + POOL_CLOSE_BOUND;
        assert!(
            worst_case + EXIT_MARGIN <= after_sigterm,
            "{worst_case:?} + {EXIT_MARGIN:?} > {after_sigterm:?}"
        );
    }
}
