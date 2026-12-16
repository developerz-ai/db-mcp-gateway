//! The sweep: ends every credential past its expiry, every one a run asked to
//! end that could not be ended then, and what a cut-off mint may have left. It
//! starts with the process and reads the state DB, so it also ends what a
//! stopped gateway left behind.
//!
//! Every replica sweeps; a credential is taken by one at a time
//! (`mints::claim_due`). Servers are worked on side by side, so a dead one
//! holds up only its own. Each release is audited like a tool call
//! ([`super::audited`]).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use futures::StreamExt;
use sqlx::PgPool;

use crate::audit::drain::DetachedTasks;
use crate::audit::stream::StreamSinks;
use crate::config::ConfigFile;
use crate::state::mints::{self, Mint};

use super::audited::{Failed, release_audited};

/// How late past its expiry a credential may be ended.
pub const SWEEP_EVERY: Duration = Duration::from_secs(30);
const PER_SERVER: i64 = 25;
const SERVERS_AT_ONCE: usize = 8;
/// One server's share of a pass. What is left comes back when [`LEASE`] ends.
const SERVER_BUDGET: Duration = Duration::from_secs(60);
/// Longer than a pass can hold a credential: the budget plus one release.
const LEASE: Duration = Duration::from_secs(120);
/// Wait after a failed release, doubled each time up to the second.
const RETRY_FIRST: Duration = Duration::from_secs(60);
const RETRY_MOST: Duration = Duration::from_secs(900);
/// Days a released row is kept to answer "what did that run hold".
const KEEP_RELEASED_DAYS: i32 = 30;

/// What one pass works with.
#[derive(Debug, Clone, Copy)]
pub struct Sweep<'a> {
    pub pool: &'a PgPool,
    pub config: &'a ConfigFile,
    pub sinks: &'a StreamSinks,
    pub tasks: &'a DetachedTasks,
}

impl Sweep<'_> {
    /// One pass; the number of credentials ended.
    pub async fn run_once(self) -> Result<u64, sqlx::Error> {
        let mut servers: BTreeMap<String, Vec<Mint>> = BTreeMap::new();
        for mint in mints::claim_due(self.pool, PER_SERVER, LEASE).await? {
            servers
                .entry(mint.server_name.clone())
                .or_default()
                .push(mint);
        }
        let ended = futures::stream::iter(servers.into_values())
            .map(|mints| self.end_all(mints))
            .buffer_unordered(SERVERS_AT_ONCE)
            .fold(0, |sum, ended| async move { sum + ended })
            .await;
        mints::prune_released(self.pool, KEEP_RELEASED_DAYS).await?;
        Ok(ended)
    }

    /// One server's credentials, one after the other.
    async fn end_all(self, mints: Vec<Mint>) -> u64 {
        let (started, mut ended, mut down) = (Instant::now(), 0, false);
        for mint in &mints {
            if started.elapsed() > SERVER_BUDGET {
                break;
            }
            let result = if down {
                Err(Failed::Cluster { down })
            } else {
                release_audited(self, mint).await
            };
            let (wait, failed) = match result {
                Ok(()) => {
                    ended += 1;
                    continue;
                }
                // The state DB says nothing about the cluster, so the token
                // does not wait longer for it.
                Err(Failed::StateDb) => (RETRY_FIRST, false),
                Err(Failed::Cluster { down: is_down }) => {
                    down = is_down;
                    (backoff(mint.failures), true)
                }
            };
            if let Err(err) = mints::postpone(self.pool, mint.id, wait, failed).await {
                // The lease still ends.
                tracing::warn!(
                    class = %crate::state::connect_error_class(&err),
                    "minted credential not postponed"
                );
            }
        }
        ended
    }
}

/// The wait after one more failure than `failures`.
fn backoff(failures: i32) -> Duration {
    let doublings = u32::try_from(failures).unwrap_or(0).min(8);
    (RETRY_FIRST * 2u32.pow(doublings)).min(RETRY_MOST)
}

/// Sweep at once, then every [`SWEEP_EVERY`], with the config and sinks
/// current at each pass.
pub async fn run(
    pool: PgPool,
    config: Arc<ArcSwap<ConfigFile>>,
    sinks: Arc<ArcSwap<StreamSinks>>,
    tasks: DetachedTasks,
) {
    let mut ticker = tokio::time::interval(SWEEP_EVERY);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        let pass = Sweep {
            pool: &pool,
            config: &config.load_full(),
            sinks: &sinks.load_full(),
            tasks: &tasks,
        };
        match pass.run_once().await {
            Ok(0) => {}
            Ok(ended) => tracing::info!(ended, "ended overdue minted credentials"),
            Err(err) => tracing::error!(
                class = %crate::state::connect_error_class(&err),
                "minted credential sweep failed"
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failing_release_is_tried_less_and_less_often() {
        let waits: Vec<u64> = [0, 1, 2, 3, 4, 5, i32::MAX]
            .map(|n| backoff(n).as_secs())
            .into();
        assert_eq!(waits, [60, 120, 240, 480, 900, 900, 900]);
    }

    #[test]
    fn a_lease_outlasts_the_pass_that_holds_it() {
        assert!(LEASE > SERVER_BUDGET + Duration::from_secs(45));
    }
}
