//! Intent reaper. An `audit_call_intents` row with no `audit_calls` row of
//! the same `request_id` means the gateway stopped (crash, OOM kill, drain
//! bound exceeded) between reaching the target and recording the outcome.
//! The reaper turns each such intent into an `outcome = "abandoned"` row so
//! the call is accounted for even though nobody saw its result.
//!
//! Runs on every replica; a transaction-scoped advisory lock lets only one
//! batch at a time.
//!
//! A sweep walks the aged intents in `(occurred_at, request_id)` order in
//! bounded batches from a [`ReapCursor`], so it never re-examines intents an
//! earlier sweep already settled and no statement grows with the retention
//! window. The cursor advances only past committed batches: a failed sweep
//! leaves it where it was and the next one retries from there, so no intent
//! is ever skipped. It lives in process memory; a restarted replica starts
//! from the oldest intent and catches up batch by batch, with a pause between
//! batches that leaves the state DB to live requests. So does one that finds
//! the state DB's clock behind its cursor. Once a day the cursor goes back a
//! little ([`ReapCursor::look_back`]).

use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use chrono::TimeDelta;
use sqlx::PgPool;

use crate::exec::DEFAULT_STATEMENT_TIMEOUT_MS;
use crate::state::audit::{IntentKey, Unanswered, reap_abandoned_batch};
use crate::state::stall::{make_way, ride_out};

use super::drain::{DRAIN_TIMEOUT, DetachedTasks};
use super::stream::StreamSinks;
use super::{AUDIT_WRITE_TIMEOUT, AuditError, AuditRow};

/// Advisory-lock key for the sweep — arbitrary, fixed, unique to the reaper.
const REAPER_LOCK_KEY: i64 = 0x6462_6d63_7072_6170; // "dbmcprap"

/// Calls the reaper recorded as `abandoned`: each one reached the target with
/// no recorded outcome, so an alert on any increase is warranted.
const ABANDONED_TOTAL: &str = "audit_abandoned_total";

/// Gauge: Unix seconds of the last sweep that reached the end of the eligible
/// intents (rows or not). Every replica sets it; alert on the max.
const REAPER_LAST_SUCCESS: &str = "audit_reaper_last_success_timestamp";

/// Gauge: Unix seconds of the last committed batch, of a sweep that may still
/// have a long way to go. Its `INSERT` ran even when it had no row to write,
/// and a server that takes no writes, or a role that may not insert, refuses
/// it all the same. A full disk does not: that takes a row.
const REAPER_LAST_PROGRESS: &str = "audit_reaper_last_progress_timestamp";

fn unix_now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or_default()
}

/// Intents one batch examines: a short index range plus key probes, so a
/// batch stays far below the background pool's statement timeout. The rows it
/// writes are in memory until its commit is answered, each with up to 128 KiB
/// of SQL and params.
const REAP_BATCH_ROWS: u32 = 1_000;

/// How often a replica attempts a sweep.
pub const REAP_INTERVAL: Duration = Duration::from_secs(60);

/// How often a replica goes back over intents it has examined, and how far.
const LOOK_BACK_EVERY: Duration = Duration::from_secs(24 * 60 * 60);
const LOOK_BACK_BY: TimeDelta = TimeDelta::days(2);

/// Opening the target pool and acquiring a connection happen after the intent
/// is written and are not bounded by the statement ceiling.
const TARGET_OPEN_ALLOWANCE: Duration = Duration::from_secs(60);

/// An intent younger than this may belong to a call that is still running:
/// the longest a live dispatch can take from intent to completion row is the
/// target open, the statement ceiling, the completion write and its fallback
/// retry, and a shutdown drain. Reaping earlier would write `abandoned` for a
/// call that then also records its real outcome.
pub const REAPER_GRACE: Duration = Duration::from_secs(
    TARGET_OPEN_ALLOWANCE.as_secs()
        + DEFAULT_STATEMENT_TIMEOUT_MS as u64 / 1000
        + 2 * AUDIT_WRITE_TIMEOUT.as_secs()
        + DRAIN_TIMEOUT.as_secs(),
);

/// Where this process's next sweep resumes. `Default` starts from the oldest
/// intent.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ReapCursor {
    /// The last intent a committed batch examined.
    after: Option<IntentKey>,
    /// Rows of a batch that may or may not have committed: they are counted
    /// and streamed once a later batch finds them.
    unanswered: Vec<AuditRow>,
}

impl ReapCursor {
    /// Examine the last days' intents again. A state DB that took over with its
    /// clock behind may have dated one before this position, and its clock may
    /// be right again before a sweep can see that it was not.
    pub fn look_back(&mut self) {
        if let Some(key) = &mut self.after {
            key.occurred_at -= LOOK_BACK_BY;
        }
    }
}

/// [`sweep`] with no stream sinks: the abandoned rows land in `audit_calls`
/// only. For callers that check the durable rows alone.
pub async fn run_once(
    pool: &PgPool,
    grace: Duration,
    cursor: &mut ReapCursor,
) -> Result<Option<u64>, AuditError> {
    sweep(
        pool,
        grace,
        cursor,
        &StreamSinks::default(),
        &DetachedTasks::new(),
    )
    .await
}

/// What one sweep did: rows written, and whether it walked every eligible
/// intent. A sweep that found the lock taken — before its first batch or
/// between two — `finished` nothing, whatever it wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SweepReport {
    /// `None` when another replica held the lock before any batch ran.
    pub reaped: Option<u64>,
    pub finished: bool,
}

/// One sweep from `cursor`, batch by batch until the aged intents run out.
/// Each committed batch's `abandoned` rows go to `sinks` like any other
/// audit row — after the commit, never before. `Ok(None)` when another
/// replica held the lock before any batch ran; otherwise the number of
/// `abandoned` rows written. `grace` is [`REAPER_GRACE`] in production;
/// tests pass zero.
pub async fn sweep(
    pool: &PgPool,
    grace: Duration,
    cursor: &mut ReapCursor,
    sinks: &StreamSinks,
    tasks: &DetachedTasks,
) -> Result<Option<u64>, AuditError> {
    sweep_report(pool, grace, cursor, sinks, tasks)
        .await
        .map(|report| report.reaped)
}

/// [`sweep`], also saying whether it reached the end of the eligible intents.
pub async fn sweep_report(
    pool: &PgPool,
    grace: Duration,
    cursor: &mut ReapCursor,
    sinks: &StreamSinks,
    tasks: &DetachedTasks,
) -> Result<SweepReport, AuditError> {
    let mut reaped: Option<u64> = None;
    loop {
        let started = Instant::now();
        let after = cursor.after.as_ref();
        let unanswered = Unanswered::new(std::mem::take(&mut cursor.unanswered));
        let batch = ride_out("audit_reaper", || {
            let limit = i64::from(REAP_BATCH_ROWS);
            reap_abandoned_batch(pool, REAPER_LOCK_KEY, grace, after, limit, &unanswered)
        })
        .await;
        cursor.unanswered = unanswered
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(batch) = batch.map_err(AuditError::Write)? else {
            return Ok(SweepReport {
                reaped,
                finished: false,
            });
        };
        // Here, not at the end of the sweep: a later batch may fail, and this
        // one stays committed.
        metrics::gauge!(REAPER_LAST_PROGRESS).set(unix_now());
        for row in &batch.reaped {
            sinks.send(row, tasks);
        }
        let written = u64::try_from(batch.reaped.len()).unwrap_or(u64::MAX);
        if written > 0 {
            // Only the lock holder writes rows, so summing across replicas
            // counts each abandoned call once.
            metrics::counter!(ABANDONED_TOTAL).increment(written);
            tracing::warn!(rows = written, "audit reaper: recorded abandoned calls");
        }
        reaped = Some(reaped.unwrap_or(0) + written);
        cursor.after = batch.next;
        if batch.scanned < u64::from(REAP_BATCH_ROWS) {
            return Ok(SweepReport {
                reaped,
                finished: true,
            });
        }
        make_way(started.elapsed()).await;
    }
}

/// [`run_streaming`] with no stream sinks.
pub async fn run(pool: PgPool) {
    let no_sinks = Arc::new(ArcSwap::from_pointee(StreamSinks::default()));
    run_streaming(pool, no_sinks, DetachedTasks::new()).await;
}

/// Sweep every [`REAP_INTERVAL`] forever, streaming abandoned rows to the
/// sinks current at each sweep (a SIGHUP swaps them). Spawned once at boot
/// beside the retention pruner. A batch rides out a stall of a few minutes by
/// itself, so a sweep that fails here is an outage or a defect: it is logged
/// as an error, and the next tick starts over.
pub async fn run_streaming(pool: PgPool, sinks: Arc<ArcSwap<StreamSinks>>, tasks: DetachedTasks) {
    let mut ticker = tokio::time::interval(REAP_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut cursor = ReapCursor::default();
    let mut looked_back = Instant::now();
    loop {
        ticker.tick().await;
        if looked_back.elapsed() >= LOOK_BACK_EVERY {
            cursor.look_back();
            looked_back = Instant::now();
        }
        let current = sinks.load_full();
        match sweep_report(&pool, REAPER_GRACE, &mut cursor, &current, &tasks).await {
            // A replica that lost the lock vouches for nothing: the holder may
            // yet fail, and the gauge must then go stale.
            Ok(SweepReport { finished, .. }) => {
                if finished {
                    metrics::gauge!(REAPER_LAST_SUCCESS).set(unix_now());
                }
            }
            Err(err) => tracing::error!(
                %err,
                class = %err.class(),
                "audit reaper sweep failed"
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grace_covers_every_bound_a_live_dispatch_can_hit() {
        assert!(REAPER_GRACE > DRAIN_TIMEOUT + AUDIT_WRITE_TIMEOUT * 2);
        assert!(REAPER_GRACE.as_millis() > u128::from(DEFAULT_STATEMENT_TIMEOUT_MS));
    }
}
