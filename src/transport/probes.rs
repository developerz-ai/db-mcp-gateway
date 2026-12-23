//! Operational endpoints: `/healthz`, `/readyz`.
//!
//! Mounted on the open router — k8s probes don't carry a bearer. Neither
//! returns DB credentials, role names, or session data. `/metrics` is served
//! on its own listener (`METRICS_BIND`), not here. See spec 09-deployment.md.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use sqlx::{ConnectOptions, PgPool};
use tokio::sync::{Mutex, watch};

use super::app_state::AppState;

/// How long one state-DB probe may take before it counts as unanswered.
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// How long `/readyz` waits for that probe before answering from what it
/// already knows. Half the kubelet's default `timeoutSeconds` (1): an answer
/// after the kubelet gave up is a failed probe whatever it says.
const ANSWER_WITHIN: Duration = Duration::from_millis(500);

/// How long one probe result answers `/readyz`. Probes are unauthenticated
/// and uncapped, so without this every probe (or a flood posing as one) would
/// take a state-DB connection.
const RESULT_TTL: Duration = Duration::from_secs(1);

/// How long probes may fail before the pod stops being ready, from the first
/// one that did: the state DB is asked only when somebody asks here, and a
/// checker that comes every 30 s must not find its last answer too old. Every
/// replica shares that DB, so a stall or failover that unreadies one unreadies
/// them all, and callers lose the retryable error a ready gateway would have
/// given them.
const STALL_GRACE: Duration = Duration::from_secs(15);

/// What the state-DB probes have shown so far. One probe runs at a time, on a
/// task of its own: a prober that hangs up early must not lose the result.
#[derive(Clone, Debug)]
pub struct ReadinessCache {
    seen: Arc<watch::Sender<Seen>>,
    probing: Arc<Mutex<()>>,
}

impl Default for ReadinessCache {
    fn default() -> Self {
        Self {
            seen: Arc::new(watch::Sender::new(Seen::default())),
            probing: Arc::default(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Seen {
    /// When the last probe finished, whatever it found.
    probed_at: Option<Instant>,
    state_db: StateDb,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum StateDb {
    #[default]
    NeverAnswered,
    Up,
    /// Since the first probe it did not answer.
    FailingSince(Instant),
}

impl Seen {
    fn is_fresh(&self) -> bool {
        self.probed_at.is_some_and(|at| at.elapsed() < RESULT_TTL)
    }

    fn ready(&self) -> bool {
        match self.state_db {
            StateDb::NeverAnswered => false,
            StateDb::Up => true,
            StateDb::FailingSince(at) => at.elapsed() < STALL_GRACE,
        }
    }

    /// What is known once the probe begun at `asked` has finished; `up`: the
    /// state DB answered it.
    fn after(self, asked: Instant, up: bool) -> Self {
        let state_db = match self.state_db {
            _ if up => StateDb::Up,
            StateDb::Up => StateDb::FailingSince(asked),
            failing => failing,
        };
        Self {
            probed_at: Some(Instant::now()),
            state_db,
        }
    }
}

impl ReadinessCache {
    /// Whether the state DB is up, within [`ANSWER_WITHIN`].
    async fn state_db_ready(&self, pool: &PgPool) -> bool {
        let mut results = self.seen.subscribe();
        let seen = *results.borrow_and_update();
        if seen.is_fresh() {
            return seen.ready();
        }
        self.start_probe(pool);
        // Elapsed or not, the answer is what has been seen by now.
        let _ = tokio::time::timeout(ANSWER_WITHIN, results.changed()).await;
        results.borrow().ready()
    }

    /// Probe in the background, unless a probe is already running.
    fn start_probe(&self, pool: &PgPool) {
        let Ok(probing) = self.probing.clone().try_lock_owned() else {
            return;
        };
        let (seen, pool) = (self.seen.clone(), pool.clone());
        tokio::spawn(async move {
            let asked = Instant::now();
            let up = state_db_answers(&pool).await;
            seen.send_modify(|seen| *seen = seen.after(asked, up));
            drop(probing);
        });
    }
}

/// Liveness: did the process come up and is it still running? k8s restarts
/// the container on a non-200, so this stays 200 even when the DB is down —
/// flapping liveness on transient DB outages would just thrash the pod.
pub async fn healthz(State(state): State<AppState>) -> Response {
    if state.shutdown.is_cancelled() {
        return (StatusCode::SERVICE_UNAVAILABLE, "shutting down").into_response();
    }
    (StatusCode::OK, "ok").into_response()
}

/// Readiness: can we serve traffic right now? 503 during shutdown or when the
/// state DB has not answered for [`STALL_GRACE`], or never has — k8s yanks the
/// pod out of the Service endpoint set on a 503 without restarting it.
pub async fn readyz(State(state): State<AppState>) -> Response {
    if state.shutdown.is_cancelled() {
        return (StatusCode::SERVICE_UNAVAILABLE, "shutting down").into_response();
    }
    if state.readiness.state_db_ready(&state.mcp.state_db).await {
        (StatusCode::OK, "ok").into_response()
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "state db unreachable").into_response()
    }
}

async fn state_db_answers(pool: &PgPool) -> bool {
    match tokio::time::timeout(PROBE_TIMEOUT, ping_state_db(pool)).await {
        Ok(Ok(())) => true,
        Ok(Err(err)) => {
            // A `sqlx::Error` can render the DSN, password included: only
            // its credential-free class reaches the log (MUST #1), and the
            // body stays generic.
            tracing::warn!(
                error_class = %crate::state::connect_error_class(&err),
                "readyz: state db query failed"
            );
            false
        }
        Err(_elapsed) => {
            tracing::warn!(
                timeout_secs = PROBE_TIMEOUT.as_secs(),
                "readyz: state db probe timed out"
            );
            false
        }
    }
}

/// Ask on a connection taken without queueing behind request traffic. A pool
/// at its size limit with none idle is busy serving queries, or still waiting
/// for every one of them to open: a connection of the probe's own tells.
async fn ping_state_db(pool: &PgPool) -> Result<(), sqlx::Error> {
    if let Some(mut idle) = pool.try_acquire() {
        let answer = tokio::time::timeout(ANSWER_WITHIN, crate::state::ping(&mut idle)).await;
        if matches!(answer, Ok(Ok(()))) {
            return Ok(());
        }
        // An idle connection that is dead or silent proves nothing: a proxy
        // or a failover may have dropped it while it sat there. Detached, so
        // the pool has room for the new connection that can tell.
        drop(idle.detach());
    }
    if pool.size() >= pool.options().get_max_connections() {
        match pool.connect_options().connect().await {
            Ok(mut own) => return crate::state::ping(&mut own).await,
            // No room for one more, or a login no longer good. The server, or
            // a pooler, is up, but the pool may be refused just the same: only
            // a connection it has tells, and a pool that serves queries has
            // one free again in moments.
            Err(sqlx::Error::Database(_)) => {}
            Err(err) => return Err(err),
        }
    }
    let mut fresh = pool.acquire().await?;
    crate::state::ping(&mut fresh).await
}

#[cfg(test)]
#[path = "probes_tests.rs"]
mod tests;
