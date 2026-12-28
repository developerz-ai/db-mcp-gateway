//! [`CallerSlots`]: one pool's connections, shared out per caller, and how
//! long a call waits for its caller's share.

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, timeout_at};

use super::super::adapter::{Caller, DEFAULT_STATEMENT_TIMEOUT_MS, ExecError, current_caller};
use super::PoolSizing;

/// How far into its request a read may wait for its caller's share: the
/// statement ceiling, and what a call takes around its statement. Every call
/// that held the share when this one came has ended by then, so the next in
/// line is always served. Less would seldom help: in two days of a production
/// deployment, 35 of the 41 calls that ran for over 5 s ran for over 20 s.
pub(crate) const SHARE_WAIT: Duration =
    Duration::from_millis(DEFAULT_STATEMENT_TIMEOUT_MS as u64 + 2_000);

/// Reads of one caller that may wait that long for one pool at a time: half of
/// what `MAX_CONCURRENT_PER_IDENTITY` lets it have in flight by default. More,
/// and one busy database would take the caller's places for all the others,
/// which runs that share a service account would feel first.
const PATIENT_CALLS: usize = 8;

/// Callers tracked before idle ones are swept. Subjects come from the IdP,
/// so the real count is the organisation's size; the sweep only bounds a
/// misbehaving one.
const SWEEP_CALLERS_AT: usize = 1_024;

tokio::task_local! {
    static PATIENT_UNTIL: Instant;
}

/// Run `call`, which may wait until `until` for its caller's share of each
/// pool it reads through. Without this, and in any case, it waits as long as the
/// adapter waits for a connection. Not an `async fn`: that would hold `call`,
/// tens of KB for some tools, twice.
pub(crate) fn patient_until<F: Future>(until: Instant, call: F) -> impl Future<Output = F::Output> {
    PATIENT_UNTIL.scope(until, call)
}

/// One pool's connections, shared out per caller: each may hold all but one,
/// so a caller who fills its share with slow queries still leaves a
/// connection for everyone else. The transport's per-identity request cap
/// cannot do this — it is larger than a pool. A pool of one connection has
/// nothing to share out and is left whole.
#[derive(Debug)]
pub(crate) struct CallerSlots {
    per_caller: usize,
    /// Calls of one caller that may wait past the adapter's own bound.
    patient_calls: usize,
    shares: Mutex<HashMap<Caller, Share>>,
}

/// One caller's share. Both semaphores serve in order and are never closed.
#[derive(Debug, Clone)]
struct Share {
    running: Arc<Semaphore>,
    patient: Arc<Semaphore>,
}

impl CallerSlots {
    /// Of a pool that only reads run on.
    pub(crate) fn for_reads(sizing: PoolSizing) -> Self {
        Self::new(sizing, PATIENT_CALLS)
    }

    /// Of a pool that writes run on, or are planned on: nobody waits long. A
    /// write waits for its share after its last look at the caller's grant,
    /// and a fenced one keeps its key and a fence connection from others.
    pub(crate) fn for_writes(sizing: PoolSizing) -> Self {
        Self::new(sizing, 0)
    }

    fn new(sizing: PoolSizing, patient_calls: usize) -> Self {
        let max = usize::try_from(sizing.max_connections).unwrap_or(usize::MAX);
        Self {
            per_caller: max.saturating_sub(1).max(1),
            patient_calls,
            shares: Mutex::default(),
        }
    }

    /// One of the current caller's slots, taken before the connection and held
    /// as long as it is. Waited for at least `wait`, and by the pool's patient
    /// calls until the end of [`patient_until`]; then the call gets
    /// [`ExecError::ShareInUse`]. `None` outside any caller scope: the
    /// gateway's own work is not counted.
    pub(crate) async fn take(
        &self,
        wait: Duration,
    ) -> Result<Option<OwnedSemaphorePermit>, ExecError> {
        let Some(caller) = current_caller() else {
            return Ok(None);
        };
        let share = self.share_of(caller).await;
        let asked = Instant::now();
        let place = share.patient.try_acquire();
        let patience = match place {
            Ok(_) => PATIENT_UNTIL.try_with(|until| *until).ok(),
            Err(_) => None,
        };
        let give_up_at = patience.map_or(asked + wait, |until| until.max(asked + wait));
        match timeout_at(give_up_at, Arc::clone(&share.running).acquire_owned()).await {
            Ok(Ok(slot)) => Ok(Some(slot)),
            Ok(Err(_)) | Err(_) => Err(ExecError::ShareInUse {
                share: self.per_caller,
                waited: asked.elapsed(),
            }),
        }
    }

    async fn share_of(&self, caller: Caller) -> Share {
        let mut shares = self.shares.lock().await;
        if shares.len() >= SWEEP_CALLERS_AT {
            // A held or awaited slot keeps a second reference alive.
            shares.retain(|_, share| Arc::strong_count(&share.running) > 1);
        }
        shares
            .entry(caller)
            .or_insert_with(|| Share {
                running: Arc::new(Semaphore::new(self.per_caller)),
                patient: Arc::new(Semaphore::new(self.patient_calls)),
            })
            .clone()
    }
}

#[cfg(test)]
#[path = "share_tests.rs"]
mod tests;
