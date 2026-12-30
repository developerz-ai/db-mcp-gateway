//! Per-`user_sub` TTL cache for the DB-grant loader (#49).
//!
//! Hot path: [`PermissionsCache::get_for`] returns the cached grant set with
//! no DB round trip while the entry is fresh. Cold path: one load per subject
//! at a time (single flight), cached only if no invalidation of that subject
//! landed while it ran (per-subject revision). Whoever waited for that load
//! takes its outcome where it may ([`Flown::answers`]): a queue in which each
//! ran its own would pay for every slow or failed load before it.
//!
//! Invalidation: an admin commit applies its [`PermissionsChange`] here and
//! `NOTIFY`s every other replica, which applies it too. The TTL bounds what
//! nothing announces — a lost listener connection, or a MySQL store filled
//! by external tooling.
//!
//! YAML-only mode ([`PermissionsCache::yaml_only`]) has no store behind it:
//! every lookup is empty and nothing is cached.
//!
//! Concurrency: `tokio::sync` only. The map lock is held for map edits,
//! never across a load; the per-subject flight lock is held across one turn
//! to load, which goes on when the caller that started it leaves.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::{Mutex, RwLock};
use tracing::Instrument as _;

use crate::audit::drain::DetachedTasks;
use crate::auth::{Identity, IdentityKind};
use crate::config::Grant;
use crate::state::permissions::{PermissionsChange, PermissionsRepo};

use super::loader::{GrantSnapshot, LoadError, load_snapshot};

/// Loads per cold miss before the newest result is returned uncached. Each
/// retry means this subject was invalidated mid-load, which can go on.
const MAX_LOAD_ATTEMPTS: u32 = 3;

/// A turn this long is not repeated either. A lost listener flushes the cache
/// every 5 s, so against a stalled store every load is overtaken, and three of
/// them at the read deadline would hold up everyone queued for 45 s.
const RETRY_WITHIN: Duration = Duration::from_secs(1);

/// Shared by every caller that waited for one load, hence the [`Arc`]s.
type Grants = Result<Arc<GrantSnapshot>, Arc<LoadError>>;

#[derive(Debug, Default)]
struct Slot {
    /// Bumped by every invalidation of this subject. A load that started on
    /// an older revision may predate the change, so it is not cached.
    revision: u64,
    entry: Option<CacheEntry>,
    /// Held by the turn that loads, over what the one before it came to.
    flight: Arc<Mutex<Option<Flown>>>,
}

/// A finished turn: its last load.
#[derive(Debug)]
struct Flown {
    began: Instant,
    ended: Instant,
    grants: Grants,
}

impl Flown {
    /// The outcome, if it can stand for a caller that has waited since
    /// `arrived`. Grants only from a load that began after that: an older one
    /// may have read the store before a revoke this caller came after, and it
    /// was not cached for that very reason. A failure only denies, so it
    /// stands for everyone who was waiting for it.
    fn answers(&self, arrived: Instant) -> Option<Grants> {
        let since = match self.grants {
            Ok(_) => self.began,
            Err(_) => self.ended,
        };
        (since >= arrived).then(|| self.grants.clone())
    }
}

#[derive(Debug)]
struct CacheEntry {
    /// When the load *began*: the seconds a stalled store held it do not come
    /// on top of the TTL.
    loaded_at: Instant,
    grants: Arc<GrantSnapshot>,
}

#[derive(Clone)]
pub struct PermissionsCache {
    /// `None` in YAML-only mode: there is no store to consult.
    repo: Option<Arc<dyn PermissionsRepo>>,
    ttl: Duration,
    slots: Arc<RwLock<HashMap<String, Slot>>>,
    changes: Arc<AtomicU64>,
    detached: DetachedTasks,
}

impl std::fmt::Debug for PermissionsCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PermissionsCache")
            .field("ttl", &self.ttl)
            .finish_non_exhaustive()
    }
}

impl PermissionsCache {
    pub fn new(repo: Arc<dyn PermissionsRepo>, ttl: Duration) -> Self {
        Self::over(Some(repo), ttl)
    }

    /// For the YAML-only permissions mode (spec 12): [`Self::get_for`] answers
    /// empty for every identity and never reaches a store.
    pub fn yaml_only() -> Self {
        Self::over(None, Duration::ZERO)
    }

    fn over(repo: Option<Arc<dyn PermissionsRepo>>, ttl: Duration) -> Self {
        Self {
            repo,
            ttl,
            slots: Arc::default(),
            changes: Arc::default(),
            detached: DetachedTasks::new(),
        }
    }

    /// Have the shutdown drain wait for [`Self::spawn_apply`]'s work.
    pub fn with_detached(mut self, detached: DetachedTasks) -> Self {
        self.detached = detached;
        self
    }

    /// The live DB-grant set for `identity`. Fail-closed: a load error
    /// propagates and callers MUST deny, never fall through to YAML-only.
    ///
    /// A service identity's authority is exactly its YAML group (spec 14),
    /// so it never reads the store — a DB grant seeded for `service:<name>`
    /// is inert.
    pub async fn get_for(&self, identity: &Identity) -> Result<Arc<Vec<Grant>>, Arc<LoadError>> {
        self.snapshot_for(identity)
            .await
            .map(|snapshot| snapshot.grants.clone())
    }

    pub(crate) async fn snapshot_for(&self, identity: &Identity) -> Grants {
        if identity.kind == IdentityKind::Service {
            return Ok(Arc::default());
        }
        let Some(repo) = self.repo.clone() else {
            return Ok(Arc::default());
        };
        let sub = identity.user_sub.as_str();
        let arrived = Instant::now();
        if let Some(hit) = self.fresh(sub).await {
            return Ok(hit);
        }
        let flight = self.flight_for(sub).await;
        let mut last = flight.lock_owned().await;
        // The turn we queued behind may have filled the entry, or have come to
        // something no one may cache but we may take.
        if let Some(hit) = self.fresh(sub).await {
            return Ok(hit);
        }
        if let Some(shared) = last.as_ref().and_then(|flown| flown.answers(arrived)) {
            return shared;
        }
        // On a task of its own: were it this call's, a call that gives up would
        // take the load with it, and the next in the queue start over. Both
        // stores end a load at their read deadline, and once nobody waits for
        // it, neither does the shutdown.
        let (cache, sub) = (self.clone(), sub.to_owned());
        let turn = async move {
            let flown = cache.load(&*repo, &sub).await;
            let grants = flown.grants.clone();
            *last = Some(flown);
            grants
        };
        let turn = tokio::spawn(turn.in_current_span()).await;
        turn.unwrap_or_else(|err| Err(Arc::new(LoadError::Task(err))))
    }

    /// One turn: load until the answer can be cached, or trying again is not
    /// worth the wait.
    async fn load(&self, repo: &dyn PermissionsRepo, sub: &str) -> Flown {
        let turn = Instant::now();
        let mut attempt = 1;
        loop {
            let revision = self.revision(sub).await;
            let began = Instant::now();
            let grants = load_snapshot(repo, sub).await;
            let grants = grants.map(Arc::new).map_err(Arc::new);
            let settled = match &grants {
                Ok(grants) => {
                    let entry = CacheEntry {
                        loaded_at: began,
                        grants: grants.clone(),
                    };
                    self.insert_if_current(sub, revision, entry).await
                }
                Err(_) => true,
            };
            // Not settled, yet the last try: it ran concurrently with the
            // writes that invalidated it, so it is current enough for this
            // request, though not to be cached.
            if settled || attempt == MAX_LOAD_ATTEMPTS || turn.elapsed() >= RETRY_WITHIN {
                return Flown {
                    began,
                    ended: Instant::now(),
                    grants,
                };
            }
            attempt += 1;
        }
    }

    /// Apply a committed change: drop the entries it can have affected.
    pub async fn apply(&self, change: &PermissionsChange) {
        let mut slots = self.slots.write().await;
        match change {
            PermissionsChange::User(sub) => {
                if let Some(slot) = slots.get_mut(sub) {
                    invalidate(slot);
                }
            }
            PermissionsChange::All => slots.values_mut().for_each(invalidate),
        }
        // Last: whoever sees the new count no longer finds the old grants.
        self.changes.fetch_add(1, Ordering::SeqCst);
    }

    /// Changes applied so far, of anyone's grants. Those read after asking
    /// this are current while it stays the same.
    pub fn changes(&self) -> u64 {
        self.changes.load(Ordering::SeqCst)
    }

    /// [`Self::apply`] on a detached, drain-tracked task, for an admin handler
    /// after its commit: a client that disconnects between the two cannot
    /// leave a stale entry until TTL.
    pub fn spawn_apply(&self, change: PermissionsChange) {
        let cache = self.clone();
        self.detached
            .spawn(async move { cache.apply(&change).await });
    }

    async fn fresh(&self, sub: &str) -> Option<Arc<GrantSnapshot>> {
        let slots = self.slots.read().await;
        let entry = slots.get(sub)?.entry.as_ref()?;
        (entry.loaded_at.elapsed() < self.ttl).then(|| entry.grants.clone())
    }

    async fn flight_for(&self, sub: &str) -> Arc<Mutex<Option<Flown>>> {
        let mut slots = self.slots.write().await;
        slots.entry(sub.to_string()).or_default().flight.clone()
    }

    /// The slot exists for as long as the caller holds its flight lock: the
    /// sweep keeps every slot whose flight is shared.
    async fn revision(&self, sub: &str) -> u64 {
        let slots = self.slots.read().await;
        slots.get(sub).map_or(0, |slot| slot.revision)
    }

    /// Cache `entry` unless `sub` was invalidated since `revision` was read;
    /// sweep expired idle slots on the way out.
    async fn insert_if_current(&self, sub: &str, revision: u64, entry: CacheEntry) -> bool {
        let mut slots = self.slots.write().await;
        let Some(slot) = slots.get_mut(sub) else {
            return false;
        };
        if slot.revision != revision {
            return false;
        }
        slot.entry = Some(entry);
        let ttl = self.ttl;
        slots.retain(|_, slot| {
            Arc::strong_count(&slot.flight) > 1
                || slot
                    .entry
                    .as_ref()
                    .is_some_and(|e| e.loaded_at.elapsed() < ttl)
        });
        true
    }

    #[cfg(test)]
    async fn slot_count(&self) -> usize {
        self.slots.read().await.len()
    }
}

fn invalidate(slot: &mut Slot) {
    slot.revision += 1;
    slot.entry = None;
    // The last turn holds the same grants. If the lock is taken, a call is
    // about to use that turn's outcome or to write its own over it.
    if let Ok(mut last) = slot.flight.try_lock() {
        *last = None;
    }
}

#[cfg(test)]
#[path = "cache_tests.rs"]
mod tests;
