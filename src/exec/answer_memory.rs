//! The memory answers may take, all calls together. An answer is rows while
//! it is collected, or what a cluster sent, then text, and it stays until the
//! client has read it. It is charged here before it grows, so a call that
//! would not fit is refused rather than the process killed. Nothing waits: a
//! caller that is refused can come back, one that queues would hold what it
//! already has.

use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use super::adapter::MAX_RESULT_BYTES;

const MIB: usize = 1024 * 1024;

/// What all answers together may take unless the operator says otherwise. In
/// a pod of 512 MiB, at worst all at once:
///
/// | MiB | |
/// |---|---|
/// | 229 | the SQL guard, both of its threads together |
/// | 40 | the gateway at rest |
/// | 128 | rows on their way in: one database, 4 connections, 32 MiB a row |
/// | 96 | answers, and what clusters send for them |
///
/// That is 493. The first line is a sum, with each thread at the costliest
/// statement: `sql_guard/tests/memory.rs` has twelve callers send it at once,
/// counts 205 for both, and fails past 240, with which all of this still fits.
/// The third line is the driver's: it buffers a row whole before anything
/// here sees it, so it grows with every further database whose rows
/// are that large, and with larger rows (Postgres allows 1 GiB). Not in the
/// table: request bodies, 1 MiB each at most, and what a call holds past
/// [`LARGEST_ANSWER_BYTES`]. A result at the cap made of one-key objects takes
/// 53 MiB, of nested ones 69; Prometheus' largest answer 48. Of these there is
/// one for each half, and the row it came in is 2 MiB, not the 32 it has in
/// the third line.
///
/// It holds only while freed buffers go back to the system. Left to itself
/// glibc comes to keep those under 32 MiB, for each thread, and small ones in
/// up to 8 heaps for each core; the image sets `MALLOC_MMAP_THRESHOLD_` and
/// `MALLOC_ARENA_MAX` against that.
pub const DEFAULT_ANSWER_MEMORY_BYTES: usize = 96 * MIB;

/// The first two lines of that table, the guard's two threads being one of
/// them: what a pod needs beside answers and rows.
pub const BESIDE_ANSWERS_BYTES: usize = (229 + 40) * MIB;

/// The most one call is charged: the rows, or the text made of them, and the
/// text around them. A call that holds more (tiny values, which take up to
/// twice what the result cap counts) is charged this much, or it could never
/// be answered at all.
const LARGEST_ANSWER_BYTES: usize = MAX_RESULT_BYTES + 8 * MIB;

/// The least that lets a caller with nothing else in flight have any answer:
/// each may take half ([`AnswerBudget::share`]).
pub const MIN_ANSWER_MEMORY_BYTES: usize = 2 * LARGEST_ANSWER_BYTES;

/// What every call may hold uncounted. The concurrency cap bounds these to
/// 32 MiB in all, far less in practice, and ordinary answers stay possible
/// whoever fills the rest.
const UNCOUNTED_BYTES: usize = 64 * 1024;

/// The most of one answer that has been handed to its connection and not yet
/// been written: copies, beside what is left of the answer itself.
pub const SENT_AHEAD_BYTES: usize = 256 * 1024;

#[derive(Debug)]
struct Pool {
    taken: AtomicUsize,
    cap: usize,
}

impl Pool {
    fn new(cap: usize) -> Arc<Self> {
        Arc::new(Self {
            taken: AtomicUsize::new(0),
            cap,
        })
    }

    /// Have `after` bytes instead of `before` or, where there is no room for
    /// that, `refused`; whether there was. All in one step: of two calls that
    /// each hold what the other is short of, the second finds it free.
    fn swap(&self, before: usize, after: usize, refused: usize) -> bool {
        let mut taken = self.taken.load(Ordering::Acquire);
        loop {
            let others = taken - before;
            let fits = others.saturating_add(after) <= self.cap;
            let now = others + if fits { after } else { refused };
            match self
                .taken
                .compare_exchange_weak(taken, now, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return fits,
                Err(seen) => taken = seen,
            }
        }
    }

    fn give_back(&self, bytes: usize) {
        self.taken.fetch_sub(bytes, Ordering::AcqRel);
    }
}

/// The process's budget; a clone is the same one.
#[derive(Debug, Clone)]
pub struct AnswerBudget(Arc<Pool>);

/// One caller's share of it.
#[derive(Debug, Clone)]
pub struct AnswerShare(Arc<Pool>);

impl AnswerBudget {
    pub fn new(bytes: usize) -> Self {
        Self(Pool::new(bytes))
    }

    /// Half: a caller that reads none of its answers cannot take the other
    /// half from everyone else.
    pub fn share(&self) -> AnswerShare {
        AnswerShare(Pool::new(self.0.cap / 2))
    }

    /// The account of one call by the caller `share` belongs to.
    pub fn call(&self, share: &AnswerShare) -> AnswerMemory {
        AnswerMemory(Arc::new(Account {
            process: self.0.clone(),
            caller: share.0.clone(),
            held: AtomicUsize::new(0),
            full: OnceLock::new(),
        }))
    }
}

/// Which budget had no room.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Full {
    Caller,
    Process,
}

/// What one call holds. Given back with the last clone, which goes with the
/// answer to the client.
#[derive(Debug, Clone)]
pub struct AnswerMemory(Arc<Account>);

/// A call collects, renders and sends one step after the other, so `held` has
/// one writer at a time.
#[derive(Debug)]
struct Account {
    process: Arc<Pool>,
    caller: Arc<Pool>,
    held: AtomicUsize,
    full: OnceLock<Full>,
}

tokio::task_local! {
    static CALL: AnswerMemory;
}

impl AnswerMemory {
    /// Charge what `call` collects and answers to this account.
    pub async fn scope<F: Future>(self, call: F) -> F::Output {
        CALL.scope(self, call).await
    }

    /// The account of the call being served. `None` outside one: the
    /// gateway's own work is not counted.
    pub fn current() -> Option<Self> {
        CALL.try_with(Self::clone).ok()
    }

    /// Hold `bytes` more.
    pub(super) fn grow(&self, bytes: usize) -> Result<(), Full> {
        self.hold(self.held().saturating_add(bytes))
    }

    /// Hold `bytes` less.
    pub(super) fn shrink(&self, bytes: usize) {
        // Never refused: it takes nothing.
        let _ = self.hold(self.held().saturating_sub(bytes));
    }

    /// Hold `bytes` in all from now on. Refused, it holds nothing any more, so
    /// that calls refusing each other do not all fail: whoever asked drops
    /// what it has. The refusal is remembered.
    pub fn hold(&self, bytes: usize) -> Result<(), Full> {
        self.swap(bytes, 0).inspect_err(|full| {
            let _ = self.0.full.set(*full);
        })
    }

    /// Hold `bytes` more if there is room for them. If not nothing changes, and
    /// it is no refusal: for what a call can do without.
    pub(super) fn grow_if_room(&self, bytes: usize) -> bool {
        let held = self.held();
        self.swap(held.saturating_add(bytes), held).is_ok()
    }

    /// Hold `bytes` in all, or what is held already if that is more.
    pub fn at_least(&self, bytes: usize) -> Result<(), Full> {
        self.hold(bytes.max(self.held()))
    }

    /// The answer is on its way to the client: `left` bytes of it are still
    /// here, beside the frames handed over. Those are paid for until this
    /// account is dropped, which is when the last of them is gone.
    pub fn sending(&self, left: usize) {
        // Never refused: no more than is held.
        let _ = self.hold(left.max(UNCOUNTED_BYTES + 1).min(self.held()));
    }

    /// Whether anything this call wanted to hold was refused: what it has
    /// collected is then not its whole result.
    pub fn refused(&self) -> Option<Full> {
        self.0.full.get().copied()
    }

    pub(super) fn held(&self) -> usize {
        self.0.held.load(Ordering::Acquire)
    }

    /// Hold `bytes` in all, or `refused` where there is no room for them. The
    /// caller's share is asked first: one that has used it up takes nothing
    /// from the others, not even for a moment.
    fn swap(&self, bytes: usize, refused: usize) -> Result<(), Full> {
        let Account {
            process, caller, ..
        } = &*self.0;
        let (before, after) = (counted(self.held()), counted(bytes));
        let left = counted(refused);
        let swapped = if !caller.swap(before, after, left) {
            process.swap(before, left, left);
            Err(Full::Caller)
        } else if !process.swap(before, after, left) {
            caller.swap(after, left, left);
            Err(Full::Process)
        } else {
            Ok(())
        };
        let held = if swapped.is_ok() { bytes } else { refused };
        self.0.held.store(held, Ordering::Release);
        swapped
    }
}

/// What a call that holds `bytes` is charged: past what is free, also for the
/// frames its answer will be sent in.
fn counted(bytes: usize) -> usize {
    if bytes <= UNCOUNTED_BYTES {
        return 0;
    }
    bytes
        .saturating_add(SENT_AHEAD_BYTES)
        .min(LARGEST_ANSWER_BYTES)
        - UNCOUNTED_BYTES
}

/// What the call being served held before it read something: where it goes back
/// to once that is dropped, or cut down.
#[derive(Debug)]
pub struct Checkpoint(Option<(AnswerMemory, usize)>);

impl Checkpoint {
    pub fn here() -> Self {
        Self(AnswerMemory::current().map(|memory| {
            let held = memory.held();
            (memory, held)
        }))
    }

    /// Of all that was read since, `kept` bytes are left.
    pub fn keep(&self, kept: usize) -> Result<(), Full> {
        match &self.0 {
            // A call that was refused has given everything back.
            Some((memory, held)) if memory.refused().is_none() => {
                memory.hold(held.saturating_add(kept))
            }
            _ => Ok(()),
        }
    }

    /// All that was read since is gone.
    pub fn restore(&self) {
        // Never refused: it was held before.
        let _ = self.keep(0);
    }
}

impl Drop for Account {
    fn drop(&mut self) {
        let held = counted(*self.held.get_mut());
        self.process.give_back(held);
        self.caller.give_back(held);
    }
}

#[cfg(test)]
#[path = "answer_memory_tests.rs"]
mod tests;
