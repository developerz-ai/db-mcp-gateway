//! What is taken of the two budgets a call is charged to, its caller's share
//! and the process's. Both counts change in one place, in one step.

use std::sync::{Mutex, MutexGuard, PoisonError};

use super::Full;

#[derive(Debug)]
pub(super) struct Pool {
    taken: Mutex<usize>,
    cap: usize,
}

impl Pool {
    pub(super) fn new(cap: usize) -> Self {
        Self {
            taken: Mutex::new(0),
            cap,
        }
    }

    pub(super) fn cap(&self) -> usize {
        self.cap
    }

    fn lock(&self) -> MutexGuard<'_, usize> {
        self.taken.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(test)]
    pub(super) fn taken(&self) -> usize {
        *self.lock()
    }
}

/// Have `after` bytes of both budgets instead of `before` or, where one has no
/// room for that, `refused`. One decision, with both locked until it is made:
/// nobody sees a charge that may yet be taken back, or is refused for it.
/// Nothing else locks both, so this is the only order they are locked in.
pub(super) fn swap(
    caller: &Pool,
    process: &Pool,
    before: usize,
    after: usize,
    refused: usize,
) -> Result<(), Full> {
    let mut of_caller = caller.lock();
    let mut of_all = process.lock();
    let (its_others, all_others) = (*of_caller - before, *of_all - before);
    let decided = if its_others.saturating_add(after) > caller.cap {
        Err(Full::Caller)
    } else if all_others.saturating_add(after) > process.cap {
        Err(Full::Process)
    } else {
        Ok(())
    };
    let now = if decided.is_ok() { after } else { refused };
    *of_caller = its_others + now;
    *of_all = all_others + now;
    decided
}

#[cfg(test)]
#[path = "answer_memory_pool_tests.rs"]
mod tests;
