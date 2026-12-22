//! Per-result budget: the row cap and the byte cap, charged row by row.
//!
//! The adapters stop collecting the moment either runs out and flag the result
//! `truncated`; what happens to the rest of the statement is the adapter's
//! call (a read is cancelled, a write is drained and committed). So does
//! running out of the memory all answers share ([`AnswerMemory`]), which
//! remembers it: whoever answers the call can then tell the two apart. The
//! rows are kept here, so that they go the moment that happens.

use std::cell::Cell;

use serde_json::Value;

use super::adapter::MAX_RESULT_BYTES;
use super::answer_memory::AnswerMemory;
use super::weight::{BUFFER_OVERHEAD, row_bytes, value_size};

#[derive(Debug)]
pub(crate) struct ResultBudget {
    rows: Vec<Vec<Value>>,
    rows_left: usize,
    bytes_left: usize,
    /// `None` for the gateway's own reads.
    memory: Option<AnswerMemory>,
    /// Held in `memory` for `rows`.
    kept: usize,
    /// Held in `memory` for the row being decoded.
    reserved: Cell<usize>,
}

impl ResultBudget {
    pub(crate) fn new(row_limit: u32) -> Self {
        Self::with_bytes(row_limit, MAX_RESULT_BYTES)
    }

    fn with_bytes(row_limit: u32, bytes: usize) -> Self {
        Self {
            rows: Vec::new(),
            rows_left: usize::try_from(row_limit).unwrap_or(usize::MAX),
            bytes_left: bytes,
            memory: AnswerMemory::current(),
            kept: 0,
            reserved: Cell::new(0),
        }
    }

    /// Whether another row may still be collected. Checked before decoding
    /// so the row past the cap is never decoded.
    pub(crate) fn has_row_left(&self) -> bool {
        self.rows_left > 0
    }

    /// Whether a row of `wire_len` undecoded bytes can still fit. Asked
    /// before decoding: a row whose wire form alone is past what is left is
    /// never copied out of the driver's buffer.
    pub(crate) fn fits_wire(&self, wire_len: usize) -> bool {
        wire_len <= self.bytes_left
    }

    /// Hold memory for the row being decoded, `bytes` in all so far. `false`
    /// when there is none.
    pub(crate) fn reserve(&self, bytes: usize) -> bool {
        bytes <= self.reserved.get() || self.reserve_exactly(bytes)
    }

    /// Whether the row being decoded still fits, now that it weighs `size` and
    /// takes about `held` bytes of memory.
    pub(crate) fn fits_decoded(&self, size: usize, held: usize) -> bool {
        let room = || {
            held <= self.reserved.get() || self.reserve_ahead(held) || self.reserve_exactly(held)
        };
        size <= self.bytes_left && room()
    }

    /// Hold an eighth more than `held`, so that not every value of a row has to
    /// ask. The row can do without: no room for that much is no refusal.
    fn reserve_ahead(&self, held: usize) -> bool {
        let Some(memory) = &self.memory else {
            return true;
        };
        let ahead = held + held / 8;
        let fits = memory.grow_if_room(ahead.saturating_sub(self.reserved.get()));
        if fits {
            self.reserved.set(ahead);
        }
        fits
    }

    fn reserve_exactly(&self, bytes: usize) -> bool {
        let Some(memory) = &self.memory else {
            return true;
        };
        let before = self.reserved.replace(bytes);
        let fits = match bytes.checked_sub(before) {
            Some(more) => memory.grow(more).is_ok(),
            None => {
                memory.shrink(before - bytes);
                true
            }
        };
        if !fits {
            self.reserved.set(0);
        }
        fits
    }

    /// Keep `row`. `false` when it does not fit: past a cap the budget is left
    /// unchanged; without memory for it, the rows before it go too.
    pub(crate) fn push(&mut self, row: Vec<Value>) -> bool {
        let size = row.iter().map(value_size).sum::<usize>();
        if !self.has_row_left() || size > self.bytes_left {
            self.stop();
            return false;
        }
        if self.memory.is_some() && !self.reserve_exactly(row_bytes(&row)) {
            self.stop();
            return false;
        }
        // Held for the row from now on, not for the one being decoded.
        self.kept += self.reserved.take();
        self.rows_left -= 1;
        self.bytes_left -= size;
        self.rows.push(row);
        true
    }

    /// The row being decoded is not kept. Rows that memory ran out on are no
    /// result, and go now: to end the statement and to write the audit row
    /// takes time, and other calls wait for their share.
    pub(crate) fn stop(&mut self) {
        self.reserve_exactly(0);
        let refused = self.memory.as_ref().and_then(AnswerMemory::refused);
        if refused.is_some() {
            self.rows = Vec::new();
            self.kept = 0;
        }
    }

    /// The rows, still charged to the call.
    pub(crate) fn into_rows(mut self) -> Vec<Vec<Value>> {
        self.kept = 0;
        std::mem::take(&mut self.rows)
    }
}

impl Drop for ResultBudget {
    /// A read that fails, or runs out of time, drops its rows here, and with
    /// them their charge: its statement has yet to be ended and its audit row
    /// to be written, and other calls wait for their share.
    fn drop(&mut self) {
        self.rows = Vec::new();
        // A call that was refused has given everything back.
        if let Some(memory) = &self.memory
            && memory.refused().is_none()
        {
            memory.shrink(self.kept + self.reserved.get());
        }
    }
}

/// What the row being decoded has claimed so far, against what the budget has
/// left. Weighed the way [`ResultBudget::push`] weighs the finished row, so a
/// row that is decoded to the end is one `push` can judge. For what decodes to
/// many times its wire size: weighed once built, the harm would be done.
#[derive(Debug)]
pub(crate) struct RowWeight<'b> {
    budget: &'b ResultBudget,
    pub(super) used: usize,
    /// How many buffers `used` is made of, about.
    pub(super) claims: usize,
    pub(super) over: bool,
}

impl<'b> RowWeight<'b> {
    pub(crate) fn new(budget: &'b ResultBudget) -> Self {
        Self {
            budget,
            used: 0,
            claims: 0,
            over: false,
        }
    }

    /// Claim `bytes` more in a buffer of their own; `false` once the row no
    /// longer fits.
    pub(super) fn charge(&mut self, bytes: usize) -> bool {
        self.charge_buffers(bytes, 1)
    }

    /// The same for `bytes` in several buffers.
    pub(super) fn charge_buffers(&mut self, bytes: usize, buffers: usize) -> bool {
        self.used = self.used.saturating_add(bytes);
        self.claims += buffers;
        let held = self.used.saturating_add(self.claims * BUFFER_OVERHEAD);
        self.over = !self.budget.fits_decoded(self.used, held);
        !self.over
    }

    /// Give back what `value`, which is dropped again, had claimed.
    pub(super) fn refund(&mut self, value: &Value) {
        self.claims = self.claims.saturating_sub(claims_of(value));
        self.used = self.used.saturating_sub(value_size(value));
    }
}

/// How many claims `value` is made of: one a node and one a key.
pub(super) fn claims_of(value: &Value) -> usize {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => 1,
        Value::Array(items) => 1 + items.iter().map(claims_of).sum::<usize>(),
        Value::Object(map) => 1 + map.values().map(|v| 1 + claims_of(v)).sum::<usize>(),
    }
}

/// What `digest` makes of `rows`, which are gone then and no longer charged to
/// the call: for a read that is a step on the way to a result.
pub(crate) fn digested<T>(rows: Vec<Vec<Value>>, digest: impl FnOnce(Vec<Vec<Value>>) -> T) -> T {
    let held = rows.iter().map(row_bytes).sum();
    let made = digest(rows);
    if let Some(memory) = AnswerMemory::current() {
        memory.shrink(held);
    }
    made
}

#[cfg(test)]
#[path = "budget_tests.rs"]
mod tests;
