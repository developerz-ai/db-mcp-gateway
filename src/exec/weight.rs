//! What decoded values weigh, twice over: against the result cap, whose
//! figures decide where a result is cut, and in memory, which for small
//! values is up to twice as much.
//!
//! An object that grew key by key has room for three keys when it holds one,
//! and does not say so. The adapters build theirs with room for what they
//! hold ([`to_measure`]), which makes the weight right and an array of small
//! objects little more than half the size.

use serde_json::{Map, Value};

const NODE: usize = size_of::<Value>();

/// What a string, a key or an object at most takes beside the bytes and nodes
/// [`value_size`] counts: for a row still being decoded, where nothing can be
/// weighed yet.
pub(super) const BUFFER_OVERHEAD: usize = 56;

/// What a value weighs against the result cap: every node is a whole [`Value`]
/// (an array of small numbers weighs several times its wire form), plus the
/// bytes of each string and key.
pub(super) fn value_size(value: &Value) -> usize {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => NODE,
        Value::String(s) => NODE + s.len(),
        Value::Array(items) => NODE + items.iter().map(value_size).sum::<usize>(),
        Value::Object(map) => {
            NODE + map
                .iter()
                .map(|(k, v)| size_of::<String>() + k.len() + value_size(v))
                .sum::<usize>()
        }
    }
}

/// What a collected row takes in memory, its place among the rows included.
pub(super) fn row_bytes(row: &Vec<Value>) -> usize {
    // The rows grow by doubling: up to half their places are empty.
    2 * size_of::<Vec<Value>>()
        + buffer(row.capacity() * NODE)
        + row.iter().map(heap_bytes).sum::<usize>()
}

/// The buffers of `value` and of all in it, its objects made to measure.
pub(crate) fn heap_bytes(value: &Value) -> usize {
    let inside = match value {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => 0,
        Value::Array(items) => items.iter().map(heap_bytes).sum(),
        Value::Object(map) => map.values().map(heap_bytes).sum(),
    };
    own_bytes(value) + inside
}

/// The buffers of `value` itself: its text, its items' places, its keys.
fn own_bytes(value: &Value) -> usize {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => 0,
        Value::String(text) => buffer(text.capacity()),
        Value::Array(items) => buffer(items.capacity() * NODE),
        Value::Object(map) => {
            let keys = map.keys().map(|key| buffer(key.capacity()));
            let (entries, table) = object_buffers(map.len());
            buffer(entries) + buffer(table) + keys.sum::<usize>()
        }
    }
}

/// A buffer as glibc allocates it: 8 bytes more, in steps of 16, at least 32.
pub(super) const fn buffer(bytes: usize) -> usize {
    match bytes {
        0 => 0,
        1..=24 => 32,
        _ => (bytes + 8).next_multiple_of(16),
    }
}

/// The bytes of an object's two buffers: its entries, and the hash table that
/// finds them, which has a power of two of places and keeps an eighth of them
/// free.
pub(super) fn object_buffers(keys: usize) -> (usize, usize) {
    /// A hash, a key and a value.
    const ENTRY: usize = size_of::<u64>() + size_of::<String>() + NODE;
    /// The control bytes past one for each place: as many as hashbrown looks
    /// at in one step, which is 16 with SSE2 and 8 on everything else.
    const GROUP: usize = if cfg!(target_feature = "sse2") { 16 } else { 8 };
    let places = match keys {
        0 => return (0, 0),
        1..=3 => 4,
        4..=7 => 8,
        _ => (keys * 8 / 7).next_power_of_two(),
    };
    let table = places * size_of::<usize>() + places + GROUP;
    (keys * ENTRY, table)
}

/// `map` with room for its keys only.
pub(super) fn to_measure(map: Map<String, Value>) -> Map<String, Value> {
    let mut measured = Map::with_capacity(map.len());
    measured.extend(map);
    measured
}

/// `value`, which something else built, with every object made to measure.
pub(crate) fn all_to_measure(value: &mut Value) {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        Value::Array(items) => items.iter_mut().for_each(all_to_measure),
        Value::Object(map) => {
            map.values_mut().for_each(all_to_measure);
            *map = to_measure(std::mem::take(map));
        }
    }
}

#[cfg(test)]
#[path = "weight_tests.rs"]
mod tests;
