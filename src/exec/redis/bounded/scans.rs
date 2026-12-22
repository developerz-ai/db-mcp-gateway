//! Whole-collection reads served by a cursor loop, and the size precheck for
//! set algebra.

use std::collections::HashSet;

use redis::aio::MultiplexedConnection;
use redis::{RedisError, Value as Reply};

use super::ranges::UNWEIGHED;
use super::{BoundError, Fetched, affordable, byte_budget, heaviest_count, weight};

/// `HGETALL`/`HKEYS`/`HVALS`/`SMEMBERS` as an `HSCAN`/`SSCAN` loop that stops
/// once `cap` items or the byte budget are collected. `COUNT` starts at
/// [`UNWEIGHED`] and then follows the weight of what came, up to
/// [`heaviest_count`]: a thousand megabyte values never come in one page.
/// The reply is laid out as the native command's would be (flat
/// field/value pairs, or one element per item), so shaping is unchanged.
/// A cursor scan may repeat an item; repeats are dropped.
pub(super) async fn collection(
    conn: &mut MultiplexedConnection,
    name: &str,
    args: &[String],
    cap: i64,
) -> Result<Fetched, RedisError> {
    let Some(key) = args.first() else {
        // Redis' own arity error, with no data.
        return redis::cmd(name)
            .arg(args)
            .query_async(conn)
            .await
            .map(Fetched::Reply);
    };
    let (scan, pairs) = if name == "SMEMBERS" {
        ("SSCAN", false)
    } else {
        ("HSCAN", true)
    };
    let mut count = cap.min(UNWEIGHED);
    let cap = usize::try_from(cap).unwrap_or(usize::MAX);
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut out: Vec<Reply> = Vec::new();
    let mut bytes = 0_i64;
    let mut cursor = "0".to_string();
    loop {
        let (next, items): (String, Vec<Reply>) = redis::cmd(scan)
            .arg(key)
            .arg(&cursor)
            .arg("COUNT")
            .arg(count)
            .query_async(conn)
            .await?;
        let mut items = items.into_iter();
        while let Some(item) = items.next() {
            let value = if pairs { items.next() } else { None };
            if !seen.insert(identity(&item)) {
                continue;
            }
            bytes = bytes.saturating_add(weight(&item) + value.as_ref().map_or(0, weight));
            if bytes > byte_budget() {
                return Ok(Fetched::Partial(Reply::Array(out)));
            }
            match (name, value) {
                ("HGETALL", Some(value)) => out.extend([item, value]),
                ("HVALS", Some(value)) => out.push(value),
                _ => out.push(item),
            }
            if seen.len() >= cap {
                return Ok(Fetched::Reply(Reply::Array(out)));
            }
        }
        if next == "0" {
            return Ok(Fetched::Reply(Reply::Array(out)));
        }
        cursor = next;
        let seen = i64::try_from(seen.len()).unwrap_or(i64::MAX);
        count = affordable(bytes, seen, bytes).clamp(1, heaviest_count(seen));
    }
}

/// What names an item: two with the same bytes are one.
pub(super) fn identity(item: &Reply) -> Vec<u8> {
    match item {
        Reply::BulkString(bytes) => bytes.clone(),
        other => format!("{other:?}").into_bytes(),
    }
}

/// Members weighed for one call: the server walks each one (`SAMPLES 0`).
const WEIGHED_MEMBERS: i64 = 100_000;

/// The smallest of `sets`, as many as hold no more than `most` members
/// together. All of a union do; of an intersection each one is a bound.
fn to_weigh(mut sets: Vec<(&String, i64)>, most: i64) -> Vec<&String> {
    sets.sort_by_key(|(_, size)| *size);
    let mut members = 0_i64;
    let sets = sets.into_iter().take_while(|(_, size)| {
        members = members.saturating_add(*size);
        members <= most
    });
    sets.map(|(key, _)| key).collect()
}

/// Refuse `SUNION`/`SINTER`/`SDIFF` whose result could exceed `row_limit` or
/// the byte budget: Redis cannot cut these replies short. Every set (union),
/// the smallest (intersection) or the first (difference) bounds the result,
/// by its `SCARD` and then by the memory it takes, a little more than its
/// members' own bytes.
pub(super) async fn ensure_set_algebra_fits(
    conn: &mut MultiplexedConnection,
    name: &'static str,
    keys: &[String],
    row_limit: u32,
) -> Result<(), BoundError> {
    if keys.is_empty() {
        return Ok(());
    }
    let mut keys: Vec<&String> = keys.iter().collect();
    if name == "SDIFF" {
        keys.truncate(1);
    }
    // A set named twice is in the result once.
    keys.sort_unstable();
    keys.dedup();
    let bound = |numbers: &[i64]| match name {
        "SINTER" => numbers.iter().copied().min().unwrap_or(0),
        _ => numbers.iter().fold(0_i64, |sum, n| sum.saturating_add(*n)),
    };
    let mut pipe = redis::pipe();
    for key in &keys {
        pipe.cmd("SCARD").arg(key);
    }
    let sizes: Vec<i64> = pipe.query_async(conn).await?;
    let members = bound(&sizes);
    if members > i64::from(row_limit) {
        return Err(BoundError::Refused(format!(
            "`{name}` could return up to {members} members, past this call's row limit of \
             {row_limit}; read the sets with SSCAN, or count with SINTERCARD"
        )));
    }
    if members == 0 {
        return Ok(());
    }
    let mut pipe = redis::pipe();
    let sets = keys.into_iter().zip(sizes).collect();
    for key in to_weigh(sets, WEIGHED_MEMBERS.max(i64::from(row_limit))) {
        pipe.cmd("MEMORY")
            .arg("USAGE")
            .arg(key)
            .arg("SAMPLES")
            .arg(0);
    }
    let weights: Vec<Option<i64>> = match pipe.query_async(conn).await {
        Ok(weights) => weights,
        // Not allowed to the role, or not offered by the server.
        Err(err) if matches!(err.code(), Some("NOPERM" | "ERR")) => {
            return Err(BoundError::Refused(format!(
                "`{name}` cannot be cut short, and the server does not tell the database role how \
                 large its sets are (MEMORY USAGE); read them with SSCAN"
            )));
        }
        Err(err) => return Err(err.into()),
    };
    // A set that is not there weighs nothing.
    let weights: Vec<i64> = weights.into_iter().map(Option::unwrap_or_default).collect();
    let bytes = bound(&weights);
    if bytes > byte_budget() {
        return Err(BoundError::Refused(format!(
            "`{name}` could return all of {bytes} bytes of members, too large for any answer \
             (32 MiB); read the sets with SSCAN, or count with SINTERCARD"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::to_weigh;

    #[test]
    fn the_smallest_sets_are_weighed_up_to_so_many_members() {
        let keys = ["a", "b", "c", "d"].map(str::to_owned);
        let sets = |sizes: [i64; 4]| keys.iter().zip(sizes).collect();
        assert_eq!(to_weigh(sets([60, 0, 50, 50]), 100), ["b", "c", "d"]);
        assert_eq!(to_weigh(sets([100, 100, 100, 100]), 100), ["a"]);
    }
}
