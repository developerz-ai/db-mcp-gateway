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
    let mut pipe = redis::pipe();
    for key in keys {
        pipe.cmd("SCARD").arg(key);
    }
    let sizes: Vec<i64> = pipe.query_async(conn).await?;
    let mut bounding: Vec<(&String, i64)> = keys.iter().zip(sizes).collect();
    match name {
        "SUNION" => {}
        "SINTER" => {
            bounding.sort_by_key(|(_, size)| *size);
            bounding.truncate(1);
        }
        _ => bounding.truncate(1),
    }
    let members = total(bounding.iter().map(|(_, size)| *size));
    if members > i64::from(row_limit) {
        return Err(BoundError::Refused(format!(
            "`{name}` could return up to {members} members, past this call's row limit of \
             {row_limit}; read the sets with SSCAN, or count with SINTERCARD"
        )));
    }
    // Only now: the server walks every member it weighs (`SAMPLES 0`), and
    // these are within the row limit.
    let mut pipe = redis::pipe();
    for (key, _) in bounding {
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
    let bytes = total(weights.into_iter().flatten());
    if bytes > byte_budget() {
        return Err(BoundError::Refused(format!(
            "`{name}` could return all of {bytes} bytes of members, too large for any answer \
             (32 MiB); read the sets with SSCAN, or count with SINTERCARD"
        )));
    }
    Ok(())
}

fn total(numbers: impl Iterator<Item = i64>) -> i64 {
    numbers.fold(0, i64::saturating_add)
}
