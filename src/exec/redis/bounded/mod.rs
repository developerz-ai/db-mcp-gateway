//! Bounded reads: every allowlisted command is run so that neither the
//! server builds, nor the gateway decodes, a reply past the call's row or
//! byte budget. `shape_reply` applies the budget to rows already in memory;
//! this module keeps the reply small enough to get there.
//!
//! How each command is bounded (`cap` = `row_limit + 1`):
//!
//! - Index ranges (`LRANGE`, `ZRANGE`, `ZREVRANGE`): `stop` clamped to
//!   `start + cap - 1`; an index from the end that decides the range is first
//!   resolved with `LLEN` / `ZCARD` on the same connection.
//! - Score/lex ranges (`ZRANGE … BYSCORE|BYLEX`, `Z[REV]RANGEBY*`): `LIMIT`
//!   count clamped to `cap`, or `LIMIT 0 cap` appended.
//! - `XRANGE`/`XREVRANGE`: `COUNT` clamped to `cap` or appended.
//! - `LPOS`: `COUNT` (0 = all) clamped to `cap`; `MAXLEN` held to
//!   [`rewrite::LPOS_MAX_SCAN`], and an answer that is short on a longer list
//!   refused.
//! - `HRANDFIELD`/`SRANDMEMBER`/`ZRANDMEMBER`: `|count|` clamped to `cap`.
//! - All of the above but `LPOS`: past [`ranges::UNWEIGHED`] elements, no
//!   further than elements of the weight seen so far fit
//!   [`MAX_RESULT_BYTES`].
//! - `HGETALL`/`HKEYS`/`HVALS`/`SMEMBERS`: served by an `HSCAN`/`SSCAN` loop
//!   that stops at `cap` items or [`MAX_RESULT_BYTES`].
//! - `SCAN`/`HSCAN`/`SSCAN`/`ZSCAN`: a page is fitted to `row_limit` and the
//!   byte budget, and its cursor never points past a row left out (see
//!   [`pages`]).
//! - `SUNION`/`SINTER`/`SDIFF`: refused when the `SCARD` upper bound of the
//!   result exceeds `row_limit`, or the `MEMORY USAGE` of the sets behind
//!   that bound [`MAX_RESULT_BYTES`].
//! - `GET`/`GETRANGE`/`SUBSTR`/`HGET`: `STRLEN`/`HSTRLEN` first; a value past
//!   [`MAX_RESULT_BYTES`] is refused. `MGET`/`HMGET`: at most `cap`
//!   keys/fields, and only the prefix whose summed length fits the byte
//!   budget.
//!
//! Redis authorizes by command name, so a result comes only from the command
//! the caller sent. What is sent ahead of it answers with sizes, and may end
//! the call in a refusal ([`BoundError::Refused`]), never in a result. The
//! whole-collection reads are the exception: each is an `HSCAN` or `SSCAN` to
//! the ACL, which the caller may send itself for the same data.
//!
//! Residual race (TOCTOU): the precheck and the read are separate commands,
//! so a key can grow between them. The gateway's client-side timeout stays
//! the backstop, and the shaping budget still cuts what does arrive. No
//! command answers how large the *elements* of a part of a collection are, so
//! the weight of the first ones stands for the rest: a few huge ones far
//! behind small ones are bounded only by that timeout. So are the names of
//! keys, which a `SCAN` that found none yet takes to be short.

mod pages;
mod ranges;
mod resume;
mod rewrite;
mod scans;
mod strings;
#[cfg(test)]
mod tests;

use std::time::Duration;

use redis::aio::MultiplexedConnection;
use redis::{RedisError, Value as Reply};

use super::super::adapter::MAX_RESULT_BYTES;
use super::rejector::{Command, MAX_SCAN_COUNT, by_value};

/// What a bounded read produced.
#[derive(Debug)]
pub(super) enum Fetched {
    /// The reply, already within `cap` rows; shaping applies the budget.
    Reply(Reply),
    /// Part of the reply was left out to fit the byte budget: shape it and
    /// flag the result `truncated`.
    Partial(Reply),
}

/// Why a bounded read failed.
#[derive(Debug)]
pub(super) enum BoundError {
    Redis(RedisError),
    /// The command's result could exceed the row limit or the byte budget and
    /// cannot be cut at the source; the carried reason is agent-facing.
    Refused(String),
}

impl From<RedisError> for BoundError {
    fn from(err: RedisError) -> Self {
        Self::Redis(err)
    }
}

/// [`MAX_RESULT_BYTES`] as the `i64` Redis lengths come in.
fn byte_budget() -> i64 {
    i64::try_from(MAX_RESULT_BYTES).unwrap_or(i64::MAX)
}

/// Bytes a reply's data takes; an integer or nil counts as its frame.
fn weight(reply: &Reply) -> i64 {
    match reply {
        Reply::BulkString(bytes) => i64::try_from(bytes.len()).unwrap_or(i64::MAX),
        Reply::Array(items) => items
            .iter()
            .fold(0, |sum: i64, item| sum.saturating_add(weight(item))),
        _ => 8,
    }
}

/// How many more elements fit the byte budget with `spent` of it gone, when
/// `seen` of them weighed `weight`.
fn affordable(weight: i64, seen: i64, spent: i64) -> i64 {
    let each = (weight / seen.max(1)).max(1);
    byte_budget().saturating_sub(spent).max(0) / each
}

/// The largest `COUNT` for a scan of rows that can weigh anything, `seen` of
/// which came so far. Rows a `MATCH` left out say nothing about the weight of
/// those it keeps.
fn heaviest_count(seen: i64) -> i64 {
    if seen < ranges::UNWEIGHED {
        ranges::UNWEIGHED
    } else {
        MAX_SCAN_COUNT.into()
    }
}

/// How far one call may go.
#[derive(Debug, Clone, Copy)]
pub(super) struct Bounds {
    pub row_limit: u32,
    /// How long a `*SCAN` goes on past pages that matched nothing.
    pub search_for: Duration,
}

/// Run `command` within `bounds`. Every await completes a full reply, so
/// after any `Err(BoundError::Redis)` that is a server error, or any
/// `Refused`, the connection is still in step.
pub(super) async fn fetch(
    conn: &mut MultiplexedConnection,
    command: &Command,
    bounds: Bounds,
) -> Result<Fetched, BoundError> {
    let row_limit = bounds.row_limit;
    let cap = i64::from(row_limit) + 1;
    let args = &command.args;
    let name = command.name;
    Ok(match name {
        "LRANGE" => ranges::by_index(conn, command, "LLEN", cap).await?,
        "ZRANGE" if by_value(args) => ranges::by_value(conn, command, cap).await?,
        "ZRANGE" | "ZREVRANGE" => ranges::by_index(conn, command, "ZCARD", cap).await?,
        "ZRANGEBYSCORE" | "ZREVRANGEBYSCORE" | "ZRANGEBYLEX" | "ZREVRANGEBYLEX" => {
            ranges::by_value(conn, command, cap).await?
        }
        "XRANGE" | "XREVRANGE" => ranges::by_id(conn, command, cap).await?,
        "HRANDFIELD" | "SRANDMEMBER" | "ZRANDMEMBER" => ranges::random(conn, command, cap).await?,
        "LPOS" => ranges::position(conn, command, cap).await?,
        "HGETALL" | "HKEYS" | "HVALS" | "SMEMBERS" => {
            scans::collection(conn, name, args, cap).await?
        }
        "SCAN" | "HSCAN" | "SSCAN" | "ZSCAN" => {
            Fetched::Reply(pages::page(conn, command, row_limit, bounds.search_for).await?)
        }
        "SUNION" | "SINTER" | "SDIFF" => {
            scans::ensure_set_algebra_fits(conn, name, args, row_limit).await?;
            Fetched::Reply(send(conn, name, args).await?)
        }
        "GET" | "GETRANGE" | "SUBSTR" | "HGET" => strings::single(conn, name, args).await?,
        "MGET" | "HMGET" => strings::multiple(conn, name, args, cap).await?,
        _ => Fetched::Reply(send(conn, name, args).await?),
    })
}

async fn send(
    conn: &mut MultiplexedConnection,
    name: &str,
    args: &[String],
) -> Result<Reply, RedisError> {
    redis::cmd(name).arg(args).query_async(conn).await
}
