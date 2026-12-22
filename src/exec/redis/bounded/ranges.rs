//! Ranges, weighed before they are read whole. A row limit does not bound
//! bytes: a thousand list elements of a megabyte each are a gigabyte in
//! gateway memory before the result budget sees the first of them. So a
//! range longer than [`UNWEIGHED`] is read that far first, and then only as
//! far as elements of that weight fit the byte budget.

use redis::aio::MultiplexedConnection;
use redis::{RedisError, Value as Reply};

use super::rewrite::{
    LPOS_MAX_SCAN, bounded_indices, bounded_without_length, last_value, lpos_bounded, random_count,
    with_count, with_limit,
};
use super::{BoundError, Fetched, affordable, send, weight};
use crate::exec::redis::rejector::Command;
use crate::exec::redis::shape::Shape;

/// Elements read before their weight is known. A shorter reply is complete,
/// so a short range costs one round trip.
pub(super) const UNWEIGHED: i64 = 100;

/// `LRANGE`, `ZRANGE` and `ZREVRANGE` by index. Resolving a range that
/// counts from the end can cost one `LLEN` / `ZCARD` first.
pub(super) async fn by_index(
    conn: &mut MultiplexedConnection,
    command: &Command,
    length_command: &str,
    cap: i64,
) -> Result<Fetched, RedisError> {
    let args = &command.args;
    let (Some(key), Some(Ok(start)), Some(Ok(stop))) = (
        args.first(),
        args.get(1).map(|s| s.parse::<i64>()),
        args.get(2).map(|s| s.parse::<i64>()),
    ) else {
        // The wrong number of arguments: the server refuses it, no data.
        return send(conn, command.name, args).await.map(Fetched::Reply);
    };
    let (start, stop) = match bounded_without_length(start, stop, cap) {
        Some(range) => range,
        None => {
            let len = redis::cmd(length_command)
                .arg(key)
                .query_async::<i64>(conn)
                .await?;
            bounded_indices(start, stop, len, cap)
        }
    };
    let wanted = stop - start + 1;
    weighed(conn, command, wanted, |n| {
        let mut bounded = args.clone();
        bounded[1] = start.to_string();
        // An empty range is spelled `(1, 0)` and stays that.
        // `n - 1` first: a range may start at the last index there is.
        bounded[2] = (start + (n - 1)).to_string();
        bounded
    })
    .await
}

/// `ZRANGE … BYSCORE|BYLEX`, `Z[REV]RANGEBYSCORE`, `Z[REV]RANGEBYLEX`.
pub(super) async fn by_value(
    conn: &mut MultiplexedConnection,
    command: &Command,
    cap: i64,
) -> Result<Fetched, RedisError> {
    let args = &command.args;
    let wanted = last_value(&with_limit(args, cap), "LIMIT", 2).unwrap_or(cap);
    weighed(conn, command, wanted, |n| with_limit(args, n)).await
}

/// `XRANGE`, `XREVRANGE`.
pub(super) async fn by_id(
    conn: &mut MultiplexedConnection,
    command: &Command,
    cap: i64,
) -> Result<Fetched, RedisError> {
    let args = &command.args;
    let wanted = last_value(&with_count(args, cap), "COUNT", 1).unwrap_or(cap);
    weighed(conn, command, wanted, |n| with_count(args, n)).await
}

/// `HRANDFIELD`, `SRANDMEMBER`, `ZRANDMEMBER`; without a count, one member.
pub(super) async fn random(
    conn: &mut MultiplexedConnection,
    command: &Command,
    cap: i64,
) -> Result<Fetched, RedisError> {
    let args = &command.args;
    let count = args.get(1).and_then(|count| count.parse::<i64>().ok());
    let wanted = count.map_or(1, |n| {
        i64::try_from(n.unsigned_abs()).unwrap_or(cap).min(cap)
    });
    weighed(conn, command, wanted, |n| random_count(args, n)).await
}

/// `LPOS`, which stops looking at [`LPOS_MAX_SCAN`]. An answer that is short
/// of what was asked is then only half of one when the list goes on: "not
/// found" would pass for "not there". It is refused with the command that
/// reads on; who sets `MAXLEN` has said how far to look, and gets the answer.
pub(super) async fn position(
    conn: &mut MultiplexedConnection,
    command: &Command,
    cap: i64,
) -> Result<Fetched, BoundError> {
    let args = lpos_bounded(&command.args, cap);
    let reply = send(conn, command.name, &args).await?;
    let options = |args: &[String], option| last_value(args.get(2..)?, option, 1);
    let own_stop =
        options(&command.args, "MAXLEN").is_some_and(|n| (1..=LPOS_MAX_SCAN).contains(&n));
    let short = match &reply {
        Reply::Nil => true,
        Reply::Array(_) => {
            options(&args, "COUNT").is_some_and(|wanted| elements(&reply, command.shape) < wanted)
        }
        _ => false,
    };
    let Some(key) = args.first().filter(|_| short && !own_stop) else {
        return Ok(Fetched::Reply(reply));
    };
    let length: Result<i64, RedisError> = redis::cmd("LLEN").arg(key).query_async(conn).await;
    let list = match length {
        Ok(length) if length <= LPOS_MAX_SCAN => return Ok(Fetched::Reply(reply)),
        Ok(length) => format!("this list has {length}"),
        // A user that may run `LPOS` and not `LLEN`: the list may be short,
        // but nothing here can tell.
        Err(err) if err.code() == Some("NOPERM") => {
            "the database role may not run LLEN to say whether the list goes on".to_owned()
        }
        Err(err) => return Err(err.into()),
    };
    // A negative `RANK` looks from the end of the list.
    let rest = match options(&args, "RANK") {
        Some(..0) => format!("0 -{}", LPOS_MAX_SCAN + 1),
        _ => format!("{LPOS_MAX_SCAN} -1"),
    };
    Err(BoundError::Refused(format!(
        "`LPOS` looks at {LPOS_MAX_SCAN} elements at most, and {list}: it found fewer matches than \
         asked for. Read on with LRANGE {rest}, or set `MAXLEN` (up to {LPOS_MAX_SCAN}) to take \
         what is found within it"
    )))
}

/// Read the first `wanted` elements of the range `argv(n)` spells for its
/// first `n`. Both reads start at the same element, so what is returned is
/// always the reply to one command, never two moments stitched together.
async fn weighed(
    conn: &mut MultiplexedConnection,
    command: &Command,
    wanted: i64,
    argv: impl Fn(i64) -> Vec<String>,
) -> Result<Fetched, RedisError> {
    let head = send(conn, command.name, &argv(wanted.min(UNWEIGHED))).await?;
    if wanted <= UNWEIGHED || elements(&head, command.shape) < UNWEIGHED {
        return Ok(Fetched::Reply(head));
    }
    let fits = affordable(weight(&head), UNWEIGHED, 0);
    if fits <= UNWEIGHED {
        return Ok(Fetched::Partial(head));
    }
    let taken = wanted.min(fits);
    let reply = send(conn, command.name, &argv(taken)).await?;
    Ok(
        if taken < wanted && elements(&reply, command.shape) >= taken {
            Fetched::Partial(reply)
        } else {
            Fetched::Reply(reply)
        },
    )
}

/// Elements in a reply; RESP2 answers pairs flat, as two items each.
fn elements(reply: &Reply, shape: Shape) -> i64 {
    let items = match reply {
        Reply::Array(items) => items.len(),
        _ => 0,
    };
    let width = match shape {
        Shape::FieldValue | Shape::MemberScore => 2,
        _ => 1,
    };
    i64::try_from(items / width).unwrap_or(i64::MAX)
}
