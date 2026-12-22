//! String-sized reads: the length is checked before the value is fetched,
//! so one value can never exceed the byte budget in gateway memory. A probe
//! only ever answers with a length: the value comes from the caller's own
//! command, which is the one the ACL is asked about.

use redis::aio::MultiplexedConnection;
use redis::{RedisResult, Value as Reply};

use super::rewrite::{fitting_prefix, getrange_len};
use super::{BoundError, Fetched, byte_budget, send};

/// `GET key`, `GETRANGE`/`SUBSTR key start end`, `HGET key field`.
pub(super) async fn single(
    conn: &mut MultiplexedConnection,
    name: &str,
    args: &[String],
) -> Result<Fetched, BoundError> {
    let size = match (name, args) {
        ("GET", [key]) => Some(length(conn, "STRLEN", key, None).await?),
        ("HGET", [key, field]) => Some(length(conn, "HSTRLEN", key, Some(field)).await?),
        ("GETRANGE" | "SUBSTR", [key, start, end]) => {
            match (start.parse::<i64>(), end.parse::<i64>()) {
                (Ok(start), Ok(end)) => {
                    let len = length(conn, "STRLEN", key, None).await?;
                    Some(getrange_len(len, start, end))
                }
                _ => None,
            }
        }
        // Wrong arity or unparsable bounds: Redis refuses it, no data.
        _ => None,
    };
    if let Some(size) = size.filter(|size| *size > byte_budget()) {
        return Err(too_large(name, size));
    }
    Ok(Fetched::Reply(send(conn, name, args).await?))
}

/// The caller's command was not sent, so the server has not said whether the
/// role may run it: that is a refusal, never a result. It tells the size and
/// nothing else, which a command the role may run has just answered.
fn too_large(name: &str, size: i64) -> BoundError {
    let instead = match name {
        "GET" => "read it in parts with GETRANGE",
        "GETRANGE" | "SUBSTR" => "ask for a shorter range",
        "MGET" => "leave its key out, or read it in parts with GETRANGE",
        "HMGET" => "leave its field out: a hash value cannot be read in parts",
        _ => "a hash value cannot be read in parts",
    };
    BoundError::Refused(format!(
        "`{name}` came to a value of {size} bytes, too large for any answer (32 MiB); {instead}"
    ))
}

/// `MGET key…` / `HMGET key field…`: at most `cap` keys (fields), then only
/// the prefix whose summed length fits the byte budget. A key of another
/// type counts as empty — `MGET` answers it `nil` — and `HMGET` on a
/// non-hash surfaces Redis' own `WRONGTYPE` from the real command. Any other
/// refusal of a length ends the call: what cannot be weighed is not read.
pub(super) async fn multiple(
    conn: &mut MultiplexedConnection,
    name: &str,
    args: &[String],
    cap: i64,
) -> Result<Fetched, BoundError> {
    let (hash_key, items) = match name {
        "HMGET" => match args.split_first() {
            Some((key, fields)) => (Some(key), fields),
            None => return Ok(Fetched::Reply(send(conn, name, args).await?)),
        },
        _ => (None, args),
    };
    let take = usize::try_from(cap).unwrap_or(usize::MAX).min(items.len());
    let items = &items[..take];
    let mut pipe = redis::pipe();
    pipe.ignore_errors();
    for item in items {
        match hash_key {
            Some(key) => pipe.cmd("HSTRLEN").arg(key).arg(item),
            None => pipe.cmd("STRLEN").arg(item),
        };
    }
    let sizes: Vec<RedisResult<i64>> = pipe.query_async(conn).await?;
    let sizes = sizes
        .into_iter()
        .map(|size| match size {
            Err(err) if err.code() == Some("WRONGTYPE") => Ok(0),
            size => size,
        })
        .collect::<RedisResult<Vec<i64>>>()?;
    let fits = fitting_prefix(&sizes, byte_budget());
    if let (0, Some(first)) = (fits, sizes.first()) {
        return Err(too_large(name, *first));
    }
    let mut sent: Vec<String> = hash_key.into_iter().cloned().collect();
    sent.extend_from_slice(&items[..fits]);
    let reply: Reply = send(conn, name, &sent).await?;
    Ok(if fits < items.len() {
        Fetched::Partial(reply)
    } else {
        Fetched::Reply(reply)
    })
}

async fn length(
    conn: &mut MultiplexedConnection,
    command: &str,
    key: &str,
    field: Option<&String>,
) -> Result<i64, BoundError> {
    let mut cmd = redis::cmd(command);
    cmd.arg(key);
    if let Some(field) = field {
        cmd.arg(field);
    }
    Ok(cmd.query_async(conn).await?)
}
