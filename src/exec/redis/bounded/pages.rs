//! One page of `SCAN`, `HSCAN`, `SSCAN` or `ZSCAN`: what the caller's cursor
//! reaches, fitted to its row limit.
//!
//! Sent as the caller spelled it, a page has two traps. It can hold more
//! than an answer may: the rows past the limit are dropped while the cursor
//! has moved on, so they are never seen again. And with a `MATCH` nothing
//! matched in, it is empty, one call per thousand keys. So a page past the
//! limit is asked for again from the same cursor with a smaller `COUNT`,
//! down to a single step of the scan, which is given out in parts
//! ([`resume`](super::resume)) when it is still too large; and an empty page
//! is followed by the next until something matches.
//!
//! The rule the rest serves: the cursor returned never points past a row
//! the page leaves out.

use std::time::{Duration, Instant};

use redis::Value as Reply;
use redis::aio::MultiplexedConnection;

use super::resume::{Resume, cut};
use super::{BoundError, affordable, byte_budget, heaviest_count};
use crate::exec::redis::rejector::{Command, MAX_SCAN_COUNT};

/// Bytes a row takes in the answer on top of its text, at most: its cells
/// and the cursor each one repeats.
const ROW_OVERHEAD: i64 = 512;

/// How much some rows take of an answer.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Size {
    pub rows: i64,
    pub bytes: i64,
}

impl Size {
    /// Of `items`, `width` a row. Never less than the result budget charges
    /// for them or their JSON takes: whoever cut the page after this would
    /// leave rows out behind a cursor that is past them.
    pub(super) fn of(items: &[Reply], width: usize) -> Self {
        let rows = i64::try_from(items.len() / width).unwrap_or(i64::MAX);
        let text = items.iter().fold(0_i64, |sum, item| {
            let length = match item {
                Reply::BulkString(bytes) => json_length(bytes),
                _ => 0,
            };
            sum.saturating_add(i64::try_from(length).unwrap_or(i64::MAX))
        });
        Self {
            rows,
            bytes: rows.saturating_mul(ROW_OVERHEAD).saturating_add(text),
        }
    }

    pub(super) fn plus(self, more: Self) -> Self {
        Self {
            rows: self.rows.saturating_add(more.rows),
            bytes: self.bytes.saturating_add(more.bytes),
        }
    }

    pub(super) fn fits(self, room: Self) -> bool {
        self.rows <= room.rows && self.bytes <= room.bytes
    }
}

/// The page `command` asks for: `[next_cursor, [item…]]`, as the server
/// spells one. `search_for` bounds how long it goes on past empty pages;
/// the cursor returned then says where to go on.
pub(super) async fn page(
    conn: &mut MultiplexedConnection,
    command: &Command,
    row_limit: u32,
    search_for: Duration,
) -> Result<Reply, BoundError> {
    let started = Instant::now();
    let (cursor_at, width) = match command.name {
        "SCAN" => (0, 1),
        "SSCAN" => (1, 1),
        _ => (1, 2),
    };
    let mut args = command.args.clone();
    let room = Size {
        rows: i64::from(row_limit).max(1),
        bytes: byte_budget(),
    };
    let asked = asked_count(&args[cursor_at + 1..]);
    // A filter thins a page out, so only without one does `COUNT` say how
    // many rows to expect.
    let filtered = args[cursor_at + 1..]
        .iter()
        .step_by(2)
        .any(|option| !option.eq_ignore_ascii_case("COUNT"));
    // A server finishes the bucket it is in, so it can answer a few more
    // than asked: aiming a little under the room saves asking twice.
    let aim = room.rows - (room.rows / 32).max(4).min(room.rows / 4);
    let target = if filtered { asked } else { asked.min(aim) };
    // What a collection holds can weigh anything. A key's name is taken to be
    // short, so that a search of the keyspace goes by the thousand.
    let ceiling = |seen: i64| match command.name {
        "SCAN" => MAX_SCAN_COUNT.into(),
        _ => heaviest_count(seen),
    };
    let mut count = target.min(ceiling(0));
    let mut resumed = Resume::parse(&args[cursor_at]);
    if let Some(resume) = &resumed {
        // The step it was cut from, and nothing after it.
        args[cursor_at].clone_from(&resume.from);
        count = 1;
    }
    let mut found: Vec<Reply> = Vec::new();
    let mut size = Size::default();
    let mut scanned = 0;
    let mut overflowed = None;
    loop {
        set_count(&mut args, cursor_at + 1, count);
        let (next, mut items): (String, Vec<Reply>) = redis::cmd(command.name)
            .arg(&args)
            .query_async(conn)
            .await?;
        if let Some(resume) = resumed.take() {
            items = resume.rest(&next, items, width);
        }
        let more = Size::of(&items, width);
        if !size.plus(more).fits(room) {
            if !found.is_empty() {
                // Left for the next page: the cursor has not moved past it.
                break;
            }
            if count > 1 {
                // The same rows again for half the `COUNT`: they are one step.
                count = match overflowed.replace(more.rows) {
                    Some(before) if before <= more.rows => 1,
                    _ => fewer(count, more, next == "0", aim),
                };
                continue;
            }
            let Some((part, resume)) = cut(&args[cursor_at], next, items, width, room) else {
                return Err(BoundError::Refused(format!(
                    "`{}` came to a value too large for any answer (32 MiB) and cannot go past \
                     it; read the others by name, or narrow MATCH to leave it out",
                    command.name
                )));
            };
            return Ok(reply(resume.to_string(), part));
        }
        found.extend(items);
        size = size.plus(more);
        scanned += count.max(more.rows);
        args[cursor_at] = next;
        if args[cursor_at] == "0" || started.elapsed() >= search_for {
            break;
        }
        if found.is_empty() {
            // Too many rows are known to follow where a page had to shrink.
            count = match overflowed.take() {
                Some(_) => (count * 2).min(ceiling(0)),
                None => ceiling(0),
            };
            continue;
        }
        count = (target - scanned)
            .min(affordable(size.bytes, size.rows, size.bytes))
            .min(ceiling(size.rows));
        if count < 1 || overflowed.is_some() {
            break;
        }
    }
    Ok(reply(std::mem::take(&mut args[cursor_at]), found))
}

/// What `bytes` take in the answer: as JSON text, or in base64 when they are
/// not UTF-8. The text counts, not the bytes read: the answer as a whole is
/// held to the same 32 MiB of JSON, and rows cut there would be lost.
fn json_length(bytes: &[u8]) -> usize {
    if std::str::from_utf8(bytes).is_err() {
        return bytes.len().div_ceil(3).saturating_mul(4);
    }
    bytes.iter().fold(0_usize, |length, byte| {
        length.saturating_add(match byte {
            b'"' | b'\\' | b'\n' | b'\r' | b'\t' | 0x08 | 0x0c => "\\n".len(),
            0x00..0x20 => "\\u0000".len(),
            _ => 1,
        })
    })
}

fn reply(cursor: String, items: Vec<Reply>) -> Reply {
    let cursor = Reply::BulkString(cursor.into_bytes());
    Reply::Array(vec![cursor, Reply::Array(items)])
}

/// The `COUNT` to ask with after `count` brought `more`, too much for one
/// page. At the `end` of a scan it brought what was left, so that is what it
/// was worth: anything above would bring the same rows again.
fn fewer(count: i64, more: Size, end: bool, aim: i64) -> i64 {
    let worth = if end { count.min(more.rows) } else { count };
    let by_rows = worth.saturating_mul(aim) / more.rows.max(1);
    let by_bytes = worth.saturating_mul(byte_budget()) / more.bytes.max(1);
    by_rows.min(by_bytes).min(count / 2).max(1)
}

/// The `COUNT` a server honours among `options`: the last. Read pair by
/// pair, because a `MATCH` pattern may be spelled `COUNT` too.
fn asked_count(options: &[String]) -> i64 {
    options
        .chunks(2)
        .filter(|pair| pair[0].eq_ignore_ascii_case("COUNT"))
        .filter_map(|pair| pair.get(1)?.parse().ok())
        .next_back()
        .unwrap_or(MAX_SCAN_COUNT.into())
}

/// Set every `COUNT` among the option pairs from `from` on; the rejector
/// left at least one, and the server honours the last.
fn set_count(args: &mut [String], from: usize, count: i64) {
    for pair in args[from..].chunks_mut(2) {
        if let [option, value] = pair
            && option.eq_ignore_ascii_case("COUNT")
        {
            *value = count.to_string();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_count_is_the_option_never_a_pattern() {
        let options =
            |argv: &[&str]| -> Vec<String> { argv.iter().map(|arg| (*arg).to_owned()).collect() };
        assert_eq!(asked_count(&options(&["COUNT", "5", "MATCH", "COUNT"])), 5);
        assert_eq!(asked_count(&options(&["count", "5", "COUNT", "7"])), 7);

        let mut args = options(&["0", "MATCH", "COUNT", "COUNT", "1000"]);
        set_count(&mut args, 1, 30);
        assert_eq!(args, options(&["0", "MATCH", "COUNT", "COUNT", "30"]));
    }

    /// A value is refused for the text it takes, so every byte counts as what
    /// it is written as.
    #[test]
    fn the_length_of_a_text_is_that_of_its_json() {
        for byte in 0..0x80_u8 {
            let text = String::from(char::from(byte)).repeat(3);
            let json = serde_json::to_string(&text).unwrap();
            assert_eq!(json_length(text.as_bytes()), json.len() - 2, "{byte:#x}");
        }
        assert_eq!(json_length("caf\u{e9}".as_bytes()), 5);
    }

    /// Whatever a value holds, its row is not underestimated.
    #[test]
    fn a_rows_size_covers_its_json() {
        use crate::exec::redis::value_json::to_json;

        let cursor = "18446744073709551615-ffffffffffffffff-18446744073709551615";
        for value in [
            b"".to_vec(),
            vec![b'x'; 5_000],
            vec![1; 5_000],
            vec![0xff; 5_000],
            b"\"\\\n\xc3\xa9".repeat(1_000),
        ] {
            let row = [value.clone(), value].map(Reply::BulkString);
            let size = Size::of(&row, 2);
            let cells: Vec<_> = row.map(|cell| to_json(cell).expect("converts")).into();
            let json = serde_json::json!([cursor, cells[0], cells[1]]).to_string();
            assert!(size.bytes >= i64::try_from(json.len()).unwrap(), "{size:?}");
        }
    }

    #[test]
    fn a_page_past_the_limit_is_asked_for_again_with_a_count_that_fits() {
        let came = |rows| Size { rows, bytes: rows };
        // A `MATCH` that keeps one in five, then the last 211 rows of a
        // scan, which any `COUNT` above 211 would bring again.
        assert_eq!(fewer(1_000, came(211), false, 46), 218);
        assert_eq!(fewer(1_000, came(211), true, 46), 46);
        assert_eq!(fewer(100, came(51), true, 46), 46);
        assert_eq!(fewer(46, came(51), false, 46), 23);
        assert_eq!(fewer(1, came(60), true, 46), 1);
        // Few rows, but heavy ones.
        let heavy = Size {
            rows: 40,
            bytes: 4 * byte_budget(),
        };
        assert_eq!(fewer(100, heavy, false, 46), 25);
    }
}
