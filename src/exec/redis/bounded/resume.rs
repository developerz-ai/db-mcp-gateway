//! A page that ends inside one step of a scan.
//!
//! A server finishes the bucket it is in and hands a small collection over
//! whole, so one step can hold more rows than a page may, at `COUNT 1` too.
//! The server's cursor only points past all of it. Such a step is given out
//! in parts, in the order of a hash of each row's name, under a cursor of
//! the gateway's own that says how far it got. Nothing is kept between
//! calls, so any replica can serve the next one.

use std::fmt;

use redis::Value as Reply;
use sha2::{Digest, Sha256};

use super::pages::Size;
use super::scans::identity;

/// `<from>-<after>-<next>`: ask the server from `from` again and leave out
/// the rows that hash up to `after`, which earlier pages gave out.
///
/// That holds only for the same step. One that now ends elsewhere than
/// `next` was cut differently, because the collection was resized: rows no
/// page gave out may hash below `after`, so it starts over. A scan may
/// repeat a row; it may not lose one.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Resume {
    pub from: String,
    after: u64,
    next: String,
}

impl fmt::Display for Resume {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{:016x}-{}", self.from, self.after, self.next)
    }
}

impl Resume {
    /// `None` for anything else, a server's own cursor first of all.
    pub(super) fn parse(cursor: &str) -> Option<Self> {
        let mut parts = cursor.split('-');
        let (from, after, next) = (parts.next()?, parts.next()?, parts.next()?);
        let number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
        let hash = after.len() == 16 && after.bytes().all(|b| b.is_ascii_hexdigit());
        if parts.next().is_some() || !number(from) || !number(next) || !hash {
            return None;
        }
        Some(Self {
            from: from.to_owned(),
            after: u64::from_str_radix(after, 16).ok()?,
            next: next.to_owned(),
        })
    }

    /// What earlier pages left of a step that answered `items`, `width` a
    /// row, and ended at `next`.
    pub(super) fn rest(&self, next: &str, items: Vec<Reply>, width: usize) -> Vec<Reply> {
        if next != self.next {
            return items;
        }
        rows(items, width)
            .filter(|row| place(row) > self.after)
            .flatten()
            .collect()
    }
}

/// As many rows of the step from `from` to `next` as fit `room`, and where
/// the next page goes on. `None` when not even the first of them fits.
pub(super) fn cut(
    from: &str,
    next: String,
    items: Vec<Reply>,
    width: usize,
    room: Size,
) -> Option<(Vec<Reply>, Resume)> {
    let mut rows: Vec<(u64, Vec<Reply>)> = rows(items, width).map(|r| (place(&r), r)).collect();
    rows.sort_unstable_by_key(|(place, _)| *place);
    let mut taken = Size::default();
    let mut after = None;
    let mut page = Vec::new();
    for (place, row) in rows {
        taken = taken.plus(Size::of(&row, width));
        if !taken.fits(room) {
            break;
        }
        after = Some(place);
        page.extend(row);
    }
    let resume = Resume {
        from: from.to_owned(),
        after: after?,
        next,
    };
    Some((page, resume))
}

fn rows(items: Vec<Reply>, width: usize) -> impl Iterator<Item = Vec<Reply>> {
    let mut items = items.into_iter();
    std::iter::from_fn(move || {
        let row: Vec<Reply> = items.by_ref().take(width).collect();
        (!row.is_empty()).then_some(row)
    })
}

/// Where a row stands in its step: the same on every replica and in every
/// release, or a cursor would skip rows after an upgrade. Of two rows with
/// one place the second could be skipped; in a step of a thousand rows that
/// is a chance in 10^13.
fn place(row: &[Reply]) -> u64 {
    let digest = Sha256::digest(row.first().map(identity).unwrap_or_default());
    digest
        .iter()
        .take(8)
        .fold(0, |place, byte| (place << 8) | u64::from(*byte))
}

#[cfg(test)]
mod tests;
