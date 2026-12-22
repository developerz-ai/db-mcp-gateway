//! What the parser threads hold in memory while statements are guarded.
//!
//! Counted in the allocator, so the figure is the same in every build.

use super::*;
use crate::exec::counting_allocator::most_held;
use crate::exec::sql_guard::bounds::MAX_SQL_BYTES;

/// What the smallest deployment (512 MiB) can spare. Half of it is one
/// [`costliest`] statement.
const MOST: isize = 240 << 20;

/// Of the statements tried at the length cap, the one that takes the most:
/// the widest node the parser builds for the fewest bytes, in lists that end
/// just past a doubling of their vector.
fn costliest() -> String {
    let tables = |n: usize| format!("(SELECT 1 FROM t{})", ",t".repeat(n));
    let before = format!("SELECT {},{}", tables(8193), tables(4097));
    let rest = MAX_SQL_BYTES - before.len() - ",(SELECT 1 FROM t)".len();
    format!("{before},{}", tables(rest / ",t".len()))
}

/// However many callers send them and however many cores there are. Tests that
/// share the threads meanwhile are under the same bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn statements_at_the_length_cap_are_not_all_held_at_once() {
    let sql = costliest();
    let callers: Vec<_> = (0..12)
        .map(|_| {
            let sql = sql.clone();
            tokio::spawn(async move {
                GuardedSql::parse_async(&sql, Access::ReadOnly)
                    .await
                    .map(|guarded| guarded.required_access())
            })
        })
        .collect();
    for caller in callers {
        assert_eq!(caller.await.expect("returns"), Ok(Access::ReadOnly));
    }

    let held = most_held();
    assert!(held > MOST / 4, "the guard's memory is not counted: {held}");
    assert!(held <= MOST, "{} MiB held at once", held >> 20);
}
