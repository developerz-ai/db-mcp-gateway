//! Cancellation for the pg exec path: an identity-checked
//! `pg_cancel_backend`, and the drop guard that fires it if the query future
//! is dropped while armed (CLAUDE.md *§Cancellation safety*).
//!
//! Why the guard is necessary: when the agent disconnects, axum drops the
//! handler future and with it this query future, mid-`.await`. Dropping a
//! sqlx `Transaction` does NOT stop the query already running on the
//! Postgres backend — it only closes the client socket. The backend keeps
//! executing until it finishes or hits `statement_timeout`, pinning a pool
//! connection for up to the full timeout after the client is gone. So on
//! drop we cancel it over the **cancel pool** — a pool that is deliberately
//! separate from the query pool. Using the query pool would have `execute`
//! queue on `acquire()` behind the very connections the cancels are trying to
//! free (see [`super::cancel_pool`]).
//!
//! What it cancels is a transaction, not a PID: a PID is reused, so a cancel
//! that lands late — the detached drop task, or a truncation cancel racing a
//! fast commit — could hit the *next* query that pooled backend runs. Each
//! transaction therefore sets `application_name` to a fresh [`BackendTag`]
//! (`SET LOCAL`, so it reverts at commit), and the cancel looks its backend up
//! by that tag, on the target: asking for the PID first would cost every call
//! a round trip and add nothing the tag does not say. The tag also names the
//! gateway request the transaction runs for, which is what `db_activity`
//! reports and `cancel_request` matches on.

use std::fmt;
use std::time::Duration;

use sqlx::pool::PoolConnection;
use sqlx::{Executor, PgPool, Postgres};
use tokio::time::{Instant, timeout, timeout_at};
use uuid::Uuid;

use crate::audit::drain::DetachedTasks;

use super::POOL_ACQUIRE_TIMEOUT;

/// How long the idle connections of a cancel pool have to answer, all of them
/// together: the statement runs on meanwhile. One round trip on the longest
/// healthy link is 300 ms, and one given up on too early costs a login.
const IDLE_ANSWER: Duration = Duration::from_millis(500);

/// Every tag of one request starts with this. It is a UUID, so it renders as
/// `dbmcp-<32 lowercase hex digits>-` and nothing else: no quote, no `LIKE`
/// wildcard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct RequestPrefix(Uuid);

impl RequestPrefix {
    pub(super) fn of(request_id: Uuid) -> Self {
        Self(request_id)
    }
}

impl fmt::Display for RequestPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "dbmcp-{}-", self.0.simple())
    }
}

/// Per-transaction `application_name`: `dbmcp-<request id>-<nonce>`, both in
/// lowercase hex. It holds numbers, never text, so it is safe to interpolate
/// between quotes — there is no tag whose rendering contains one — and fits
/// in Postgres' 63-byte `application_name` (47 bytes). The nonce keeps two
/// transactions of one request apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct BackendTag {
    request: RequestPrefix,
    nonce: u32,
}

impl BackendTag {
    /// Captures the request id of a tag in `pg_stat_activity` (a POSIX regex,
    /// no quote in it).
    pub(super) const REQUEST_ID_PATTERN: &'static str = "^dbmcp-([0-9a-f]{32})-[0-9a-f]{8}$";

    pub(super) fn for_request(request_id: Uuid) -> Self {
        Self {
            request: RequestPrefix::of(request_id),
            nonce: Uuid::new_v4().as_fields().0,
        }
    }
}

impl fmt::Display for BackendTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{:08x}", self.request, self.nonce)
    }
}

/// Cancel the transaction tagged `tag` if a backend still runs it. Finding
/// none (it moved on, or is gone) is success: there is nothing left to
/// cancel. Errors are the caller's to log — never with `Display`.
///
/// A simple query, because it runs outside a transaction: a transaction-mode
/// pooler may send a `Parse` and the `Bind` after it to two backends, and
/// the `Bind` would then run whatever another caller last parsed there.
/// `pg_stat_activity` shows the caller's own backends in full, and the
/// cancel pool connects as the same role. Only that role's are looked at: any
/// login can see a tag and set it as its own `application_name`, and
/// signalling another role's backend is an error, which ends the cancel. The
/// view shows who logged in: `session_user`, whatever role that login takes.
///
/// An idle connection is not pinged first, the cancel itself finds out
/// whether it still works: signalling twice is harmless, a round trip more
/// on a statement that should have stopped is not. A new connection has as
/// long as a call waits for one: it works, so what holds its answer back is a
/// busy target or a pooler's queue.
pub(super) async fn cancel_backend(
    cancel_pool: &PgPool,
    tag: &BackendTag,
) -> Result<(), sqlx::Error> {
    let sql = format!(
        "SELECT pg_cancel_backend(pid) FROM pg_stat_activity \
         WHERE usename = session_user AND application_name = '{tag}'"
    );
    if ask_idle(cancel_pool, &sql).await.is_some() {
        return Ok(());
    }
    let mut conn = cancel_pool.acquire().await?;
    let cancel = conn.execute(sqlx::AssertSqlSafe(sql));
    match timeout(POOL_ACQUIRE_TIMEOUT, cancel).await {
        Ok(cancelled) => cancelled.map(|_| ()),
        Err(_elapsed) => {
            drop(conn.detach());
            Err(sqlx::Error::PoolTimedOut)
        }
    }
}

/// Send `sql` over the idle connections of `cancel_pool` until one answers,
/// and return that one. The others are closed, those nobody has the time to
/// wait for any more included: left in the pool, it would offer them next,
/// behind a ping of its own that has no bound.
pub(super) async fn ask_idle(cancel_pool: &PgPool, sql: &str) -> Option<PoolConnection<Postgres>> {
    let by = Instant::now() + IDLE_ANSWER;
    while let Some(mut idle) = cancel_pool.try_acquire() {
        let answer = idle.execute(sqlx::AssertSqlSafe(sql));
        if let Ok(Ok(_)) = timeout_at(by, answer).await {
            return Some(idle);
        }
        drop(idle.detach());
    }
    None
}

pub(super) struct CancelOnDrop {
    /// `Some` while armed: the cancel pool (never the main query pool) and
    /// the transaction to cancel.
    armed: Option<(PgPool, BackendTag)>,
    /// Where the detached cancel runs, so shutdown waits for it.
    detached: DetachedTasks,
}

impl CancelOnDrop {
    pub(super) fn armed(cancel_pool: PgPool, tag: BackendTag, detached: DetachedTasks) -> Self {
        Self {
            armed: Some((cancel_pool, tag)),
            detached,
        }
    }

    pub(super) fn disarm(&mut self) {
        self.armed = None;
    }
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        let Some((pool, tag)) = self.armed.take() else {
            return;
        };
        // Detached: the parent future is being dropped, so we can't await the
        // cancel inline. The task outlives this Drop, runs on a connection of
        // the cancel pool, and is tracked so a shutdown drain waits for it. No
        // error Display in the log — this is the request path, and the tag is
        // what the backend shows in `pg_stat_activity`.
        self.detached.spawn(async move {
            if cancel_backend(&pool, &tag).await.is_err() {
                tracing::warn!(backend = %tag, "pg_cancel_backend on drop failed");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_transactions_of_one_request_have_different_tags() {
        let request = Uuid::new_v4();
        let (a, b) = (
            BackendTag::for_request(request),
            BackendTag::for_request(request),
        );
        assert_ne!(a, b);
        let prefix = RequestPrefix::of(request).to_string();
        assert!(a.to_string().starts_with(&prefix) && b.to_string().starts_with(&prefix));
    }

    #[test]
    fn request_id_pattern_matches_the_tag_shape() {
        let request = Uuid::new_v4();
        let tag = BackendTag::for_request(request).to_string();
        let hex = request.simple().to_string();
        assert_eq!(&tag["dbmcp-".len().."dbmcp-".len() + 32], hex);
        assert!(!BackendTag::REQUEST_ID_PATTERN.contains('\''));
    }

    proptest::proptest! {
        /// Whatever it holds, a tag renders as one plain word that fits in
        /// `application_name`, and its prefix as one `LIKE` cannot expand.
        #[test]
        fn no_tag_renders_anything_but_hex_and_hyphens(id: u128, nonce: u32) {
            let request = RequestPrefix::of(Uuid::from_u128(id));
            let tag = BackendTag { request, nonce }.to_string();
            proptest::prop_assert_eq!(tag.len(), "dbmcp-".len() + 32 + 1 + 8);
            let words: Vec<&str> = tag.split('-').collect();
            proptest::prop_assert!(words.len() == 3 && words[0] == "dbmcp", "{}", tag);
            let hex = |word: &str| word.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
            proptest::prop_assert!(hex(words[1]) && hex(words[2]), "{}", tag);
            proptest::prop_assert_eq!(request.to_string(), format!("dbmcp-{}-", words[1]));
        }
    }
}
