//! What happens to a connection between two callers: the session is wiped
//! before the pool hands it out again. One rule holds for every pool, whatever
//! the last user left unread or gave up on: a connection goes back once it has
//! answered (see [`answered`]), or it is closed.

use futures::future::BoxFuture;
use sqlx::pool::PoolConnectionMetadata;
use sqlx::{Connection, Executor, PgConnection};

use super::POOL_ACQUIRE_TIMEOUT;
use super::error::{is_feature_not_supported, is_query_canceled, log_discarded};

/// Everything a caller can leave on a session that the transaction's end
/// does not undo. `RESET ALL` undoes session `SET`s / `set_config(…,
/// false)` but, by design, neither `role` nor `session_authorization`, so
/// both are reset by name. `DEALLOCATE ALL` drops whatever is still
/// prepared. `DISCARD SEQUENCES` forgets `lastval()` / `currval()`, which
/// would hand the next caller a key the previous one generated — at the
/// price of the values a `CACHE n` sequence preallocated for the session,
/// which live in the same state and go with it (spec 05);
/// `DISCARD TEMP` drops temporary tables and with them their rows. Not
/// `DISCARD ALL`, which does all of this: it refuses to run inside a batch.
/// The lexing pin goes last because `RESET ALL` would restore the server
/// default.
const RESET_SESSION: &str = "RESET ALL; RESET SESSION AUTHORIZATION; RESET ROLE; DEALLOCATE ALL; \
     DISCARD SEQUENCES; DISCARD TEMP; SET standard_conforming_strings = on";

/// The SQL guard reads `'\'` the way Postgres does only while backslashes in
/// plain literals are literal; a server configured otherwise would execute a
/// different statement from the one the guard admitted.
const PIN_LEXING: &str = "SET standard_conforming_strings = on";

/// `after_connect` hook: pin the lexing setting the guard relies on. The driver
/// closes a connection that fails here and opens another, so its caller sees at
/// most a timeout; this line has the reason.
pub(super) fn pin_lexing(
    conn: &mut PgConnection,
    _meta: PoolConnectionMetadata,
) -> BoxFuture<'_, Result<(), sqlx::Error>> {
    Box::pin(async move {
        let pinned = conn.execute(PIN_LEXING).await.map(drop);
        pinned.inspect_err(|err| log_discarded(err, None, "new target connection not usable"))
    })
}

/// Drops session advisory locks; appended to [`RESET_SESSION`].
const UNLOCK_ALL: &str = "SELECT pg_advisory_unlock_all()";

/// `after_release` hook of a query pool: wipe session state before a
/// connection serves the next caller.
///
/// The driver names no statement on these connections (see `config`), so it
/// has nothing of its own to close first. The read buffer is given back: one
/// huge row must not stay allocated on an idle connection. That comes last,
/// for the reset reads what is left of a dropped call's row.
pub(super) fn reset_on_release(
    conn: &mut PgConnection,
    _meta: PoolConnectionMetadata,
) -> BoxFuture<'_, Result<bool, sqlx::Error>> {
    Box::pin(async move {
        let clean = answered(reset(conn), "connection reset failed; discarding").await;
        conn.shrink_buffers();
        Ok(clean)
    })
}

/// `after_release` hook of a cancel pool, whose connections have no session to
/// wipe. A cancel can be given up on at any moment, by its call's deadline or
/// its client.
pub(super) fn ping_on_release(
    conn: &mut PgConnection,
    _meta: PoolConnectionMetadata,
) -> BoxFuture<'_, Result<bool, sqlx::Error>> {
    Box::pin(async move { Ok(answered(conn.ping(), "cancel connection silent; discarding").await) })
}

/// Whether a connection's last `answer` came, in the time anybody waits for a
/// connection; `or_else` is the log line when it did not. The pool counts the
/// connection until then, and its own ping has no bound: over a link that died
/// silently it would keep the place until the kernel gives up, a quarter of an
/// hour later.
async fn answered(
    answer: impl Future<Output = Result<(), sqlx::Error>>,
    or_else: &'static str,
) -> bool {
    let answer = match tokio::time::timeout(POOL_ACQUIRE_TIMEOUT, answer).await {
        Ok(answer) => answer,
        Err(_elapsed) => Err(sqlx::Error::PoolTimedOut),
    };
    answer
        .inspect_err(|err| log_discarded(err, None, or_else))
        .is_ok()
}

/// The reset, sent again when the first try only met the end of what came
/// before it: a call dropped mid-statement leaves the cancel's `57014` unread,
/// and the driver returns it without having sent the batch.
///
/// A server without advisory locks (YugabyteDB with the preview flag off)
/// rejects the unlock as `feature_not_supported`; it can hold no advisory
/// lock, so the connection is kept. The rejected statement aborted the
/// implicit transaction the batch ran in, taking the resets with it, so
/// they are repeated alone.
async fn reset(conn: &mut PgConnection) -> Result<(), sqlx::Error> {
    let with_unlock = format!("{RESET_SESSION}; {UNLOCK_ALL}");
    let mut reset = conn.execute(sqlx::AssertSqlSafe(with_unlock.clone())).await;
    if reset.as_ref().is_err_and(is_query_canceled) {
        reset = conn.execute(sqlx::AssertSqlSafe(with_unlock)).await;
    }
    match reset {
        Err(err) if is_feature_not_supported(&err) => conn.execute(RESET_SESSION).await,
        other => other,
    }
    .map(|_| ())
}
