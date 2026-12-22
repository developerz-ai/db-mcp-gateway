//! The end of a read cut at its cap — cancel the backend if it is still
//! generating rows nobody asked for, then roll the transaction back.
//!
//! Why this exists: sqlx always issues the extended-protocol portal `Execute`
//! with `limit: 0` (no server-side row cap — deliberate, to avoid
//! parallel-worker pessimization), so breaking out of the Rust-side read
//! loop at N does NOT stop Postgres from generating and queueing the rest
//! of the result set. The pooled connection cannot accept the next command
//! — `COMMIT` included — until that queued traffic is fully read:
//! `wait_until_ready` drains it silently on the next `.await` on this
//! connection. That defeats the row cap on exactly the queries where it
//! matters: a query big enough to need truncating is a query where draining
//! "the rest" is the expensive part.
//!
//! A read that is all but done is let finish: `stream` reads on for a moment.
//! A `sample` cut at its row cap as a rule is, since it asks for one row past
//! that cap and no more; one cut at the byte cap can have much left. Any read
//! that does not end in that moment is cancelled — the same mechanism
//! [`super::cancel::CancelOnDrop`] uses for a client disconnect, just invoked
//! inline. Postgres checks for a pending cancel between row-generation steps,
//! so the backend aborts server-side in short order rather than continuing to
//! produce rows nobody asked for.
//!
//! Both are rolled back. A read-only transaction can still queue a `NOTIFY`,
//! which its commit would send; whether a cut read ended in time or was
//! cancelled is a matter of milliseconds and must not decide that.
//!
//! Reads only. A truncated *write* is drained and committed instead (see
//! `run`): rolling it back would report rows as written that were not.

use sqlx::{Connection, PgPool, Postgres, Transaction};

use super::cancel::{BackendTag, cancel_backend};
use super::error::is_query_canceled;

/// Roll back a truncated read, waiting for the server's answer; its statement
/// is cancelled first unless it `finished`. Cleanup outcome is deliberately
/// NOT propagated to the caller: the truncated rows already collected are the
/// result, and a valid truncated read must not be turned into a
/// client-visible failure by cleanup noise. `false` when the server did not
/// confirm the rollback: the connection must not serve another call.
///
/// A cancel that matches no backend is accepted without a warning —
/// equivalent to success, and so is the cancelled statement's own error.
/// Cancellation execution errors, any other error of the statement and
/// `rollback` errors are logged at `warn` for operator observability but never
/// surfaced to the client. Contract documented in
/// `website/docs/initial-idea/05-credentials.md`.
pub(super) async fn roll_back_truncated(
    mut tx: Transaction<'_, Postgres>,
    finished: bool,
    cancel_pool: &PgPool,
    tag: &BackendTag,
) -> bool {
    if !finished {
        cancel_and_drain(&mut tx, cancel_pool, tag).await;
    }
    let rolled_back = tx.rollback().await.is_ok();
    if !rolled_back {
        tracing::warn!(backend = %tag, "rollback after truncation failed");
    }
    rolled_back
}

/// Stop the statement of `tx` and read it to its end. That leaves an aborted
/// transaction: only `ROLLBACK` is valid on it.
async fn cancel_and_drain(
    tx: &mut Transaction<'_, Postgres>,
    cancel_pool: &PgPool,
    tag: &BackendTag,
) {
    // Same log shape as `CancelOnDrop::drop` — the tag is enough for the
    // operator to find the backend; sqlx error text is not included because
    // its Display can quote the DSN on some variants (Configuration), and the
    // request path never leaks credentials.
    if cancel_backend(cancel_pool, tag).await.is_err() {
        tracing::warn!(backend = %tag, "pg_cancel_backend on truncation failed");
    }
    // The statement's end — as a rule the cancel's `57014` — is still unread.
    // The driver reads it before it sends anything else, so a `rollback` now
    // would return it without having sent `ROLLBACK`.
    if let Err(err) = tx.ping().await
        && !is_query_canceled(&err)
    {
        tracing::warn!(backend = %tag, "draining a truncated read failed");
    }
}
