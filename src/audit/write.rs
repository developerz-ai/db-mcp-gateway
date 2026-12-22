//! How hard an audit write tries before it fails the request.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use crate::state::stall::{insist, is_connection_lost, is_lock_not_available};

use super::{AUDIT_WRITE_TIMEOUT, AuditError};

/// Tries an intent gets, and the pause between two.
const INTENT_TRIES: u32 = 3;
const INTENT_PAUSE: Duration = Duration::from_millis(100);

/// Run `insert` until the intent is committed. Nothing has run yet and the
/// caller can send the call again, so only a lost connection, or a lock on the
/// table that outlasted a try, is tried again, and not for long. `insert` must
/// write the same primary key every time: a try whose answer was lost may have
/// committed, and the next one then finds its own row there, which is the row
/// this call was asked to write.
pub(super) async fn commit_intent<F, Fut>(mut insert: F) -> Result<(), AuditError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<(), sqlx::Error>>,
{
    let tries = async {
        let mut tried = 1;
        loop {
            match insert().await {
                Err(err) if tried > 1 && is_duplicate(&err) => return Ok(()),
                Err(err)
                    if tried < INTENT_TRIES
                        && (is_connection_lost(&err) || is_lock_not_available(&err)) =>
                {
                    tracing::warn!(
                        class = %crate::state::connect_error_class(&err),
                        tried,
                        "audit intent write failed; trying again"
                    );
                    tokio::time::sleep(INTENT_PAUSE).await;
                    tried += 1;
                }
                done => return done,
            }
        }
    };
    in_time(tries).await
}

/// Run `call` until it succeeds or [`AUDIT_WRITE_TIMEOUT`] has passed. The
/// call it is about has run, perhaps written: an answer that comes late beats
/// one that says the record of it failed. `call` must be safe to repeat.
pub(super) async fn persist<T, F, Fut>(name: &'static str, call: F) -> Result<T, AuditError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, sqlx::Error>>,
{
    in_time(insist(name, AUDIT_WRITE_TIMEOUT, call)).await
}

/// `tries` under [`AUDIT_WRITE_TIMEOUT`]. On the heap: the future of every
/// tool call holds these, and moves through a worker's stack several times.
fn in_time<T>(
    tries: impl Future<Output = Result<T, sqlx::Error>>,
) -> Pin<Box<impl Future<Output = Result<T, AuditError>>>> {
    Box::pin(async {
        match tokio::time::timeout(AUDIT_WRITE_TIMEOUT, tries).await {
            Ok(result) => result.map_err(AuditError::Write),
            Err(_) => Err(AuditError::Timeout(AUDIT_WRITE_TIMEOUT)),
        }
    })
}

fn is_duplicate(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .is_some_and(|db| db.is_unique_violation())
}

#[cfg(test)]
#[path = "write_tests.rs"]
mod tests;
