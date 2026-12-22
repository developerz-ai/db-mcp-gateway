//! How a login step or an admin change starts on the state DB.
//!
//! The pool hands out a connection it used moments ago without asking it. A
//! restart of the state DB breaks all of them at once, and a step that meets
//! one fails, then the next step on the next one, for as many as there were.
//! So a step starts with a round trip that changes nothing. When that finds the
//! connection lost, the idle ones are closed and the step starts on a new one.
//! Nothing after that is repeated: a lost answer to a write does not say
//! whether it was made.

use sqlx::pool::PoolConnection;
use sqlx::{PgPool, Postgres, Transaction};

use super::lock_subject;
use crate::state::ping;
use crate::state::stall::{close_idle, is_connection_lost};

/// A transaction that is open on the server.
pub(crate) async fn begin(pool: &PgPool) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
    match pool.begin().await {
        Err(err) if is_connection_lost(&err) => {
            close_idle(pool);
            pool.begin().await
        }
        begun => begun,
    }
}

/// [`begin`] for whatever writes or revokes a row of `user_sub`, which holds
/// [`lock_subject`] from the start: before a table's own lock, or everybody's
/// logins would wait behind one subject's revoke.
pub(crate) async fn begin_for(
    pool: &PgPool,
    user_sub: &str,
) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
    let mut tx = begin(pool).await?;
    lock_subject(&mut *tx, user_sub).await?;
    Ok(tx)
}

/// A connection that has just answered, and takes writes: for a step that is
/// one statement.
pub(crate) async fn connection(pool: &PgPool) -> Result<PoolConnection<Postgres>, sqlx::Error> {
    match answering(pool).await {
        Err(err) if is_connection_lost(&err) => {
            close_idle(pool);
            answering(pool).await
        }
        answered => answered,
    }
}

async fn answering(pool: &PgPool) -> Result<PoolConnection<Postgres>, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    ping(&mut conn).await?;
    Ok(conn)
}
