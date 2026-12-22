//! How a login step or an admin change starts on the state DB: with a round
//! trip that changes nothing, on a [`connection`] that has just answered.
//! Nothing after that is repeated: a lost answer to a write does not say
//! whether it was made.

use sqlx::{PgPool, Postgres, SqlStr, Transaction};

use super::{connection, lock_subject};

/// Whatever the server's default is: what a transaction does after a wait for
/// a lock has to see what the lock's last holder committed.
const BEGIN: SqlStr = SqlStr::from_static("BEGIN ISOLATION LEVEL READ COMMITTED");

/// A transaction that is open on the server.
pub(crate) async fn begin(pool: &PgPool) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
    Transaction::begin(connection(pool).await?, Some(BEGIN)).await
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
