//! The COMMIT of a new pair, and what became of one that was not answered.
//!
//! The commit may have landed all the same. The code or token the client
//! presented is then spent, the new pair was never delivered, and the retry a
//! `503` asks for would be refused or, later, taken for a replay. So the
//! gateway, which still holds the new refresh token, looks it up. Nothing
//! changes for whoever presents a spent token: only the request that made the
//! new pair can deliver it.

use std::time::Duration;

use sqlx::{PgPool, Postgres, Transaction};

use super::{Minted, hash_secret};
use crate::auth::state_deadline::{SETTLE_DEADLINE, bounded};
use crate::auth::{AuthError, SessionId, SessionStore};
use crate::state::{oauth as db, ping};

/// Between two looks at a state DB that does not answer.
const LOOK_AGAIN_AFTER: Duration = Duration::from_millis(500);

/// Commit `tx`, which holds the subject lock, has stored `minted` and revoked
/// the sessions `revoked`. `Ok` once the pair is known to exist. After an
/// `Err` the caller asks for a retry; it finds the presented code or token as
/// it was, unless the state DB stayed out of reach for all of
/// [`SETTLE_DEADLINE`], or a revoke of the subject ended the new pair before it
/// was found: that retry is refused, as it should be.
pub(super) async fn commit_pair(
    pool: &PgPool,
    sessions: &SessionStore,
    tx: Transaction<'_, Postgres>,
    minted: &Minted,
    revoked: &[SessionId],
) -> Result<(), AuthError> {
    sessions.committing(revoked).await;
    if let Err(unanswered) = bounded(tx.commit()).await {
        let look = tokio::time::timeout(SETTLE_DEADLINE, landed(pool, minted));
        let landed = look.await.unwrap_or_else(|_| {
            tracing::warn!("a new grant's COMMIT went unanswered and its outcome is unknown");
            false
        });
        if !landed {
            return Err(unanswered.into());
        }
    }
    sessions.committed(Some(&minted.session), revoked).await;
    Ok(())
}

/// Whether the pair exists. The transaction that wrote it holds the subject
/// lock until it has ended either way, so once this has the lock there is
/// nothing left in flight to change the answer. That holds on the primary only:
/// a standby grants the lock and answers the read all the same, from before the
/// commit or, just demoted, with a commit the new primary never got.
async fn landed(pool: &PgPool, minted: &Minted) -> bool {
    let token_hash = hash_secret(&minted.refresh_token);
    loop {
        let look = bounded(async {
            let mut tx = db::begin(pool).await?;
            ping(&mut tx).await?;
            db::lock_subject(&mut *tx, &minted.session.user_sub).await?;
            db::live_chain(&mut *tx, &token_hash).await
        });
        match look.await {
            Ok(chain) => return chain.is_some(),
            Err(_) => tokio::time::sleep(LOOK_AGAIN_AFTER).await,
        }
    }
}
