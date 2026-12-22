//! The bound on every state-DB step a login or a bearer check takes. The
//! server's own `statement_timeout` ends only a statement it is still able to
//! run: a stalled server, or a connection that went silent, answers nothing,
//! and the caller would hold its place in the pool for as long as that lasts.
//! Past the deadline the step fails as an unusable state DB does: closed, and
//! as a retryable 503.

use std::future::Future;
use std::time::Duration;

/// One step a caller waits on, its pool connection included. `/auth/callback`
/// takes one before and one after the IdP's budget, and the router allows it
/// only 10 s beyond that budget before it answers a bare `504`.
const STEP_DEADLINE: Duration = Duration::from_secs(4);
/// One background sweep, which nobody waits on. Below the background pool's
/// 60 s `statement_timeout`: the audit reaper needs one of that pool's two
/// connections, so a slow sweep gives its own back and the next run tries again.
const SWEEP_DEADLINE: Duration = Duration::from_secs(15);
/// How long to go on asking what became of a COMMIT that was not answered.
pub(super) const SETTLE_DEADLINE: Duration = Duration::from_secs(35);
/// The longest `/token` can wait for the state DB: reading the code, promoting
/// the client, writing the grant, its COMMIT, and what became of that.
/// `transport::bounds` does not build unless the route allows for it.
pub(crate) const REDEMPTION_BUDGET: Duration =
    Duration::from_secs(4 * STEP_DEADLINE.as_secs() + SETTLE_DEADLINE.as_secs());

/// Run one step a client is waiting on. Nothing in `step` says whether a write
/// it had already sent took effect, as with any lost reply.
pub(super) async fn bounded<T, E: From<sqlx::Error>>(
    step: impl Future<Output = Result<T, E>>,
) -> Result<T, E> {
    within(STEP_DEADLINE, step).await
}

/// Run one garbage-collection sweep.
pub(super) async fn bounded_sweep<T, E: From<sqlx::Error>>(
    sweep: impl Future<Output = Result<T, E>>,
) -> Result<T, E> {
    within(SWEEP_DEADLINE, sweep).await
}

async fn within<T, E: From<sqlx::Error>>(
    deadline: Duration,
    step: impl Future<Output = Result<T, E>>,
) -> Result<T, E> {
    match tokio::time::timeout(deadline, step).await {
        Ok(result) => result,
        Err(_) => Err(sqlx::Error::PoolTimedOut.into()),
    }
}

#[cfg(test)]
mod tests {
    use std::future::pending;

    use super::*;
    use crate::auth::AuthError;

    #[tokio::test]
    async fn a_step_that_never_answers_is_an_unusable_state_db() {
        let soon = Duration::from_millis(10);
        let hung = pending::<Result<(), AuthError>>();
        assert!(matches!(
            within(soon, hung).await,
            Err(AuthError::StateUnavailable)
        ));
        let hung = pending::<Result<(), sqlx::Error>>();
        assert!(matches!(
            within(soon, hung).await,
            Err(sqlx::Error::PoolTimedOut)
        ));
    }

    /// `transport::bounds` gives the callback `LOGIN_IDP_BUDGET` plus 10 s.
    #[test]
    fn the_steps_around_the_idp_leave_the_callback_time_to_answer() {
        assert!(2 * STEP_DEADLINE < Duration::from_secs(10));
    }
}
