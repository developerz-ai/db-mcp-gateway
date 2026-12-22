//! Opening the permissions listener's `LISTEN` connection, and cutting it off.

use std::time::Duration;

use sqlx::postgres::{PgConnectOptions, PgListener, PgPoolOptions};
use tokio::time::{Instant, timeout_at};

use super::notify::{CHANNEL, PING_CHANNEL, error_kind};

/// Bounded by `deadline`: a connect can hang like the connection it
/// replaces. [`PgListener`] only connects through a pool, so each gets its
/// own, which goes away with it.
pub(super) async fn subscribe(
    options: &PgConnectOptions,
    deadline: Duration,
) -> Result<PgListener, &'static str> {
    let give_up_at = Instant::now() + deadline;
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .max_lifetime(None)
        .idle_timeout(None)
        .connect_lazy_with(options.clone());
    let mut listener = match timeout_at(give_up_at, PgListener::connect_with(&pool)).await {
        Ok(connected) => connected.map_err(|err| error_kind(&err))?,
        Err(_) => return Err("timeout"),
    };
    // The caller resubscribes on a fresh listener; one that reconnects by
    // itself would lose notifications before the caller could flush.
    listener.eager_reconnect(false);
    let listening = timeout_at(give_up_at, listener.listen_all([CHANNEL, PING_CHANNEL])).await;
    let failed = match listening {
        Ok(Ok(())) => return Ok(listener),
        Ok(Err(err)) => error_kind(&err),
        Err(_) => "timeout",
    };
    abandon(listener);
    Err(failed)
}

/// Close a listener's socket now, whatever state it is in.
///
/// Dropping a [`PgListener`] spawns a task that sends `UNLISTEN *` and waits
/// for the answer. On a connection given up for dead that answer comes when a
/// stalled server recovers, or when TCP gives up, and until then the task
/// keeps the socket, and the server the subscription. The driver offers no way
/// to skip it, so the task is spawned on a runtime that never runs: shutting
/// that down drops the task unpolled, and the connection with it.
pub(super) fn abandon(listener: PgListener) {
    let Ok(never_run) = tokio::runtime::Builder::new_current_thread().build() else {
        return;
    };
    {
        let _spawns_there = never_run.enter();
        drop(listener);
    }
    never_run.shutdown_background();
}
