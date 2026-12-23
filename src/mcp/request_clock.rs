//! When the request being served began: the moment its timeout is counted
//! from. The transport sets it; whoever has to be done before the request is
//! cut off counts from it too, not from when its own work began.

use std::future::Future;

use tokio::time::Instant;

tokio::task_local! {
    static BEGAN: Instant;
}

/// Serve `request`, which began at `began`.
pub async fn since<F: Future>(began: Instant, request: F) -> F::Output {
    BEGAN.scope(began, request).await
}

/// When the request being served began; now, outside of one.
pub fn began() -> Instant {
    BEGAN
        .try_with(|began| *began)
        .unwrap_or_else(|_| Instant::now())
}
