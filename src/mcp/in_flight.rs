//! What a request holds of the gateway for as long as any of it is left: the
//! handler running, its answer not yet read, or audit work a dropped call left
//! behind. The transport fills it; whoever outlives the handler keeps a clone.

use std::fmt;
use std::future::Future;
use std::sync::Arc;

tokio::task_local! {
    static CURRENT: InFlight;
}

/// Released when the last clone is dropped.
#[derive(Clone)]
pub struct InFlight(#[allow(dead_code)] Arc<dyn Send + Sync>);

impl InFlight {
    pub fn new(held: impl Send + Sync + 'static) -> Self {
        Self(Arc::new(held))
    }

    /// Run `request` with this as [`Self::current`].
    pub async fn scope<F: Future>(self, request: F) -> F::Output {
        CURRENT.scope(self, request).await
    }

    /// What the request being served holds; `None` outside one.
    pub fn current() -> Option<Self> {
        CURRENT.try_with(Self::clone).ok()
    }
}

impl fmt::Debug for InFlight {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InFlight")
    }
}
