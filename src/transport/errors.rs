//! Transport-layer wiring errors, and what every outage answer shares.
//!
//! [`TransportError`] surfaces at boot — `main` propagates the `?` and the
//! process exits before binding the listener (spec 08: refuse to come up
//! half-loaded).

use axum::http::HeaderValue;
use axum::http::header::RETRY_AFTER;
use axum::response::Response;
use thiserror::Error;

/// `Retry-After` of a `503` caused by a dependency that is down, not by load:
/// long enough for a state-DB failover to make progress.
const OUTAGE_RETRY_AFTER_S: u64 = 5;

/// `response` telling the client when to ask again. Without the header a
/// client either hammers the outage or reads it as final.
pub(super) fn retry_later(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from(OUTAGE_RETRY_AFTER_S));
    response
}

/// Failures that prevent the axum router from being built.
#[derive(Debug, Error)]
pub enum TransportError {
    /// A concurrency cap of zero would shed every request.
    #[error("max_concurrent_requests and max_concurrent_per_identity must be at least 1")]
    ZeroConcurrencyCap,
}
