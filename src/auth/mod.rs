//! Auth layer: OIDC login → gateway-issued session JWT → state-DB-backed
//! revocable session. All HTTP handlers and the bearer middleware read
//! identity through `SessionStore::lookup` so revocation is honored.
//!
//! Security review required (see CLAUDE.md). Credentials never appear in
//! `Display` for any error in this module; see `errors::AuthError`.

pub mod config;
pub mod errors;
pub mod jwt;
pub mod oauth;
pub mod oidc;
pub mod pkce;
mod service_token;
pub mod session;
pub mod session_cache;
mod session_store;
mod state_deadline;

pub use config::AuthConfig;
pub use errors::AuthError;
pub use oidc::{LoginOptions, LoginOptionsError, OidcClient, VerifiedIdentity};
pub use service_token::{ServicePolicy, ServiceTokenError, ServiceTokenStore};
pub use session::{Identity, IdentityKind, Session, SessionId};
pub use session_cache::SessionCacheConfig;
pub use session_store::SessionStore;
pub(crate) use state_deadline::REDEMPTION_BUDGET;
