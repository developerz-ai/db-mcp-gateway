//! One Kubernetes cluster over its HTTPS API, through the HTTP client the
//! gateway already ships: no cluster crate, no kubeconfig, no watch.
//!
//! Security-required (see CLAUDE.md). The gateway's token leaves for the API
//! server only ([`client`]), a caller's text becomes a path only as a checked
//! name ([`name`]), and everything read is cut down to its kind's allowlist
//! before a tool may show it ([`redact`]).

mod client;
mod error;
pub mod name;
mod redact;
pub mod resource;
pub mod selector;
mod shape;
pub mod token;

pub use client::{BODY_MAX_BYTES, ClusterClient, Write, base_url, get_backend_json};
pub use error::ClusterError;
pub use redact::scrub;
