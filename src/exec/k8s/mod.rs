//! One Kubernetes cluster over its HTTPS API, through the HTTP client the
//! gateway already ships: no cluster crate, no kubeconfig, no watch.
//!
//! Security-required (see CLAUDE.md). The gateway's token leaves for the API
//! server only ([`client`]), a caller's text becomes a path only as a checked
//! name ([`name`]), and everything read is scrubbed of Secret values before a
//! tool may show it ([`redact`]).

mod client;
mod error;
pub mod exec_stream;
pub mod name;
mod redact;
pub mod resource;
pub mod selector;
pub mod token;

pub use client::{ClusterClient, Write, base_url, get_backend_json};
pub use error::ClusterError;
pub use redact::scrub;
pub use resource::Resource;
