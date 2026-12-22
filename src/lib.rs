//! db-mcp-gateway library crate. The binary entry point lives in `src/main.rs`;
//! everything testable lives here so integration tests can drive it directly.

// Only tests need any: they set environment variables and raise signals.
#![cfg_attr(not(test), forbid(unsafe_code))]

pub mod audit;
pub mod auth;
pub mod authz;
pub mod config;
pub mod exec;
pub mod mcp;
mod pg_error;
pub mod scrub;
pub mod state;
pub mod tools;
pub mod transport;

#[cfg(test)]
#[path = "../tests/common/log_capture.rs"]
mod log_capture;
