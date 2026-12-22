//! Shared integration-test harness. Every grouped test binary
//! (`tests/<group>/main.rs`) declares `#[path = "../common/mod.rs"] mod
//! common;` and boots gateways, state pools and target fixtures from here,
//! so an `AppState` / `AuthConfig` field change lands in one place.
//!
//! Not security-sensitive: test-only code, never on a production path.

#![allow(dead_code)] // each test binary uses a different subset of helpers

pub mod agent;
pub mod audit;
pub mod cleanup;
pub mod cluster_stub;
pub mod env;
pub mod gateway;
pub mod idp;
pub mod log_capture;
pub mod mcp;
pub mod mongo_target;
pub mod offline;
pub mod pg_target;
pub mod ports;
pub mod redis_target;
