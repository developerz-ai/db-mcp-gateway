//! The cluster and minting tools against a real Kubernetes API server, with
//! the RBAC the deployment docs give (`fixtures.yaml`). `bin/test-k8s` boots
//! the cluster and runs these; everywhere else they are ignored, because
//! nothing else starts one. Failures and lies a real server will not produce
//! on demand are in `tests/it_db/cluster_*_e2e.rs`.

// CLAUDE.md §Conventions: tests may panic; `[lints.clippy]` denies it for shipped code.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../common/mod.rs"]
mod common;

mod act;
mod cluster;
mod mint;
mod read;
