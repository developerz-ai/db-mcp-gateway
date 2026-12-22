# tests/ — testing rules

Binding for every test, here and in `src/` unit modules, on top of the root [`CLAUDE.md`](../CLAUDE.md). Run them through `bin/test` (queued), never raw `cargo test` against the DB suites.

One binary per group dir: `it_db/` (real DBs, never a mocked target DB), `it_k8s/` (a real API server; every test `#[ignore]`d, `bin/test-k8s` runs them; the stub in `common/cluster_stub.rs` is for failures a real one will not produce), `it_offline/` (no Docker; `bin/test --unit` runs it), `it_global/` (process-global installs). Standalone `*.rs` files are doc and drift guards (`doc_drift.rs`, `claude_md_drift.rs`, `deploy_catalogue.rs`). `tests/bin/*.test.sh` test the `bin/` scripts and CI gate.

| Kind | Rule |
|---|---|
| Unit + property | Pure logic (authz evaluation, config validation, SQL rewriting), no real DB. Authz constraint-merge (`proptest`): most restrictive value wins, always. |
| Integration | Gateway booted against real Postgres (CI service container). Real MCP requests over HTTP. |
| Audit | Every integration test that hits a tool asserts an audit row exists. Tool failed authz → audit row with `outcome: forbidden`. Enforced by `it_offline::audit_assertion_guard`. |
| Isolation | Every `tests/it_db/` test declares `#[serial_test::parallel(world)]`, or `serial(world, state)` (sweeps, caps or counts a whole state-DB table), `serial(world, redis)` (pauses a Redis server, reads its counters) or `serial(world)` (reaches further: a target's roles, any backend on a server) — the suites share one process under `cargo test`. Enforced by `it_offline::isolation_guard`. After adding or removing a `serial(world)`, run `bin/regen-serial`. |
| Parallel runs | nextest runs up to 16 tests at once, one process each, then every `serial(world)` test alone. The target Postgres, Mongo and Redis are shared: name what you create there `<prefix>_<Uuid::new_v4().simple()>` (by that name `bin/test` drops what an interrupted run left, `bin/lib/sweep-scratch.sh`), and never count or kill what you did not create. Tests on the MySQL permissions store take turns, matched by `mysql` in the test's path; so do those on Redis and Dragonfly, by `redis`. The state DB is not shared: reach it only through `common::env::state_db_url` (or `state_pool`), which gives each concurrent slot a database of its own (`gateway`, `gateway_slot1`, …). |
| Ports | Bind port 0 and keep the listener. For a process that binds later, `common::ports::reserve_port` — never read a free port and drop its socket. Enforced by `it_offline::isolation_guard`. |
| Waiting | Wait for the state the test needs, with a deadline — a row, `pg_stat_activity`, a log line, `DetachedTasks::drain` for work a dropped call left behind — never for a time that is usually enough. |
| Panics | Tests may `unwrap`/`expect`/`panic`: a test binary's root file opens with `#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]`, since `[lints.clippy]` denies them for shipped code. |
