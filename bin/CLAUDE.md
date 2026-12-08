# bin/ — the rest of the commands

The everyday commands and the concurrency rules are in the root [`CLAUDE.md`](../CLAUDE.md); this file names every other script, so each `bin/` script is listed exactly once across the two (`tests/claude_md_drift.rs` checks it). `lib/` holds sourced helpers, not commands.

`bin/test` details: runs cargo-nextest when installed, else `cargo test`; several filters are fine and need no `--` (`bin/test --test it_db run_query_e2e:: explain_e2e::`). `bin/test` sizes nextest's width from the shared cgroup-aware memory budget and CPU quota through `bin/lib/resources.sh`; an explicit `NEXTEST_TEST_THREADS` or `-j` wins. `bin/check` execs `bin/ci`, which sizes `CARGO_BUILD_JOBS` from that same budget (explicit override wins) and prints one startup `verify-plan:` line with `memory_budget_mib`, `cargo_build_jobs` and `nextest_threads`. `bin/profile-verify` samples the whole process tree of a verify command (default `bin/check`) and reports the peak against the 10240 MiB target, failing above 16384 MiB. `bin/snapshot-check <files…> [-- <cmd>]` builds HEAD plus your files in its own target dir; `-- <cmd>` overrides the default clippy + unit tests, `--slot` runs it beside another agent. `bin/fmt --changed` formats the `.rs` files changed vs `origin/main` plus untracked ones. `bin/run` uses the dev stack and the committed `config/dev.yaml`. `bin/setup --hooks` enables `.githooks/` (pre-commit fmt + scans; pre-push clippy + unit).

## Commands

| Task | Command |
|---|---|
| Sample the verify command's whole-tree RSS; report the 10240 MiB target and fail above 16384 MiB (`--fixture DIR` reports a fixture with no gate) | `bin/profile-verify [command...]` |
| Postgres query-path suite against YugabyteDB (starts `state-db` + `target-yugabyte`, nextest profile `yugabyte`) | `bin/test-yugabyte` |
| Regenerate nextest's run-alone list after adding/removing `#[serial_test::serial(world)]` | `bin/regen-serial` |
| Validate `deploy/` (promtool, helm lint, kubeconform; Docker only) | `bin/check-deploy` |
| Assert scrubber regex features in the shipping graph | `bin/check-scrub-features` |
| Scan the git index for service tokens (contents, file names, symlink targets; CI and the pre-commit hook run it); `--staged` for the index only | `bin/secret-scan` |
| Mint a static service bearer token | `bin/mint-service-token <name>` |
| Seed the demo `shop` DB on the dev target | `bin/seed` |
| One MCP tool call as the dev service token (`--list` for tools) | `bin/mcp-call <tool> '<json>'` |
| One-command demo (Docker only, no Rust) | `cd examples/demo && docker compose up -d` |
| Build release image locally | `docker build -t db-mcp-gateway:dev .` |
