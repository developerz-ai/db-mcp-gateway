# bin/ — the rest of the commands

The everyday commands and the concurrency rules are in the root [`CLAUDE.md`](../CLAUDE.md); this file names every other script, so each is listed exactly once across the two (`tests/claude_md_drift.rs`). Each script's header comment is its manual; `--help` prints it, or the usage line, and does nothing else (`tests/bin/help.test.sh`). `lib/` holds sourced helpers, not commands.

Editing a script: other agents run it right now, and bash reads a script as it goes. Write a temp file, test it, `mv` it into place. A script whose output an agent reads goes through `lib/report.sh` (log, first failure, verdict line); one that compiles or tests goes through `lib/queue.sh`. `lib/resources.sh` sizes compile jobs by CPU and memory, cgroup-aware, and narrows `.config/nextest.toml`'s test width by memory alone; an explicit `CARGO_BUILD_JOBS` or `NEXTEST_TEST_THREADS` wins. `tests/bin/<script>.test.sh` tests it with stub tools.

## Commands

| Task | Command |
|---|---|
| Postgres query-path suite against YugabyteDB (nextest profile `yugabyte`) | `bin/test-yugabyte` |
| Cluster and minting tools against a real Kubernetes API (k3s; the `#[ignore]`d tests of `tests/it_k8s/`) | `bin/test-k8s` |
| Regenerate nextest's run-alone list after adding/removing `#[serial_test::serial(world)]` | `bin/regen-serial` |
| Validate `deploy/` (promtool, helm lint, kubeconform; Docker only) | `bin/check-deploy` |
| Assert scrubber regex features in the shipping graph | `bin/check-scrub-features` |
| Scan the git index for service tokens; `--staged` for the staged side only | `bin/secret-scan` |
| Mint a static service bearer token | `bin/mint-service-token <name>` |
| Seed the demo `shop` DB on the dev target | `bin/seed` |
| One MCP tool call as the dev service token (`--list` for tools) | `bin/mcp-call <tool> '<json>'` |
| One-command demo (Docker only, no Rust) | `cd examples/demo && docker compose up -d` |
| Cut a release, one command a step: `next` (what ships since the last tag, and the version it calls for), `prepare` (version and pins, no commit), `tag` (dry run without `--apply`, which publishes), `watch` | `bin/release <step>` |
| Build release image locally | `docker build -t db-mcp-gateway:dev .` |
