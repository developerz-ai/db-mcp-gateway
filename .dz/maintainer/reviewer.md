# Reviewer instructions — developerz-ai/db-mcp-gateway

> Read by the developerz.ai reviewer at EVERY review of this repository, at the reviewed
> commit, as this repo's own layer of the reviewer's prompt.
> It refines the platform rules (a finding is cited or withheld; the bot always discloses)
> and never overrides them. Edit freely; keep it under 12,000 characters — past that it is cut.

## Stack

Rust + Cargo. The gate is `bin/check`, run from the repository root: `export PATH="$HOME/.cargo/bin:$PATH" && bin/ci`. A change that does not pass it is not proven, whatever its description says. It is not all of CI: its last lines name the CI jobs it leaves out.

## Review conventions

- Read-only by default. A write needs an explicit per-grant `query_write` opt-in AND a target-DB role that already holds write privileges; the gateway never provisions them.
- Audit is synchronous: the row commits before the success response goes out, and a failed audit write fails the request. No best-effort audit.
- Every DB call traces to an SSO-verified identity → one `audit_calls` row. A tool that dispatches without its audit row is a blocker, not a nit.
- DB credentials never leave the gateway — not in a response, an error, a log line, an admin endpoint. Read the error and `Debug` paths, not just the happy path.
- Unknown config keys abort boot (`deny_unknown_fields` on `Server`, `Database`, `ServiceAccount`, `Permission`, `Grant`, `Constraints`). A config edit that silently drops a key is a bug.
- One adapter, one pool, per `(server, database)`: a slow query on DB A must never block DB B.
- `get_query_history` filters on the session's `identity.user_sub`, never on a client-supplied field; `limit` is clamped to the ceiling and `truncated` reports that clamp alone.
- The SQL guard denies by default in both modes: DDL, `COPY`, `GRANT`/`REVOKE`, transaction control, multi-statement bodies and `EXPLAIN ANALYZE` are rejected whatever the grant says.
- Hard ceilings: 100,000 rows and 30 s per statement. A grant may tighten them; it may never loosen them.
- Error codes are contract, not prose: `forbidden_sql`, `reason_required`, `timeout`, `rate_limited`, `forbidden`, `invalid_arguments`, `syntax_error`, `unavailable`, `service_overloaded`, `internal`. A changed code is a behaviour change.
- Service accounts are the one exception to per-call SSO verification (spec 14): a `dbmcp_svc_` bearer mapped to exactly one `permissions:` group, audited as `service:<name>`, boot-gated off the admin group, no in-band mint or revoke.
- A PR touching a CLAUDE.md security-review path (`src/auth/`, `src/authz/`, credential loading or storage — `src/config/secret*`, `src/state/` — the audit write path `src/audit/`, any MCP tool `src/tools/`, SQL execution `src/exec/`) must carry the label `security review required`, exact name. A missing label is a must-fix finding. The security pass on those PRs is the merge gate: any finding against a non-negotiable is must-fix, and the bot merges only once none is open.
- A behaviour change updates `website/docs/initial-idea/` in the same PR. The spec is canonical; the reviewer's word is the spec's word.

## Gates that matter

- `bin/check` is the gate: `cd` to the repo root, `export PATH="$HOME/.cargo/bin:$PATH"`, then `bin/ci`. No git hook runs it: pre-commit checks formatting, scans the staged change with `bin/secret-scan --staged` and shellchecks staged scripts; pre-push runs clippy and `bin/test --unit`. CI runs the equivalent jobs directly, not `bin/ci`, and more: `yugabyte`, `k8s`, `deploy`, `image-check`, `msrv` and most of `scripts` run only there.
- `bin/ci` = `bin/lint` + `bin/test` + `cargo audit` + the token scan, the doc-anchor and workflow guards and the website build. A job whose tool is absent prints `NOT RUN: <job> - <reason>` and is named in the verdict line; the exit code stays 0. `bin/test` boots the dev stack (state DB, target DB, MySQL, Mongo, Redis, Dragonfly) and runs `cargo nextest run --all-targets --all-features` (`cargo test` with the same flags where nextest is absent), CI's own test invocation; the target DB is never mocked.
- `bin/lint` = `cargo fmt --all -- --check`, `cargo clippy --profile ci --all-targets --all-features -- -D warnings`, `cargo clippy --profile ci --all-features -- -D warnings -C debug-assertions=off` (the shipping cfg), `bin/check-scrub-features`.
- CI jobs: every job (incl. `fmt`, `clippy`, `test`, `audit`, `secret-scan`, `yugabyte`, `deploy`) feeds `gate`, and `merge` publishes only behind `gate`; `secret-scan` has no skip. `cargo audit` ignores no advisory — a new ignore is a finding.
- `secret-scan` runs `bin/secret-scan` over the index (file contents, file names and symlink targets; the same script backs `.githooks/pre-commit --staged`) for every tracked path, none exempt, for `dbmcp_svc_[0-9a-f]{64}`, reports `path:line` or a masked path only, and fails closed when the scan itself errors. A hit is a leaked service token. Only a plain dummy (32 equal digits in a row) passes, and only under `tests/`.
- A new MCP tool without an integration test asserting its audit row is incomplete.

## Never flag

- Generated and vendored output only: the Docusaurus build output (`website/build/`, `website/.docusaurus/`, `website/node_modules/` — gitignored, never committed) and vendored artefacts such as `website/package-lock.json`. Everything else under `website/` is authored, not generated: `website/docs/initial-idea/` is the canonical spec and `website/docs/usage/` is public API — review both, and review `.github/workflows/pages.yml` like any other workflow.
- Style a formatter owns: rustfmt (edition 2024, max_width 100, Unix newlines) and clippy's `-D warnings` floor — `bin/lint` decides.
- `bench-harness` and `test-support` off by default, and `benchmarks/results/` gitignored: a benchmark that does not ship is deliberate.
- A `NOT RUN: <job>` notice in `bin/ci`'s output: the job's tool was missing on that box. It is neither a failure nor a pass.
- A dummy service token under `tests/` (32 equal digits in a row, which `bin/secret-scan` lets through there): a placeholder no server ever issued. Any other `dbmcp_svc_` token, in any path, is a LIVE credential: report it. CLAUDE.md's credential non-disclosure rule applies to all paths.
- The service-account exception to per-call SSO verification (spec 14): deliberate, audited as `service:<name>` — flag a change that drops the audit contract, not the exception.
- The pinned toolchain in `rust-toolchain.toml` and the SHA-pinned GitHub Actions — deliberate; flag drift between the Dockerfile and the toolchain file, not the pinning itself.
