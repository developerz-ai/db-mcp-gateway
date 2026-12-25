# CLAUDE.md

Self-hosted MCP gateway. AI agents get audited, SSO-gated, read-only DB access; cluster reads, acts and short-lived credentials only by named grant (spec 15). Never holds a DB credential on the client side. Spec: `website/docs/initial-idea/`. Behavior change → update spec in the same PR.

Scoped `CLAUDE.md` files (linked below, plus [`bin/CLAUDE.md`](bin/CLAUDE.md) for every other command) load with their directory and bind like this file.

## Non-negotiables (MUST)

1. DB credentials never leave the gateway. Not in responses, logs, errors, admin endpoints.
2. Every DB call traces to an SSO-verified identity → audit row.
3. Read-only by default. Writes require explicit per-grant opt-in AND a target-DB role with write privileges. Gateway will NOT provision write grants.
4. Audit is synchronous. Audit write fails → request fails. No best-effort audit.
5. Permissions in YAML (reviewed by PR) **or** via SSO-gated admin API (writes audited synchronously to `permissions_audit`). No in-band admin UI. See [12-dynamic-permissions](website/docs/initial-idea/12-dynamic-permissions.md).

## Response Rules

- **Execute.** No preamble, no restating the task. Lead with the action or answer; reasoning only if non-obvious; close with 1–2 sentences.
- **Read first, in parallel.** Batch independent tool calls. Never speculate about a file you have not read.
- **Disagree.** Say when the requester is wrong; state the correction.
- **Terse.** Fragments OK. Code, commands and paths verbatim.

## Stack

Rust 2024, toolchain pinned in `rust-toolchain.toml`, MSRV in `Cargo.toml`. tokio + axum (rustls). sqlx for Postgres (YugabyteDB YSQL too) and MySQL, mongodb, redis (Redis/Dragonfly). MCP: hand-rolled JSON-RPC over Streamable HTTP, POST only (`GET /mcp` → 405). Config: serde-saphyr (not serde_yaml), validated at boot. State store: Postgres (sessions, audit log, denylist); permissions store `pg` or `mysql`. GlitchTip errors scrubbed by `src/sentry_scrub/` with the masker in `src/scrub.rs`. Prometheus `/metrics`. Images: GHCR **and** DOCR.

## The loop

Many agents share this checkout, the box and one dev stack. Your file set is your lock; prove it on HEAD + your paths, in a slot of your own, apart from the others' half-done edits:

1. `bin/dev status <path>...` — what is missing and its fix, stack health, who holds the queue, the checks these paths need.
2. While editing: `bin/snapshot-check --slot <you> --lib <path>...` (clippy, lib + bins).
3. Once, when done: the same without `--lib` (clippy + unit tests). DB tests: `… <path>... -- bin/test --test it_db <module>::`.
4. The coordinator, once, in the background: `bin/check`.

The last `bin/…:` line of output is the verdict (`heavy` may add its own after it): `PASSED`, `FAILED (exit N)`, or `NOT RUN (exit 75)` (a resource is missing, not your change). After `PASSED`, `NOT RUN: …` names what was not graded. The first failure is right above it and the log it names has the rest: read that, never re-run to see more. `--verbose` first streams everything.

- Compile and test only through the `bin/` wrappers: they queue (`.git/dbmcp-heavy.lock` for the shared `target/`, `.git/dbmcp-db.lock` for the dev DBs, the machine's `heavy` ledger). Never raw `cargo test` against the DB suites. `DBMCP_NO_QUEUE=1` opts out, on a box of your own.
- The box is CPU-bound: batch edits, build rarely. A slot keeps its build, so stay in yours.
- Never `bin/dev up`/`down`/`reset` or `docker compose up` the dev stack while others use it: `up` under different env recreates containers. Stop `target-yugabyte` only with `docker stop -t 120`; a SIGKILL wedges its tablets.
- Never `git stash`, `git reset --hard` or discard the whole tree: other agents' uncommitted work is in it.

## Finding code: ulsp

Ask the `ulsp` MCP server before a grep and read loop: `explore` for where something is and how it works, `relations` for who calls it. Before you change a symbol run `impact`, and fix the cause its callers share. Grep stays right for strings, comments and config.

## Commands

| Task | Command |
|---|---|
| Set up: `cp .env.example .env` first (gitignored; shell env beats it; setup saves moved ports there), then toolchain, deps, dev stack; `--hooks` enables git hooks | `bin/setup` |
| Dev stack: `status`, `up`, `down`, `reset`, `logs`, `ps`, `psql state\|target`, `mongosh`, `mysql`, `ysqlsh` | `bin/dev <cmd>` |
| Your paths on HEAD, in a slot of your own | `bin/snapshot-check <path>...` |
| Tests, whole tree: all / no Docker / some modules | `bin/test` / `bin/test --unit` / `bin/test --test it_db a:: b::` |
| Format your files / the whole tree (never while others edit) | `bin/fmt <path>...` / `bin/fmt` |
| Lint: CI's fmt and clippy passes / lib + bins | `bin/lint` / `bin/lint --lib` |
| The gate: preflight, then the CI jobs every change needs; it names those it leaves out | `bin/check`, `bin/ci` |
| Run the gateway from source (`--idp` adds Dex) | `bin/run` |

## Conventions

Idiomatic, boring, readable Rust; `clippy -D warnings` is the floor. Binding everywhere, detail in [`src/CLAUDE.md`](src/CLAUDE.md): typed errors with stable client codes; no `unwrap`/`expect` outside `src/main.rs` and tests; newtypes; borrow by default; `tracing`, not `println`; audit before response; per-DB pools; async end-to-end; cancellation safety; `src/` files ≤300 LOC; comment the *why*. [`third_party/CLAUDE.md`](third_party/CLAUDE.md) before changing a feature set or `Cargo.lock`.

Tests ([`tests/CLAUDE.md`](tests/CLAUDE.md)): real DBs, never a mocked target; every tool-hitting integration test asserts its audit row; every `tests/it_db/` test declares its `world` isolation; constraint merge is proptested.

CI ([`.github/CLAUDE.md`](.github/CLAUDE.md)): GitHub-hosted runners only (public repo). Claude Code hooks: [`.claude/README.md`](.claude/README.md).

## Security review required

Touching any of these requires the `security review required` label on the PR: `src/auth/`, `src/authz/`, credential loading or storage, the audit write path, any new MCP tool, SQL execution (timeouts, row caps, cancellation). Reviewers look for: credentials in errors/logs, missing audit rows, authz bypass via constraint-merge edges, SQL injection / timeout bypass.

## Layout

`src/` (layers: `src/CLAUDE.md`) · `migrations/` state DB, `migrations-mysql/` MySQL permissions store · `tests/` (`it_db/` real DBs, `it_k8s/` real cluster, `it_offline/`, `it_global/`) · `benchmarks/` load harness · `config/` (`example.yaml` commented, `permissions.yml` deployable, `dev.yaml`) · `docs/` internal notes, plans · `website/docs/` (`initial-idea/` = spec, `usage/` = developer, a public API; `deployment/` = operator)

## NEVER

On top of the Non-negotiables:

| Never | Because |
|---|---|
| Return a connection string, password, or role secret in any response, error, or log. | The client side never holds a DB credential (MUST #1). |
| Add an admin web UI for permissions. | Permissions change by reviewed YAML or the audited admin API only (MUST #5). |
| Mock the target DB in query-path tests. | A mock cannot prove timeouts, row caps or cancellation. |
| Skip the audit write for performance. | Audit is synchronous; a failed audit write fails the request (MUST #4). |
| Add a "service account" auth path without a permissions group + audit identity. | The shipped path is `service_accounts:` (spec 14): a static `dbmcp_svc_` bearer mapped to exactly one non-admin `permissions:` group, audited as `service:<name>`, YAML-only, no in-band mint/revoke — the one boot-validated exception to rule 2. Upstream headers (`x-dbmcp-run-id`, `x-dbmcp-on-behalf-of`) are attribution only, never authz. Any new service-auth mechanism keeps those four properties and lands with a spec 14 update. |
| Promote a request from one user's session to another. | The session identity is the audit subject (MUST #2). |
| Run as DB superuser. Per-DB read-only roles, full stop. | The per-DB role is the blast radius. |
| Serve a write path without an explicit per-grant opt-in **and** a target-DB role holding write privileges. | Read-only by default; the gateway will NOT provision write grants (MUST #3). |
| Let a wildcard grant cover `cluster_read`, `cluster_act` or `mint`, send a cluster change or mint before its intent row, or show a Secret value. | Named grants, audit first (spec 15). |
| Force-push `main`. | History is auditable; a force-push rewrites what reviewers read. |
| `--no-verify` on commits — fix the hook. | The hook is the gate. |

## Context (not in code)

- Single-tenant. Two orgs sharing one install is unsupported.
- NOT building: BI tool, query builder, credential vault, SaaS, LLM, agent runtime.
- No git worktrees: subagents work as a team in this checkout, on disjoint file sets.
