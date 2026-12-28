# CLAUDE.md

Self-hosted MCP gateway: AI agents get audited, SSO-gated, read-only DB access; cluster reads, acts and short-lived credentials only by named grant. The spec is `website/docs/initial-idea/`: a behavior change updates it in the same PR.

The scoped `CLAUDE.md` files linked below load with their directory and bind like this one.

## Non-negotiables (MUST)

1. **DB credentials never leave the gateway.** No connection string, password or role secret in a response, log, error or admin endpoint.
2. **Every DB call traces to an SSO-verified identity → audit row.** The session identity is the audit subject: never promote a request from one user's session to another.
3. **Read-only by default.** A write needs an explicit per-grant opt-in AND a target-DB role with write privileges, which the gateway will NOT provision. Never run as DB superuser. Per-DB read-only roles, full stop.
4. **Audit is synchronous.** Audit write fails → request fails. Never best-effort, never skipped for performance.
5. **Permissions live in YAML (reviewed by PR) or behind the SSO-gated admin API** (writes audited synchronously to `permissions_audit`, [spec 12](website/docs/initial-idea/12-dynamic-permissions.md)). No in-band admin UI.

The one exception to 2 is `service_accounts:` (spec 14): a static `dbmcp_svc_` bearer mapped to exactly one non-admin `permissions:` group, audited as `service:<name>`, YAML-only, no in-band mint/revoke. Any other service auth keeps those four properties and lands with a spec 14 update. The headers `x-dbmcp-run-id` and `x-dbmcp-on-behalf-of` are attribution, never authz.

## NEVER

- Let a wildcard grant cover `cluster_read`, `cluster_act` or `mint`, send a cluster change or mint before its intent row, or show a Secret value (spec 15).
- Mock the target DB in query-path tests: a mock cannot prove timeouts, row caps or cancellation.
- Force-push `main`, or commit with `--no-verify`: fix the hook.
- Add a git worktree: agents share this checkout, on disjoint file sets.

## The loop

Many agents share this checkout, the box and one dev stack. Your file set is your lock. Prove it on HEAD + your paths, in a slot of your own, apart from the others' half-done edits:

1. `bin/dev status <path>...`: what is missing and its fix, stack health, who holds the queue, the checks these paths need.
2. While editing: `bin/snapshot-check --slot <you> --lib <path>...` (clippy, lib + bins).
3. Once, when done: the same without `--lib` (clippy + unit tests). DB tests: `… <path>... -- bin/test --test it_db <module>::`.
4. The coordinator, once, in the background: `bin/check`.

The last `bin/…:` line is the verdict (`heavy` may add its own after it): `PASSED`, `FAILED (exit N)`, or `NOT RUN (exit 75)`, a missing resource and not your change. After `PASSED`, `NOT RUN: …` names what was not graded. The first failure is right above it and the log it names has the rest: read that, never re-run to see more.

- Compile and test only through the `bin/` wrappers: they queue. Never raw `cargo test` against the DB suites.
- The box is CPU-bound: batch edits, build rarely, stay in your slot, which keeps its build.
- Never `bin/dev up`/`down`/`reset` or `docker compose up` the dev stack while others use it. Stop `target-yugabyte` only with `docker stop -t 120`; a SIGKILL wedges its tablets.
- Never `git stash`, `git reset --hard` or discard the whole tree: other agents' uncommitted work is in it.

Find code with the `ulsp` MCP server or CLI before a grep and read loop: `explore` for where something is and how it works, `relations` for who calls it, `impact` before you change a symbol, so that you fix the cause its callers share. Grep stays right for strings, comments and config.

## Commands

| Task | Command |
|---|---|
| Set up: `cp .env.example .env` first, then toolchain, deps, dev stack; `--hooks` enables git hooks | `bin/setup` |
| Dev stack: `status`, `up`, `down`, `reset`, `logs`, `ps`, `psql state\|target`, `mongosh`, `mysql`, `ysqlsh` | `bin/dev <cmd>` |
| Your paths on HEAD, in a slot of your own | `bin/snapshot-check <path>...` |
| Tests, whole tree: all / no Docker / some modules | `bin/test` / `bin/test --unit` / `bin/test --test it_db a:: b::` |
| Format your files / the whole tree (never while others edit) | `bin/fmt <path>...` / `bin/fmt` |
| Lint: CI's fmt and clippy passes / lib + bins | `bin/lint` / `bin/lint --lib` |
| The gate: preflight, then the CI jobs every change needs; it names those it leaves out | `bin/check`, `bin/ci` |
| Run the gateway from source (`--idp` adds Dex) | `bin/run` |

The rest: [`bin/CLAUDE.md`](bin/CLAUDE.md).

## Where things are

| Path | What, and its rules |
|---|---|
| `src/` | layers and code conventions: [`src/CLAUDE.md`](src/CLAUDE.md) |
| `tests/` | `it_db/` real DBs, `it_k8s/` real cluster, `it_offline/`, `it_global/`: [`tests/CLAUDE.md`](tests/CLAUDE.md) |
| `Cargo.lock`, `third_party/` | [`third_party/CLAUDE.md`](third_party/CLAUDE.md) before changing a feature set or the lock |
| `migrations/`, `migrations-mysql/` | state DB, MySQL permissions store: the `state-migrations` skill |
| `.github/` | CI, GitHub-hosted runners only (public repo): [`.github/CLAUDE.md`](.github/CLAUDE.md) |
| `.claude/` | hooks, agents, skills, commands: [`.claude/README.md`](.claude/README.md) |
| `plugins/` | the `db-gateway` skill other projects install; `tests/claude_md_drift.rs` holds its names to the code |
| `config/` | `example.yaml` commented, `permissions.yml` deployable, `dev.yaml` |
| `website/docs/` | `initial-idea/` = spec, `usage/` = developer, a public API; `deployment/` = operator |

Rust 2024, tokio + axum, sqlx (Postgres, YugabyteDB, MySQL), mongodb, redis; MCP is hand-rolled JSON-RPC over POST-only Streamable HTTP; YAML through serde-saphyr, not serde_yaml.

## Security review required

A PR touching any of these carries the `security review required` label: `src/auth/`, `src/authz/`, credential loading or storage, the audit write path, any new MCP tool, SQL execution (timeouts, row caps, cancellation). Reviewers look for credentials in errors or logs, missing audit rows, authz bypass via constraint-merge edges, SQL injection, timeout bypass.

## How to answer

Lead with the action or the answer; reasoning only if non-obvious; close with 1–2 sentences. Batch independent tool calls, and never speculate about a file you have not read. Say when the requester is wrong. Fragments are fine; code, commands and paths verbatim.

Single-tenant: two orgs on one install is unsupported. Not a BI tool, query builder, credential vault, SaaS, LLM or agent runtime.
