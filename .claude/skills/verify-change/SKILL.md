---
description: Prove a change in developerz-ai/db-mcp-gateway before committing or opening a pull request — the repo's own install, run and check commands. Use before every commit.
applies: [rust]
---

# Verify a change in developerz-ai/db-mcp-gateway

> House skill — written from this repo’s own detected commands and
> owned by this repository's maintainers. Correct it in place; setup never overwrites a skill that exists.

`bin/dev status <path>...` prints the checks these paths need, cheapest first. Run them in that order and stop at the first red.

| Step | Command | Proves |
|------|---------|--------|
| while editing | `bin/snapshot-check --slot <you> --lib <path>...` | clippy `-D warnings`, lib + bins, on HEAD + your paths |
| when done | `bin/snapshot-check --slot <you> <path>...` | clippy on every target that can be affected, unit tests, `tests/it_offline`, the drift guards; the verdict names a DB suite it compiled but did not run |
| DB modules | `bin/snapshot-check --slot <you> <path>... -- bin/test --test it_db <module>::` | those modules against the real dev stack (it must be up: `bin/dev up`) |
| Postgres exec path changed | `bin/test-yugabyte` | the same query path on YugabyteDB |
| cluster or minting changed | `bin/test-k8s` | the same tools on k3s |
| `Dockerfile`, manifests, workflows or `deploy/` changed | what `bin/dev status <path>...` prints | the CI jobs the gate leaves out |
| the gate | `bin/check` | the CI jobs every change needs; it prints the ones it leaves out, with their commands (`CONTRIBUTING.md#local-quality-gate-matrix`) |

`bin/check` once, at the end, in the background. The git hooks are its fast subset: pre-commit = fmt + staged token scan, pre-push = clippy + `bin/test --unit`.

## Reading the result

The last `bin/…:` line is the verdict (`heavy` may add its own after it), the first failure is right above it, the log it names has everything. Read the log; never re-run to see more.

| Exit | Means |
|------|-------|
| 0 | every job that ran passed; one that did not run is named |
| 75 | a required resource is unreachable (toolchain, Docker, an unhealthy dev stack): nothing was graded. Fix the box, not the change |
| other | the change is red |

A job whose own tool is absent (python3, cargo-audit, Node 20+ with `cd website && npm ci`) reports `NOT RUN: <job> - <reason>`, the verdict line names it (`PASSED in 412s: 1 job NOT RUN: cargo audit`), the exit code stays 0 and the rest is still graded. `bin/check` must keep these codes: the platform that commits reads them.

## Rules

- Red is not a pull request. Fix the cause, never silence the gate; `.cargo/audit.toml` ignores nothing.
- The test that fails first, then the fix: a run that never went red proves nothing.
- Changed a dependency? `bin/setup` before `bin/check`.
- Registry login, image pushes, releases and Pages deployment are CI's, not local validation.
