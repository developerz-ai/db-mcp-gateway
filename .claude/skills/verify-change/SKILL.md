---
description: Prove a change in developerz-ai/db-mcp-gateway before committing or opening a pull request — the repo's own install, run and check commands. Use before every commit.
applies: [rust]
---

> House skill, owned by this repository's maintainers. Correct it in place; setup never overwrites it.

`bin/dev status <path>...` prints the checks these paths need, cheapest first. Run them in that order and stop at the first red.

| When | Command | Proves |
|------|---------|--------|
| while editing | `bin/snapshot-check --slot <you> --lib <path>...` | clippy `-D warnings`, lib + bins, on HEAD + your paths |
| when done | `bin/snapshot-check --slot <you> <path>...` | clippy on every target they can affect, unit tests, `tests/it_offline`, the drift guards; names a DB suite it compiled but did not run |
| a DB module can see it | the same + `-- bin/test --test it_db <module>::` | those modules on the real dev stack |
| Postgres exec path | the same + `-- bin/test-yugabyte` | the same queries on YugabyteDB |
| cluster or minting | the same + `-- bin/test-k8s` | the same tools on k3s |
| once, at the end, in the background | `bin/check` | the CI jobs every change needs; it names the ones it leaves out, with their commands |

The last `bin/…:` line is the verdict, the first failure is right above it, and the log it names has everything. Never re-run to see more.

- Exit 0: every job that ran passed. `NOT RUN: <job> - <reason>` names one whose own tool is missing (python3, cargo-audit, Node 24.21.0 or later with `cd website && npm ci`).
- Exit 75: a required resource is unreachable (toolchain, Docker, an unhealthy stack) and nothing was graded. Fix the box, not the change. The platform that commits reads these codes: `bin/check` must keep them.
- Anything else: the change is red. Fix the cause, never silence the gate; `.cargo/audit.toml` ignores nothing.
- A test that never went red proves nothing: failing test first, then the fix.
- Changed a dependency? `bin/setup` before `bin/check`.
- Image pushes, releases and the Pages deployment are CI's, not local validation.
