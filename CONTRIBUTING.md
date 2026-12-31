# Contributing to db-mcp-gateway

Bug reports, feature requests and pull requests are welcome. For a large feature, open an issue first so the direction is agreed before you build. Security problems go to [SECURITY.md](SECURITY.md), never into an issue. This project has a [Code of Conduct](CODE_OF_CONDUCT.md).

You need Rust (through `rustup`; the repository pins the toolchain), Docker with Compose 2.24+, and Git. [Details](#prerequisites). Only want to try the gateway? The [demo](examples/demo/) needs Docker alone: `cd examples/demo && docker compose up -d --wait && docker compose run --rm ready`.

```bash
# 1. Set up: tools, dependencies, dev databases, git hooks
git clone https://github.com/developerz-ai/db-mcp-gateway.git && cd db-mcp-gateway
cp .env.example .env
bin/setup --hooks

# 2. Run: the gateway from source, on http://127.0.0.1:8443/mcp, with a seeded `shop` database
bin/run
bin/mcp-call run_query '{"server":"local","database":"shop","sql":"select * from orders"}'   # in a second terminal

# 3. Change, on a branch
git switch -c fix/what-it-fixes
bin/fmt <path>...          # format your files
bin/lint --lib             # quick clippy while you edit

# 4. Test
bin/test --unit            # no Docker, minutes
bin/test --test it_db <module>::    # one database suite, tests/it_db/<module>.rs
bin/check                  # everything the gate runs, once, before the PR

# 5. Open the pull request
git push -u origin fix/what-it-fixes && gh pr create
```

Before you push:

- A bug fix starts with a test that fails without it. Target databases are never mocked, and a test that calls a tool asserts its audit row.
- A behaviour change updates its page in [`website/docs/initial-idea/`](website/docs/initial-idea/), the spec, in the same PR.
- A change to auth, authz, credentials, the audit write path, SQL execution or a new MCP tool needs the `security review required` label ([which paths](CLAUDE.md#security-review-required)). Cannot set labels? Say so in the PR.
- Your commits use an email linked to your GitHub account (`git config user.email`, one of <https://github.com/settings/emails>). The ruleset asks for an extra human approval otherwise, and the PR waits.
- The PR title says what changed for someone who runs the gateway, in the present tense: release notes are made from the titles.

The rules a change follows are in [CLAUDE.md](CLAUDE.md) (non-negotiables), [src/CLAUDE.md](src/CLAUDE.md) (layers, code conventions) and [tests/CLAUDE.md](tests/CLAUDE.md) (testing). They hold for people too. Every script's header is its manual, and [bin/CLAUDE.md](bin/CLAUDE.md) lists the ones not named here.

The rest of this page is reference.

---

## Prerequisites

`bin/setup` checks these before it installs anything, and a missing one is named with its fix.

| What | Notes |
|---|---|
| Rust | `rustup` installs the toolchain `rust-toolchain.toml` pins, with rustfmt and clippy. Setup does not install Rust itself |
| Docker Engine 25+ or Docker Desktop, Compose 2.24+ | The daemon runs and your user reaches it without `sudo` |
| A C compiler, `make`, `openssl`, `curl`, `python3` | Installed for you on Debian and Ubuntu (needs root or passwordless `sudo`); elsewhere use your package manager |
| cargo-nextest, cargo-audit | Installed by setup, in CI's versions |
| Node 24.21.0 or later and npm | Only for the website: `cd website && npm ci` |

Setup logs to `target/setup.log`. It can hold values from your environment, so never paste it in public.

## The dev stack

`bin/setup` and `bin/dev up` start the same six default services and wait until they are healthy:

| Service | Address |
|---|---|
| State Postgres: sessions, audit log | `localhost:5433` |
| Target Postgres: what the tests query | `localhost:5434` |
| MySQL permissions store | `localhost:3307` |
| Target MongoDB | `localhost:27018` |
| Target Redis | `localhost:6380` |
| Target Dragonfly | `localhost:6381` |

A taken port moves to the next free one, and setup writes it to `.env`, which Compose, the scripts and the tests all read. A variable set in your shell wins over `.env`.

- `bin/dev status [path...]`: what is missing here, whether the stack is healthy, which checks your files need. Start here when something does not work.
- `bin/dev psql state`, `bin/dev psql target`, `bin/dev mysql`, `bin/dev mongosh`: a shell in a database. `bin/dev logs <service>` follows a log.
- `bin/dev down` stops the stack, `bin/dev reset` also drops the data, `bin/dev clean` gives back build disk space.
- YugabyteDB, a Kubernetes cluster (k3s) and an identity provider (Dex) start only when asked: `bin/test-yugabyte`, `bin/test-k8s`, `bin/run --idp`.

`bin/run` uses [`config/dev.yaml`](config/dev.yaml) and a service token it writes to `target/dev/service-token`; `bin/mcp-call` reads that token (`--list` shows the tools, `MCP_URL` and `DBMCP_TOKEN` point it elsewhere). To try the SSO login, `bin/run --idp` and sign in as `dev@example.com` / `dev-only-password`.

## Tests

| Command | Runs |
|---|---|
| `bin/test --unit [pattern]` | Unit and property tests, and `tests/it_offline`; no Docker |
| `bin/test --test it_db a:: b::` | Those modules of `tests/it_db/`, against the dev stack |
| `bin/test` | Everything on the dev stack |
| `bin/test-yugabyte` | The Postgres query path on YugabyteDB, for a change in `src/exec/pg/` |
| `bin/test-k8s` | The cluster and minting tools on k3s. After editing `tests/it_k8s/fixtures.yaml`, recreate its container: `docker compose -f docker-compose.dev.yml --profile k8s rm -sf target-k3s` |

Use these rather than raw `cargo test`: they wait for each other, so two suites never share the dev databases at once. After adding or removing a `#[serial_test::serial(world)]`, run `bin/regen-serial`.

Each script writes everything to a log under `target/logs/` and prints the first failure, then one verdict line. `--verbose` as the first argument streams it all. Exit **75** means that something it needs was missing or unhealthy and nothing was graded: fix that, not your change.

## Local quality gate matrix

`bin/check` checks the tools it needs, then runs `bin/ci`. It installs and publishes nothing. A job whose own tool is missing (python3, cargo-audit, Node) is reported `NOT RUN` and named in the verdict; the rest is still graded. CI runs the same commands on its own and more, so a green gate is good evidence, not a guarantee.

| CI | Locally |
|---|---|
| `fmt`, `clippy` | `bin/lint`: rustfmt, the check that actions are pinned to a SHA, clippy in both configurations, `bin/check-scrub-features` |
| `test`, `offline-tests` | `bin/test` |
| `audit` | `cargo audit`, no advisory ignored |
| `secret-scan` | `bin/secret-scan` |
| `public-tree` | `.github/scripts/public_tree.py` |
| website build | `npm run typecheck` and `npm run build` in `website/`, and the heading-anchor check |
| `scripts` | `tests/bin/*.test.sh`; the gate runs some of them |
| `yugabyte`, `k8s` | not in the gate: `bin/test-yugabyte`, `bin/test-k8s` |
| `deploy` | not in the gate: `bin/check-deploy` |
| `image-check`, `msrv` | not in the gate: `docker build .`, `cargo +<rust-version of Cargo.toml> check --locked` |

You rarely need the last three: `bin/dev status <path>...` says when, and `bin/check` prints what it left out.

`bin/setup --hooks` turns on two git hooks. `pre-commit` takes seconds: rustfmt, a scan for service tokens, shellcheck on staged scripts. `pre-push` takes minutes: clippy and `bin/test --unit`. Fix a failing hook rather than skip it.

## Several people or agents in one checkout

`bin/snapshot-check` checks `HEAD` plus only the files you name, in a build directory of your own, so someone else's half-done edit cannot break your run:

```bash
bin/snapshot-check --slot me --lib src/foo.rs                   # while editing: clippy, lib + bins
bin/snapshot-check --slot me src/foo.rs tests/it_db/foo_e2e.rs  # when done: clippy + unit tests
bin/snapshot-check --slot me src/foo.rs tests/it_db/foo_e2e.rs -- bin/test --test it_db foo_e2e::
```

A new test module needs only its own file listed, not `main.rs`. The scripts queue behind each other and say who they wait for; `DBMCP_NO_QUEUE=1` opts out, on a box of your own.

## Optional tools

- **bacon** (`cargo install --locked bacon`) re-runs clippy on save; `bacon unit`, `bacon test` and `bacon run` do the rest ([`bacon.toml`](bacon.toml)). It calls cargo outside the queue.
- **mold** makes linking the test binaries much faster on Linux. With mold and clang installed, in your own `~/.cargo/config.toml`, not the repository's:

  ```toml
  [target.x86_64-unknown-linux-gnu]
  linker = "clang"
  rustflags = ["-C", "link-arg=-fuse-ld=mold"]
  ```

- **Dev container** ([`.devcontainer/`](.devcontainer/)): a Rust workspace beside the same dev stack, on the host's network. It has no Docker inside: use `bin/test --unit` and `cargo run -- --config config/dev.yaml` there, and the scripts that drive Docker (`bin/dev`, `bin/run`, `bin/test`) on the host.

## How this project is maintained

db-mcp-gateway is AI-maintained. The [developerz.ai](https://developerz.ai) maintainer agent triages issues, reviews pull requests and lands dependency updates; every comment it posts is marked as coming from a bot. Its policy is [`.dz/maintainer/maintainer.yml`](.dz/maintainer/maintainer.yml). For you that means:

- **Issues.** A bug report needs steps, expected, actual and version. If the agent asks for one of them, it reminds you, then closes the issue after 60 days without an answer; answer on the closed issue and it reopens. Other issues quiet for 60 days get a comment before they are closed.
- **Pull requests.** A maintainer merges yours when CI is green and the review has nothing open. What a merge requires is the live ruleset: `gh api repos/developerz-ai/db-mcp-gateway/rulesets`. When the next move is yours (a red check, an open thread, a conflict) the agent pings you, and closes the PR after 60 days without a move. Push or reply and it picks the PR back up.
- **Commits are attributed to a GitHub account**, or the ruleset waits for an extra human approval.
- **A security-review PR** merges only once the review's security pass has nothing open.
- **A "no" comes early and with a reason**: the non-negotiable or the `non_goals` entry it ran into.
- **A human is asked** about security reports and licence questions, and decides when a breaking change (tool surface, error codes, config schema, audit shape) is released.

Releases are cut by the maintainer, about weekly when there is something to ship, with a `chore(release)` PR and a `v*` tag: [releasing](website/docs/deployment/releasing.md). There is no changelog file; the GitHub Release lists the merged PR titles.

## Getting help

Open an issue for a question or a design discussion, or a draft PR when you are stuck in one. Security: security@developerz.ai.

By contributing you agree that your contributions are licensed under the project's [MIT license](LICENSE).
