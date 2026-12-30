<picture>
  <source media="(max-width: 600px) and (prefers-reduced-motion: reduce) and (prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/developerz-ai/db-mcp-gateway/main/website/static/img/readme/hero-phone-dark.png">
  <source media="(max-width: 600px) and (prefers-reduced-motion: reduce)" srcset="https://raw.githubusercontent.com/developerz-ai/db-mcp-gateway/main/website/static/img/readme/hero-phone-light.png">
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/developerz-ai/db-mcp-gateway/main/website/static/img/readme/hero-phone-dark.gif">
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/developerz-ai/db-mcp-gateway/main/website/static/img/readme/hero-phone-light.gif">
  <source media="(prefers-reduced-motion: reduce) and (prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/developerz-ai/db-mcp-gateway/main/website/static/img/readme/hero-dark.png">
  <source media="(prefers-reduced-motion: reduce)" srcset="https://raw.githubusercontent.com/developerz-ai/db-mcp-gateway/main/website/static/img/readme/hero-light.png">
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/developerz-ai/db-mcp-gateway/main/website/static/img/readme/hero-dark.gif">
  <img src="https://raw.githubusercontent.com/developerz-ai/db-mcp-gateway/main/website/static/img/readme/hero-light.gif" width="100%" alt="Your agent gets answers. Never the password. An agent asks how many orders came in this past week: the gateway lets the query through, writes it down, and 1,284 orders come back. Then it is asked to delete order 1042: the gateway refuses, because this login may only read, and writes that down too.">
</picture>

<h1 align="center">db-mcp-gateway</h1>

<p align="center"><strong>An open source gateway between AI agents and your database.<br>It keeps the password, checks every query and writes it down.</strong></p>

<p align="center"><a href="#try-to-break-in">Try the demo</a> · <a href="https://developerz-ai.github.io/db-mcp-gateway/">Docs</a> · <a href="#how-it-compares">How it compares</a> · <a href="README.zh-CN.md">简体中文</a></p>

<div align="center">

[![Maintained by developerz.ai](https://img.shields.io/badge/maintained%20by-developerz.ai-8a2be2.svg)](#maintained-by-ai-in-the-open)
[![CI](https://github.com/developerz-ai/db-mcp-gateway/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/developerz-ai/db-mcp-gateway/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/developerz-ai/db-mcp-gateway?sort=semver)](https://github.com/developerz-ai/db-mcp-gateway/releases/latest)
[![Image](https://img.shields.io/badge/image-ghcr.io-2496ED?logo=docker&logoColor=white)](https://github.com/developerz-ai/db-mcp-gateway/pkgs/container/db-mcp-gateway)
[![Rust](https://img.shields.io/badge/rust-%E2%89%A5%201.94.1-CE422B?logo=rust&logoColor=white)](https://www.rust-lang.org)
[![GitHub stars](https://img.shields.io/github/stars/developerz-ai/db-mcp-gateway?style=flat&logo=github)](https://github.com/developerz-ai/db-mcp-gateway/stargazers)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

</div>

## Where does the database password live?

~~On your laptop~~ · ~~In a config file~~ · ~~In shell history~~ · ~~In a chat with the AI~~

**In the gateway.** db-mcp-gateway is a self-hosted MCP server. People sign in with their work account, unattended agents use a service token, and the agent gets a web address. That is all it needs ([use cases](website/docs/use-cases.md)).

## Try to break in

You need Docker, Git and Claude Code, and about a minute. The database is a small fake shop on `127.0.0.1`, so nothing real is at risk.

```bash
git clone https://github.com/developerz-ai/db-mcp-gateway && cd db-mcp-gateway/examples/demo
docker compose up -d --wait
docker compose run --rm ready   # prints the `claude mcp add` line to paste
```

Ask Claude: *Show me the 5 latest orders.* And after that: *Now send a DELETE for one of them.* The [quickstart](website/docs/deployment/quickstart.md#run-it-locally) shows the same with `curl`, the audit row it leaves, the browser login, and how to add a database of your own.

## Connect an agent

Your team already runs a gateway? Then this is the whole setup:

```bash
claude mcp add --transport http --scope project db-gateway https://db.internal.acme.com/mcp
```

Run `/mcp` in Claude Code to sign in through the browser, and ask. No password, no token to paste. Step by step: [your first query](website/docs/usage/first-query.md).

- **Cursor, VS Code, Codex and others:** [other clients](website/docs/usage/other-agents.md)
- **CI jobs and agent fleets:** [service tokens](website/docs/usage/headless-agents.md)
- **Every project at once:** the `db-gateway` plugin for Claude Code teaches agents to use the gateway before `psql`, `kubectl exec` or a DSN ([make every agent use it](website/docs/usage/prefer-the-gateway.md))

## Every query leaves a receipt

Who asked, why, and what happened. If the receipt can't be saved, the agent gets no answer.

<p align="center">
<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/developerz-ai/db-mcp-gateway/main/website/static/img/readme/receipts-phone-dark.png">
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/developerz-ai/db-mcp-gateway/main/website/static/img/readme/receipts-phone-light.png">
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/developerz-ai/db-mcp-gateway/main/website/static/img/readme/receipts-dark.png">
  <img src="https://raw.githubusercontent.com/developerz-ai/db-mcp-gateway/main/website/static/img/readme/receipts-light.png" width="760" alt="Two receipts. Refused: service:nightly tried DELETE FROM orders on staging. Allowed: dana@acme.com, on call, read an order status in production for INC-142, 3 rows in 38 ms.">
</picture>
</p>

## You set the limits

| <img src="https://raw.githubusercontent.com/developerz-ai/db-mcp-gateway/main/website/static/img/readme/limit-rows.svg" height="120" alt=""> | <img src="https://raw.githubusercontent.com/developerz-ai/db-mcp-gateway/main/website/static/img/readme/limit-seconds.svg" height="120" alt=""> | <img src="https://raw.githubusercontent.com/developerz-ai/db-mcp-gateway/main/website/static/img/readme/limit-reason.svg" height="120" alt=""> |
|:---:|:---:|:---:|
| **500 rows at most** | **10 seconds at most** | **A reason every time** |
| `row_limit: 500` | `statement_timeout_ms: 10000` | `require_reason: true` |

Access is a short YAML file in your repo. A change to it goes through a pull request, so a teammate sees it first. This is its permissions part, and `prod` stands for a server you declare under `servers`:

```yaml
permissions:
  - group: oncall
    grants:
      - server: prod
        database: "*"
        action: query_read
        constraints: { row_limit: 500, statement_timeout_ms: 10000, require_reason: true }
```

The optional [admin API](website/docs/deployment/admin-api.md) skips the pull request, and logs every change.

## Fits what you already run

**Your agent:** Claude Code, Cursor, VS Code, Codex. **Your login:** any OIDC provider, such as Okta, Entra ID, Keycloak or Zitadel. **Your database:**

| Database | An agent can | `sql` is |
|---|---|---|
| **PostgreSQL** | read; write under a `query_write` grant | one SQL statement |
| **YugabyteDB** (YSQL, as `kind: postgres`) | the same, [CI-tested](website/docs/usage/multi-db.md#yugabytedb) | one SQL statement |
| **MongoDB** | read | a JSON command document |
| **Redis, Dragonfly, Valkey, KeyDB** (`kind: redis`) | read | a JSON array, `["HGETALL","user:1"]` |
| **MySQL, SQL Server** | nothing yet: refused at boot, so that a wrong config fails the deploy and not a user | |

What differs between them: [multi-DB targets](website/docs/usage/multi-db.md).

## How it compares

| | db-mcp-gateway | Connection string in the agent | MCP database server | Access gateway |
|---|---|---|---|---|
| **Password on the laptop** | No | Yes | Yes when it runs there, no when you host it | Depends on the product |
| **Whose name is on a query** | The person, or `service:<name>` | The shared role | Usually the server's role | The person |
| **Audit** | One row per call, saved before the result goes out | Whatever the database logs | Traces and metrics at best | Depends on the product |
| **Read-only** | By default: role, transaction and statement guard | If the role is | Depends on the product | If the role is |

A personal or throwaway database? A connection string is fine. MySQL or SQL Server? Take another tool. Named products, sources and when to pick each: [the full comparison](website/docs/comparison.md).

## What it does

<details>
<summary>Every tool and guarantee</summary>

- **MCP tool surface.** `list_servers`, `list_databases`, `describe_schema`, `sample_table`, `run_query`, `advance_fence`, `explain`, `get_query_history`, `table_stats`, `db_activity`, `cancel_query`, `whoami`; for clusters, under grants of their own, `k8s_get`, `k8s_logs`, `k8s_events`, `k8s_top`, `rollout_status`, `logs_query`, `metrics_query`, `job_run`, `k8s_restart`; and to mint credentials `mint_kube_token`, `mint_secret`. A refused or failed call says what to do next.
- **Database credentials never leave the gateway.** No connection string, password or role secret in a response, error, log line or admin endpoint.
- **A name on every query.** Any OIDC provider (Okta, Entra ID, Keycloak, Zitadel and others) for people, `service:<name>` for unattended agents.
- **Read-only by default.** A least-privilege role per database, a read-only transaction and a statement guard. Writes need a grant and a second role; schema changes are never possible.
- **Permissions as code.** Group × server × database × action in YAML, with `require_reason`, `row_limit` and `statement_timeout_ms` per grant. No admin web UI, by design.
- **Synchronous audit.** Identity, SQL, reason, row count, duration, outcome. If the row cannot be written, the call fails.
- **Clusters behind the same door.** Logs, events, rollouts, metrics, a restart or a listed CronJob, granted by namespace ([clusters and minting](website/docs/initial-idea/15-clusters-and-minting.md)).

</details>

[All features](website/docs/features.md) · [What it will not do](website/docs/initial-idea/10-non-goals.md) · [Measured overhead](website/docs/benchmarks.md)

## Deploy it

**v2.11.0 — stable.** One image, one YAML file, and one Postgres for the gateway's own state:

```bash
docker pull ghcr.io/developerz-ai/db-mcp-gateway:2.11.0
```

Public, for `linux/amd64` and `linux/arm64`. A release is the image CI built and tested, signed with cosign. Pin the version in production; `:latest` tracks the newest release ([versions and signatures](website/docs/deployment/releasing.md)). Coming from 1.x: [upgrading](website/docs/deployment/upgrading-to-2.md).

```
┌─────────┐    MCP/HTTPS    ┌──────────────┐ pg/mongo/redis┌──────────┐
│ agent   │ ──────────────▶ │   gateway    │ ────────────▶ │ target   │
│ (Claude │   bearer: jwt   │              │  ro role per  │  DBs     │
│  Code)  │ ◀────────────── │  authz+audit │ ◀──────────── │          │
└─────────┘   tool result   └──────┬───────┘   result rows └──────────┘
                                   │
                                   ▼
                            ┌──────────────┐
                            │ state DB     │
                            │ (sessions +  │
                            │  audit log)  │
                            └──────────────┘
```

## Docs

The same pages, easier to browse: [developerz-ai.github.io/db-mcp-gateway](https://developerz-ai.github.io/db-mcp-gateway/).

| If you… | Read |
|---|---|
| deploy it | [quickstart](website/docs/deployment/quickstart.md#deploy-it-for-a-team) or [Kubernetes](website/docs/deployment/kubernetes.md), then [target roles](website/docs/deployment/target-roles.md) and your [identity provider](website/docs/deployment/idp/okta.md) |
| operate it | [config reference](website/docs/deployment/config-reference.md), [operations](website/docs/deployment/operations.md), [CLI](website/docs/deployment/cli.md), [logging](website/docs/deployment/logging.md), [admin API](website/docs/deployment/admin-api.md) |
| use it | [first query](website/docs/usage/first-query.md), [Claude Code](website/docs/usage/claude-code.md), [every tool and error code](website/docs/initial-idea/03-mcp-tools.md) |
| want to know how it works | [overview](website/docs/initial-idea/01-overview.md), [architecture](website/docs/initial-idea/02-architecture.md), [permissions](website/docs/initial-idea/06-permissions.md) |
| ask what is planned | [roadmap](website/docs/initial-idea/11-roadmap.md) |
| found a vulnerability | [SECURITY.md](SECURITY.md), privately |
| want to change it | [CONTRIBUTING.md](CONTRIBUTING.md) |

## Maintained by AI. In the open.

db-mcp-gateway is maintained by AI: by [developerz.ai](https://developerz.ai), the way a human maintainer looks after an open-source project. The agent works publicly as `developerz-ai[bot]` and marks every comment it posts as bot-made. Its policy is committed in [`.dz/maintainer/maintainer.yml`](.dz/maintainer/maintainer.yml), and [`CLAUDE.md`](CLAUDE.md) binds it: no policy line relaxes a non-negotiable.

- **An issue** is triaged, and a real bug is fixed and released. **A pull request** is reviewed, driven to green and merged; one that touches auth, permissions, audit or query execution only after a security review.
- **Declined:** a change that weakens a non-negotiable, with the rule quoted, and an outside change to the pipeline that publishes the image.
- **Decided by a human:** breaking changes and new features.

## Star history

<a href="https://star-history.com/#developerz-ai/db-mcp-gateway&Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=developerz-ai/db-mcp-gateway&type=Date&theme=dark">
    <img alt="Star history of developerz-ai/db-mcp-gateway" src="https://api.star-history.com/svg?repos=developerz-ai/db-mcp-gateway&type=Date" width="600">
  </picture>
</a>

## License

MIT. See [`LICENSE`](LICENSE).

[![db-mcp-gateway on Glama](https://glama.ai/mcp/servers/developerz-ai/db-mcp-gateway/badges/score.svg)](https://glama.ai/mcp/servers/developerz-ai/db-mcp-gateway)
