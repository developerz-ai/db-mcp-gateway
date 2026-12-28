<p align="center">
  <img src="https://raw.githubusercontent.com/developerz-ai/db-mcp-gateway/main/website/static/img/logo.png" alt="db-mcp-gateway" width="120">
</p>

<h1 align="center">db-mcp-gateway</h1>

<p align="center"><strong>Your AI agent needs to read the production database. The connection string is the one thing you cannot hand it.</strong></p>

<div align="center">

[![Maintained by developerz.ai](https://img.shields.io/badge/maintained%20by-developerz.ai-8a2be2.svg)](#ai-maintained)
[![CI](https://github.com/developerz-ai/db-mcp-gateway/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/developerz-ai/db-mcp-gateway/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/developerz-ai/db-mcp-gateway?sort=semver)](https://github.com/developerz-ai/db-mcp-gateway/releases/latest)
[![Image](https://img.shields.io/badge/image-ghcr.io-2496ED?logo=docker&logoColor=white)](https://github.com/developerz-ai/db-mcp-gateway/pkgs/container/db-mcp-gateway)
[![Rust](https://img.shields.io/badge/rust-%E2%89%A5%201.94.1-CE422B?logo=rust&logoColor=white)](https://www.rust-lang.org)
[![GitHub stars](https://img.shields.io/github/stars/developerz-ai/db-mcp-gateway?style=flat&logo=github)](https://github.com/developerz-ai/db-mcp-gateway/stargazers)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

</div>

<p align="center">English | <a href="README.zh-CN.md">简体中文</a></p>

**db-mcp-gateway is a self-hosted MCP server that stands between AI agents and your databases.** It holds the credentials, so no laptop, config file or prompt does. People sign in through your SSO, unattended agents use a service token. Every query is checked against permissions reviewed by pull request, and its audit row is committed before the answer goes out.

For teams whose engineers and agents need real data: the platform team hands out access without handing out a password, and security can see who asked what, and why ([use cases](website/docs/use-cases.md)). It reads PostgreSQL, YugabyteDB, MongoDB and Redis, and Kubernetes clusters under grants of their own.

## Try it

Docker is all you need. This starts a gateway with a small demo shop database, on `127.0.0.1` only:

```bash
git clone https://github.com/developerz-ai/db-mcp-gateway && cd db-mcp-gateway/examples/demo
docker compose up -d --wait
docker compose run --rm ready   # prints the `claude mcp add` line to paste
```

Then ask Claude for the 5 latest orders. The [quickstart](website/docs/deployment/quickstart.md#run-it-locally) shows the same with `curl`, the audit row it leaves, the browser login, and how to add a database of your own.

## Connect an agent

Your team already runs a gateway? Then this is the whole setup:

```bash
claude mcp add --transport http --scope project db-gateway https://db.internal.acme.com/mcp
```

Run `/mcp` in Claude Code to sign in through the browser, and ask. No password, no token to paste. Step by step: [your first query](website/docs/usage/first-query.md).

- **Cursor, VS Code, Codex and others:** [other clients](website/docs/usage/other-agents.md)
- **CI jobs and agent fleets:** [service tokens](website/docs/usage/headless-agents.md)
- **Every project at once:** the `db-gateway` plugin for Claude Code teaches agents to use the gateway before `psql`, `kubectl exec` or a DSN ([make every agent use it](website/docs/usage/prefer-the-gateway.md))

## The denial is the product

<p align="center">
  <img src="https://raw.githubusercontent.com/developerz-ai/db-mcp-gateway/main/website/static/img/denial-demo.gif" alt="Live demo: service:demo reads two customers, then the same account's INSERT is refused as forbidden_sql. Both calls are saved as audit_calls rows before the reply goes out." width="720">
</p>

## What it does

- **MCP tool surface.** `list_servers`, `list_databases`, `describe_schema`, `sample_table`, `run_query`, `advance_fence`, `explain`, `get_query_history`, `table_stats`, `db_activity`, `cancel_query`, `whoami`; for clusters, under grants of their own, `k8s_get`, `k8s_logs`, `k8s_events`, `k8s_top`, `rollout_status`, `logs_query`, `metrics_query`, `job_run`, `k8s_restart`; and to mint credentials `mint_kube_token`, `mint_secret`. A refused or failed call says what to do next.
- **Credentials never leave the gateway.** No tool, error, log line or admin endpoint returns one.
- **A name on every query.** Any OIDC provider (Okta, Entra ID, Keycloak, Zitadel and others) for people, `service:<name>` for unattended agents.
- **Read-only by default.** A least-privilege role per database, a read-only transaction and a statement guard. Writes need a grant and a second role; schema changes are never possible.
- **Permissions as code.** Group × server × database × action in YAML, with `require_reason`, `row_limit` and `statement_timeout_ms` per grant. No admin web UI, by design.
- **Synchronous audit.** Identity, SQL, reason, row count, duration, outcome. If the row cannot be written, the call fails.
- **Clusters behind the same door.** Logs, events, rollouts, metrics, a restart or a listed CronJob, granted by namespace ([clusters and minting](website/docs/initial-idea/15-clusters-and-minting.md)).

[All features](website/docs/features.md) · [What it will not do](website/docs/initial-idea/10-non-goals.md) · [Against the alternatives](website/docs/comparison.md) · [Measured overhead](website/docs/benchmarks.md)

## Supported databases

| Database | An agent can | `sql` is |
|---|---|---|
| **PostgreSQL** | read; write under a `query_write` grant | one SQL statement |
| **YugabyteDB** (YSQL, as `kind: postgres`) | the same, [CI-tested](website/docs/usage/multi-db.md#yugabytedb) | one SQL statement |
| **MongoDB** | read | a JSON command document |
| **Redis, Dragonfly, Valkey, KeyDB** (`kind: redis`) | read | a JSON array, `["HGETALL","user:1"]` |
| **MySQL, SQL Server** | nothing yet: refused at boot, so that a wrong config fails the deploy and not a user | |

What differs between them: [multi-DB targets](website/docs/usage/multi-db.md).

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

## AI-maintained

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
