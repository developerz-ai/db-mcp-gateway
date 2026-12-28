<p align="center">
  <img src="https://raw.githubusercontent.com/developerz-ai/db-mcp-gateway/main/website/static/img/logo.png" alt="db-mcp-gateway" width="120">
</p>

<h1 align="center">db-mcp-gateway</h1>

<p align="center"><strong>你的 AI agent 需要读生产数据库。但连接串是唯一不能交给它的东西。</strong></p>

<div align="center">

[![Maintained by developerz.ai](https://img.shields.io/badge/maintained%20by-developerz.ai-8a2be2.svg)](#由-ai-维护)
[![CI](https://github.com/developerz-ai/db-mcp-gateway/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/developerz-ai/db-mcp-gateway/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/developerz-ai/db-mcp-gateway?sort=semver)](https://github.com/developerz-ai/db-mcp-gateway/releases/latest)
[![Image](https://img.shields.io/badge/image-ghcr.io-2496ED?logo=docker&logoColor=white)](https://github.com/developerz-ai/db-mcp-gateway/pkgs/container/db-mcp-gateway)
[![Rust](https://img.shields.io/badge/rust-%E2%89%A5%201.94.1-CE422B?logo=rust&logoColor=white)](https://www.rust-lang.org)
[![GitHub stars](https://img.shields.io/github/stars/developerz-ai/db-mcp-gateway?style=flat&logo=github)](https://github.com/developerz-ai/db-mcp-gateway/stargazers)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

</div>

<p align="center"><a href="README.md">English</a> | 简体中文</p>

**db-mcp-gateway 是一个自托管的 MCP server，位于 AI agent 和你们的数据库之间。** 凭据由它保管，笔记本、配置文件和提示词里都不会出现。人通过你们的 SSO 登录，无人值守的 agent 使用服务令牌。每条查询都按经过 pull request 评审的权限检查，审计记录在返回结果之前就已提交。

适合工程师和 agent 都需要真实数据的团队：平台团队开放访问而不必交出密码，安全团队能看到谁查了什么、为什么查（[使用场景](website/docs/use-cases.md)）。它可以读取 PostgreSQL、YugabyteDB、MongoDB 和 Redis，也可以在单独授权下读取 Kubernetes 集群。

## 试用

只需要 Docker。下面的命令会启动一个网关和一个小型演示商店数据库，只监听 `127.0.0.1`：

```bash
git clone https://github.com/developerz-ai/db-mcp-gateway && cd db-mcp-gateway/examples/demo
docker compose up -d --wait
docker compose run --rm ready   # 打印可直接粘贴的 `claude mcp add` 命令
```

然后让 Claude 查询最近的 5 个订单。[快速上手](website/docs/deployment/quickstart.md#run-it-locally)里有用 `curl` 完成同样操作的方法、它留下的审计记录、浏览器登录，以及如何接入你自己的数据库。

## 接入 agent

团队已经部署了网关？那么全部配置就是这一步：

```bash
claude mcp add --transport http --scope project db-gateway https://db.internal.acme.com/mcp
```

在 Claude Code 里运行 `/mcp`，通过浏览器登录，然后直接提问。没有密码，也不用粘贴 token。完整步骤：[第一条查询](website/docs/usage/first-query.md)。

- **Cursor、VS Code、Codex 等：**[其他客户端](website/docs/usage/other-agents.md)
- **CI 任务和 agent 集群：**[服务令牌](website/docs/usage/headless-agents.md)
- **一次覆盖所有项目：**Claude Code 插件 `db-gateway` 让 agent 优先使用网关，而不是 `psql`、`kubectl exec` 或 DSN（[让每个 agent 都走网关](website/docs/usage/prefer-the-gateway.md)）

## 拒绝本身就是产品

<p align="center">
  <img src="https://raw.githubusercontent.com/developerz-ai/db-mcp-gateway/main/website/static/img/denial-demo.gif" alt="本地演示：service:demo 读取两位客户，随后同一账号的 INSERT 被判为 forbidden_sql 并拒绝；两次调用都在响应返回之前写入了 audit_calls 记录。" width="720">
</p>

## 功能

- **MCP 工具集**：`list_servers`、`list_databases`、`describe_schema`、`sample_table`、`run_query`、`advance_fence`、`explain`、`get_query_history`、`table_stats`、`db_activity`、`cancel_query`、`whoami`；集群相关、各自需要单独授权的有 `k8s_get`、`k8s_logs`、`k8s_events`、`k8s_top`、`rollout_status`、`logs_query`、`metrics_query`、`job_run`、`k8s_restart`；用于签发凭据的有 `mint_kube_token`、`mint_secret`。调用被拒绝或失败时，会说明下一步该怎么做。
- **凭据永远不离开网关**：没有任何工具、错误信息、日志或管理端点会返回它。
- **每条查询都有归属**：人通过任何 OIDC 身份提供商登录（Okta、Entra ID、Keycloak、Zitadel 等），无人值守的 agent 记为 `service:<name>`。
- **默认只读**：每个数据库一个最小权限角色、只读事务和语句检查。写入需要授权和第二个角色；schema 永远不能修改。
- **权限即代码**：在 YAML 里按 组 × 服务器 × 数据库 × 操作 配置，每条授权可以带 `require_reason`、`row_limit` 和 `statement_timeout_ms`。刻意不提供网页管理界面。
- **同步审计**：身份、SQL、理由、行数、耗时、结果。审计写不进去，调用就失败。
- **集群也走同一个入口**：日志、事件、发布状态、指标、重启，或启动列出的 CronJob，按 namespace 授权（[集群与签发](website/docs/initial-idea/15-clusters-and-minting.md)）。

[全部功能](website/docs/features.md) · [它不做什么](website/docs/initial-idea/10-non-goals.md) · [与其他方案对比](website/docs/comparison.md) · [实测开销](website/docs/benchmarks.md)

## 支持的数据库

| 数据库 | agent 可以 | `sql` 的内容 |
|---|---|---|
| **PostgreSQL** | 读取；有 `query_write` 授权时可写 | 一条 SQL 语句 |
| **YugabyteDB**（YSQL，以 `kind: postgres` 接入） | 同上，[经 CI 测试](website/docs/usage/multi-db.md#yugabytedb) | 一条 SQL 语句 |
| **MongoDB** | 读取 | JSON 命令文档 |
| **Redis、Dragonfly、Valkey、KeyDB**（`kind: redis`） | 读取 | JSON 数组，`["HGETALL","user:1"]` |
| **MySQL、SQL Server** | 暂不支持：启动时直接拒绝，配置写错在部署时就能发现，不用等用户撞上 | |

各数据库的差异见[多数据库目标](website/docs/usage/multi-db.md)。

## 部署

**v2.10.1 — 稳定版。** 一个镜像、一个 YAML 文件，再加一个存放网关自身状态的 Postgres：

```bash
docker pull ghcr.io/developerz-ai/db-mcp-gateway:2.10.1
```

镜像公开，支持 `linux/amd64` 和 `linux/arm64`。发布的就是 CI 构建并测试过的那个镜像，并用 cosign 签名。生产环境请固定版本号；`:latest` 始终指向最新版本（[版本与签名](website/docs/deployment/releasing.md)）。从 1.x 升级：[升级指南](website/docs/deployment/upgrading-to-2.md)。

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

## 文档

同样的内容，网站上更方便浏览：[developerz-ai.github.io/db-mcp-gateway](https://developerz-ai.github.io/db-mcp-gateway/)（英文）。

| 如果你… | 请读 |
|---|---|
| 要部署它 | [快速上手](website/docs/deployment/quickstart.md#deploy-it-for-a-team)或 [Kubernetes](website/docs/deployment/kubernetes.md)，然后是[目标库角色](website/docs/deployment/target-roles.md)和你们的[身份提供商](website/docs/deployment/idp/okta.md) |
| 要运维它 | [配置参考](website/docs/deployment/config-reference.md)、[运维](website/docs/deployment/operations.md)、[CLI](website/docs/deployment/cli.md)、[日志](website/docs/deployment/logging.md)、[admin API](website/docs/deployment/admin-api.md) |
| 要使用它 | [第一条查询](website/docs/usage/first-query.md)、[Claude Code](website/docs/usage/claude-code.md)、[全部工具和错误码](website/docs/initial-idea/03-mcp-tools.md) |
| 想了解它的原理 | [概览](website/docs/initial-idea/01-overview.md)、[架构](website/docs/initial-idea/02-architecture.md)、[权限](website/docs/initial-idea/06-permissions.md) |
| 想知道计划中的功能 | [路线图](website/docs/initial-idea/11-roadmap.md) |
| 发现了漏洞 | [SECURITY.md](SECURITY.md)，请私下报告 |
| 想参与开发 | [CONTRIBUTING.md](CONTRIBUTING.md) |

## 由 AI 维护

db-mcp-gateway 由 AI 维护：由 [developerz.ai](https://developerz.ai) 负责，方式和人类维护者照看开源项目一样。这个 agent 以 `developerz-ai[bot]` 的身份公开工作，发出的每条评论都会标明是 bot 发的。它的策略提交在 [`.dz/maintainer/maintainer.yml`](.dz/maintainer/maintainer.yml) 中，并受 [`CLAUDE.md`](CLAUDE.md) 约束：任何一条策略都不能放宽不可妥协的规则（non-negotiable）。

- **issue** 会被分诊，确认是真 bug 的会修复并发版。**pull request** 会被评审、推动到全部检查通过并合并；涉及认证、权限、审计或查询执行的，要先通过安全审查。
- **会拒绝：**削弱不可妥协规则的改动（并引用规则原文），以及外部人员对镜像发布流水线的改动。
- **由人来决定：**破坏性变更和新功能。

## Star 历史

<a href="https://star-history.com/#developerz-ai/db-mcp-gateway&Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=developerz-ai/db-mcp-gateway&type=Date&theme=dark">
    <img alt="developerz-ai/db-mcp-gateway 的 Star 历史" src="https://api.star-history.com/svg?repos=developerz-ai/db-mcp-gateway&type=Date" width="600">
  </picture>
</a>

## 许可证

MIT。详见 [`LICENSE`](LICENSE)。

[![db-mcp-gateway on Glama](https://glama.ai/mcp/servers/developerz-ai/db-mcp-gateway/badges/score.svg)](https://glama.ai/mcp/servers/developerz-ai/db-mcp-gateway)
