[English](README.md) | 简体中文

<p align="center">
  <img src="https://raw.githubusercontent.com/developerz-ai/db-mcp-gateway/main/website/static/img/logo.png" alt="db-mcp-gateway" width="200">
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

把数据库 URL 交给 agent，这个凭据就会出现在笔记本电脑上、配置文件里、shell 历史里，以及 agent 随手回显出来的任何地方。要轮换它，就得先把每一份副本都找出来。而且它跑的每一条查询，都记不到任何人名下。

**db-mcp-gateway 替你保管凭据。** 它是一个自托管的 MCP server，团队部署一次即可。开发者只要把 agent 指向一个 URL。网关通过你们现有的 SSO 验证人，通过服务令牌验证无人值守的 agent，按经过 pull request 评审的权限逐条检查查询，并在返回任何结果之前，先提交一条只追加（append-only）的审计记录。

## 拒绝本身就是产品

<p align="center">
  <img src="https://raw.githubusercontent.com/developerz-ai/db-mcp-gateway/main/website/static/img/denial-demo.gif" alt="真实运行的网关：query_read 组里的 service:demo-bot 读取 customers，随后同一账号的 INSERT 被判为 forbidden_sql 并拒绝；两次调用都在响应返回之前写入了 audit_calls 记录。" width="720">
</p>

## 试用

只需要 Docker。下面的命令会启动一个网关和一个小型演示商店数据库，只监听 `127.0.0.1`：

```bash
git clone https://github.com/developerz-ai/db-mcp-gateway && cd db-mcp-gateway/examples/demo
docker compose up -d --wait
docker compose run --rm ready   # 打印可直接粘贴的 `claude mcp add` 命令
```

然后让 Claude 查询最近的 5 个订单。[快速上手](website/docs/deployment/quickstart.md#run-it-locally)里有用 `curl` 完成同样操作的方法、它留下的审计记录、浏览器登录，以及如何接入你自己的数据库。

## 安装

**v2.10.0 — 稳定版，已在生产环境使用。** 从 1.x 升级请看 [`website/docs/deployment/upgrading-to-2.md`](website/docs/deployment/upgrading-to-2.md)。一个镜像、一个 YAML 文件，再加一个存放网关自身状态的 Postgres：

```bash
docker pull ghcr.io/developerz-ai/db-mcp-gateway:2.10.0
```

镜像公开发布在 GHCR，拉取无需认证。支持多架构（`linux/amd64`、`linux/arm64`）；发布的就是 CI 构建并测试过的那个镜像，并用 cosign 签名。`:latest` 始终指向最新版本；生产环境请固定版本号。兼容性策略见 [`website/docs/deployment/releasing.md`](website/docs/deployment/releasing.md)，部署见 [`website/docs/deployment/quickstart.md`](website/docs/deployment/quickstart.md)。

客户端的配置就这么一步：

```bash
claude mcp add --transport http db-gateway --scope project https://db.internal.acme.com/mcp
```

第一次调用会在真实浏览器里触发 SSO 登录：没有内嵌 webview，也不用手动粘贴 token。完整走一遍流程请看 [`website/docs/usage/first-query.md`](website/docs/usage/first-query.md)；使用其他 MCP 客户端请看 [`website/docs/usage/other-agents.md`](website/docs/usage/other-agents.md)。

---

## 三大支柱

| 支柱 | 含义 |
|---|---|
| **凭据永远不离开网关** | 笔记本上永远不会有数据库 URL。没有任何工具会返回它，也没有任何一行日志包含它。 |
| **端到端的身份** | 查询从 SSO 用户或 `service:<name>` 服务账号身份，经权限追溯到审计记录。 |
| **配置即代码** | 权限写在 YAML 里，通过 PR 评审。刻意不提供带内（in-band）管理界面。 |

---

## 支持的数据库

“MySQL” 在这里指两件互不相关的事，所以放在同一张表里一次说清。**查询目标**（query target）是 agent 能通过网关读取的数据库。**权限存储**（permissions store）是网关存放自身授权元数据的地方，agent 永远碰不到它。

| | PostgreSQL | YugabyteDB (YSQL) | MongoDB | Redis / Dragonfly / Valkey | MySQL | MSSQL |
|---|---|---|---|---|---|---|
| **查询目标**：agent 可以查询 | 支持 | 支持，以 `kind: postgres` 接入，[经 CI 测试](website/docs/usage/multi-db.md#yugabytedb) | 支持，只读 | 支持，只读（`kind: redis`；Redis 和 Dragonfly 经 CI 测试） | 不支持，[启动时拒绝](website/docs/usage/multi-db.md) | 不支持，启动时拒绝 |
| **权限存储**：网关自身的状态 | 支持 | 未测试 | 不支持，设计如此 | 不支持，设计如此 | 仅支持 resolver 路径，[没有 admin API](website/docs/deployment/admin-api.md) | 不支持 |

`server.kind` 设为 `mysql` 或 `mssql` 时，网关会直接拒绝启动，而不是正常启动后让每条查询都失败。这样配置写错在部署时就能发现，不用等用户撞上。MySQL 和 MSSQL 的查询适配器已列入路线图。写入（`query_write`）只在 Postgres 协议的目标上提供；Mongo 和 Redis 无论授权如何都保持只读，Redis 的 key 范围限制由 ACL 用户负责（[multi-db](website/docs/usage/multi-db.md)）。

**性能：** 实测数据和测试工具（harness，可在自己的硬件上重复测量）见 [website/docs/benchmarks.md](website/docs/benchmarks.md)，原始运行记录在 [`benchmarks/results/`](benchmarks/results/) 下。

---

## 功能

- **MCP 工具集**：`list_servers`、`list_databases`、`describe_schema`、`sample_table`、`run_query`、`advance_fence`、`explain`、`get_query_history`、`table_stats`、`db_activity`、`cancel_query`、`whoami`；集群相关、各自需要单独授权的有 `k8s_get`、`k8s_logs`、`k8s_events`、`k8s_top`、`rollout_status`、`logs_query`、`metrics_query`、`job_run`；用于签发凭据的有 `mint_kube_token`、`mint_secret`（[spec 15](website/docs/initial-idea/15-clusters-and-minting.md)）。`run_query` 在 PostgreSQL 和 YugabyteDB 上接收 SQL，在 MongoDB 上接收 JSON 命令文档，在 Redis 和 Dragonfly 上接收 JSON argv 数组（`["HGETALL","user:1"]`）。
- **OIDC SSO**：支持任何符合 OIDC 标准的身份提供商（IdP），例如 Okta、Google Workspace、Entra、Authentik、Keycloak。agent 通过浏览器流程登录。
- **默认只读，写入按授权单独开启**：每个数据库使用最小权限的角色；`query_write` 授权允许写数据（INSERT/UPDATE/DELETE），但从不允许改 schema。语句超时和行数上限在数据库层*和*网关层同时生效。
- **权限写在 YAML 里**：按 组 × 服务器 × 数据库 × 操作 配置，每条授权可以带约束（`require_reason`、`row_limit`、`statement_timeout_ms`）。表和 schema 级别的范围限制由目标库的角色负责，不归授权管。权限通过 PR 评审，git 本身就提供完整的变更历史。
- **同步审计日志**：记录身份、SQL、提供的理由、行数、耗时和结果。审计写入在响应发出*之前*提交；写入失败，请求就失败。日志保存在网关的 Postgres 里，TTL 可配置，每小时清理一次；也可以选配 `stdout`/`syslog` 流式输出，接入现有的日志管道或 SIEM。归档到对象存储和 OTLP 流式输出属于[路线图第 4 阶段](website/docs/initial-idea/11-roadmap.md)，尚未发布。
- **部署很朴素**：`docker pull`、一个 YAML 文件，再加一个存放网关自身状态的 Postgres。agent 查询的数据库就是你们现有的数据库。不需要额外运维 agent 运行时、查询构建器或凭据保险库。

[完整功能文档 →](website/docs/features.md)

---

## 适用人群

| 如果你是… | 你能得到 |
|---|---|
| **平台 / SRE** | 让 agent 访问数据库而不暴露凭据，撤销权限只需一个地方 |
| **后端开发者** | 调试时能查生产库，笔记本上没有密码，每条查询都记在你名下 |
| **数据 / 分析工程师** | 借助 agent，通过统一入口访问支持的目标库，资源限制已经生效 |
| **安全 / 合规** | 每条查询都有审计身份归属；适用的授权设置 `require_reason` 时必须提供理由，还有一条不用你自己搭的审计链路 |

[详细使用场景 →](website/docs/use-cases.md)

---

## 工作原理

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

---

## 文档

| 如果你… | 请读 |
|---|---|
| 想了解这是什么 | [`website/docs/initial-idea/01-overview.md`](website/docs/initial-idea/01-overview.md) |
| 是开发者，所在组织已经部署了它 | [`website/docs/usage/first-query.md`](website/docs/usage/first-query.md)（5 分钟上手）→ [`website/docs/usage/claude-code.md`](website/docs/usage/claude-code.md)（参考） |
| 运行无人值守的 agent | [`website/docs/usage/headless-agents.md`](website/docs/usage/headless-agents.md)（服务令牌，以及应写进 agent 提示词的规则） |
| 是负责部署的平台 / SRE | [`website/docs/deployment/quickstart.md`](website/docs/deployment/quickstart.md) → [IdP 指南](website/docs/deployment/idp/okta.md)、[目标库角色](website/docs/deployment/target-roles.md)、[运维](website/docs/deployment/operations.md) |
| 要把它接入非 Claude 的 MCP 客户端 | [`website/docs/usage/other-agents.md`](website/docs/usage/other-agents.md) |
| 要发布新版本 | [`website/docs/deployment/releasing.md`](website/docs/deployment/releasing.md) |
| 想知道它*不*做什么 | [`website/docs/initial-idea/10-non-goals.md`](website/docs/initial-idea/10-non-goals.md) |
| 想看哪些已实现、哪些还在计划中 | [`website/docs/initial-idea/11-roadmap.md`](website/docs/initial-idea/11-roadmap.md) |
| 关心性能 | [`website/docs/benchmarks.md`](website/docs/benchmarks.md) |
| 想和其他方案对比 | [`website/docs/comparison.md`](website/docs/comparison.md) |

---

## 技术栈

| 方面 | 选型 |
|---|---|
| 语言 | Rust（stable） |
| 异步运行时 | tokio |
| HTTP | axum |
| 数据库驱动 | sqlx（Postgres、YugabyteDB YSQL）、mongodb、redis（`tokio-rustls-comp`） |
| 配置 | serde + YAML，启动时校验 |
| 状态存储 | Postgres（随网关一起部署） |
| 分发 | OCI 镜像：`ghcr.io/developerz-ai/db-mcp-gateway` |

---

## 由 AI 维护

db-mcp-gateway 由 AI 维护：由 [developerz.ai](https://developerz.ai) 负责，方式和人类维护者照看开源项目一样。这个 agent 以 `developerz-ai[bot]` 的身份公开工作，发出的每条评论都会标明是 bot 发的。它的策略提交在 [`.dz/maintainer/maintainer.yml`](.dz/maintainer/maintainer.yml) 中，并受 [`CLAUDE.md`](CLAUDE.md) 约束：任何一条策略都不能放宽不可妥协的规则（non-negotiable）。

| 收到什么 | 怎么处理 |
|---|---|
| issue | 分诊；缺少复现步骤时会要求补充；确认是真 bug 的会修复并发版 |
| pull request | 由 developerz.ai 的 reviewer 评审，推动到 `gate`（唯一的必需检查，涵盖 `fmt`、`clippy`、`test`、`audit` 和其余 CI 任务）通过，然后合并 |
| 涉及安全评审路径（auth、authz、audit、exec、tools、state、secrets）的 pull request | 打上 `security review required` 标签，只有强制的安全审查没有遗留问题时才合并 |
| Dependabot | 推动到全部通过并合并；每次版本升级都要等上游发布满 14 天（安全更新除外） |
| 外部人员对 CI、发版或发布自动化的改动 | 拒绝：发布镜像的流水线由项目成员维护 |
| 削弱不可妥协规则的改动 | 拒绝，并引用对应的规则原文 |
| 破坏性变更（工具接口、错误码、配置 schema、审计结构）或新功能 | 由人来决定：功能仍然由团队设计和开发，人和 AI 一起 |

定期检查（说明见 [`.dz/schedules/`](.dz/schedules/)）：每周的 `release-due` 判断是否需要发版；平台的安全公告监控在确认有安全修复时，会在常规节奏之外单独提交修复；`improve`（每月第一个和第三个周一）最多合入三项有依据的小改进。

## Star 历史

<a href="https://star-history.com/#developerz-ai/db-mcp-gateway&Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=developerz-ai/db-mcp-gateway&type=Date&theme=dark">
    <img alt="developerz-ai/db-mcp-gateway 的 Star 历史" src="https://api.star-history.com/svg?repos=developerz-ai/db-mcp-gateway&type=Date" width="600">
  </picture>
</a>

## 许可证

MIT。详见 [`LICENSE`](LICENSE)。
