# Comparison

The gateway next to the other ways an AI agent gets at a database: a connection string, a wrapper of your own, an MCP database server, and an infrastructure access gateway. What it says about other products was checked against their public docs, linked here, in December 2026. They change; look again before you decide.

| | db-mcp-gateway | Connection string in the agent | MCP database server or toolbox | Access gateway |
|---|---|---|---|---|
| **Credential on the developer's machine** | No | Yes | Yes when it runs there, no when you host it | Depends on the product |
| **What the agent sees** | MCP tools | A driver or CLI | MCP tools | The database's wire protocol; Teleport also offers MCP tools for PostgreSQL |
| **Whose name is on a query** | The person, or `service:<name>` | The shared role | Usually the server's role | The person |
| **Audit** | One row per call, committed before its result goes out; no row, no result | Whatever the database logs | Traces and metrics at best | Depends on the product; Teleport records every query |
| **Read-only** | By default: role, read-only transaction and statement guard | If the role is | Differs, see below | If the role is |

## A connection string

```bash
# The credential now lives on a laptop, in shell history and in the agent's context
DATABASE_URL="postgres://user:password@prod-db:5432/app"
```

```bash
# No credential on the laptop; the first call opens a browser login
claude mcp add --transport http db-gateway https://db.internal.acme.com/mcp
```

| | Connection string | db-mcp-gateway |
|---|---|---|
| Setup | Minutes | An afternoon: deployment, an OIDC app, roles, grants |
| Taking one person out | Change the shared password and hand it to everybody else | Remove them from the group, which counts from their next login, and [revoke their sessions](deployment/admin-api.md#revoke-a-users-sessions), which reaches every replica within 30 s by default |
| Latency | Direct | One more hop and two audit writes ([measured](benchmarks.md)) |

Right for a personal or throwaway database, where nobody needs to know who ran what.

## A wrapper of your own

An endpoint that runs SQL is ten lines. What follows it is the work: the MCP login flow, a name on every query, read-only that holds against a clever statement, timeouts, row and byte caps, cancelling a query whose agent has gone, and a second kind of database. All of that ships here, tested against real databases. If none of it matters to you, the ten lines are cheaper.

## MCP database servers and toolboxes

- **The original reference Postgres server** runs every query in a read-only transaction and takes the connection string as an argument in the client's config. Its [repository](https://github.com/modelcontextprotocol/servers-archived/tree/main/src/postgres) was archived in May 2025.
- **[DBHub](https://github.com/bytebase/dbhub)** connects one process to many databases, MySQL, SQL Server and Oracle among them, which this gateway does not serve. Read-only is a setting (`readonly = true`), and its README calls it "a guardrail, not a permission boundary". Over HTTP it can ask for a [shared bearer token](https://dbhub.ai/config/command-line), which does not tell users apart.
- **[MCP Toolbox for Databases](https://github.com/googleapis/mcp-toolbox)** (Google) serves tools you declare in a file: a statement with parameters, or a ready-made `execute_sql`. It can demand a valid OIDC token for a tool or for the whole server, and fill a parameter from the token's claims. It exports OpenTelemetry traces and metrics.

A toolbox of declared statements exposes less than free SQL does. If you know the questions in advance, it is the better choice. The gateway is for the questions you do not know yet, when it has to be clear afterwards who asked, why, and what was refused: grants per group and database, and an audit row that is written or the call fails.

## Access gateways

Products such as [Teleport](https://goteleport.com/docs/enroll-resources/database-access/), [HashiCorp Boundary](https://developer.hashicorp.com/boundary/docs) and StrongDM (now part of Delinea) give people single sign-on to servers, clusters and databases, with credentials it issues or keeps. `psql` and other clients keep working through them.

- **Teleport** writes an audit event for each database session and [each query](https://goteleport.com/docs/enroll-resources/database-access/reference/audit/), with its text and the user. Its [MCP access to databases](https://goteleport.com/docs/connect-your-client/model-context-protocol/database-access/) covers PostgreSQL and advises a read-only role, since a model can run any query.
- **Boundary** [hands the user a credential](https://developer.hashicorp.com/boundary/docs/concepts/credential-management) for a database target; keeping it from them (injection) works for SSH and RDP. Its [session recording](https://developer.hashicorp.com/boundary/docs/session-recording) covers the same two.

They decide who may connect. This gateway decides what an agent may run once connected, and with which limits: row and byte caps, a required reason, a statement guard, `dry_run`. The two go together: the access gateway can be the gateway's own way to the databases.

## Not the same layer

- **Connection poolers** (PgBouncer, pgcat, ProxySQL, RDS Proxy) save connections. They know no people and no reasons. The gateway works in front of one ([pooler contract](deployment/pooler-contract.md)).
- **Data governance platforms** mask columns and set policy across a warehouse. The gateway does neither; which tables and columns are readable is the database role's job ([permissions](initial-idea/06-permissions.md)).

## Which one

| You need | Take |
|---|---|
| Engineers' agents asking production ad-hoc questions, each under a name | db-mcp-gateway |
| Unattended agents with limited, audited access | db-mcp-gateway with [service tokens](usage/headless-agents.md) |
| A fixed set of known queries | A toolbox of declared statements |
| MySQL, SQL Server or Oracle as a target | DBHub or a toolbox; this gateway refuses them at boot |
| People using `psql` through single sign-on | An access gateway |
| Fewer connections to Postgres | A pooler |
| Masking or column policy | A governance product, or the database's own features |
| A personal or disposable database | A connection string |
