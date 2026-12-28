# Make every agent use the gateway

For a team that runs a gateway and has several projects whose databases it serves. An agent takes the way in it knows. If a repository has a DSN in `.env` and a script that calls `psql`, the agent uses those, and nobody finds a row in the audit log. This page is how to make the gateway the way it knows, in every project.

The rule:

> **Read these databases through the gateway.** `psql`, `kubectl exec`, `ssh` or a DSN from an env file is the fallback: only for a database the gateway does not serve, or while it is down. Then only to read, and said out loud first. A missing grant is neither: ask for it.

`list_servers` cannot tell an agent that a database is not served. It shows what the caller is granted, and a refusal does not say whether the name exists. So write down which databases the gateway serves, as in the [five lines](#4-five-lines-in-claudemd-or-agentsmd) below.

## Why

| | Through the gateway | Around it |
|---|---|---|
| **Audit** | One row per call, written before the answer goes out | What the database logs, if it logs statements at all |
| **Credential** | None on the laptop | In an env file, in shell history, in the agent's context |
| **Limits** | Rows, bytes, time, calls at once; cancelled when the agent goes away | What the role happens to set |
| **Whose query** | The person, or `service:<name>` and its run | A role that several people share |
| **A mistake** | An error with a next step and the names that are close | A driver error |

## First, make it work

An agent goes around a gateway that does not answer it. Before you tell a project to use it, check as one of its developers:

1. `list_servers` shows the project's databases. If it does not, their group needs a grant ([permissions](../initial-idea/06-permissions.md)).
2. The grant covers the daily questions. `schema_read` alone refuses every query, and a `row_limit` of 10 sends people back to `psql`.
3. The read role can see the project's tables ([target roles](../deployment/target-roles.md)).

## The four places to say it

Cheapest first. Each reaches agents the one before it does not.

### 1. The gateway says it itself

From 2.11.0 the gateway tells every client that connects to use it for each database it serves, to ask for the grant when `list_servers` does not show one, and to go direct only to a database that the project's docs or the operator say it does not serve, or while it is unavailable. That is in the `instructions` of its `initialize` answer, which many clients put in the agent's system prompt. You do nothing but upgrade.

It is advice, not a lock: the text says that the user's own instructions come first. It also reaches only an agent that is already connected, and not every client shows it.

### 2. The Claude Code plugin

This repository ships a plugin from 2.11.0 with one skill, `db-gateway`: when to use the gateway, the order of calls, what to do on each error, and when the fallback is right. It names no server, so one copy fits every project. In the project's root:

```bash
claude plugin marketplace add developerz-ai/db-mcp-gateway --scope project --sparse .claude-plugin plugins
claude plugin install db-gateway@db-mcp-gateway --scope project
```

Commit the `.claude/settings.json` this writes. Leave out `--scope project` to have it for yourself, in all your projects.

The plugin does not know your gateway's address. That is the next step.

### 3. The project's `.mcp.json`

Without it the agent has no gateway tools at all.

```bash
claude mcp add --transport http --scope project db-gateway https://db.internal.acme.com/mcp
```

Commit the file. It holds an address and no secret. Everybody who opens the project approves the server once and signs in with `/mcp` ([Claude Code](claude-code.md)). Use the same name, `db-gateway`, in every project, so that instructions and permission rules can be copied between them.

### 4. Five lines in `CLAUDE.md` or `AGENTS.md`

For what only this project knows: which server and database are its own. Copy, and change the names:

```markdown
## Databases

- Staging and production data: the `db-gateway` MCP server. Ours are `prod` / `app` and `staging` / `app`.
- `list_servers` first, `describe_schema` before the first query on a table, a `reason` on every call.
- `psql`, `kubectl exec`, `ssh` or a DSN only if the gateway does not serve the database or is down: read only, and say so first.
- A refusal is not "down". On `forbidden`, or if `list_servers` does not show one of ours, ask the platform team for a grant. On `timeout` narrow the query.
- The local and test databases are yours. Use them directly.
```

With the plugin installed, keep the first line and the last, and add who grants access. The skill says the rest, and a second copy of it would drift.

## Other clients

The plugin is for Claude Code. Every other client needs two things:

- **The address**, in its own config file: [Cursor, VS Code, Codex, Continue, Claude Desktop](other-agents.md).
- **The five lines**, in the file it reads. Many read `AGENTS.md`. To serve them and Claude Code from one file, put the lines in `AGENTS.md` and `@AGENTS.md` in `CLAUDE.md`.

## Agents nobody is watching

A CI job or a fleet cannot sign in, and cannot ask when it is unsure. So for these:

- **Give each kind its own service token and group**, with only the grants it needs ([headless agents](headless-agents.md)).
- **Set `require_upstream: true`** on the account, so that a call without its run and its requester is refused. The audit row then says which run it was, not only which fleet.
- **Take the DSN out of the runner's environment.** An unattended agent that finds `DATABASE_URL` will use it, whatever its prompt says.
- **Put the [rules](headless-agents.md#rules-to-give-the-agent) in its prompt.** Its client may not pass on the gateway's own instructions.
- **No fallback.** When the gateway is down the run stops and says so. Nobody is there to hear it said out loud.

## Make the fallback harder than the gateway

Text persuades. What decides is which way is easier.

1. **No DSN of a shared database in developers' files.** `.env.example` points at the local database. The application's own password lives in the secret store of the place it runs.
2. **Change every password that was ever in such a file.** The copies then stop working.
3. **No personal logins on production databases.** `ALTER ROLE alice NOLOGIN;`
4. **One role for emergencies**, read-only and slow to get: `default_transaction_read_only = on`, a short `statement_timeout`, `CONNECTION LIMIT 2`, its password in a vault that records who read it.
5. **The network says it too.** Let only the application and the gateway reach the database port (`pg_hba.conf`, a firewall rule, a NetworkPolicy).
6. **No `pods/exec` and no `pods/portforward`** for people and agents in production namespaces. For what they looked at there, grant [`cluster_read`](../initial-idea/15-clusters-and-minting.md): logs, events and rollouts come through the gateway as well.
7. **Let Claude Code ask first.** In the project's `.claude/settings.json`:

   ```json
   {
     "permissions": {
       "ask": ["Bash(psql *)", "Bash(kubectl exec *)", "Bash(kubectl port-forward *)"]
     }
   }
   ```

   A person then sees each direct call before it runs. This is a reminder and not a boundary: it matches the command as written, so a script that calls `psql` passes.

Do these after the gateway has served the project well for a week or two, not before. The [use cases](../use-cases.md#moving-away-from-shared-connection-strings) have the order.

## See whether it works

**Ask the gateway.** From 2.11.0, [`db-mcp-gateway report`](../deployment/cli.md#report-what-to-look-at-next) reads the audit log and says what to look at. For this page read it like so:

| You see | It often means |
|---|---|
| Under *grants nobody needed*, one on a database people work with | They go around the gateway. Is it in that project's `.mcp.json`? |
| Many `forbidden` | A project was told to use the gateway and has no grant. The query below says for which database |
| Many `undefined_object` | Agents guess names: the skill or the five lines are missing |
| One service account with nearly all the calls | Several projects share a token. Give each its own |

**Ask the audit log** which databases are used, in the state DB:

```sql
SELECT server_name, database_name, count(*) AS calls,
       count(*) FILTER (WHERE outcome = 'forbidden') AS forbidden,
       count(DISTINCT user_sub) AS callers, max(occurred_at) AS last_call
  FROM audit_calls
 WHERE occurred_at > now() - interval '14 days'
 GROUP BY 1, 2 ORDER BY calls DESC;
```

**Ask the database** who comes in another way. On the target, as an admin:

```sql
SELECT usename, client_addr, count(*)
  FROM pg_stat_activity
 WHERE datname = current_database() AND backend_type = 'client backend'
 GROUP BY 1, 2 ORDER BY 3 DESC;
```

Expect the application's role, the gateway's roles and your own. That is one moment only; `log_connections = on` keeps the history.

## See also

- [Your first query](first-query.md): what a developer does once, from `claude mcp add` to a result
- [Use cases](../use-cases.md): the grants for common situations
- [MCP tool surface](../initial-idea/03-mcp-tools.md#handshake-and-tool-metadata): what the gateway tells a client when it connects
