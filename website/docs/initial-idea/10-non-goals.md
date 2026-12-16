# 10 — Non-Goals

What we are deliberately not building. Listed here so they don't creep in.

## Not a BI tool

No dashboards. No saved queries. No charts. No "share this result with my team." Agents are the read-out; if humans want a dashboard, they have Metabase / Superset / Looker / whatever they already use. Adding even one chart starts a feature treadmill that ends in us competing with Tableau and losing.

## Not a query builder

No visual SQL editor. No "drag a table onto a canvas." The agent writes the SQL; the human writes prompts. If a person wants to write SQL by hand against the gateway, that's a sign they should be using psql with their own credential, not this product.

## Not a credential vault

We *use* a secret manager; we don't *replace* one. The gateway is not Vault, not 1Password, not AWS Secrets Manager. Today it reads credentials from env vars and mounted files (`${ENV:…}` / `${FILE:…}`) that your orchestrator fills from the secret manager; native `vault:` / `aws-sm:` / `gcp-sm:` refs are recognised but abort boot until those backends ship. If you have no secret manager, get one first. Minting does not change that: the gateway issues a cluster token and forgets it, and keeps only the name it needs to end it ([15](15-clusters-and-minting.md)).

## Not a SaaS

There is no hosted version, no control plane, no "sign up." Every install is self-hosted, single-tenant, in the customer's own infra. We will never see your queries.

## Not multi-tenant

One install = one organization. Two organizations sharing one gateway is explicitly unsupported. If you have two organizations, run two gateways.

## Not a write-heavy tool

Writes are possible (see [06-permissions](06-permissions.md)): a `query_write` grant runs single-statement `INSERT` / `UPDATE` / `DELETE` as a separate write role, with `rows_affected` and an optional `dry_run`. But the system is shaped around read-only debugging, and these stay out on purpose (plan 101, owner decision):

- **DDL / migrations** — schema changes belong in your migration tool and CI/CD, reviewed and versioned.
- **Multi-statement or explicit transactions** — one call is one statement; `BEGIN`/`COMMIT` across calls would pin a connection to an agent.
- **Writes on non-SQL targets** — Mongo and Redis targets are read-only whatever the grant: no `write_role`, and their allowlists hold read commands only. A cache is not a place for an agent to write, and a Redis write cannot be dry-run or rolled back.
- **In-band approval UI** — no "queue this write for someone to approve" screen (MUST #5: permissions are YAML or the audited admin API).
- **In-band minting of gateway credentials** — service tokens are config edits plus a rollout ([14](14-service-tokens.md)). What the `mint` tools issue is not one: a short-lived cluster token for work elsewhere, which opens nothing at the gateway ([15](15-clusters-and-minting.md#minting)).

Data corrections and bulk updates belong in your existing runbooks, not in an agent's tool call.

## Not a database

The state Postgres is internal plumbing for sessions, audit and (by default) the permissions store. It's not exposed and not extensible; the only MCP access to it is `get_query_history`, which returns the caller's own audit rows. Don't try to use it as application storage.

## Not an AI product

There is no embedded LLM, no vector store, no "natural language to SQL" feature inside the gateway. The agent calling us has all of that. Our job is plumbing.

## Not a tool for end users

The user of this system is an *engineer running an AI agent*. Not a customer-success rep checking an order. Not a finance analyst pulling numbers. Not a marketing person querying campaigns. Those use cases are real but they need a different product with different guardrails.

## Not "agentic" anything

We don't run agents. We don't host agents. We don't coordinate agents. We expose tools to whatever agent the user is already running.

## Not a network proxy

We don't tunnel arbitrary DB protocol traffic. We expose specific MCP tools that internally run specific queries. "Just let me connect to the DB through you" is the thing this product *replaces*; it's not a feature we add later.

## Not a cluster admin tool

A few incident verbs on named namespaces ([15](15-clusters-and-minting.md)), no more: no apply, no edit, no delete of anything that holds data. Changes to what runs in a cluster go through git and its own review.

## Not an admin UI

Permissions live in YAML in git, or — opt-in — go through the SSO-gated `/admin/v1/*` JSON API, whose every write commits a `permissions_audit` row ([12](12-dynamic-permissions.md)). There is no web UI for editing groups, granting access, or rotating credentials. The platform/infra teams who deploy this prefer config-as-code and we are not going to talk them out of it.
