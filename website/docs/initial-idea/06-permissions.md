# 06 — Permissions

Who may do what on which database or cluster: the grant model, how grants combine, and what a refusal says.

## Model

Permissions are **grants** that attach a **subject** — a **group**, or one **user** — to a **(server, database, action)** with optional **constraints**.

```
subject  ⨯  (server, database)  ⨯  action  ⨯  constraints  →  allowed
```

| Piece | Meaning |
|---|---|
| **Group** | An SSO group claim (e.g. `backend-engineers`, `oncall`, `data-platform`). Synced from IdP. A `permissions:` block names it with `group:`. |
| **User** | One SSO subject (`user: <sub>`), for the grant that fits one person and no group. Matches only an SSO session with exactly that `sub` — never a service token (whose authority is exactly its one YAML group, [14](14-service-tokens.md)). A block names exactly one of `group:` / `user:`. |
| **Server / database** | Logical names from the config — never raw hosts. On a `redis` server the database is the numeric logical DB index (`prod-cache/0`). |
| **Action** | `schema_read`, `query_read`, `query_write`, `history_read`; by name only: `cluster_read`, `cluster_act`, `mint` ([15](15-clusters-and-minting.md)). |
| **`scope:`** | On those three only, and required there: `cluster_wide` or `{ namespaces: [..] }`. |
| **Constraint** | Per-grant overrides: `require_reason`, `reason_pattern`, `row_limit`, `statement_timeout_ms`. A grant may name a `profile:` from top-level `constraint_profiles:`; the profile is merged into the grant's own values most-restrictively at parse time, so a profile can tighten a grant, never loosen it. A business-hours `time_window` is roadmap ([11](11-roadmap.md)). |
| **`except:`** | On a `database: "*"` grant only: databases the wildcard does not cover. Each entry must name a declared database (boot error otherwise). |
| **Expiry** | Any grant may carry `expires_at`: a YAML one here, a DB-backed one through the admin API ([12](12-dynamic-permissions.md)). From that instant on (inclusive) the grant gives nothing. Absent, it never expires. See [§Expiry](#expiry). |

A request is allowed iff *some* grant matches. Denies are not explicit — absence of a matching grant denies.

**Table and schema scoping belongs to the target-DB role, not to a grant.** There is no `allowed_schemas` / `denied_tables` constraint: a SQL parser cannot see through views, functions or `search_path`, so a gateway-side table list would be a promise it cannot keep. Grant the database role exactly the tables it may read (`GRANT SELECT ON …`); that is the boundary the database itself enforces for every statement.

The same holds for keys on a Redis target: there is no `allowed_keys` constraint. Scope the ACL user the gateway logs in as — `ACL SETUSER gateway_ro on >… resetkeys %R~app:* resetchannels -@all +@read -keys` grants read-only access to the *values* under `app:*` and nothing else, and Redis enforces it on every command that names a key. ACL key patterns do **not** filter `SCAN` or `DBSIZE`: that user still sees other key *names* through `SCAN` (verified on Redis and Dragonfly). When key names are sensitive, add `-scan -dbsize`; a non-zero DB index also needs `+select`. Recipe and each part explained in [config-reference §Redis](../deployment/config-reference.md#redis). On Mongo, the role's per-database (or per-collection) privileges play the same part.

## Actions in detail

| Action | What it unlocks |
|---|---|
| `schema_read` | `list_databases`, `describe_schema`, `table_stats`, `db_activity` (own requests only) |
| `query_read` | `run_query` with read-only enforcement, `explain` (incl. `analyze: true` on reads), `sample_table` (size-capped), `cancel_query` (own requests only) |
| `query_write` | `run_query` data writes (single `INSERT` / `UPDATE` / `DELETE`, optionally `dry_run`) and `explain` of them, run as the database's `write_role` — which must exist in config and hold write privileges. Postgres only. Mongo and Redis targets have no write path: `write_role` on them fails boot, so a YAML `query_write` grant matching one fails boot, and a DB-backed one is refused with `forbidden` |
| `history_read` | Read your *own* query history via the `get_query_history` tool ([#169](https://github.com/developerz-ai/db-mcp-gateway/issues/169)). Scoping is on the SSO-verified identity, never a client-supplied user field. Admin-only history access remains via the state DB. |
| `cluster_read` | The read tools of a `kubernetes` server, inside `scope` |
| `cluster_act` | `job_run`: start a listed CronJob's Job now; a run id and a `reason` on every call |
| `mint` | Short-lived cluster tokens and new Secret values; a run id on every call, a `reason` where matching constraints require one |

`query_read` implies `schema_read`. `query_write` implies `query_read`. `cluster_read`, `cluster_act` and `mint` imply nothing and nothing implies them. **No wildcard covers them**: `server: "*"` or a database server with one of them fails boot, and an existing `"*"` grant gives none of them when a cluster is added to the config.

**Read-only is enforced by the target database, not only by the gateway's parser.** Every read — including a `query_write` caller's `SELECT` — connects as the database's read `role` inside a `READ ONLY` transaction; only a data write under `query_write` connects as `write_role`. Two tiers can therefore share one `servers:` entry, and the read tier never reaches a write-capable role; the SQL guard and its function denylist are the layers behind it. **Zero is not a constraint value:** a `statement_timeout_ms` or `row_limit` of `0` is rejected by config validation and the admin API, and the exec layer clamps the timeout to at least 1 ms as belt and braces (Postgres reads `statement_timeout = 0` as "no limit").

## Worked examples

**Backend engineer on staging:** full query, schema-read on prod.
```yaml
- group: backend-engineers
  grants:
    - server: staging
      database: "*"
      action: query_read
    - server: prod
      database: "*"
      action: schema_read
```

**Oncall with audited prod access:** query on prod with an incident ticket prefix and short timeouts.
```yaml
- group: oncall
  grants:
    - server: prod
      database: "*"
      action: query_read
      constraints:
        reason_pattern: '^INC-[0-9]+\b'
        statement_timeout_ms: 5000
        row_limit: 1000
```

**Data platform with writes to a single sandbox DB** (the `sandbox` database declares `write_role` + `write_password` next to its read `role` — a `query_write` grant on a database without them fails boot):
```yaml
- group: data-platform
  grants:
    - server: analytics
      database: sandbox
      action: query_write
      constraints:
        require_reason: true
```

**Incident agents:** read the whole cluster, act in one namespace.
```yaml
- group: svc-incident-agents
  grants:
    - { server: prod-cluster, action: cluster_read, scope: cluster_wide }
    - { server: prod-cluster, action: cluster_act, scope: { namespaces: [web] } }
```

**The same, for one incident.** `cluster_act` and `mint` exist only in YAML, so this is how to lend one:
```yaml
- group: svc-incident-agents
  grants:
    - server: prod-cluster
      action: cluster_act
      scope: { namespaces: [web] }
      expires_at: 2030-01-31T18:00:00Z
```

**New hires:** no entry → no access. The default is *nothing*.

**Shared-cluster rollout (issue `#19`).** Rule: rollout stays contract-only and scan-friendly.

| Item | Value |
|---|---|
| Deployable config | `config/permissions.yml` |
| IdP groups | `devs`, `devops`, `cto` |
| v1 action scope | `query_read` only |
| Shared constraints | `statement_timeout_ms: 30000`, `row_limit: 10000` |
| Deferred scope | Per-dev DB ownership (requires IdP group-per-app mapping) |

## Reason patterns

Set `reason_pattern` to one quoted Rust regex string on a grant or in a constraint profile. A pattern alone requires a nonblank `reason`, even if `require_reason` is absent or `false`.

After checking that the reason is nonblank, the gateway searches the original text without trimming it. There is no implicit anchoring. Use `^` for a prefix, or `\A` and `\z` for a full-string match. The oncall example accepts `INC-311 stuck order`, but not `Look at INC-311` or ` INC-311 stuck order`.

A pattern source must be nonblank and at most 128 UTF-8 bytes. The regex compiler also enforces a size limit. Invalid or credential-like patterns fail startup, including in unused profiles. The diagnostic identifies `reason_pattern` without repeating the rejected text or compiler output.

## Evaluation

For a request `(user, groups, server, db, action)`:

1. Resolve groups from the session.
2. Collect every grant the caller holds on the target `(server, db)`: the YAML grants of each of the user's groups and of a `user:` block naming the caller's SSO `sub`, plus the subject's live DB-backed grants ([12](12-dynamic-permissions.md)) — none of the last two for a `service:<name>` identity, whose authority is exactly its YAML group. A `database: "*"` grant matches every database the config declares on that server, minus its `except:` list. A grant of either source at or past its `expires_at` is left out. Server, database, namespace and group names compare byte for byte: no case folding, trimming or Unicode normalisation at a call.
3. Keep only the grants whose action **includes the requested action** (`query_write ⊇ query_read ⊇ schema_read`; a grant includes its own action). These are the *matching* grants. None left → `forbidden`. `history_read`, `cluster_read`, `cluster_act` and `mint` are outside the chain: none grants or is granted by another. For the last three the target is the namespace (or the whole cluster, which only `scope: cluster_wide` matches).
4. Merge constraints across the live matching grants, and only those: take the lowest `row_limit` and `statement_timeout_ms`, keep `require_reason` if any grant sets it, and require the same reason to match **every** `reason_pattern`, including patterns contributed by profiles and DB-backed grants. An unconstrained grant cannot waive another grant's pattern. The merge scope is the requested authorization action, not the caller's whole grant set:
   - a grant that does not include the action being evaluated contributes nothing. `run_query` checks `query_read` constraints for both reads and writes, and additionally requires `query_write` for a write;
   - the inclusion runs one way. A `query_write` grant includes `query_read`, so it is a matching grant for a read and its constraints do merge into that read (and into a `schema_read` call).
5. Apply constraints to the call.

Grants are a union, constraints a per-action merge. Being in a second group can widen access: its grants add every action and target they cover — a `query_write` grant in one group gives the write the other group lacks, bound only by the constraints of the grants that match the write (step 4). What a second group cannot do is loosen a call another grant already matches: its constraints join that call's merge and the tighter value wins, so an unconstrained grant never lifts another group's `row_limit` on the same action. A `user:` grant behaves the same: it can add an action the user's groups lack, but where it and a group grant both match, the tighter value wins (`src/authz/subject_proptests.rs`). The decision depends only on the *set* of matching grants, never their order (`src/authz/resolver_proptests.rs`); the action scope of the merge is pinned by `src/authz/action_scope_proptests.rs`. `POST /admin/v1/explain` answers "why allowed / denied" from this same evaluation (`authz::matching_grants`), not a re-implementation.

The whole evaluation is checked against a second, plain reading of the steps above over every grant shape, look-alike names included (`src/authz/reference_proptests.rs`). A server shows in `list_servers` when some call on it could be allowed, and in two cases more: to an SSO caller whose only grant there is `cluster_act` or `mint`, though those calls also need the run id only a service account sends, and to a holder of `database: "*"` without `except:` on a server that declares no database yet.

### Expiry

`expires_at` is an RFC 3339 time with an offset (`2030-01-31T18:00:00Z`, `…+02:00`).

- **Judged at every call**, against the replica's clock, so a grant ends by itself: no reload, and no cache delay, since the per-replica cache holds grants and never decisions. A call already running finishes, and a token `mint_kube_token` issued before then lives out its own few minutes.
- **Everything that answers the caller reads `authz::live_grants`**, which judges subject and expiry in one place. An expired grant authorizes nothing, shows no server and is not named in a refusal.
- **It never allows a call by itself**: an expired grant matches nothing, as if it were not in the file (proptested). Its constraints end with it: where another grant still matches, a reason refused by the expired grant's `require_reason` or `reason_pattern` can now pass if it satisfies every remaining constraint. A call its `row_limit` capped can return more. Put any constraint that must stay on a grant that outlives the expiry.
- **Bad and past values differ.** One that does not parse, has no offset or is empty fails boot at its line. One already past is a `WARN` at boot and at each reload, naming its place in the file, subject, action, target and time: an old grant left in the file must not stop the gateway, not even when its server, database or cluster has been removed.

### Refusals

An unknown server and one the caller holds nothing on are refused alike: `forbidden`, in the same words. What a refusal may add (the databases, tools and namespaces the caller can use instead) is computed from the caller's own live grants alone, so it cannot reveal that anything else exists.

## Hot reload

Permission changes land via PR → merge → operator runs `kill -HUP` on the gateway (or rolling restart). The reload swaps the YAML grants atomically or not at all and invalidates every cached grant, so the next call evaluates against the new file — see [08-config §Hot reload](08-config.md#hot-reload) for what a reload can and cannot change (the admin API's mount, group and known-server list are fixed at boot). Group memberships still come from the session's IdP snapshot until next login (matches [04-auth-sso](04-auth-sso.md)).

## Admin operations

There is no in-band admin UI. The gateway binary's admin subcommands are thin clients of the audited admin API ([CLI](../deployment/cli.md#admin-commands), [admin-api.md](../deployment/admin-api.md)):

- `db-mcp-gateway grants list` / `grants apply <file>`
- `db-mcp-gateway sessions revoke <id, user_sub or email>`
- `db-mcp-gateway audit query` / `audit export --out <file>` (for compliance investigations)

They authenticate by SSO: `db-mcp-gateway login` runs the gateway's own OAuth flow, and the session must carry the admin group. They hold no privilege of their own and never open the state DB. There is no subcommand that lists active sessions. The other subcommands (`mint-service-token`, `roles`, `doctor`) change no grant and no session.
