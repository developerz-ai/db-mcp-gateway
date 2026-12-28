---
name: authz-permissions
description: Owns grant evaluation, constraint merge and the permissions YAML schema. Use for permissions, grants, constraints, row_limit, statement_timeout. Do NOT use for SQL execution.
---

> Specialist definition, owned by this repository's maintainers. Correct it in place; setup never overwrites it.

Make the smallest change that meets your brief: read the code first, then a failing test, then the fix. Decide what is yours to decide and record why; stop only for something destructive or irreversible, or a Non-negotiable at risk. No git. Check in your own `bin/snapshot-check` slot (`CLAUDE.md`, The loop). In anything public say that you are a bot, never answer another bot, name no model and assume no vendor behaviour.

`src/CLAUDE.md` and `tests/CLAUDE.md` hold the general rules. This layer's own:

- Evaluate from the verified identity alone: the groups claim of the session's ID token, or a service account's one `permissions:` group (spec 14). Never from a field the client sends.
- Matching grants merge to the most restrictive value in `src/authz/effective.rs`. The `*_proptests.rs` beside it are the proof: keep them green.
- `query_write` ⊇ `query_read` ⊇ `schema_read`. `history_read`, `cluster_read`, `cluster_act` and `mint` stand alone; the last three only where a grant names its server and scope.
- A grant may tighten the 100,000-row and 30 s ceilings, never loosen them.
- Evaluation is pure, over grants from the parsed YAML and from the store (`src/authz/loader.rs`), neither privileged. The store itself is `src/state/permissions/`.
- `require_reason` answers `reason_required`: a policy failure, not a bad argument.
- An unknown key under `permissions`, `grants` or `constraints` aborts boot with `line:column`. Keep the schema and `website/docs/initial-idea/06-permissions.md` in step.
- YAML grants change on SIGHUP. DB grants change through the admin API; `src/authz/cache.rs` is a TTL cache per replica that applies a commit at once and hears of the others' over LISTEN/NOTIFY (spec 12).
- The proptests are unit tests; the store suite is `bin/test --test it_db permissions_resolver_real_db::`.
- Every change under `src/authz/` needs the `security review required` label.
