---
description: Add a state-DB or permissions-store migration and prove it applies. Use for migration, migrations, schema, sqlx, audit_calls, permissions table.
applies: [rust]
---

> House skill, owned by this repository's maintainers. Correct it in place; setup never overwrites it.

1. **Which store?** The state DB (sessions, audit log, OAuth clients, permissions) is Postgres 16: `migrations/`. The MySQL 8 permissions store is `migrations-mysql/`, numbered on its own. `src/state/migrate.rs` embeds both and applies them at boot; a failed migration refuses to start the process.
2. **A new file**, numbered after the highest one `ls migrations/ migrations-mysql/` shows. Never edit an applied one, comments included: its checksum changes and the gateway refuses to boot.
3. **Expand, then contract.** Release N-1 must run on schema N (`set_ignore_missing`): add first; drop a column, index or table only in a later migration, once the release that stopped using it runs everywhere (`migrations/0011_*` → `0015_*`).
4. A new `permissions_databases.db_type` value lands in both directories (`0021_permissions_db_type_redis.sql` and `0006_db_type_redis.sql`).
5. Indexes are named `<table>_<columns>_idx` and get a file of their own.
6. **Prove it:** assert the object you created in `tests/it_db/migrations_real_db.rs`, then `bin/test --test it_db migrations_real_db::` (applies them all to a throwaway database, twice, and boots on a newer schema) and the module that reads it. On "failed to run state DB migrations", paste the statement into `bin/dev psql state` or `bin/dev mysql` for the server's own error.
7. A change an operator or an agent can see updates `website/docs/initial-idea/` in the same PR.
