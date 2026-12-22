---
description: Bring up the local dev stack (Postgres, MySQL, Mongo, Redis, Dragonfly; optional YugabyteDB and Dex) the gateway and its tests run against. Use for dev stack, bin/dev, bin/run, state db, target db, mongo, redis.
applies: [rust]
---

> House skill — written from this repo's own evidence and owned by this repository's maintainers. Correct it in place; setup never overwrites a skill that exists.

The stack is shared: `bin/dev status` says whether it is healthy and who is using it. Bring it up, down or reset only when nobody else is.

1. Bring the stack up: `bin/dev up` — `docker compose -f docker-compose.dev.yml up -d --wait` over the six default services: `state-db` (localhost:5433), `target-db` (:5434), `permissions-mysql` (:3307), `target-mongo` (:27018), `target-redis` (:6380), `target-dragonfly` (:6381). Ports move with the `*_PORT` variables in `.env`; `bin/setup` moves a service off a busy port and writes the new one there. Two services sit behind compose profiles and never start by default: `target-yugabyte` (profile `yugabyte`, YSQL on :5435 — `bin/test-yugabyte` starts it) and `dex` (profile `idp`, :5556 — `bin/run --idp` starts it). fail -> `bin/dev status`, then `bin/dev logs <service>`.
2. Inspect a store by hand: `bin/dev psql state` (sessions, audit_calls, permissions), `bin/dev psql target`, `bin/dev mysql`, `bin/dev mongosh`, `bin/dev ysqlsh`.
3. Run tests against it: `bin/test --test it_db <module>::`, or the same after `--` in `bin/snapshot-check`. It returns 75 without running a test when a service never becomes healthy. Raw `cargo test` skips the dev-DB lock and races another run on the same databases.
4. Stop without losing data: `bin/dev down` (volumes stay). `bin/dev reset` removes the volumes — only when a test needs a virgin database.
5. Boot the gateway: `bin/run` starts `state-db` + `target-db` if they are not running, mints a dev service token once into `target/dev/service-token`, and runs `cargo run` with the committed `config/dev.yaml` (TLS off, dev-only defaults; `.env` and the shell override them). fail -> the log never shows the state DB migrations applied: check `bin/dev psql state`.
6. Seed and call it: `bin/seed` loads `examples/demo/seed.sql` into a `shop` database on `target-db` (idempotent). `bin/mcp-call --list`, then `bin/mcp-call run_query '{"server":"local","database":"shop","sql":"select 1"}'` — exit 1 on a JSON-RPC error or `isError`.
