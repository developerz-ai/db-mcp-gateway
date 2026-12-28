---
description: Bring up the local dev stack (Postgres, MySQL, Mongo, Redis, Dragonfly; optional YugabyteDB, k3s and Dex) the gateway and its tests run against. Use for dev stack, bin/dev, bin/run, state db, target db, mongo, redis.
applies: [rust]
---

> House skill, owned by this repository's maintainers. Correct it in place; setup never overwrites it.

The stack is shared. `bin/dev status` says whether it is healthy and who is using it; bring it up, down or reset only when nobody else is.

1. **Up:** `bin/dev up` starts the six default services and waits for health: `state-db` (localhost:5433), `target-db` (:5434), `permissions-mysql` (:3307), `target-mongo` (:27018), `target-redis` (:6380), `target-dragonfly` (:6381). The `*_PORT` variables in `.env` move them; `bin/setup` writes a new one there when a port is busy. Unhealthy: `bin/dev logs <service>`.
2. **Behind compose profiles, never started by default:** `target-yugabyte` (:5435, by `bin/test-yugabyte`), `target-k3s` (:6444, by `bin/test-k8s`), `dex` (:5556, by `bin/run --idp`).
3. **Look inside:** `bin/dev psql state` (sessions, audit_calls, permissions), `bin/dev psql target`, `bin/dev mysql`, `bin/dev mongosh`, `bin/dev ysqlsh`.
4. **Run the gateway:** `bin/run` starts `state-db` and `target-db` if needed, seeds the `shop` database, mints a dev service token into `target/dev/service-token` once, and runs `cargo run` with `config/dev.yaml`. Then, in a second shell, `bin/mcp-call --list` and `bin/mcp-call run_query '{"server":"local","database":"shop","sql":"select 1"}'`: exit 1 on a JSON-RPC error or `isError`.
5. **Test against it:** `bin/test --test it_db <module>::`, or the same after `--` in `bin/snapshot-check`. Exit 75 means a service never became healthy and no test ran. Raw `cargo test` skips the dev-DB lock.
6. **Down:** `bin/dev down` keeps the volumes, `bin/dev reset` removes them, only for a test that needs a virgin database.
