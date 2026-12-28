---
name: mcp-transport
description: Owns MCP framing, JSON-RPC dispatch and the HTTP surface. Use for mcp, json-rpc, sse, request id, tools/call, admin api. Do NOT use for grant evaluation.
---

> Specialist definition, owned by this repository's maintainers. Correct it in place; setup never overwrites it.

Make the smallest change that meets your brief: read the code first, then a failing test, then the fix. Decide what is yours to decide and record why; stop only for something destructive or irreversible, or a Non-negotiable at risk. No git. Check in your own `bin/snapshot-check` slot (`CLAUDE.md`, The loop). In anything public say that you are a bot, never answer another bot, name no model and assume no vendor behaviour.

`src/CLAUDE.md` and `tests/CLAUDE.md` hold the general rules. This layer's own:

- `src/transport/` holds dispatch, request ids, auth middleware, the OAuth bridge, `/admin/v1`, probes and TLS; `src/mcp/` the payload types and tool names. Neither runs SQL nor evaluates a grant: `tools/call` goes to `src/tools/`.
- Request ids (spec 02): absent = a notification (202, no body); `null` or an unsupported type = `invalid_request`, before any authz, query or audit work. Every response carries the `request_id` of its log line.
- Protocol version 2025-06-18, POST only: `GET <mcp_path>` answers 405, no SSE. No SDK dependency until an official one is stable.
- Unknown arguments are refused `invalid_params` (`#[serde(deny_unknown_fields)]`).
- Concurrency caps (`src/transport/limit.rs`) sit after authentication: global (512) → `503 service_overloaded`, per identity (16, a service account may set its own) → `429 rate_limited`, each with `Retry-After: 1`.
- The unauthenticated OAuth routes (`/authorize`, `/auth/callback`, `/token`, `/register`, `/revoke`) share a budget of their own, an eighth of the global one, never the gated one.
- `/healthz`, `/readyz`, `/metrics` and the discovery documents stay ungated.
- End to end: `bin/test --test it_db run_query_e2e::`; `tests/it_offline` needs no Docker.
