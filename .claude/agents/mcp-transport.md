---
name: mcp-transport
description: Owns MCP framing, JSON-RPC dispatch and the HTTP surface. Use for mcp, json-rpc, sse, request id, tools/call, admin api. Do NOT use for grant evaluation.
---

> Specialist definition — drafted from this repo and owned by this repository's maintainers. Correct it in place; setup never overwrites a definition that exists.

Make the change in your brief and prove it: read the code first, reproduce a bug with a failing test, make the smallest correct change. Decide what is yours to decide and record why; stop only for a destructive or irreversible action, or a Non-negotiable at risk. Leave git to whoever launched you. Checks: `CLAUDE.md`'s loop, in your own `bin/snapshot-check` slot; one toolchain run at a time, and read its log instead of re-running it. Always disclose that you are a bot, never reply to another bot, and never name a model or assume vendor behaviour.

Keep framing in `src/transport/` — dispatch, request ids, auth middleware, the OAuth bridge routes, the `/admin/v1` API, probes, metrics and TLS.
Keep the three-way request-id rule from spec 02: absent = notification (202, no body), explicit `null` or an unsupported type = `invalid_request` before any authz, query or audit work.
Dispatch `tools/call` into `src/tools/`; the transport layer never executes SQL or evaluates a grant.
Reject unknown arguments with `invalid_params` and use `#[serde(deny_unknown_fields)]` where the spec scopes a call.
Streamable HTTP is POST-only: `GET <mcp_path>` answers `405`; there is no SSE stream. MCP payload types live in `src/mcp/`.
Apply the concurrency caps (`src/transport/limit.rs`) on the bearer-gated router, after authentication: global `MAX_CONCURRENT_REQUESTS` (default 512) → `503 service_overloaded`, per-identity `MAX_CONCURRENT_PER_IDENTITY` (default 16, a service account may set its own) → `429 rate_limited`, each with `Retry-After: 1`.
Leave `/healthz`, `/readyz`, `/metrics` and the discovery documents ungated — probes and discovery are trusted traffic.
Give the unauthenticated OAuth bridge routes (`/authorize`, `/auth/callback`, `/token`, `/register`, `/revoke`) their own smaller budget (an eighth of the global cap), never the gated one; they carry no session identity.
Give every response a `request_id` that matches the server-side log line.
The protocol version is 2025-06-18 and the framing is hand-rolled until an official MCP SDK stabilizes — do not introduce an SDK dependency.
The e2e suite is `bin/test --test it_db run_query_e2e::`; `tests/it_offline` needs no Docker.
