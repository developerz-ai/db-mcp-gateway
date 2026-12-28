# Connecting other MCP-aware agents

The gateway speaks MCP over Streamable HTTP (protocol `2025-06-18`): the client `POST`s JSON-RPC to one endpoint and gets JSON back. `GET` on that endpoint answers `405` — the gateway never opens a server-to-client stream, and the legacy HTTP+SSE transport is not served. Any client that supports Streamable HTTP with OAuth works. This page collects the configuration shapes for the major ones, checked against each client's docs in December 2026. The Claude Code instructions live in [claude-code.md](claude-code.md).

Throughout, replace `https://db.internal.acme.com/mcp` with your gateway's MCP URL — the origin **plus `/mcp`** (or the operator's `MCP_PATH`). The bare origin has no route and answers `404`.

## Cursor

`~/.cursor/mcp.json` (user-wide) or `.cursor/mcp.json` (project):

```json
{
  "mcpServers": {
    "db-gateway": {
      "url": "https://db.internal.acme.com/mcp"
    }
  }
}
```

It registers itself with the gateway and prompts for SSO. Its web and cloud agents send the login back to an `https://` address instead of your machine, so there the gateway shows a consent page of its own before it hands over the session.

## VS Code (GitHub Copilot)

`.mcp.json` in the workspace root, the same file Claude Code reads:

```json
{
  "mcpServers": {
    "db-gateway": {
      "type": "http",
      "url": "https://db.internal.acme.com/mcp"
    }
  }
}
```

VS Code's older `.vscode/mcp.json` holds the same entry under `servers` instead of `mcpServers`.

## Codex

`~/.codex/config.toml`:

```toml
[mcp_servers.db-gateway]
url = "https://db.internal.acme.com/mcp"
```

Then `codex mcp login db-gateway`. For a service token instead, add `bearer_token_env_var = "DB_GATEWAY_TOKEN"`.

## Continue

`~/.continue/config.yaml`:

```yaml
mcpServers:
  - name: db-gateway
    type: streamable-http
    url: https://db.internal.acme.com/mcp
```

## Claude Desktop

Claude Desktop and claude.ai reach a remote server as a [custom connector](https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp), added in the connector settings, not in `claude_desktop_config.json` (that file is for local `stdio` servers). **The connection comes from Anthropic's cloud, not from your laptop**, so a gateway on a private network is out of reach: it would have to answer on the public internet, on port 443, or through an MCP tunnel on an Enterprise plan. For a private gateway use Claude Code.

## Generic MCP client

Any client implementing the spec accepts:

| Field | Value |
|---|---|
| Transport | Streamable HTTP (`POST` only). Legacy `sse` is not served |
| URL | gateway origin + `/mcp` (the `MCP_PATH`) |
| Auth | MCP Authorization (OAuth 2.1 + PKCE). A `401` carries `WWW-Authenticate` pointing at `/.well-known/oauth-protected-resource`; the client discovers `/authorize`, `/token` and `/register` from there. The gateway brokers the IdP login itself |

## What every client needs to know

- **Token handling is opaque to the user.** The gateway issues short-lived session JWTs (default 8h) plus a refresh token (chain lifetime default 1 day). The client caches them, refreshes, and re-auths when the chain ends.
- **No client-side credentials.** You never paste a DB URL, password, or service-account file.
- **Result size is server-capped.** If a result is truncated, the response carries `truncated: true` — the agent should surface that, not hide it.
- **Reason capture happens via tool errors.** If a tool returns `reason_required`, the client should retry with `reason: "..."` in the args, and ask the user only when it knows no reason.

## Headless clients (no browser): service tokens

If your client runs unattended — a CI job, an agent runner, another service — it cannot drive the browser SSO flow. It authenticates with a **service token** instead: a static bearer your platform team issues out-of-band.

```json
{
  "mcpServers": {
    "db-gateway": {
      "url": "https://db.internal.acme.com/mcp",
      "type": "http",
      "headers": {
        "Authorization": "Bearer ${DB_GATEWAY_TOKEN}"
      }
    }
  }
}
```

- Service tokens are auditable to a named system identity (`service:<name>` in the audit log), not to a human, and are gated by their own group in the permissions config — a token reaches exactly what its group's grants allow, nothing else.
- They never expire and cannot be revoked in-band; rotation and revocation are operator actions (config edit + reload). Treat the value like any other long-lived credential: store it in your secret manager, never in a repo.
- Service tokens are for tool calls only — they cannot reach the `/admin/*` surface and cannot mint login sessions.

How a client reads the variable differs: `${VAR}` is Claude Code's form, Cursor's is `${env:VAR}`.

An agent that has the gateway may still reach for `psql`. The five lines that stop it, for `AGENTS.md`: [Make every agent use the gateway](prefer-the-gateway.md#4-five-lines-in-claudemd-or-agentsmd).

Send `x-dbmcp-run-id` and `x-dbmcp-on-behalf-of` with every call so the audit log can tell your runs apart, and give the agent the short [rules](headless-agents.md#rules-to-give-the-agent) that prevent most failed calls — see [Headless agents](headless-agents.md).

Operators: the mint/rotate/revoke runbook is [spec 14](../initial-idea/14-service-tokens.md) (`bin/mint-service-token`).
