# db-gateway plugin

One skill for Claude Code: in a project whose database is served by a [db-mcp-gateway](https://github.com/developerz-ai/db-mcp-gateway), read it through the gateway. `psql`, `kubectl exec`, SSH or a DSN from an env file is the fallback for a database it does not serve or while it is down, read-only and said out loud. A missing grant is asked for, not gone around. The skill names no server, so one copy fits every deployment.

## Install

For everyone who works in a repository, from its root:

```bash
claude plugin marketplace add developerz-ai/db-mcp-gateway --scope project --sparse .claude-plugin plugins
claude plugin install db-gateway@db-mcp-gateway --scope project
```

Commit the `.claude/settings.json` this writes. Without `--scope project` it is for you alone, in every project.

The plugin does not connect a gateway. That is your URL, in the project's `.mcp.json`:

```bash
claude mcp add --transport http --scope project db-gateway https://db.internal.acme.com/mcp
```

## Update

The plugin has no version number: each commit of this repository is one. `claude plugin update db-gateway@db-mcp-gateway --scope project` takes the latest, and so does auto-update once you turn it on under `/plugin`, Marketplaces.

## What stays in your project

Only what is true for that project alone, in its `CLAUDE.md`: which server and database are yours, which databases the gateway does not serve, who grants access, encrypted or personal columns, and names that are easy to guess wrong. Delete any copy of the rules this skill states, or the two will drift.
