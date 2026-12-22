# Examples

| File | Purpose |
|---|---|
| [`demo/`](demo/) | A gateway, its state DB, a seeded Postgres and a demo token, on `127.0.0.1` only. Never a deployment |
| [`docker-compose.yml`](docker-compose.yml) | A deployment: gateway with TLS and its state DB. Every variable it needs is listed at the top |
| [`gateway.yaml`](gateway.yaml) | The config that goes with it: servers and permissions, commented |
| [`.mcp.json`](.mcp.json) | What to commit to a repository so that everybody's Claude Code finds your gateway |

## Try it

```bash
cd examples/demo
docker compose up -d --wait
docker compose run --rm ready   # prints the `claude mcp add` line to paste
```

What to do next, the browser login, and how to add a database of your own: [quickstart](../website/docs/deployment/quickstart.md#run-it-locally).

## Deploy it

From an empty directory, with `<repo>` a checkout of this repository:

```bash
cp <repo>/examples/docker-compose.yml .
cp <repo>/examples/gateway.yaml ./config.yml
```

Edit `config.yml`, put the certificate in `tls/`, export the variables the compose file lists, then `docker compose up -d --wait`. The roles, the OIDC application and every setting, step by step: [quickstart](../website/docs/deployment/quickstart.md#prerequisites). On Kubernetes use the [Helm chart](../website/docs/deployment/kubernetes.md).

## Connect a team

Copy `.mcp.json` into your project, put your gateway's address in it and commit it. Each teammate starts `claude` there, approves the server once and signs in with `/mcp` ([first query](../website/docs/usage/first-query.md)).
