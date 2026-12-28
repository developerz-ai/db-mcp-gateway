# Use cases

Who puts the gateway in front of which databases, and the grants that do it.

Each example is the `permissions:` part of the gateway's YAML; the servers and databases it names are declared under `servers:` ([config reference](deployment/config-reference.md)).

## Debugging production on call

An on-call engineer's agent needs production data at night; security needs a name, a reason and a limit on every query.

```yaml
permissions:
  - group: oncall
    grants:
      - server: prod
        database: "*"
        action: query_read          # also explain, sample_table and describe_schema
        constraints:
          require_reason: true
          statement_timeout_ms: 10000
          row_limit: 500
```

1. The engineer asks: *show me recent errors for user 12345, for INC-142*.
2. The agent sends the query with the incident as its `reason`. Without one the gateway refuses with `reason_required`, and the agent asks.
3. The query runs as a read-only role, for ten seconds at most.
4. The audit row holds who, the SQL, the reason, the row count and the outcome. Never the rows.

Who is on call is your identity provider's group. A window of hours is not something a grant can say yet ([roadmap](initial-idea/11-roadmap.md)).

## Everyday development

Developers explore staging freely and see the shape of production, not its rows.

```yaml
permissions:
  - group: backend
    grants:
      - { server: staging, database: "*", action: query_read }
      - { server: prod,    database: "*", action: schema_read }
```

`schema_read` answers "which tables have an email column?" and "how big is `orders`?", and refuses every query. A developer adds the gateway once, with `claude mcp add`, and never holds a password.

## Analytics questions

Engineers let their agents write the SQL for a warehouse that has no account per person.

```yaml
permissions:
  - group: analytics
    grants:
      - server: warehouse
        database: sales
        action: query_read
        constraints: { row_limit: 10000 }
```

To show only some schemas, give the database role `USAGE` and `SELECT` on those and nothing else: the database then enforces it for every statement. This is for people who run agents. It is not a reporting tool for the whole company ([non-goals](initial-idea/10-non-goals.md#not-a-tool-for-end-users)), and the gateway turns no question into SQL itself.

## Agents nobody is watching

A fleet of coding agents, a CI job or a nightly check cannot sign in through a browser. Each kind gets a service token and a group of its own, and says with every call which run it is.

```yaml
permissions:
  - group: svc-coding-agents
    grants:
      - { server: staging, database: "*", action: query_read }

service_accounts:
  - name: coding-agents
    group: svc-coding-agents
    require_upstream: true          # refuse a call that does not name its run and requester
    token: ${FILE:/run/secrets/coding-agents-token}
```

The audit row then says `service:coding-agents`, the run and the person it worked for. Setup and the rules to put in the agent's prompt: [headless agents](usage/headless-agents.md).

## Incidents that reach the cluster

An agent that finds the slow query often needs the pod's log next. Kubernetes access sits behind the same gateway, granted by name and by namespace.

```yaml
permissions:
  - group: svc-incident-agents
    grants:
      - { server: prod, database: "*", action: query_read }
      - { server: prod-cluster, action: cluster_read, scope: { namespaces: [web, api] } }
      - { server: prod-cluster, action: cluster_act, scope: { namespaces: [web] } }   # start a listed CronJob, restart a Deployment
```

It reads state, logs and metrics. In `web` it can also start a CronJob you listed and restart a Deployment's pods. It cannot change or delete anything else ([clusters and minting](initial-idea/15-clusters-and-minting.md)).

## Several kinds of database

One login and one audit log cover Postgres, YugabyteDB, MongoDB and Redis, so an agent can follow a customer from the user table to a document to a cache entry.

```yaml
permissions:
  - group: support-engineering
    grants:
      - { server: app-postgres, database: app,     action: query_read }
      - { server: documents,    database: content, action: query_read }   # kind: mongo
      - { server: cache,        database: "0",     action: query_read }   # kind: redis
```

Each query goes to one database; the agent does the joining ([multi-DB targets](usage/multi-db.md)).

## Moving away from shared connection strings

1. Run the gateway beside what you have. Direct access keeps working.
2. Give one team read access to staging through it, and read the audit log with them after a week.
3. Add production with `require_reason`.
4. Tell every project's agents to use the gateway first ([how](usage/prefer-the-gateway.md)).
5. Take the connection strings out of agent configs and laptops, then change those passwords, so that the copies stop working.
