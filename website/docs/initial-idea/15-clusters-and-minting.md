# 15: Clusters and minted credentials

Implementation: `src/exec/k8s/`, `src/tools/cluster/`.

An agent that answers an incident needs more than a database: pod status, logs, a restart, a credential for one deploy. Handed a cluster credential, it would hold all of that for good, and nothing would say what it did with it. This spec puts those needs behind the same gateway: one audited door, one grant model, and credentials that end within minutes.

## Servers

`kind: kubernetes` is a server like any other: a name in `servers:` that grants address. It has no databases. The gateway talks to the API server over HTTPS as its own service account:

- **`ca_file`** is the only trust root. System roots are not consulted, redirects are not followed and no proxy from the environment is used, so the token reaches that API server only.
- **`token_file`** is read again for every call. A projected token the kubelet rotates is in use at once, with no reload.
- **`loki_url`**, **`prometheus_url`** are optional backends for `logs_query` and `metrics_query`. They never receive the cluster token.

Config keys: [config reference §Kubernetes](../deployment/config-reference.md#kubernetes). RBAC: [Kubernetes §Cluster access](../deployment/kubernetes.md#cluster-access).

## Three actions, by name only

| Action | On | Unlocks |
|---|---|---|
| `cluster_read` | a `kubernetes` server | `k8s_get`, `k8s_logs`, `k8s_events`, `k8s_top`, `rollout_status`, `logs_query`, `metrics_query` |
| `cluster_act` | a `kubernetes` server | `k8s_restart`, `job_run` |
| `mint` | a `kubernetes` server | `mint_kube_token`, `mint_secret` |

- **A wildcard covers none of them.** `server: "*"` with one of these actions is a boot error, and so is one on a database server. The evaluator does not rely on that: a wildcard grant never matches these actions, whatever put it there.
- **None includes another**, and none is included in a database action. `cluster_act` does not give `cluster_read`.
- **YAML only.** The permissions store has no such action, so the admin API cannot grant one.
- **Every grant carries a `scope:`**, and one without it is a boot error:

| `scope:` | Meaning |
|---|---|
| `cluster_wide` | Every namespace, and objects that belong to none (nodes, namespaces) |
| `{ namespaces: [web] }` | Those namespaces. Nothing cluster-scoped, no call that spans namespaces |

Constraints work as for any grant: `row_limit` caps items, lines and series, `statement_timeout_ms` the time of the whole call, `require_reason` the reason.

## Order of checks

Every tool runs the same steps, and each failure is audited:

1. The grant, on the named server and namespace. An unknown server, a server that is no cluster and a namespace without a grant answer alike: `forbidden`.
2. For `cluster_act` and `mint`, the run: the call must carry `x-dbmcp-run-id` ([14 §Upstream attribution](14-service-tokens.md#upstream-attribution)), else `invalid_arguments`. Only a service token can claim one, so a signed-in person cannot use these tools.
3. The reason: always for `cluster_act`, and where the grant requires it otherwise (`reason_required`).
4. The operator's lists (`job_run`, `mint_service_accounts`), else `forbidden`.
5. **The intent row commits.** If it cannot, the call answers `audit_unavailable` and nothing is sent to the cluster.
6. The call itself, then the completion row, then the answer.

A change whose answer was lost may have happened. The call then answers `write: "unknown"`, the completion row says that the change may have been made, and the hint is to look at the object before sending the call again.

**What is offered is what can be used.** `tools/list` and `capabilities` leave out the act and mint tools for a signed-in person, who could never call one, `logs_query` and `metrics_query` without their backend, and `job_run` and `mint_kube_token` without an entry in their list that the grant reaches.

The audit row of a cluster call holds the server, the namespace in `database_name` (`*` when the call spans the cluster), `db_type` `kubernetes`, and in `sql` what was asked, for example `restart deployment/web dry_run=false`.

## Reading

**A Secret and a ConfigMap answer key names, never values.** `k8s_get` takes the kind from the cluster's own discovery, not from the object, and replaces the whole object by a short view: name, namespace, type, label and annotation keys, data keys. A ConfigMap is treated alike because it may hold a Secret's manifest, in any spelling, or a packed release that holds one. The roads a value could take back, and what closes each:

| Road | Closed by |
|---|---|
| `data`, `stringData`, `binaryData` | The view is built from an allowlist of fields, so a new field is hidden by default |
| `managedFields` | Removed from every object |
| The `last-applied-configuration` annotation | Removed from every object; of a Secret or ConfigMap no annotation value is shown |
| A list, whose items carry no `kind` | The kind discovered for the resource applies to each item |
| A list inside another object | Built anew from its kind and its checked items; nothing that stands beside them is shown |
| A Secret inside another object, or a template of one | Every nested object is checked: `kind: Secret` or `ConfigMap`, `stringData`, or values beside `metadata`, whatever it calls itself |
| A Secret's manifest as text in a field | A text that holds both `kind` and `Secret` is withheld whole |
| An API error that quotes the object | No text of the cluster is passed on; the gateway's wording is keyed by HTTP status |

What this does not cover: a plain value kept anywhere else is shown as it is. That is a literal in a pod's environment, a log line, and a field of a custom resource: the gateway cannot tell which field of somebody else's kind is a password. Where such a kind holds plain credentials, leave it out of the gateway's RBAC.

**A namespaced grant cannot look outside.** The namespace the grant was judged on is the one in the request path. Object and namespace names are checked before they enter a path, a kind that belongs to no namespace is refused with a `namespace`, and a call without a namespace needs `cluster_wide`.

**`logs_query` and `metrics_query` are confined by construction.** Neither backend knows the grant, and proving that somebody else's query stays inside a namespace would mean parsing LogQL and PromQL exactly as those servers do. With a `namespace`, the caller gives parts (a metric, matchers, texts to find, a function from a short list) and the gateway writes the query: one selector, opening with `namespace="…"`, every value quoted. Free query text is `forbidden` next to a `namespace`, needs a `cluster_wide` grant without one, and takes none of the parts. This rests on the `namespace` label, so two scrape settings matter:

- With `honor_labels: false` (the default), an exporter that reports on the whole cluster, such as kube-state-metrics, has its **own** namespace in `namespace` and the one it reports on in `exported_namespace`. `metrics_query` therefore adds `exported_namespace=~"|<namespace>"`: a series about another namespace is left out, also for a grant on the namespace the exporter runs in. An exporter that names other namespaces under yet another label is not recognised. Treat a grant on a monitoring namespace as a view of what is monitored.
- With `honor_labels: true`, a target may put any `namespace` on its series, and so write into another namespace's picture.

**Every read is bounded**, and says when it left something out:

- 1 MiB of result and the 30 s ceiling of every tool. A limit of 0 is refused: to the servers behind the gateway it means none.
- `k8s_get`: 500 objects a call. `continue` in the answer leads to the rest.
- `k8s_events`: the newest 500. The API pages events by name, not by time, so the gateway reads up to 5,000 and sorts them; `scan_complete: false` says there were more.
- `k8s_logs`: 5,000 lines and 256 KiB. `logs_query`: 5,000 lines of at most 24 h.
- `metrics_query`: 1,000 series, at most 7 days, 500 points a series with both ends counted. A smaller `step_seconds` is raised to fit.

An answer of Loki or Prometheus that is not in their format is an error, not an empty result.

**`rollout_status`** gives the verdict of `kubectl rollout status`. For a StatefulSet with a partition, only the pods from the partition on must be new. For a DaemonSet the gateway also counts the pods: while a surge lasts, a node has an old pod that is available and a new one that is not, and the status alone looks finished.

## Acting

There is no tool that applies a manifest, scales, deletes a pod or runs a command, and none that deletes a PersistentVolumeClaim, a namespace, a database or a backup.

| Tool | Worst case |
|---|---|
| `k8s_restart` | Restarts every workload in the granted namespaces, again and again |
| `job_run` | Whatever the listed CronJob's own template does, at a time nobody planned. The caller cannot change the template |

**A restart that would lose data or do nothing is refused** `unsafe_operation`, unsent:

- A pod the restart would remove has an `ephemeral` volume, whose claim is deleted with it. The gateway reads the live pods as well as the template, which may have changed since they were made. With more than 5,000 pods it cannot check them all, and refuses.
- The update strategy is `OnDelete` or the Deployment is paused: the API would take the change and no pod would be replaced.

The patch carries the `resourceVersion` that was judged, so a workload that changed meanwhile answers `conflict`.

**`job_run` runs code with the CronJob's identity**, so its allowlist is a list of things an agent may cause, not only of names. Whoever can edit the CronJob decides what that is.

Both take `dry_run: true`: the API server validates and admits the change and stores nothing; the outcome is `dry_run`.

## Minting

| Tool | Gives | Ends |
|---|---|---|
| `mint_kube_token` | A token for a service account named in `mint_service_accounts`, 10 to 15 minutes (`ttl_seconds` 600 to 900, default 600) | By itself, at `expires_at` |
| `mint_secret` | 32 random bytes written into a key of a Secret. The answer is the name and a fingerprint | Never: it is a stored value |

**The audit row** of a mint holds the service account or Secret key, the namespace and the life asked for (`mint kube_token subject=deployer scope=web ttl_seconds=600`). The value is in no row, log line or error; tests search for it. The reason is required where the grant sets `require_reason`.

### `mint_kube_token`

The gateway asks the TokenRequest API and hands the token on, once, with the expiry exactly as the API server stated it. Nothing is stored, at the gateway or in the cluster, and there is no way to end a token sooner: the short life is the limit on a lost one. An API server may be set up to answer another expiry than asked. If that is more than 900 seconds away, plus a minute for clocks that differ, the call is refused `unsafe_operation` and the token is not handed out. The token can do what the service account's RBAC allows, so keep that account as narrow as the work, and do not list one that can read Secrets or create tokens.

### `mint_secret`

Writes a fresh value into an `Opaque` Secret, creating it if needed. A key that exists, even one without a value, is refused `conflict`: replacing it would be a rotation, and whoever still uses the old value would break. The write carries the version of the Secret that was read, so a key added in between is a conflict too. A Secret that another controller owns may be reset by that controller; mint into a name nobody else manages.

## The promise, restated

[05](05-credentials.md#the-promise) says no database credential ever leaves the gateway, and minting changes nothing about it. A minted cluster token is not one the gateway holds: it did not exist before the call, was made for the caller, and ends within 15 minutes. It is handed out once, over the same authenticated channel, under a grant that names the server and the namespace, for a service account the operator listed.

## Not here

- No apply, no create or edit of arbitrary objects, no scaling, no pod deletion, no exec, no port-forward, no file copy.
- No rotation of existing credentials, and no minting without a run.
- No sealing of a minted value for a repository: `mint_secret` writes to the cluster only.
- No minted database logins: an open session outlives its login's expiry, and such logins compete with the application for the database's connection slots. Use the audited [query tools](03-mcp-tools.md) instead.
