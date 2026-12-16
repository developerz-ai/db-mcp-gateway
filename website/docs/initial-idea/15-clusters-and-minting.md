# 15: Clusters and minted credentials

Implementation: `src/exec/k8s/`, `src/tools/cluster/`, `src/mint/`.

An agent that answers an incident needs more than a database: pod status, logs, a restart, a credential for one deploy. Handed a cluster credential, it would hold all of that for good, and nothing would say what it did with it. This spec puts those needs behind the same gateway: one audited door, one grant model, and credentials that end with the run that asked for them.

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
| `cluster_act` | a `kubernetes` server | `k8s_restart`, `k8s_scale`, `k8s_delete_pod`, `argocd_sync`, `job_run`, `k8s_exec` |
| `mint` | a `kubernetes` server | `mint_kube_token`, `mint_secret`, `release_mints` |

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
4. The operator's lists (`exec`, `job_run`, `mint_service_accounts`), else `forbidden`.
5. **The intent row commits.** If it cannot, the call answers `audit_unavailable` and nothing is sent to the cluster.
6. The call itself, then the completion row, then the answer.

The audit row of a cluster call holds the server, the namespace in `database_name` (`*` when the call spans the cluster), `db_type` `kubernetes`, and in `sql` what was asked, for example `scale deployment/web replicas=3 dry_run=false`.

## Reading

**A Secret answers key names, never values.** `k8s_get` takes the kind from the cluster's own discovery, not from the object, and replaces the whole Secret by a short view: name, namespace, type, label and annotation keys, data keys. The roads a value could take back, and what closes each:

| Road | Closed by |
|---|---|
| `data`, `stringData` | The view is built from an allowlist of fields, so a new field is hidden by default |
| `managedFields` | Removed from every object |
| The `last-applied-configuration` annotation | Annotation values of a Secret are never shown |
| A list, whose items carry no `kind` | The kind discovered for the resource applies to each item |
| A Secret inside another object or a `List` of mixed kinds | Every nested object is checked for `kind: Secret` |
| An API error that quotes the object | No text of the cluster is passed on; the gateway's wording is keyed by HTTP status |

What this does not cover: a plain value kept anywhere but in a Secret is shown as it is. That is a literal in a pod's environment, a ConfigMap, a log line, and a field of a custom resource: the gateway cannot tell which field of somebody else's kind is a password. Where such a kind holds plain credentials, leave it out of the gateway's RBAC.

**A namespaced grant cannot look outside.** The namespace the grant was judged on is the one in the request path. Object and namespace names are checked before they enter a path, a kind that belongs to no namespace is refused with a `namespace`, and a call without a namespace needs `cluster_wide`.

**`logs_query` and `metrics_query` are confined by construction.** Neither backend knows the grant, and proving that somebody else's query stays inside a namespace would mean parsing LogQL and PromQL exactly as those servers do. With a `namespace`, the caller gives parts (a metric, matchers, texts to find, a function from a short list) and the gateway writes the query: one selector, opening with `namespace="…"`, every value quoted. Free query text is `forbidden` next to a `namespace` and needs a `cluster_wide` grant without one. This rests on the `namespace` label, so two scrape settings matter:

- With `honor_labels: false` (the default), an exporter that reports on the whole cluster, such as kube-state-metrics, has its **own** namespace in `namespace` and the one it reports on in `exported_namespace`. `metrics_query` therefore adds `exported_namespace=~"|<namespace>"`: a series about another namespace is left out, also for a grant on the namespace the exporter runs in. An exporter that names other namespaces under yet another label is not recognised. Treat a grant on a monitoring namespace as a view of what is monitored.
- With `honor_labels: true`, a target may put any `namespace` on its series, and so write into another namespace's picture.

Every read is bounded: 500 objects, 1 MiB of result, 5,000 log lines and 256 KiB for `k8s_logs`, 1,000 series for `metrics_query`, a range of 24 h for `logs_query`, of 7 days with 500 points a series for `metrics_query`, and the 30 s ceiling of every tool. A limit of 0 is refused: to the servers behind the gateway it means none.

## Acting

There is no tool that applies a manifest, and none that deletes a PersistentVolumeClaim, a namespace, a database or a backup. Some allowed changes would delete a claim as a side effect; those are refused `unsafe_operation`, unsent:

- scaling down a StatefulSet whose `persistentVolumeClaimRetentionPolicy.whenScaled` is `Delete`;
- restarting, scaling down or deleting pods with `ephemeral` volumes, whose claims go with the pod;
- deleting a pod that nothing is known to replace. Only a ReplicaSet, StatefulSet, DaemonSet or ReplicationController counts; a Job may take the deletion for a failure, and another kind's controller may do anything.

The check and the change are tied together: a patch carries the `resourceVersion` that was judged and a delete the pod's `uid`, so an object that changed meanwhile answers `conflict`.

What each tool can reach at worst:

| Tool | Worst case |
|---|---|
| `k8s_restart` | Restarts every workload in the granted namespaces, again and again |
| `k8s_scale` | Scales a workload to 0 (an outage) or to 100 replicas |
| `k8s_delete_pod` | Deletes any pod those four kinds own, bypassing a PodDisruptionBudget, as `kubectl delete pod` does |
| `argocd_sync` | Applies whatever the tracked git revision says, in every namespace the Application may write to. Needs `cluster_wide` for that reason |
| `job_run` | Whatever the listed CronJob's own template does, at a time nobody planned. The caller cannot change the template |
| `k8s_exec` | Everything the container can do (below) |

**`k8s_exec` is a way around every other limit here.** A command in a container reads the Secrets mounted there and its environment, uses its service account, reaches its databases and deletes what its volumes hold. So a `cluster_act` grant alone opens nothing: the server's `exec:` list names, per namespace, the exact argv allowed, or sets `any_command: true`. An allowed argv must match whole; no shell reads it unless it starts one, so `[sh, -c, …]` in the list is fixed text, not a prefix. `any_command: true` should be read as "whoever holds this grant holds that namespace's Secrets and data". Stdin is closed and output stops at 256 KiB. A command still running when the call times out keeps running in the container.

**`job_run` runs code with the CronJob's identity**, so its allowlist is a list of things an agent may cause, not only of names. Whoever can edit the CronJob decides what that is.

Every act tool but `k8s_exec` takes `dry_run: true`: the API server validates and admits the change and stores nothing; the outcome is `dry_run`.

## Minting

A minted credential is for one run and ends with it. The value is in the answer to the call that asked, once; the gateway keeps only what it needs to end it.

| Tool | Gives | Ends it |
|---|---|---|
| `mint_kube_token` | A token for a service account named in `mint_service_accounts`, 10 minutes to 1 hour | Its own expiry; deleting the Secret it is bound to |
| `mint_secret` | 32 random bytes written into a key of a Secret. The answer is the name and a fingerprint | Nothing: it is a stored value, not a credential of a run |
| `release_mints` | | Ends every token this run was given |

**Ended three ways, each without the others.** The API server refuses the token from its expiry on. `release_mints` ends a run's tokens early. A sweep in every replica, every 30 seconds and first at boot, ends what is overdue, so a gateway that stopped leaves nothing behind for longer than its successor takes to start.

Both work from `minted_credentials`, where a row commits **before** the API server is asked and holds the run, server, namespace, service account, expiry and the name of the bound Secret, never the token. That name is the request id of the mint (`dbmcp-mint-<request id>`), so the cluster's own log leads back to the audit row.

- **A mint that was cut off** (a timeout, a client that left, a lost connection) may have left something, or may yet: the API server can still be working on it. Its row stays live for two minutes, then the sweep looks and settles it. Its token is never handed out, so `release_mints` counts it as ended.
- **"Not there" counts as ended only where the token was made.** The row records which cluster that was, by its address and CA. If the server's entry has since been pointed elsewhere, given another CA or removed, a release of a token whose Secret it cannot find fails and says so, until the token's own expiry (plus a minute for clocks that differ) has passed. From then on the token is settled as ended: it opens nothing anywhere, and all that may be left is its empty Secret. The sweep's audit row says `expired at the issuer` and why the Secret was not deleted.
- **A run holds at most 10 live tokens, an account 100.** The next mint is refused `conflict`. A token past its expiry does not count, whether or not its Secret could be deleted yet.
- **The sweep is audited like a call**, intent first; without an intent row it ends nothing. Its rows have `tool` `mint_sweep`, `user_sub` `dbmcp-system:mint-sweep` (a prefix no login may carry, [14](14-service-tokens.md#audit-identity)), the run in `upstream_run_id`, and in `sql` the Secret's name, the account that minted and the request id of the mint. One dead cluster delays only its own tokens. A release the cluster failed is tried again after 1 minute, then less often, up to every 15 minutes; one that only lacked its audit row is tried again every minute.

**A run releases its own.** `release_mints` takes no run id: it uses the one the request claims, together with the verified identity of the caller. Two service accounts that claim the same run id cannot touch each other's credentials. Two runs behind one token can, by claiming each other's id, for the reason [14](14-service-tokens.md#upstream-attribution) gives: give them separate accounts. If something could not be ended, the call answers an error that names what is left, rather than a success with a footnote.

**The audit row** of a mint holds the service account, namespace and expiry (`mint kube_token subject=deployer scope=web expires=…`). The value is in no row, log line or error; tests search for it.

### `mint_kube_token`

The gateway creates an empty Secret for this token alone and asks the TokenRequest API for a token bound to it. The API server refuses a bound token once its Secret is gone (it may accept it from its cache for some seconds). If it answers a token that lives longer than asked, the gateway ends that token and refuses the call `unsafe_operation`. The token can do what the service account's RBAC allows, so keep that account as narrow as the work, and do not list one that can read Secrets or create tokens.

### `mint_secret`

Writes a fresh value into an `Opaque` Secret, creating it if needed. A key that exists is refused `conflict`: replacing it would be a rotation, and whoever still uses the old value would break. The write carries the version of the Secret that was read, so a key added in between is a conflict too. A Secret that another controller owns may be reset by that controller; mint into a name nobody else manages.

## The promise, restated

[05](05-credentials.md#the-promise) says no database credential ever leaves the gateway, and minting changes nothing about it. A minted cluster token is not one the gateway holds: it did not exist before the call, was made for the caller, and ends within the hour. It is handed out once, over the same authenticated channel, under a grant that names the server and the namespace, for a service account the operator listed.

## Not here

- No apply, no create or edit of arbitrary objects, no port-forward, no file copy, no interactive exec.
- No rotation of existing credentials, and no minting without a run.
- No sealing of a minted value for a repository: `mint_secret` writes to the cluster only.
- No minted database logins: an open session outlives its login's expiry, and such logins compete with the application for the database's connection slots. Use the audited [query tools](03-mcp-tools.md) instead.
