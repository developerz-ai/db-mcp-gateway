# 15: Clusters and minted credentials

Implementation: `src/exec/k8s/`, `src/tools/cluster/`.

An agent that answers an incident needs more than a database: pod status, logs, a restart, a credential for one deploy. Handed a cluster credential, it would hold all of that for good, and nothing would say what it did with it. This spec puts those needs behind the same gateway: one audited door, one grant model, and credentials that end within minutes.

## Servers

`kind: kubernetes` is a server like any other: a name in `servers:` that grants address. It has no databases. The gateway talks to the API server over HTTPS as its own service account:

- **`ca_file`** is the only trust root. It is read once, when the config is loaded: a regular file of at most 1 MiB. System roots are not consulted, redirects are not followed and no proxy from the environment is used, so the token reaches that API server only.
- **`token_file`** is read again for every call. A projected token the kubelet rotates is in use at once, with no reload.
- **`loki_url`**, **`prometheus_url`** are optional backends for `logs_query` and `metrics_query`. They never receive the cluster token.
- **`loki_selector`**, **`prometheus_selector`** (`{ label, value }`) are the label that sets this cluster's data apart in a Loki or Prometheus other clusters write to. Two servers with the same URL must each have one, and not the same: otherwise a boot error.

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

**`k8s_get` serves a closed list of kinds**, those the Kubernetes API itself defines and whose fields could be judged: pods, services, endpoints, configmaps, secrets, events, nodes, namespaces, persistentvolumeclaims, persistentvolumes, serviceaccounts, resourcequotas, limitranges, deployments, statefulsets, daemonsets, replicasets, controllerrevisions, jobs, cronjobs, horizontalpodautoscalers, poddisruptionbudgets, ingresses and networkpolicies. Any other `resource` is `invalid_arguments`. No custom resource is served: nobody can say which field of somebody else's kind is a password.

**Each kind shows an allowlist of its fields, and nothing else** (`src/exec/k8s/shape/`). A field nobody listed, a field a later API version adds and every piece of free text are absent, not masked: whoever wrote the object chose that text, and no rule about its shape can tell a credential in it. What is listed names, counts and states the object:

| Shown | Absent |
|---|---|
| `metadata`: name, namespace, labels, `annotation_keys` (the names only), owner references (kind, name), creation and deletion time, generation | annotation values, `managedFields`, uid, resourceVersion, finalizers |
| Containers: name, image, ports, resource requests and limits; probes by type and port, with their timings | `command`, `args`, `env`, `envFrom`, working directory, every probe path, header and exec command, lifecycle hooks |
| Volumes: name and type; a claim's, ConfigMap's or Secret's name; a CSI driver | every other volume field |
| Status: counts, phase, reason, condition type, status, reason and time; a container's state with its reason and exit code | every `message`, a container's termination message |
| Events: type, reason, object, count, times, and `message` and `note`, masked and cut to 1 KiB | |
| ControllerRevision: its revision number | `data`, a whole pod template |

**An event's message is the one free text shown.** Kubernetes components write it (the kubelet, the scheduler, controllers), not a workload, and it is what says why a pod is not running. It passes through the gateway's one credential masker (`src/scrub.rs`, the same one GlitchTip events pass): URL userinfo, bearer values, JWTs, service tokens and `password=`-style assignments become `***REDACTED***`, and the rest stays as written. Masked first, then cut to 1 KiB, so no cut hides a credential from the patterns. A container's termination message and every condition message stay absent: those a workload writes.
| Ingress: hosts, backends, TLS Secret names | paths |

**A Secret and a ConfigMap answer key names, never values.** The kind is the one asked for, not what the object says of itself: name, namespace, creation time, label and annotation keys, type, `data_keys` (and a ConfigMap's `binary_data_keys`). A ConfigMap is treated alike because it may hold a Secret's manifest or a packed release that holds one. **A Secret is read by name only, never listed**: a list would read every value of every Secret to show their key names. The read RBAC therefore grants `get` on secrets and not `list`.

An API error that quotes the object is never passed on: the gateway's wording is keyed by HTTP status.

**A namespaced grant cannot look outside.** The namespace the grant was judged on is the one in the request path. Object and namespace names are checked before they enter a path, a kind that belongs to no namespace is refused with a `namespace`, and a call without a namespace needs `cluster_wide`.

**`logs_query` and `metrics_query` are confined by construction.** Neither backend knows the grant, and proving that somebody else's query stays inside a namespace would mean parsing LogQL and PromQL exactly as those servers do. With a `namespace`, the caller gives parts (a metric, matchers, texts to find, a function from a short list) and the gateway writes the query: one selector, opening with `namespace="…"`, every value quoted. Free query text is `forbidden` next to a `namespace`, needs a `cluster_wide` grant without one, and takes none of the parts.

**A Loki or Prometheus that several clusters share** holds a `web` namespace of each. A server with `loki_selector` puts its label in every `logs_query` it writes (`{namespace="web",cluster="eu-1"}`), and one with `prometheus_selector` in every `metrics_query`; each refuses a matcher on that label, and free LogQL or PromQL, which could drop it: `forbidden`. The gateway can only compare URL text, so give a server whose backend another cluster also reaches by another name a selector of its own as well.

The namespace confinement rests on the `namespace` label, so two scrape settings matter:

- With `honor_labels: false` (the default), an exporter that reports on the whole cluster, such as kube-state-metrics, has its **own** namespace in `namespace` and the one it reports on in `exported_namespace`. `metrics_query` therefore adds `exported_namespace=~"|<namespace>"`: a series about another namespace is left out, also for a grant on the namespace the exporter runs in. An exporter that names other namespaces under yet another label is not recognised. Treat a grant on a monitoring namespace as a view of what is monitored.
- With `honor_labels: true`, a target may put any `namespace` on its series, and so write into another namespace's picture.

**Every read is bounded**, and says when it left something out:

- 1 MiB of result and the 30 s ceiling of every tool. A limit of 0 is refused: to the servers behind the gateway it means none.
- `k8s_get`: 500 objects a call. `continue` in the answer leads to the rest.
- `k8s_events`: the newest 500. The API pages events by name, not by time, so the gateway reads up to 5,000 and sorts them; `scan_complete: false` says there were more.
- `k8s_logs`: 5,000 lines and 256 KiB. `logs_query`: 5,000 lines of at most 24 h.
- `metrics_query`: 1,000 series, at most 7 days, 500 points a series with both ends counted. A smaller `step_seconds` is raised to fit.

An answer of Loki or Prometheus that is not in their format is an error, not an empty result.

**`rollout_status`** takes a Deployment and gives the verdict of `kubectl rollout status`: `complete` when the controller has seen the current spec, every desired replica is updated, every replica is available, and no old one is left; `failed` when, at the current spec, its `Progressing` condition has the reason `ProgressDeadlineExceeded`: the controller has stopped trying, and a caller waiting for `complete` stops there too. A cut list or a pause of a list is not a verdict on a StatefulSet or a DaemonSet, whose rules differ, so neither is served.

**Paging.** A list over the 1 MiB answer, or over the 8 MiB read in all its pages, is cut there and still answers `continue`: it leads on from the last object shown, so nothing is skipped. The token is the API server's own and opaque: send it back unchanged with the same arguments. An expired one is `invalid_arguments`; start the list again.

## Acting

There is no tool that applies a manifest, scales, deletes a pod or runs a command, and none that deletes a PersistentVolumeClaim, a namespace, a database or a backup.

| Tool | Worst case |
|---|---|
| `k8s_restart` | Restarts every Deployment in the granted namespaces, again and again |
| `job_run` | Whatever the listed CronJob's own template does, at a time nobody planned. The caller cannot change the template |

**A restart that would lose data or do nothing is refused** `unsafe_operation`, unsent:

- The pod template mounts a PersistentVolumeClaim of any kind. An `ephemeral` volume's claim is deleted with its pod, and so is any claim whose owner reference names the pod; the template cannot tell one from another, so every claim counts.
- Pods of an earlier template still run: the controller has not seen the current spec, or fewer replicas are updated than run. The template checked would then not be the one those pods were made from. Wait until `rollout_status` shows every replica updated.
- The Deployment is being deleted (`deletionTimestamp`), paused or has zero replicas: the API would take the change and no pod would be replaced.

The gateway reads the Deployment alone; it does not scan pods or ReplicaSets.

Only Deployments: a StatefulSet's partition or a DaemonSet's `OnDelete` strategy each make a restart that replaces fewer pods than it says.

The patch carries the `resourceVersion` that was judged, so a workload that changed meanwhile answers `conflict`.

**`job_run` runs code with the CronJob's identity**, so its allowlist is a list of things an agent may cause, not only of names. Whoever can edit the CronJob decides what that is. The gateway names the Job (`<cronjob>-m<10 hex>`) before anything is sent and writes the name into the intent row (`run cronjob/report as job/report-m0a1b2c3d4 dry_run=false`); an answer that was lost still names it, so two runs of one CronJob can each find their own.

Both take `dry_run: true`: the API server validates and admits the change and stores nothing; the outcome is `dry_run`.

## Minting

| Tool | Gives | Ends |
|---|---|---|
| `mint_kube_token` | A token for a service account named in `mint_service_accounts`, 10 to 15 minutes (`ttl_seconds` 600 to 900, default 600) | By itself, at `expires_at` |
| `mint_secret` | 32 random bytes written into a key of a Secret. The answer is the name and a fingerprint | Never: it is a stored value |

**The audit row** of a mint holds the service account or Secret key, the namespace and the life asked for (`mint kube_token subject=deployer scope=web ttl_seconds=600`). The value is in no row, log line or error; tests search for it. The reason is required where the grant sets `require_reason`.

### `mint_kube_token`

The gateway asks the TokenRequest API and hands the token on, once. `expires_at` is the token's own `exp` claim, which is what the API server checks; the date written beside the token may differ. An API server may be set up to issue longer tokens than asked. If the token's `exp` is more than 900 seconds after its `iat`, both of the issuer's clock, the call is refused `unsafe_operation` and the token is not handed out; a token whose claims cannot be read is not handed out either. Nothing is stored, at the gateway or in the cluster.

**There is no revoking one token.** The gateway keeps none, and Kubernetes has no list of issued tokens to strike one from. What ends a leaked token before its `exp` is deleting the service account it was issued for: the API server then refuses every token of that account, including those of other runs and of pods that mount it. Recreating the account under the same name does not bring the old tokens back, because its uid changes. That is the reason to mint only for accounts made for this purpose. The token can do what the service account's RBAC allows, so keep that account as narrow as the work, and do not list one that can read Secrets or create tokens.

### `mint_secret`

Writes a fresh value into an `Opaque` Secret, creating it if needed. A key that exists, even one without a value, is refused `conflict`: replacing it would be a rotation, and whoever still uses the old value would break. The write carries the version of the Secret that was read, so a key added in between is a conflict too. A Secret that another controller owns may be reset by that controller; mint into a name nobody else manages.

The fingerprint is checked against what the API server answers it stored: a mutating admission webhook may rewrite a Secret on its way in. If the stored key is not the value minted, the call answers `conflict` with `write: "applied"`, and neither value nor the stored one's fingerprint is shown.

## The promise, restated

[05](05-credentials.md#the-promise) says no database credential ever leaves the gateway, and minting changes nothing about it. A minted cluster token is not one the gateway holds: it did not exist before the call, was made for the caller, and ends within 15 minutes. It is handed out once, over the same authenticated channel, under a grant that names the server and the namespace, for a service account the operator listed.

## Not here

- No apply, no create or edit of arbitrary objects, no scaling, no pod deletion, no exec, no port-forward, no file copy.
- No rotation of existing credentials, and no minting without a run.
- No sealing of a minted value for a repository: `mint_secret` writes to the cluster only.
- No minted database logins: an open session outlives its login's expiry, and such logins compete with the application for the database's connection slots. Use the audited [query tools](03-mcp-tools.md) instead.
