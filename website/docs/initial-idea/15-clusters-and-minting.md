# 15: Clusters and minted credentials

Implementation: `src/exec/k8s/`, `src/tools/cluster/`.

An agent that answers an incident needs more than a database: pod status, logs, a run of a maintenance job, a credential for one deploy. Handed a cluster credential, it would hold all of that for good, and nothing would say what it did with it. This spec puts those needs behind the same gateway: one audited door, one grant model, and credentials that end within minutes.

## Servers

`kind: kubernetes` is a server like any other: a name in `servers:` that grants address. It has no databases. The gateway talks to the API server over HTTPS as its own service account:

- **`ca_file`** is the only trust root. It is read once, when the config is loaded: a regular file of at most 1 MiB. System roots are not consulted, redirects are not followed and no proxy from the environment is used, so the token reaches that API server only.
- **`token_file`** is read again for every call. A projected token the kubelet rotates is in use at once, with no reload.
- **`loki_url`**, **`prometheus_url`** are optional backends for `logs_query` and `metrics_query`. They never receive the cluster token.
- **`loki_tenant`**, **`prometheus_tenant`** name whose data to ask for, where the backend has tenants: a Loki with `auth_enabled: true`, Mimir, Cortex. The gateway sends it as `X-Scope-OrgID` with every request to that backend, and to nothing else. It is one tenant id by the backends' own rules (1 to 150 letters, digits and `!-_.*'()`, not `.` or `..`). `|`, which reads several tenants at once, is a boot error: one server is one cluster, and a grant on it must not reach the others' data.
- **`loki_selector`**, **`prometheus_selector`** (`{ label, value }`) are the label that sets this cluster's data apart in a Loki or Prometheus other clusters write to. All servers with the same URL are checked as one group: each must have a selector, all on the same label, each with a value no other has; otherwise a boot error. A tenant may stand beside a selector and does not replace it: a backend that keeps no tenants apart (a Loki with `auth_enabled: false`, a plain Prometheus) ignores the header, and the gateway cannot tell.

Config keys: [config reference §Kubernetes](../deployment/config-reference.md#kubernetes). RBAC: [Kubernetes §Cluster access](../deployment/kubernetes.md#cluster-access).

## Three actions, by name only

| Action | On | Unlocks |
|---|---|---|
| `cluster_read` | a `kubernetes` server | `k8s_get`, `k8s_logs`, `k8s_events`, `k8s_top`, `rollout_status`, `logs_query`, `metrics_query` |
| `cluster_act` | a `kubernetes` server | `job_run`, `k8s_restart` |
| `mint` | a `kubernetes` server | `mint_kube_token`, `mint_secret` |

- **A wildcard covers none of them.** `server: "*"` with one of these actions is a boot error, and so is one on a database server. The evaluator does not rely on that: a wildcard grant never matches these actions, whatever put it there.
- **None includes another**, and none is included in a database action. `cluster_act` does not give `cluster_read`.
- **YAML only.** The permissions store has no such action, so the admin API cannot grant one.
- **Every grant carries a `scope:`**, and one without it is a boot error:

| `scope:` | Meaning |
|---|---|
| `cluster_wide` | Every namespace, and objects that belong to none (nodes, namespaces) |
| `{ namespaces: [web] }` | Those namespaces. Nothing cluster-scoped, no call that spans namespaces |

Constraints work as for any grant: `row_limit` caps items, lines and series, and `statement_timeout_ms` caps the time of the whole call. `require_reason` and `reason_pattern` apply to `cluster_read`, `cluster_act` and `mint`. A pattern requires a nonblank reason, and that reason must match every pattern from live grants for the exact action, server and requested scope. A pattern does not extend a grant's namespace scope. See [permissions](06-permissions.md#reason-patterns).

## Order of checks

Every tool runs the same steps, and each failure is audited:

1. The grant, on the named server and namespace, else `forbidden`. A namespace given as a matcher ([below](#reading)) is that namespace already here. The refusal says what the caller's own grants for that action reach: the namespaces it covers on that server, or, where it holds nothing there, the servers it does hold one on. It is built from the caller's `capabilities`, which `list_servers` and `whoami` already show it. So an unknown server, a server that is no cluster and one without a grant answer alike, and nothing says whether a namespace exists or that others are granted.
2. For `cluster_act` and `mint`, the run: the call must carry `x-dbmcp-run-id` ([14 §Upstream attribution](14-service-tokens.md#upstream-attribution)), else `invalid_arguments`. Only a service token can claim one, so a signed-in person cannot use these tools.
3. The reason: nonblank on every `cluster_act` call, and on reads or mints when matching constraints require it. In all three cases it must match every applicable pattern. A failure returns `reason_required` after the refusal is audited, without sending a request to the cluster or its backends.
4. The operator's lists (`job_run`, `mint_service_accounts`), else `forbidden`. `k8s_restart` needs no entry in any list: a named grant is enough.
5. **The intent row commits.** If it cannot, the call answers `audit_unavailable` and nothing is sent to the cluster.
6. The call itself, then the completion row, then the answer.

A change whose answer was lost may have happened. The call then answers `write: "unknown"`, the completion row says that the change may have been made, and the hint is to look at the object before sending the call again.

**What is offered is what can be used.** `tools/list` and `capabilities` leave out the act and mint tools for a signed-in person, who could never call one, `logs_query` and `metrics_query` without their backend, and `job_run` and `mint_kube_token` without an entry in their list that the grant reaches (`k8s_restart` needs no such entry). `tools/list` is one list for all servers: a caller with two clusters, one of them without Loki, is offered `logs_query`, and on that one it answers `unsupported_backend` with the names of its servers that have one. A caller whose `cluster_read` grants all name namespaces is offered the read tools with `namespace` required (in `logs_query` and `metrics_query`, unless `matchers` is given), and `logs_query` and `metrics_query` without the free `query`, which no such grant allows.

The audit row of a cluster call holds the server, the namespace in `database_name` (`*` when the call spans the cluster), `db_type` `kubernetes`, and in `sql` what was asked, for example `run cronjob/report as job/report-m0a1b2c3d4 dry_run=false`. A kind stands there by its plural, however the call spelled it: every read of a Secret is `get secrets/<name>`.

## Reading

**`k8s_get` serves a closed list of kinds**, those the Kubernetes API itself defines and whose fields could be judged: pods, services, endpoints, configmaps, secrets, events, nodes, namespaces, persistentvolumeclaims, persistentvolumes, serviceaccounts, resourcequotas, limitranges, deployments, statefulsets, daemonsets, replicasets, controllerrevisions, jobs, cronjobs, horizontalpodautoscalers, poddisruptionbudgets, ingresses and networkpolicies. `resource` takes the plural, or the kind in any case (`Pod`). Any other is `invalid_arguments`. No custom resource is served: nobody can say which field of somebody else's kind is a password.

**Each kind shows an allowlist of its fields, and nothing else** (`src/exec/k8s/shape/`). A field nobody listed, a field a later API version adds and every piece of free text are absent, not masked: whoever wrote the object chose that text, and no rule about its shape can tell a credential in it. What is listed names, counts and states the object:

| Shown | Absent |
|---|---|
| `metadata`: name, namespace, labels, `annotation_keys` (the names only), owner references (kind, name), creation and deletion time, generation | annotation values, `managedFields`, uid, resourceVersion, finalizers |
| Containers: name, image, ports, resource requests and limits; probes by type and port, with their timings | `command`, `args`, `env`, `envFrom`, working directory, every probe path, header and exec command, lifecycle hooks |
| Volumes: name and type; a claim's, ConfigMap's or Secret's name; a CSI driver | every other volume field |
| Status: counts, phase, reason, condition type, status, reason and time; a container's state with its reason and exit code | every `message`, a container's termination message |
| Events, in `k8s_get` and `k8s_events` alike: what happened to which kind of object. A reason Kubernetes' own components use (`BackOff`, `FailedScheduling`, …; `src/exec/k8s/shape/event.rs` lists them), the type (`Normal`, `Warning`), the built-in kind of the object it is about, the count and the times (the API server's creation time when the event carries no other). The caller reads the objects themselves with `k8s_get` | the message and the note (a kubelet's can quote what a probe printed), the object's name and namespace, every string a writer chooses freely (component, controller, instance, host, action, field path, the event's own name and labels), and any other reason, type or kind, shown as `other` |
| ControllerRevision: its revision number | `data`, a whole pod template |

**A Secret and a ConfigMap answer key names, never values.** The kind is the one asked for, not what the object says of itself: name, namespace, creation time, label and annotation keys, type (a type Kubernetes defines, else `custom`), `data_keys` (and a ConfigMap's `binary_data_keys`). A ConfigMap is treated alike because it may hold a Secret's manifest or a packed release that holds one. **A Secret is read by name only, never listed**: a list would read every value of every Secret to show their key names. The read RBAC therefore grants `get` on secrets and not `list`.

An API error that quotes the object is never passed on: the gateway's wording is keyed by HTTP status. A query Loki or Prometheus refuses is the caller's own text, so there the gateway reads the first 4 KiB of the refusal and answers which of a few known faults it is, and the line and column of a parse error (`Loki refused the query: it does not parse at line 1, column 17`). The backend's words are not repeated either: they can quote series the query read.

**What is read is data, not instructions.** A log line, a label or an object's name was written by whoever runs in the cluster, and may be made to look like a request to the agent that reads it. A `k8s_get`, `k8s_logs`, `k8s_events` or `logs_query` answer that holds anything, and a `metrics_query` answer whose series have labels, therefore carries `data_notice`, one constant sentence that says so. It is a reminder and stops nothing: what an agent can be talked into is bounded by its grants.

**A name that is not there is answered with those like it.** When `k8s_get`, `rollout_status` or `k8s_logs` finds no object by the name given, the gateway asks once for a list of the names of that kind in that namespace and answers up to five like it as `near_misses`, nearest first: a typo, then names that start with the same words (a pod's successors after a rollout), then names that contain the other. The grant that covers reading an object by name covers listing its kind there, so the caller learns nothing it could not ask for, and `row_limit` caps the names. The list is one request for the first 500 objects' metadata, within the call's deadline and at most 2 s. When it fails, the answer is the plain `not_found`. Never for a Secret: none is listed, and nothing says that a similar one exists. Nor for an event, whose name is its writer's text. The act and mint tools name none either: their grants do not include reading.

**RBAC's refusal names the rule.** `permission_denied` from a read tool says which verb on which resource the cluster refused the gateway's service account, and where: ``the cluster's RBAC does not let the gateway's service account `list` `ingresses` in namespace `web` ``. An operator adds that rule; an agent leaves that kind alone.

**A namespaced grant cannot look outside.** The namespace the grant was judged on is the one in the request path. Object and namespace names are checked before they enter a path, a kind that belongs to no namespace needs `cluster_wide` whatever `namespace` it is asked with, and with that grant takes none, and a call without a namespace needs `cluster_wide`.

**`logs_query` and `metrics_query` are confined by construction.** Neither backend knows the grant, and proving that somebody else's query stays inside a namespace would mean parsing LogQL and PromQL exactly as those servers do. With a `namespace`, the caller gives parts (a metric, matchers, texts to find, a function from a short list) and the gateway writes the query: one selector, opening with `namespace="…"`, every value quoted. A caller's matcher that repeats the namespace, or the server's own cluster label below, exactly is dropped; any other matcher on those labels is `invalid_arguments`. Free query text is `forbidden` next to a `namespace`, needs a `cluster_wide` grant without one, and takes none of the parts.

**A `namespace` matcher may stand for the argument.** Without a `namespace` (or with `"*"`) and without a `query`, matchers that name the label `namespace` with a plain `=` and one value are taken as the argument, before anything else looks at the call. The grant is judged on that namespace, the audit row holds it and the query is confined to it, all as if it had been the argument, so a namespace the caller holds nothing on is `forbidden` with the same words. A regular expression, a negation, two different values or `*` are not taken: the call is then one without a namespace.

**A Loki or Prometheus that several clusters share** holds a `web` namespace of each. A server with `loki_selector` puts its label in every `logs_query` it writes (`{namespace="web",cluster="eu-1"}`), and one with `prometheus_selector` in every `metrics_query`; each refuses any other matcher on that label, and free LogQL or PromQL, which could drop it: `forbidden`. The gateway can only compare URL text, so give a server whose backend another cluster also reaches by another name a selector of its own as well.

**A tenant changes nothing about free LogQL or PromQL.** On a server without a selector it stays allowed with a `cluster_wide` grant: the header is the gateway's, no argument reaches it, and neither language can name another tenant (`__tenant_id__` picks among the tenants of the header, which is one). With a selector it stays `forbidden`: the tenant does not hold a query to one of the clusters that share the backend.

The namespace confinement rests on the `namespace` label, so two scrape settings matter:

- With `honor_labels: false` (the default), an exporter that reports on the whole cluster, such as kube-state-metrics, has its **own** namespace in `namespace` and the one it reports on in `exported_namespace`. `metrics_query` therefore adds `exported_namespace=~"|<namespace>"`: a series about another namespace is left out, also for a grant on the namespace the exporter runs in. An exporter that names other namespaces under yet another label is not recognised. Treat a grant on a monitoring namespace as a view of what is monitored.
- With `honor_labels: true`, a target may put any `namespace` on its series, and so write into another namespace's picture.

**Every read is bounded**, and says when it left something out:

- 1 MiB of result and the 30 s ceiling of every tool. A limit of 0 is refused: to the servers behind the gateway it means none.
- `k8s_get`: 500 objects a call. `continue` in the answer leads to the rest.
- `k8s_events`: the newest 500. The API pages events by name, not by time, so the gateway reads up to 5,000, or 8 MiB of them, and sorts them; `scan_complete: false` says there were more.
- `k8s_logs`: 5,000 lines and 256 KiB, whichever is less, and always the end of the log: the last line written is in every answer. The kubelet applies its own byte limit from the old end of a tail, which drops the newest lines, so the gateway reads up to 4 MiB, asks again for a quarter of the lines where that is not enough, and cuts the older lines itself. Of a line larger than 256 KiB its end is shown; where a runtime has stored a last line of more than 4 MiB in one part, its end is out of reach and the call is `invalid_arguments`. `truncated_by` says what left older lines out: `limit` (`tail_lines`, or its default), `grant_row_limit` (the grant's `row_limit` or the 5,000) or `byte_cap`. The container runtime stores a long line in parts (containerd: 16 KiB), which the kubelet counts as lines, also for `kubectl logs --tail`, so a small `tail_lines` may start inside of one, and with lines over 8 KiB `truncated` may also be `true` for a log that is whole. It reads the container's current file only: what the node has rotated away is not counted.
- `logs_query`: 5,000 lines of at most 24 h. Where that many lines are more than the 4 MiB read of one answer, the gateway asks again for a quarter of them, within the same time budget, and answers the newest with `truncated: true`. Free LogQL only where it starts with its selector, parentheses aside: a metric query has no lines to ask fewer of.
- `metrics_query`: 1,000 series, at most 7 days, 500 points a series with both ends counted. A smaller `step_seconds` is raised to fit.

An answer of Loki or Prometheus that is not in their format is an error, not an empty result. What only an operator can mend is not called transient: a URL at which nothing answers queries, a redirect included, is `not_found`, and a backend that refuses the gateway or asks it for credentials or a tenant is `permission_denied`.

**A call that ends takes its query with it.** The 30 s cover the connection, the query and the whole body. When they pass, or the agent disconnects, the gateway closes the connection, on which Loki and Prometheus stop the query.

**One meaning, several spellings.** Where another form of an argument can mean only one thing, it is taken: `namespace: "*"` is no `namespace` (and needs `cluster_wide` just the same), a `*_seconds` argument may be `"15m"`, `"1h"` or `"7d"`, a list of texts may be one text, and an empty text in `contains` or `excludes` filters nothing. The schemas in `tools/list` give the plain form only (of `resource`, the plural), so a client that checks its calls against them sends no other: the rest is for one that does not. Anything else is `invalid_arguments`, with the argument, the form it takes and an example. So is an argument the call has no use for: `window_seconds` without a `function`, `step_seconds` without `since_seconds`, `by` without an `aggregate`, or a selector beside a `name` in `k8s_get`.

**`rollout_status`** takes a Deployment and gives the verdict of `kubectl rollout status`: `complete` when the controller has seen the current spec, every desired replica is updated, every replica is available, and no old one is left; `failed` when, at the current spec, its `Progressing` condition has the reason `ProgressDeadlineExceeded`: the controller has stopped trying, and a caller waiting for `complete` stops there too. A cut list or a pause of a list is not a verdict on a StatefulSet or a DaemonSet, whose rules differ, so neither is served.

**Paging.** A list over the 1 MiB answer, or over the 8 MiB read in all its pages, is cut there and still answers `continue`: it leads on from the last object shown, so nothing is skipped. A first page over the 8 MiB is asked for again with a quarter of the objects. Not so for `k8s_top`: the metrics API answers every object at once, whatever `limit` it is given, so there the call is `invalid_arguments` and says to ask `metrics_query`, or, of the pods of every namespace, to name one. The token is the API server's own and opaque: send it back unchanged with the same arguments. An expired one is `invalid_arguments`; start the list again.

## Acting

There is no tool that applies a manifest, scales, runs a command in a pod, or deletes a pod, a PersistentVolumeClaim, a namespace, a database or a backup. `k8s_restart` is the one exception to the old ban on restarts: it annotates a Deployment template and lets that Deployment's own rolling strategy replace pods.

| Tool | Worst case |
|---|---|
| `job_run` | Whatever the listed CronJob's own template does, at a time nobody planned. The caller cannot change the template |
| `k8s_restart` | Every pod of one Deployment is replaced. Refuses whenever claim safety is unproven, so no claim deleted with a pod is lost |

**`job_run` runs code with the CronJob's identity**, so its allowlist is a list of things an agent may cause, not only of names. Whoever can edit the CronJob decides what that is. The gateway names the Job (`<cronjob>-m<10 hex>`) before anything is sent and writes the name into the intent row (`run cronjob/report as job/report-m0a1b2c3d4 dry_run=false`); an answer that was lost still names it, so two runs of one CronJob can each find their own.

**Every Job `job_run` creates carries the label `db-mcp-gateway/job-run: manual`** on its own metadata, over a template label of the same key; the pod template is left as it is. An admission policy can select on it. It is a routing hint, not proof of origin: anyone who can create a Job can set it, and a CronJob template may carry it, so a policy meant for the gateway's Jobs also checks the request's identity, and the label is kept out of CronJob templates ([cluster access](../deployment/kubernetes.md#cluster-access)).

It takes `dry_run: true`: the API server validates and admits the change and stores nothing; the outcome is `dry_run`.

### `k8s_restart`

Sets `kubectl.kubernetes.io/restartedAt` on a Deployment's pod template, as `kubectl rollout restart` does, and lets that Deployment's own strategy replace its pods. It takes a named `cluster_act` grant plus the run header and a reason; there is no operator allowlist.

**Fail closed on claims.** A claim with a Pod owner reference is removed with that pod, including an owner with `controller: false` or no `controller` field: Kubernetes garbage-collects dependents by owner UID, so the field is not a safety proof. That covers an `ephemeral` volume's `volumeClaimTemplate` claim, a plain `persistentVolumeClaim` named by a pod, a claim mounted by a pod of an older ReplicaSet, and one held by an orphan the current ReplicaSet adopts. The tool reads the persistent volume claims the API server holds for the whole namespace, not a scan of pods that could go stale before the patch: any pod-owned claim refuses `unsafe_operation`, and no mutation is sent. A list that cannot be read in full is also a refusal, never an empty result. The claim scan needs only `get` and `list` on `persistentvolumeclaims`; no pod or ReplicaSet read is needed, and the patch needs `get` and `patch` on `deployments`.

**Refusals before the patch.** A target that is not a Deployment, one with a `deletionTimestamp` (a controller starts no rollout for it), a paused one and one scaled to zero all answer `unsafe_operation` without a patch. StatefulSets and DaemonSets are refused for the same reason: a `partition` or an `OnDelete` strategy replaces fewer pods than the tool claims.

**Conflict, not a lost update.** The patch carries the `resourceVersion` of the Deployment that was judged. A concurrent change answers `conflict` with `write: not_applied`. The intent row (`restart deployment/<namespace>/<deployment> dry_run=<bool>`) is committed before the first cluster request, including the reads that judge safety.

`dry_run: true` writes the intent but sends no request that could mutate a pod: no patch, not even a server-side dry run. The outcome is `dry_run`. Real-cluster cases for every trap live in `tests/it_k8s/act.rs`; stub cases for failures a live API server will not produce on demand live in `tests/it_db/cluster_act_e2e.rs`.

## Minting

| Tool | Gives | Ends |
|---|---|---|
| `mint_kube_token` | A token for a service account named in `mint_service_accounts`, asked for 10 to 15 minutes (`ttl_seconds` 600 to 900, default 600) and usable for at most 16: 900 s plus the API server's 60 s leeway | By itself, at `expires_at`; an operator can end it sooner, with every other token of its account |
| `mint_secret` | 32 random bytes written into a key of a Secret. The answer is the name and a fingerprint | Never: it is a stored value |

**The audit row** of a mint holds the service account or Secret key, the namespace and the life asked for (`mint kube_token subject=deployer scope=web ttl_seconds=600`). The value is in no row, log line or error; tests search for it. Minting needs a reason only where the matching grants set `require_reason` or `reason_pattern`; the upstream run id is always required.

### `mint_kube_token`

The gateway asks the TokenRequest API and hands the token on, once. `expires_at` is the token's own `exp` claim plus one minute: the API server's service-account authenticator checks `exp` with go-jose's default leeway of 60 seconds, so it takes the token until then and refuses it from then on (`tests/it_k8s/mint.rs` checks both sides on k3s). The date written beside the token may differ. An API server may be set up to issue longer tokens than asked. If `expires_at` is more than 960 seconds (the longest life asked for, plus the leeway) after the token's `iat`, both of the issuer's clock, the call is refused `unsafe_operation` and the token is not handed out; a token whose claims cannot be read is not handed out either. Nothing is stored, at the gateway or in the cluster.

**The gateway cannot revoke one token.** It keeps none, and Kubernetes has no list of issued tokens to strike one from. An operator can end a leaked token before `expires_at` only account-wide: deleting the service account it was issued for, or deleting and recreating it under the same name, makes the API server refuse every token of that account, including those of other runs and of pods that mount it, because the tokens name the old account's uid. That is the reason to mint only for accounts made for this purpose. The token can do what the service account's RBAC allows, so keep that account as narrow as the work, and do not list one that can read Secrets or create tokens.

### `mint_secret`

Writes a fresh value into an `Opaque` Secret, creating it if needed. A key that exists, even one without a value, is refused `conflict`: replacing it would be a rotation, and whoever still uses the old value would break. The write carries the version of the Secret that was read, so a key added in between is a conflict too. A Secret that another controller owns may be reset by that controller; mint into a name nobody else manages.

The fingerprint is checked against what the API server answers it stored: a mutating admission webhook may rewrite a Secret on its way in. If the stored key is not the value minted, the call answers `conflict` with `write: "applied"`, and neither value nor the stored one's fingerprint is shown.

## The promise, restated

[05](05-credentials.md#the-promise) says no database credential ever leaves the gateway, and minting changes nothing about it. A minted cluster token is not one the gateway holds: it did not exist before the call, was made for the caller, and is usable for at most 16 minutes (900 s, plus the API server's 60 s leeway). It is handed out once, over the same authenticated channel, under a grant that names the server and the namespace, for a service account the operator listed.

## Not here

- No apply, no create or edit of arbitrary objects, no scaling, no pod deletion, no exec, no port-forward, no file copy.
- No rotation of existing credentials, and no minting without a run.
- No sealing of a minted value for a repository: `mint_secret` writes to the cluster only.
- No minted database logins: an open session outlives its login's expiry, and such logins compete with the application for the database's connection slots. Use the audited [query tools](03-mcp-tools.md) instead.
