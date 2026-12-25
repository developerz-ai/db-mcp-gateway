# Kubernetes

The repository ships a Helm chart ([`deploy/helm/db-mcp-gateway`](https://github.com/developerz-ai/db-mcp-gateway/tree/main/deploy/helm/db-mcp-gateway)), a minimal kustomize base mirroring it ([`deploy/kustomize/base`](https://github.com/developerz-ai/db-mcp-gateway/tree/main/deploy/kustomize/base)), Prometheus alerts, a Grafana dashboard and a runbook ([`deploy/`](https://github.com/developerz-ai/db-mcp-gateway/tree/main/deploy)). Each release publishes the chart at its own version as a signed OCI artifact, `oci://ghcr.io/developerz-ai/db-mcp-gateway/charts/db-mcp-gateway` (from the first release after 2.6.0).

**Requires Kubernetes ≥ 1.30**: the pod's `preStop` hook is the native `sleep` action (`PodLifecycleSleepAction`, on by default from 1.30). The image is distroless — there is no shell for an `exec` hook. The chart's `kubeVersion` refuses older clusters.

## Install with Helm

Create the Secrets first; the chart only references them and never takes a secret as a value:

```bash
kubectl create namespace gateway
# STATE_DB_URL, SESSION_SIGNING_KEY (>= 32 bytes, the same on every replica), OIDC_CLIENT_SECRET.
# Use your secret manager (external-secrets, sealed-secrets, Vault) in production;
# --from-file keeps the values out of shell history.
kubectl -n gateway create secret generic db-mcp-gateway \
  --from-file=STATE_DB_URL=./state-db-url \
  --from-file=SESSION_SIGNING_KEY=./signing-key \
  --from-file=OIDC_CLIENT_SECRET=./oidc-client-secret
kubectl -n gateway create secret tls db-mcp-gateway-tls --cert=tls.crt --key=tls.key
kubectl -n gateway create secret generic prod-app-ro --from-file=password=./prod-app-ro-password
```

A values file (`my-values.yaml`):

```yaml
oidc:
  issuer: https://idp.example.com
  clientId: db-mcp-gateway
  redirectUrl: https://db-gateway.example.com/auth/callback
tls:
  secretName: db-mcp-gateway-tls
secretMounts:
  - name: prod-app-ro
    secretName: prod-app-ro
    mountPath: /etc/gateway/secrets/prod-app-ro
config: |
  gateway:
    env: production
  servers:
    - name: prod
      kind: postgres
      host: prod-rw.db.internal
      port: 5432
      tls: verify_full
      databases:
        - name: app
          role: mcp_gateway_prod_app_ro
          password: ${FILE:/etc/gateway/secrets/prod-app-ro/password}
  permissions:
    - group: backend-engineers
      grants:
        - { server: prod, database: "*", action: schema_read }
networkPolicy:
  ingress:
    gatewayFrom:
      - namespaceSelector: { matchLabels: { kubernetes.io/metadata.name: ingress-nginx } }
  egress:
    stateDb:
      to: [{ ipBlock: { cidr: 10.20.0.0/24 } }]
      ports: [{ port: 5432, protocol: TCP }]
    targets:
      - to: [{ ipBlock: { cidr: 10.30.0.0/16 } }]
        ports: [{ port: 5432, protocol: TCP }]
```

Verify the chart with cosign 3 (2.x answers `no signatures found`: it does not read the bundle format the release writes), then install it:

```bash
# X.Y.Z = the gateway release to run: chart version, appVersion and image tag are the same
chart=ghcr.io/developerz-ai/db-mcp-gateway/charts/db-mcp-gateway
dir=$(mktemp -d)   # fresh, so only an archive this pull saved can be installed
helm pull "oci://$chart" --version X.Y.Z -d "$dir" > "$dir/pull.log" 2>&1 \
  && digest=$(sed -n 's/^Digest: //p' "$dir/pull.log") \
  && cosign verify "$chart@$digest" \
      --certificate-identity https://github.com/developerz-ai/db-mcp-gateway/.github/workflows/release.yml@refs/tags/vX.Y.Z \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  && helm install gateway "$dir/db-mcp-gateway-X.Y.Z.tgz" -n gateway -f my-values.yaml
```

This installs the archive that was pulled, by the digest that was verified. The identity names the exact tag: one that matches any release tag would also accept an older signed chart put under the version you asked for. Without verification: `helm install gateway "oci://$chart" --version X.Y.Z …`, or from a checkout `helm install gateway ./deploy/helm/db-mcp-gateway …`.

Validate the config before it reaches the cluster, with the image that will run it: [CLI, in CI](cli.md#in-ci-against-the-image-you-deploy).

## What the chart sets, and why

| Concern | Chart behaviour |
|---|---|
| Replicas | 2, rolling with `maxUnavailable: 0`; PodDisruptionBudget `minAvailable: 1`, or with a single replica `maxUnavailable: 1`, or no node could drain; a `podDisruptionBudget.minAvailable` you set is used as given. No sticky routing needed: login flows, sessions and audit live in the state DB. Optional CPU HPA (`autoscaling.enabled`) |
| Shutdown | `terminationGracePeriodSeconds: 130` = 10 s `preStop` sleep + 120 s for the gateway to finish after `SIGTERM` (80 s requests, 20 s detached audit writes, 10 s pool close, 10 s to spare — [spec 09](../initial-idea/09-deployment.md#shutdown)). The sleep lets endpoints drop the pod before it stops accepting work. The chart fails to render a grace period below `120 + preStopSleepSeconds` |
| Probes | Readiness `/readyz` (state DB reachable, not shutting down) on the gateway port, HTTPS (`HTTP` with `tls.enabled: false`); the kubelet does not verify the certificate. `/readyz` turns `503` once the state DB has not answered for 15 s, and four of those in a row unready the pod: every replica shares the state DB, so a shorter stall must not take them all out of the Service. Liveness and startup `/healthz` on the metrics port, plain HTTP: that listener answers from the start of boot, so the kubelet never kills a pod that is still migrating. With a `METRICS_BIND` or `GATEWAY_BIND` of your own in `extraEnv` they ask the gateway port instead, as the kubelet may not reach the other |
| Startup | `startupProbe` on `/healthz` with `failureThreshold × periodSeconds` ≥ `STATE_DB_CONNECT_TIMEOUT_SECONDS` (`stateDb.connectTimeoutSeconds`, 60) + the top-level `startupMarginSeconds` (60). It passes once the config and its secrets have loaded; the pod is not ready before the state DB is reached and migrated. A boot that fails logs why as its last line, and `kubectl describe pod` shows it (`terminationMessagePolicy: FallbackToLogsOnError`) |
| Security | Pod and container: `runAsNonRoot` (uid 65532, the image's `nonroot`), `readOnlyRootFilesystem`, `allowPrivilegeEscalation: false`, capabilities `drop: [ALL]`, seccomp `RuntimeDefault` — the `restricted` Pod Security Standard. No service-account token mounted. A 16 MiB `emptyDir` at `/tmp` |
| Config | `config` → ConfigMap mounted at `/etc/gateway/config/config.yml`. A `checksum/config` annotation rolls the pods on change: Kubernetes sends no `SIGHUP`. `configCheck.enabled: true` runs `--check` first, as a pre-install and pre-upgrade hook with the release's image, environment and secret mounts, the TLS Secret among them: a config or certificate this image refuses then fails the upgrade and leaves the running pods alone. With `tls.certManager.enabled` a TLS Secret that does not exist yet is only a warning, as cert-manager writes it after the first install; a config that reads a file from it (a syslog `ca_file`) fails the check until then. Any other Secret has to exist. `--check` also fails on [what boot only warns about until 3.0](../initial-idea/08-config.md#refused-from-30): run it on the config of a release that is already running before turning this on, or its next upgrade can fail |
| Secrets | `secrets.existingSecret` → `STATE_DB_URL`, `SESSION_SIGNING_KEY`, `OIDC_CLIENT_SECRET` (optional key) as env vars; `secretMounts` → read-only files for `${FILE:…}` refs (re-read on every pool open, so a rotated password needs only a pool reopen); `extraEnv` for anything else in the [env table](quickstart.md#the-environment-variables-the-gateway-reads); an entry replaces the chart's own of the same name |
| TLS | `tls.secretName` (a `kubernetes.io/tls` Secret) mounted at `/etc/gateway/tls`. `tls.certManager.enabled` adds a cert-manager `Certificate` writing that Secret; it needs `tls.certManager.issuerRef.name` and a non-empty `dnsNames`, or the chart refuses to render. The gateway re-reads the PEMs only on `SIGHUP` or restart: wire a reloader annotation (`podAnnotations`) or restart on renewal — `GatewayTlsCertExpiringSoon` catches a renewal that never reached the pod |
| Metrics | `METRICS_BIND=0.0.0.0:9090` behind its own `<release>-metrics` ClusterIP Service — never route an Ingress to it: its labels name every configured database. That Service alone sets `publishNotReadyAddresses`, so a draining pod stays a scrape target; it exposes no client port. `metrics.serviceMonitor.enabled` and `metrics.prometheusRule.enabled` add the prometheus-operator resources |
| NetworkPolicy | On by default. Ingress: the gateway port from `networkPolicy.ingress.gatewayFrom` — a non-empty list of peers (ingress controller, agent namespaces), or `any` to open it to every source; the chart refuses it empty. The metrics port only from `metricsFrom` (default: namespace `monitoring`); an empty `metricsFrom` closes the metrics port rather than opening it. Egress: DNS to kube-dns, then `stateDb`, `idp`, `targets[]`, `extra[]` — each `{ to, ports }`. An empty `to` allows every destination on those ports: narrow each to CIDRs or selectors. Syslog audit sinks and GlitchTip go in `extra`. Target egress must be chosen: scoped `targets[]` (each with a non-empty `to`) or `anyTarget.enabled`; the chart refuses neither, an empty `to`, or `anyTarget` alongside a fenced `stateDb.to` |

Every value is documented in [`values.yaml`](https://github.com/developerz-ai/db-mcp-gateway/blob/main/deploy/helm/db-mcp-gateway/values.yaml). Pin the image by digest with `image.digest`.

## Cluster access

Only for a `kind: kubernetes` server ([config reference](config-reference.md#kubernetes)). The cluster's RBAC is the outer limit and the gateway's grants the inner one, so bind only the parts you grant. These are the rules the integration suite runs with (`tests/it_k8s/fixtures.yaml`):

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: dbmcp-gateway-read }        # cluster_read
rules:
  - apiGroups: [""]
    resources: [pods, pods/log, services, endpoints, configmaps, events, nodes, namespaces,
      persistentvolumeclaims, persistentvolumes, serviceaccounts, resourcequotas, limitranges]
    verbs: [get, list]
  # One Secret by name, its key names only; k8s_get never lists Secrets. May be
  # left out: k8s_get then answers permission_denied.
  - { apiGroups: [""], resources: [secrets], verbs: [get] }
  - apiGroups: [apps]
    resources: [deployments, statefulsets, daemonsets, replicasets, controllerrevisions]
    verbs: [get, list]
  - { apiGroups: [batch], resources: [jobs, cronjobs], verbs: [get, list] }
  - { apiGroups: [autoscaling], resources: [horizontalpodautoscalers], verbs: [get, list] }
  - { apiGroups: [policy], resources: [poddisruptionbudgets], verbs: [get, list] }
  - { apiGroups: [networking.k8s.io], resources: [ingresses, networkpolicies], verbs: [get, list] }
  - { apiGroups: [metrics.k8s.io], resources: [pods, nodes], verbs: [get, list] }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: dbmcp-gateway-act }         # cluster_act
rules:
  - { apiGroups: [batch], resources: [jobs], verbs: [create] }            # job_run
  # k8s_restart annotates a Deployment's pod template.
  - { apiGroups: [apps], resources: [deployments], verbs: [get, patch] }  # k8s_restart
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: dbmcp-gateway-mint }        # mint
rules:
  - { apiGroups: [""], resources: [secrets], verbs: [get, create, patch] }
  - apiGroups: [""]
    resources: [serviceaccounts/token]
    resourceNames: [deployer]                 # the mint_service_accounts of the config
    verbs: [create]
```

- Name every resource, as above, and do not use `"*"`: it also matches subresources such as `nodes/proxy`, which are far more than a read. The gateway reads no other kind, so a wider rule only widens what a fault could reach.
- `job_run` reads the CronJob before it creates the Job, so the act role needs the read role beside it.
- `k8s_restart` reads persistent volume claims (PVCs) before it patches a Deployment, so bind the read role beside the act role too. It refuses `unsafe_operation` without sending a patch whenever a claim in the namespace has a Pod owner reference, including one without `controller: true`: an ephemeral claim, a claim with a Pod owner reference, and claims of older or adopted pods are all covered by that namespace-wide read. An unreadable or truncated claim list is also a refusal, never an empty result.
- Every Job `job_run` creates carries the label `db-mcp-gateway/job-run: manual` on its metadata (not on its pod template), so an admission policy can select on it. The label is a routing hint, not proof of origin: anyone who can create a Job can set it, and a CronJob template that carries it passes it to every scheduled Job. So each policy also gates on the gateway's request identity, a `matchConditions` entry on `request.userInfo.username`. For example, a policy that checks a Job against its CronJob's template, with the CronJob as its param, binds with an `objectSelector` on the label and matches only the gateway's username: Kubernetes resolves a binding's `paramRef` before the policy's `matchConditions`, so without the selector a missing param would deny every Job create in the cluster. A second policy, with no params, matches the same username and refuses a Job create that lacks the label.
- Do not put `db-mcp-gateway/job-run` in a CronJob template. If one does, its scheduled Jobs match the selector: while the CronJob exists they are still admitted, because the identity check skips them, but they would be denied if the CronJob were missing, since the param is resolved first.
- Bind `dbmcp-gateway-mint` with a `RoleBinding` in each namespace that mints, never cluster-wide: it can read and write every Secret where it is bound.
- Where every grant is capped to some namespaces, bind the read and act roles with `RoleBinding`s there too. A fault in the gateway then still cannot reach further.
- The gateway's own service account must not be in `mint_service_accounts`.

Give the token and CA to the pod as files. The chart's `secretMounts` mounts a Secret of type `kubernetes.io/service-account-token`, which holds both `token` and `ca.crt`. Allow the API server (and Loki, Prometheus) in `networkPolicy.egress.targets`.

## Kustomize

`deploy/kustomize/base` renders the chart's defaults as plain manifests (Deployment, two Services, NetworkPolicy, PodDisruptionBudget, generated ConfigMaps). An overlay sets the image tag, `gateway.env` (the `OIDC_*` variables), `config.yml`, narrows the NetworkPolicy, and creates the `db-mcp-gateway` and `db-mcp-gateway-tls` Secrets. Generated ConfigMap names carry a content hash, so a config change rolls the pods. An overlay with a single replica patches the PodDisruptionBudget to `minAvailable: null` and `maxUnavailable: 1`: the base's `minAvailable: 1` would block every node drain.

```bash
kubectl kustomize deploy/kustomize/base
```

## Alerts, dashboard, runbook

| File | Use |
|---|---|
| [`deploy/prometheus/rules.yaml`](https://github.com/developerz-ai/db-mcp-gateway/blob/main/deploy/prometheus/rules.yaml) | A plain rules file (`rule_files:`); the chart wraps it as a `PrometheusRule`. Audit (unavailable, write latency, fallback failures, abandoned, reaper/pruner staleness, stream and log drops), runtime (reload errors, panics, shedding, TLS expiry, login failures), pool saturation and acquire wait, target unavailability, tool outcome ratios |
| [`deploy/grafana/db-mcp-gateway.json`](https://github.com/developerz-ai/db-mcp-gateway/blob/main/deploy/grafana/db-mcp-gateway.json) | Grafana dashboard over the same series; `datasource`, `job` and `db` variables |
| [`deploy/runbook.md`](https://github.com/developerz-ai/db-mcp-gateway/blob/main/deploy/runbook.md) | One section per alert (each alert's `runbook_url`) and per outcome code |

The gateway's series carry no name prefix (`tool_calls`, `pool_size`, `build_info`). If other jobs in the same Prometheus export a series of the same name, add a `job` matcher to the rules; the dashboard already filters on `$job`. The reaper and pruner staleness alerts are per deployment — `job`, `namespace` and `service` (the label a ServiceMonitor adds) — so with a hand-written scrape config that puts several gateway releases under one job, keep a `service` label (`__meta_kubernetes_service_name`) on their targets. The audit-failure alerts also read `audit_failure_recent`, which the gateway holds at 1 for 15 min (`write`) or 30 min (`fallback`) after a failure, so a refusal before a pod's first scrape still fires when that scrape comes within the hold; the alerts look at the last 5 min of scrapes, so they clear up to 5 min after it, plus one evaluation interval. Keep the scrape interval at 1 min or less and the rule evaluation interval at 2 min or less; the group of recording rules brings its own, 15 s. Roll the image before the rules: an image without that gauge (2.4.1 and older) keeps only `increase()`, so a failure before its first scrape is missed, and `GatewayOlderThanRules` names it after 15 min (2.3.1 and older export no `build_info` and are not named). To stay on an older image, use the rules at that image's tag. `tests/deploy_catalogue.rs` pins every series and label these files name to the metric catalogue (`src/startup/metrics/catalogue.rs`).
