{{- define "gateway.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "gateway.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else if contains (include "gateway.name" .) .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name (include "gateway.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "gateway.selectorLabels" -}}
app.kubernetes.io/name: {{ include "gateway.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "gateway.labels" -}}
{{ include "gateway.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{- define "gateway.image" -}}
{{- if .Values.image.digest -}}
{{ .Values.image.repository }}@{{ .Values.image.digest }}
{{- else -}}
{{ .Values.image.repository }}:{{ default .Chart.AppVersion .Values.image.tag }}
{{- end -}}
{{- end -}}

{{- define "gateway.tlsSecretName" -}}
{{- if .Values.tls.secretName -}}
{{ .Values.tls.secretName }}
{{- else if .Values.tls.certManager.enabled -}}
{{ include "gateway.fullname" . }}-tls
{{- else -}}
{{ fail "tls.secretName is required when tls.enabled (or set tls.certManager.enabled)" }}
{{- end -}}
{{- end -}}

{{- define "gateway.probeScheme" -}}
{{ ternary "HTTPS" "HTTP" .Values.tls.enabled }}
{{- end -}}

{{/* One NetworkPolicy egress rule; an empty `to` means any destination. */}}
{{- define "gateway.egressRule" -}}
- ports:
    {{- toYaml .ports | nindent 4 }}
  {{- with .to }}
  to:
    {{- toYaml . | nindent 4 }}
  {{- end }}
{{- end -}}

{{- /* The runtime refuses to start on 0 or a non-number. */ -}}
{{- define "db-mcp-gateway.workerThreads" -}}
{{- $n := .Values.workerThreads -}}
{{- if not (regexMatch "^[1-9][0-9]{0,2}$" (toString $n)) -}}
{{- fail "workerThreads must be a whole number from 1 to 999" -}}
{{- end -}}
{{- $n -}}
{{- end }}

{{/* What the chart itself sets in the container environment. */}}
{{- define "gateway.ownEnv" -}}
- name: DB_MCP_GATEWAY_CONFIG
  value: /etc/gateway/config/config.yml
- name: GATEWAY_BIND
  value: "0.0.0.0:8443"
- name: METRICS_BIND
  value: "0.0.0.0:{{ .Values.metrics.port }}"
{{- /* An extraEnv entry of the same name replaces the default. */}}
{{- $ownThreads := false }}
{{- range .Values.extraEnv }}{{ if eq .name "TOKIO_WORKER_THREADS" }}{{ $ownThreads = true }}{{ end }}{{ end }}
{{- if not $ownThreads }}
- name: TOKIO_WORKER_THREADS
  value: {{ include "db-mcp-gateway.workerThreads" . | quote }}
{{- end }}
- name: STATE_DB_CONNECT_TIMEOUT_SECONDS
  value: {{ .Values.stateDb.connectTimeoutSeconds | quote }}
- name: OIDC_ISSUER
  value: {{ required "oidc.issuer is required" .Values.oidc.issuer | quote }}
- name: OIDC_CLIENT_ID
  value: {{ required "oidc.clientId is required" .Values.oidc.clientId | quote }}
- name: OIDC_REDIRECT_URL
  value: {{ required "oidc.redirectUrl is required" .Values.oidc.redirectUrl | quote }}
- name: STATE_DB_URL
  valueFrom:
    secretKeyRef:
      name: {{ .Values.secrets.existingSecret }}
      key: {{ .Values.secrets.keys.stateDbUrl }}
- name: SESSION_SIGNING_KEY
  valueFrom:
    secretKeyRef:
      name: {{ .Values.secrets.existingSecret }}
      key: {{ .Values.secrets.keys.sessionSigningKey }}
- name: OIDC_CLIENT_SECRET
  valueFrom:
    secretKeyRef:
      name: {{ .Values.secrets.existingSecret }}
      key: {{ .Values.secrets.keys.oidcClientSecret }}
      optional: true
{{- if .Values.tls.enabled }}
- name: TLS_CERT_PATH
  value: /etc/gateway/tls/tls.crt
- name: TLS_KEY_PATH
  value: /etc/gateway/tls/tls.key
{{- else }}
- name: TLS_DISABLED
  value: "true"
{{- end }}
{{- end -}}

{{/* The container environment, shared by the Deployment and the config check.
An extraEnv entry takes the place of the chart's own of the same name. */}}
{{- define "gateway.env" -}}
{{- $theirs := list }}
{{- range .Values.extraEnv }}{{ $theirs = append $theirs .name }}{{ end }}
{{- $env := list }}
{{- range include "gateway.ownEnv" . | fromYamlArray }}
{{- if not (has .name $theirs) }}{{ $env = append $env . }}{{ end }}
{{- end }}
{{- toYaml (concat $env (.Values.extraEnv | default list)) }}
{{- end -}}

{{/* Where startup and liveness ask: the metrics listener, unless extraEnv binds
either listener elsewhere than the chart does. The kubelet may then not find the
metrics one (another port, one address, a cluster of IPv6 alone), so it asks the
gateway's own port, as in 2.9. */}}
{{- define "gateway.healthPort" -}}
{{- $port := "port: metrics" }}
{{- $own := dict "GATEWAY_BIND" "0.0.0.0:8443" "METRICS_BIND" (printf "0.0.0.0:%v" .Values.metrics.port) }}
{{- range .Values.extraEnv }}
{{- if and (hasKey $own .name) (ne (toString .value) (get $own .name)) }}
{{- $port = printf "port: gateway\nscheme: %s" (include "gateway.probeScheme" $) }}
{{- end }}
{{- end }}
{{- $port }}
{{- end -}}
