{{- define "mcp-auth-proxy.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "mcp-auth-proxy.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/* A Service name has at most 63 characters. A long name that ends in -ops
would give the name of the app Service again, so that one gets another suffix. */}}
{{- define "mcp-auth-proxy.opsServiceName" -}}
{{- $app := include "mcp-auth-proxy.fullname" . }}
{{- $ops := printf "%s-ops" ($app | trunc 59 | trimSuffix "-") }}
{{- if eq $ops $app }}
{{- $ops = printf "%s-metrics" ($app | trunc 55 | trimSuffix "-") }}
{{- end }}
{{- $ops }}
{{- end }}

{{- define "mcp-auth-proxy.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "mcp-auth-proxy.labels" -}}
helm.sh/chart: {{ include "mcp-auth-proxy.chart" . }}
{{ include "mcp-auth-proxy.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "mcp-auth-proxy.selectorLabels" -}}
app.kubernetes.io/name: {{ include "mcp-auth-proxy.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "mcp-auth-proxy.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "mcp-auth-proxy.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
The port of config.listenAddr: the container port "http", which the Service and
the NetworkPolicy refer to by name. The pod must be reachable, so the address
has to be a wildcard.
*/}}
{{- define "mcp-auth-proxy.httpPort" -}}
{{- $addr := .Values.config.listenAddr | toString }}
{{- if not (regexMatch "^(0\\.0\\.0\\.0|\\[::\\])?:[0-9]+$" $addr) }}
{{- fail (printf "config.listenAddr %q must be 0.0.0.0:<port>, [::]:<port> or :<port>: the Service cannot reach any other address" $addr) }}
{{- end }}
{{- $port := regexFind "[0-9]+$" $addr | atoi }}
{{- if or (lt $port 1) (gt $port 65535) }}
{{- fail (printf "config.listenAddr %q has no valid port" $addr) }}
{{- end }}
{{- if eq $port 9090 }}
{{- fail "config.listenAddr must not use port 9090: the ops listener has it" }}
{{- end }}
{{- $port }}
{{- end }}

{{/*
The proxy configuration as the YAML document MCP_PROXY_CONFIG points at.
Push targets are per user and live in the database, not here.
*/}}
{{- define "mcp-auth-proxy.configYAML" -}}
base_url: {{ required "config.baseURL is required: approve/deny URLs and the MCP URL are built from it" .Values.config.baseURL | quote }}
listen_addr: {{ .Values.config.listenAddr | quote }}
ops_listen_addr: "0.0.0.0:9090"
state_dir: /data
session_ttl: {{ .Values.config.sessionTTL | quote }}
approval_durations: {{ .Values.config.approvalDurations | toJson }}
otp: {{ .Values.config.otp | toJson }}
egress_restrict: {{ .Values.config.egressRestrict }}
egress_allow: {{ .Values.config.egressAllow | toJson }}
trusted_proxies: {{ .Values.config.trustedProxies | toJson }}
{{- if not .Values.config.users }}{{ fail "config.users needs at least one user" }}{{ end }}
users: {{ .Values.config.users | toJson }}
admins: {{ .Values.config.admins | toJson }}
audit: {{ .Values.config.audit | toJson }}
upstreams: {{ .Values.config.upstreams | toJson }}
oauth:
  token_ttl: {{ .Values.config.oauthTokenTTL | quote }}
  authorize_code_ttl: {{ .Values.config.oauthAuthorizeCodeTTL | quote }}
  clients: {{ .Values.config.oauthClients | toJson }}
{{- end }}
