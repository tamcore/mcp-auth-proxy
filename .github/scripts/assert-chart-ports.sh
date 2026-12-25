#!/usr/bin/env bash
# Renders the chart with listener overrides and checks that the Services and the
# NetworkPolicy resolve to the ports the pod listens on, and that the ops port
# is only on an internal Service.
set -euo pipefail
cd "$(dirname "$0")/../.."

render() {
  helm template t ./charts/mcp-auth-proxy --set config.baseURL=https://mcp.example \
    --set 'config.users[0]=alice' --set networkPolicy.enabled=true "$@"
}

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# container_port <manifests> <name>: the pod port behind a named port.
container_port() {
  n=$2 yq 'select(.kind == "Deployment") | .spec.template.spec.containers[0].ports[] | select(.name == strenv(n)) | .containerPort' <<<"$1"
}

# check <listen port> <service port> <helm args...>
check() {
  local listen=$1 service=$2 out config
  shift 2
  out=$(render "$@")
  config=$(yq 'select(.kind == "Secret") | (.stringData // {}) | .[] | select(contains("listen_addr"))' <<<"$out")
  [ "$(yq '.listen_addr | sub(".*:", "")' <<<"$config")" = "$listen" ] || fail "$*: the app does not listen on $listen"
  [ "$(yq '.ops_listen_addr | sub(".*:", "")' <<<"$config")" = "$(container_port "$out" ops)" ] || fail "$*: ops port"

  local target
  target=$(yq 'select(.kind == "Service") | .spec.ports[] | select(.name == "http") | .targetPort' <<<"$out")
  [ "$(container_port "$out" "$target")" = "$listen" ] || fail "$*: Service targetPort $target is not port $listen"
  [ "$(yq 'select(.kind == "Service") | .spec.ports[] | select(.name == "http") | .port' <<<"$out")" = "$service" ] ||
    fail "$*: Service port is not $service"
  for policy in $(yq 'select(.kind == "NetworkPolicy") | .spec.ingress[].ports[].port' <<<"$out"); do
    [ -n "$(container_port "$out" "$policy")" ] || fail "$*: NetworkPolicy port $policy is no container port"
  done
  for probe in livenessProbe readinessProbe; do
    [ "$(p=$probe yq 'select(.kind == "Deployment") | .spec.template.spec.containers[0][strenv(p)].httpGet.port' <<<"$out")" = ops ] ||
      fail "$*: $probe does not use the ops port"
  done
  echo "ok: listener $listen, service $service ($*)"
}

# check_ops <service type> <helm args...>: the ops port is on its own ClusterIP
# Service, which is also the only one that the ServiceMonitor selects.
check_ops() {
  local type=$1 out name selected
  shift
  out=$(render --set metrics.serviceMonitor.enabled=true --set "service.type=$type" "$@")
  [ "$(yq -N 'select(.kind == "Service" and .spec.type != "ClusterIP") | .spec.ports[].name' <<<"$out")" = \
    "$([ "$type" = ClusterIP ] || echo http)" ] || fail "$type: a port other than http is on the public Service"
  name=$(yq -N 'select(.kind == "Service") | select(.spec.ports[].name == "ops") | .metadata.name' <<<"$out")
  [ "$(n=$name yq -N 'select(.kind == "Service" and .metadata.name == strenv(n)) |
    .spec.type + " " + (.spec.ports | length) + " " + .spec.ports[0].port + " " + .spec.ports[0].targetPort' <<<"$out")" = \
    "ClusterIP 1 9191 ops" ] || fail "$type: the ops Service '$name' is not internal, or has other ports"
  [ "$(yq -N 'select(.kind == "Service") | .metadata.name' <<<"$out" | sort -u | wc -l)" -eq 2 ] ||
    fail "$type: the two Services do not have two names"
  [ "${#name}" -le 63 ] || fail "$type: the Service name '$name' is too long"
  selected=$(l=$(yq -o=json 'select(.kind == "ServiceMonitor") | .spec.selector.matchLabels' <<<"$out") \
    yq -N 'select(.kind == "Service") | select(.metadata.labels as $have |
      env(l) | to_entries | all_c($have[.key] == .value)) | .metadata.name' <<<"$out")
  [ "$selected" = "$name" ] || fail "$type: the ServiceMonitor selects '$selected', not '$name'"
  [ "$(yq 'select(.kind == "ServiceMonitor") | .spec.endpoints[].port' <<<"$out")" = ops ] || fail "$type: ServiceMonitor port"
  echo "ok: ops port only on $name ($type)"
}

# refuse <listenAddr>
refuse() {
  local err
  if err=$(render --set-string "config.listenAddr=$1" 2>&1 >/dev/null); then
    fail "listenAddr '$1' was accepted"
  fi
  grep -q 'config.listenAddr' <<<"$err" || fail "listenAddr '$1': unclear error: $err"
  echo "ok: refused listenAddr '$1'"
}

check 8080 8080
check 8080 80 --set service.port=80
check 8181 8181 --set config.listenAddr=0.0.0.0:8181 --set service.port=8181
check 8181 8080 --set config.listenAddr=:8181
check 8181 80 --set 'config.listenAddr=[::]:8181' --set service.port=80
for type in ClusterIP NodePort LoadBalancer; do
  check_ops "$type" --set service.opsPort=9191
done
# 62 and 63 characters that end in -ops: cut and extended, they are the same again.
for full in "$(printf 'a%.0s' {1..63})" "$(printf 'a%.0s' {1..58})-ops" "$(printf 'a%.0s' {1..59})-ops" short-ops; do
  check_ops LoadBalancer --set service.opsPort=9191 --set "fullnameOverride=$full"
done
notes=$(helm install t ./charts/mcp-auth-proxy --dry-run=client --set config.baseURL=https://mcp.example --set 'config.users[0]=alice')
grep -q 't-mcp-auth-proxy-ops:9090' <<<"$notes" || fail "the notes do not name the ops Service"
for addr in 127.0.0.1:8080 localhost:8080 '[::1]:8080' 0.0.0.0 0.0.0.0:http 0.0.0.0:0 0.0.0.0:70000 0.0.0.0:9090 ''; do
  refuse "$addr"
done
