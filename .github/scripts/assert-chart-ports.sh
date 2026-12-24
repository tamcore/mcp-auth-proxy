#!/usr/bin/env bash
# Renders the chart with listener overrides and checks that the Service and the
# NetworkPolicy resolve to the ports the pod listens on.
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
for addr in 127.0.0.1:8080 localhost:8080 '[::1]:8080' 0.0.0.0 0.0.0.0:http 0.0.0.0:0 0.0.0.0:70000 0.0.0.0:9090 ''; do
  refuse "$addr"
done
