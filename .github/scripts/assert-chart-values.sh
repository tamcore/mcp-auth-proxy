#!/usr/bin/env bash
# Checks that the chart knows every setting of config.example.yaml with the same
# default, passes changed settings on, and refuses values that it does not know.
set -euo pipefail
cd "$(dirname "$0")/../.."

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

render() {
  helm template t ./charts/mcp-auth-proxy --set config.baseURL=https://mcp.example --set 'config.users[0]=alice' "$@"
}

# config <helm args...>: the config.yaml that the pod reads.
config() {
  render "$@" | yq 'select(.kind == "Secret") | .stringData["config.yaml"]'
}

# settings <filter>: "key value" lines of the config on stdin.
settings() {
  yq "$1"' | .. | select(tag != "!!map" and (parent | tag) != "!!seq") | (path | join(".")) + " " + (. | @json)' | sort
}

every='.upstreams = [] | .oauth.clients = []'
want=$(settings "$every" <config.example.yaml | cut -d' ' -f1)
[ -n "$want" ] || fail "config.example.yaml has no settings"
diff <(echo "$want") <(config | settings "$every" | cut -d' ' -f1) || fail "the chart has other settings than config.example.yaml"
defaults='del(.base_url, .listen_addr, .ops_listen_addr, .state_dir, .users, .admins, .upstreams, .oauth.clients)'
diff <(settings "$defaults" <config.example.yaml) <(config | settings "$defaults") || fail "the chart has other defaults"
echo "ok: every setting of config.example.yaml, with the same default"

# passes <setting> <want> <helm args...>
passes() {
  local setting=$1 want=$2 got
  shift 2
  got=$(config "$@" | yq -o=json -I0 ".$setting")
  [ "$got" = "$want" ] || fail "$*: $setting is $got, not $want"
  echo "ok: $setting: $want"
}
passes approval_durations '["1m","3h"]' --set 'config.approvalDurations={1m,3h}'
passes otp.digits 8 --set config.otp.digits=8
passes otp.expiry '"1m30s"' --set config.otp.expiry=1m30s
passes otp.attempts 5 --set config.otp.attempts=5
passes otp.renotify_floor '"0s"' --set config.otp.renotify_floor=0s
passes oauth.token_ttl '"1h"' --set config.oauthTokenTTL=1h
passes oauth.authorize_code_ttl '"5m"' --set config.oauthAuthorizeCodeTTL=5m
passes audit.log_responses true --set config.audit.log_responses=true
passes 'upstreams[0].oauth.client_id' '"c"' --set 'config.upstreams[0].name=u,config.upstreams[0].oauth.client_id=c'
passes 'upstreams[0].oauth.issuer' '"https://idp.example/a"' --set 'config.upstreams[0].name=u,config.upstreams[0].oauth.issuer=https://idp.example/a'

ref='extraEnv[0].valueFrom.secretKeyRef'
env=$(render -s templates/deployment.yaml --set-string extraCACerts=pem --set "extraEnv[0].name=TOKEN,$ref.name=s,$ref.key=k" |
  yq -o=json -I0 '[.spec.template.spec.containers[0].env[] | [.name, .valueFrom.secretKeyRef.name]]')
[[ $env == *'["SSL_CERT_DIR",null],["TOKEN","s"]]' ]] || fail "container environment: $env"
echo "ok: extraEnv"

# Helm adds the key "global" when another chart depends on this one.
render --set global.region=x >/dev/null || fail "global is refused"

# refuses <helm arg>
refuses() {
  local err
  if err=$(render --set "$1" 2>&1 >/dev/null); then fail "'$1' was accepted"; fi
  grep -q "don't meet the specifications of the schema" <<<"$err" || fail "'$1' has another error: $err"
  echo "ok: refused '$1'"
}
for arg in confg.baseURL=x config.sessionTtl=1h 'config.approvalDurations[0]=1d' config.otp.digit=8 config.otp.digits=9 config.otp.digits=five \
  config.otp.expiry=180 config.otp.expiry=3x config.oauthTokenTTL=1d config.audit.logResponses=true \
  config.egressRestrict=maybe 'config.upstreams[0].cmd=x' 'config.upstreams[0].oauth.clientID=x' \
  'config.oauthClients[0].redirect_uri=x' service.type=Loadbalancer service.port=http persistence.sizes=1Gi \
  metrics.serviceMonitor.enable=true ingress.enabled=yes networkPolicy.from=x httpRoute.httpsRedirect.enable=true \
  extraEnv.TOKEN=x; do
  refuses "$arg"
done
