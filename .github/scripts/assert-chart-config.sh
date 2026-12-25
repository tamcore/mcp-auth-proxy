#!/usr/bin/env bash
# Checks that the configuration reaches the pod only as a read-only file, and
# that a change of it restarts the pod.
set -euo pipefail
cd "$(dirname "$0")/../.."

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

render() {
  helm template t ./charts/mcp-auth-proxy --set config.baseURL=https://mcp.example --set 'config.users[0]=alice' \
    --set 'config.upstreams[0].name=u,config.upstreams[0].url=https://u.example' \
    --set 'config.upstreams[0].headers.Authorization=not-a-real-token' "$@"
}

deployment=$(render -s templates/deployment.yaml)
secret=$(render -s templates/secret.yaml)
name=$(yq .metadata.name <<<"$secret")

# container <filter>: the filter applied to the container of the pod.
container() {
  yq ".spec.template.spec.containers[0] | $1" <<<"$deployment"
}

grep -q not-a-real-token <<<"$secret" || fail "the header is not in the Secret"
if grep -q not-a-real-token <<<"$deployment"; then fail "the header is in the Deployment"; fi
[ "$(container 'has("envFrom")')" = false ] || fail "the environment of the container is a whole Secret"
[ -z "$(container '.env[] | select(has("valueFrom")) | .name')" ] || fail "a variable of the container reads a Secret"
echo "ok: no credential in the environment"

path=$(container '.env[] | select(.name == "MCP_PROXY_CONFIG") | .value')
mount=$(d=$(dirname "$path") container '.volumeMounts[] | select(.mountPath == strenv(d) and .readOnly == true) | .name')
[ -n "$mount" ] || fail "MCP_PROXY_CONFIG '$path' is not in a read-only mount"
volume=$(m=$mount yq '.spec.template.spec.volumes[] | select(.name == strenv(m)) | .secret.secretName' <<<"$deployment")
[ "$volume" = "$name" ] || fail "the volume $mount is not the Secret $name"
keys=$(yq '.stringData | keys | join(" ")' <<<"$secret")
[ "$keys" = "$(basename "$path")" ] || fail "the keys of the Secret are '$keys', not only $(basename "$path")"
echo "ok: $path is a read-only file from the Secret $name"

checksum() {
  render -s templates/deployment.yaml "$@" | yq '.spec.template.metadata.annotations["checksum/config"]'
}
[ "$(checksum)" = "$(checksum)" ] || fail "the checksum changes without a change"
[ "$(checksum)" != "$(checksum --set 'config.upstreams[0].headers.Authorization=another-token')" ] ||
  fail "a changed credential does not restart the pod"
echo "ok: a change of the configuration restarts the pod"
