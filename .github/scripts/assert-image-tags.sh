#!/usr/bin/env bash
# Runs GoReleaser snapshots for a pre-release and a stable tag and checks the
# image tags it asks docker for. A stand-in for docker records them, so nothing
# is built or pushed.
set -euo pipefail
cd "$(dirname "$0")/../.."

image=ghcr.io/tamcore/mcp-auth-proxy
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export RECORDED_TAGS="$tmp/tags"

# "docker info" fails: without a daemon GoReleaser makes one build with the
# tags of a release, instead of one per platform with a suffix.
cat >"$tmp/docker" <<'SH'
#!/bin/sh
case "$1 $2" in
  "buildx inspect") echo "Driver: docker-container" ;;
  "buildx build")
    echo sha256:0 >id.txt
    while [ $# -gt 0 ]; do
      if [ "$1" = -t ]; then echo "$2" >>"$RECORDED_TAGS"; fi
      shift
    done ;;
  *) exit 1 ;;
esac
SH
chmod +x "$tmp/docker"

# check <git tag> <image tag...>
check() {
  local tag=$1 want got
  shift
  want=$(printf "$image:%s\n" "$@" | sort)
  : >"$RECORDED_TAGS"
  GORELEASER_CURRENT_TAG=$tag PATH="$tmp:$PATH" goreleaser release --snapshot --clean --skip=sign
  got=$(sort "$RECORDED_TAGS")
  if [ "$got" != "$want" ]; then
    printf 'FAIL: %s gives the image tags\n%s\nnot\n%s\n' "$tag" "$got" "$want" >&2
    exit 1
  fi
  printf 'ok: %s gives the image tags\n%s\n' "$tag" "$got"
}

check v9.8.7-rc.1 v9.8.7-rc.1
check v9.8.7 v9.8.7 9.8 latest
