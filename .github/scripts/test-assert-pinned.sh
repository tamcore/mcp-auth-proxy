#!/usr/bin/env bash
# Runs assert-pinned.sh and assert-browsers.sh on good and bad copies.
set -euo pipefail
scripts=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$scripts/../.." && pwd)
work=$(mktemp -d)
trap 'chmod -R u+rwx "$work"; rm -rf "$work"' EXIT

# copy: a fresh copy of the checked files in $work/repo.
copy() {
  rm -rf "$work/repo"
  mkdir -p "$work/repo/.github"
  cp -R "$root/.github/workflows" "$root/.github/actions" "$work/repo/.github/"
  cp "$root/go.mod" "$root/.goreleaser.yaml" "$work/repo/"
}

# expect <ok|FAIL text> <what> [path in front of PATH]
expect() {
  local out status=0
  out=$(PATH="${3:+$3:}$PATH" "$scripts/assert-pinned.sh" "$work/repo" 2>&1) || status=$?
  if [ "$1" = ok ]; then
    [ "$status" = 0 ] || { echo "FAIL: $2 is refused: $out" >&2; exit 1; }
  elif [ "$status" = 0 ] || ! grep -qF -- "$1" <<<"$out"; then
    echo "FAIL: $2 gives status $status and: $out" >&2
    exit 1
  fi
  echo "ok: $2"
}

# broken <FAIL text> <what> <file> <sed expression>: the copy must differ.
broken() {
  copy
  sed -E "$4" "$root/$3" >"$work/repo/$3"
  ! cmp -s "$root/$3" "$work/repo/$3" || { echo "FAIL: $2: nothing was replaced" >&2; exit 1; }
  expect "$1" "$2"
}

ci=.github/workflows/ci.yaml release=.github/workflows/release.yaml
copy
expect ok "the repository"
broken "the action is not pinned" "an action by tag" $ci 's/(actions\/checkout)@[0-9a-f]+ .*/\1@v7/'
broken "the action is not pinned" "an action by tag in a local action" .github/actions/setup-go/action.yaml 's/(actions\/cache)@[0-9a-f]+ .*/\1@v6/'
broken "the called workflow is not pinned" "a workflow by branch" $release 's/uses: \.\/\.github\/workflows\/ci\.yaml/uses: a\/b\/.github\/workflows\/c.yaml@main/'
broken "the repository is not pinned" "a repository by tag" $ci 's/ref: [0-9a-f]{40} .*/ref: v0.0.25/'
broken "the QEMU image is not pinned" "an image by tag" $release 's/(binfmt:[^@]+)@.*/\1/'
broken "the BuildKit image is not pinned" "a default image" $release 's/driver-opts: .*/install: true/'
broken "a download without a check" "actions/setup-go" $ci 's/\.\/\.github\/actions\/setup-go/actions\/setup-go@b7ad1dad31e06c5925ef5d2fc7ad053ef454303e/'
broken "the Go tool is not pinned" "a Go tool at latest" $ci 's/(govulncheck)@\$.*/\1@latest/'
broken "the version is not pinned" "a version without Renovate" $ci 's/(GOVULNCHECK_VERSION: v[0-9.]+).*/\1/'
broken "Go in go.mod is not pinned" "go.mod without a toolchain" go.mod '/^toolchain/d'
broken "the default SBOM scanner" "the SBOM of GoReleaser" .goreleaser.yaml '/^    sbom:/d'
broken "the SBOM scanner is not pinned" "a scanner by tag" .goreleaser.yaml 's/(syft-scanner:[0-9.]+)@sha256:[0-9a-f]+/\1/'

mkdir "$work/bin"
printf '#!/bin/sh\necho "actions/checkout@%040d"\nexit 2\n' 0 >"$work/bin/yq"
chmod +x "$work/bin/yq"
copy
expect "cannot read the files" "a parser that prints and fails" "$work/bin"
echo '{' >"$work/repo/$ci"
expect "cannot read the files" "a workflow that is no YAML"
copy
if [ "$(id -u)" != 0 ]; then # root reads everything
  chmod 000 "$work/repo/$ci"
  expect "cannot read the files" "a workflow that cannot be read"
fi
copy
rm "$work/repo/go.mod"
expect "cannot read the files" "a missing go.mod"
copy
rm "$work/repo"/.github/workflows/*
expect "there are no workflows" "a repository without workflows"
echo 'jobs: {}' >"$work/repo/$ci"
rm -r "$work/repo/.github/actions"
expect "the workflows have no steps" "workflows without steps"

cache=$work/cache
mkdir -p "$cache/ms-playwright/chromium-1/bin" "$cache/ms-playwright-go/1.0"
echo shell >"$cache/ms-playwright/chromium-1/bin/shell"
echo node >"$cache/ms-playwright-go/1.0/node"
: >"$work/sums"
found=$("$scripts/assert-browsers.sh" "$cache" "$work/sums" 2>&1 >/dev/null | grep -E '^[0-9a-f]{64}  ') || true
{ echo "# comment"; echo "$found"; } >"$work/sums"
"$scripts/assert-browsers.sh" "$cache" "$work/sums"
echo other >"$cache/ms-playwright/chromium-1/bin/shell"
if "$scripts/assert-browsers.sh" "$cache" "$work/sums" 2>/dev/null; then
  echo "FAIL: a changed browser is accepted" >&2
  exit 1
fi
if "$scripts/assert-browsers.sh" "$work/nothing" "$work/sums" 2>/dev/null; then
  echo "FAIL: a missing download is accepted" >&2
  exit 1
fi
echo "ok: changed and missing downloads are refused"
