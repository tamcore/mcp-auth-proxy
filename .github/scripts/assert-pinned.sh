#!/usr/bin/env bash
# Checks that the workflows, the local actions and the release configuration
# name a fixed version of what they download: actions and repositories by commit,
# images by digest, Go tools by a version from env, Go itself in go.mod. It does
# not check the downloads: each step does that, see docs/development.md.
# usage: assert-pinned.sh [root of the repository]
set -euo pipefail
cd "${1:-$(dirname "$0")/../..}"
bad=0
shopt -s nullglob
workflows=(.github/workflows/*.y*ml)
actions=(.github/actions/*/action.y*ml)

fail() {
  echo "FAIL: $*" >&2
  bad=1
}

# must <what> <pattern> <command...>: every line that the command prints must
# match. A command that fails is an error, also after some output.
must() {
  local what=$1 pattern=$2 lines line
  shift 2
  if ! lines=$("$@"); then
    fail "$what: cannot read the files"
    return
  fi
  while IFS= read -r line; do
    if [ -n "$line" ] && ! grep -Eq -- "$pattern" <<<"$line"; then
      fail "$what is not pinned: $line"
    fi
  done <<<"$lines"
}

# steps <filter>: the filter applied to every step.
steps() {
  yq -N "(.jobs[].steps[], .runs.steps[]) | $1" "${workflows[@]}" "${actions[@]}"
}

# find_lines <pattern> <file...>: no match is fine, an unreadable file is not.
find_lines() {
  local pattern=$1 status=0
  shift
  grep -hE -- "$pattern" "$@" || status=$?
  [ "$status" -le 1 ]
}

toolchain() {
  awk '$1 == "toolchain" { found = 1; print $2 } END { if (!found) print "(none)" }' go.mod
}

if [ "${#workflows[@]}" = 0 ]; then
  fail "there are no workflows in $PWD"
  exit 1 # yq would read stdin
fi
names=$(steps '.uses // "run"') || fail "the steps: cannot read the files"
count=$(grep -c . <<<"$names") || fail "the workflows have no steps"

commit='@[0-9a-f]{40}$'
digest=':[^@/]+@sha256:[0-9a-f]{64}'
files=("${workflows[@]}" "${actions[@]}")
must "the action" "^\./|$commit" steps 'select(.uses) | .uses'
must "the called workflow" "^\./|$commit" yq -N '.jobs[] | select(.uses) | .uses' "${workflows[@]}"
must "the repository" "^[^ ]+ [0-9a-f]{40}$" steps 'select(.with.repository) | .with.repository + " " + (.with.ref // "")'
must "the QEMU image" "$digest$" steps 'select(.uses == "docker/setup-qemu-action@*") | .with.image // "(default)"'
must "the BuildKit image" "^image=.*$digest$" steps 'select(.uses == "docker/setup-buildx-action@*") | .with."driver-opts" // "(default)"'
must "a download without a check" '^$' steps 'select((.uses == "azure/setup-helm@*") or (.uses == "actions/setup-go@*")) | .uses'
must "the Go tool" '@\$\{\{ env\.[A-Z_]+_VERSION \}\}' find_lines 'go install [^ ]+@' "${files[@]}"
must "the version" ': v[0-9]+\.[0-9]+\.[0-9]+ # renovate: datasource=[a-z-]+ depName=[^ ]+$' find_lines '^ +[A-Z_]+_VERSION: ' "${files[@]}"
must "the image" "$digest$" find_lines '^ +[A-Z_]+_IMAGE: ' "${files[@]}"
must "Go in go.mod" '^go[0-9]+\.[0-9]+\.[0-9]+$' toolchain
must "the default SBOM scanner" '^false$' yq -N '.dockers_v2[] | .sbom // "true"' .goreleaser.yaml
must "the SBOM scanner" "generator=.*$digest" yq -N '.dockers_v2[] | [.flags[] | select(test("type=sbom"))] | .[0] // "(default)"' .goreleaser.yaml

[ "$bad" = 0 ] || exit 1
echo "ok: the workflows and the release name fixed versions ($count steps in ${#files[@]} files)"
