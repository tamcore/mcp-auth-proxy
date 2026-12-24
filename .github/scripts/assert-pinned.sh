#!/usr/bin/env bash
# Checks that the workflows download only fixed versions: actions and checked
# out repositories by commit, images by digest, Go tools by a version from env.
set -euo pipefail
dir="${1:-$(dirname "$0")/../workflows}"
bad=0

# all <what> <pattern>: every line on stdin must match.
all() {
  local line
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    if ! grep -Eq -- "$2" <<<"$line"; then
      echo "FAIL: $1 is not pinned: $line" >&2
      bad=1
    fi
  done
}

# steps <filter>: the filter applied to every step of every workflow.
steps() {
  yq -N ".jobs[].steps[] | $1" "$dir"/*.yaml
}

commit='[0-9a-f]{40}$'
digest=':[^@/]+@sha256:[0-9a-f]{64}$'
all "the action" "@$commit" < <(steps 'select(.uses) | .uses')
all "the repository" "^[^ ]+ $commit" < <(steps 'select(.with.repository) | .with.repository + " " + (.with.ref // "")')
all "the QEMU image" "$digest" < <(steps 'select(.uses == "docker/setup-qemu-action@*") | .with.image // "(default)"')
all "the BuildKit image" "^image=.*$digest" < <(steps 'select(.uses == "docker/setup-buildx-action@*") | .with."driver-opts" // "(default)"')
all "a download without a check" '^$' < <(steps 'select(.uses == "azure/setup-helm@*") | .uses')
all "the Go tool" '@\$\{\{ env\.[A-Z_]+_VERSION \}\}' < <(grep -hE 'go install [^ ]+@' "$dir"/*.yaml)
all "the version" ': v[0-9]+\.[0-9]+\.[0-9]+ # renovate: datasource=[a-z-]+ depName=[^ ]+$' < <(grep -hE '^ +[A-Z_]+_VERSION: ' "$dir"/*.yaml)
all "the image" "$digest" < <(grep -hE '^ +[A-Z_]+_IMAGE: ' "$dir"/*.yaml)

[ "$bad" = 0 ] || exit 1
echo "ok: every download in the workflows has a fixed version"
