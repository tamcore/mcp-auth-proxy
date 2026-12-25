#!/usr/bin/env bash
# Checks that every publishing job of the release workflow waits for the Go and
# the chart checks, and that none of these checks can be skipped silently.
set -euo pipefail
dir="${1:-$(dirname "$0")/../workflows}"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# waits_for <job>: the workflows that must pass before the job starts.
waits_for() {
  local need
  for need in $(j=$1 yq '[.jobs[strenv(j)].needs] | flatten | .[] | select(. != null)' "$dir/release.yaml"); do
    j=$need yq '.jobs[strenv(j)].uses // ""' "$dir/release.yaml"
    waits_for "$need"
  done
}

# conditional <file>: jobs that can be skipped or can fail without an effect.
conditional() {
  yq '.jobs | to_entries | .[] | select(.value | (has("if") or has("continue-on-error"))) | .key' "$1"
}

publishing=$(yq '.jobs | to_entries | .[] | select(.value | has("uses") | not) | .key' "$dir/release.yaml")
[ -n "$publishing" ] || fail "release.yaml has no publishing job"
for job in $publishing; do
  gates=$(waits_for "$job")
  for workflow in ci chart; do
    grep -qx "./.github/workflows/$workflow.yaml" <<<"$gates" || fail "job $job does not wait for $workflow.yaml"
  done
  echo "ok: job $job waits for ci.yaml and chart.yaml"
done

[ -z "$(conditional "$dir/release.yaml")" ] || fail "release.yaml has a conditional job"
[ -z "$(conditional "$dir/chart.yaml")" ] || fail "chart.yaml has a conditional job"
[ "$(conditional "$dir/ci.yaml")" = dependency-review ] || fail "ci.yaml: only dependency-review may be conditional"
echo "ok: no check can be skipped"
