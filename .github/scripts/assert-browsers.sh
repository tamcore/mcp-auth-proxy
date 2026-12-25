#!/usr/bin/env bash
# Compares what playwright-go has downloaded with .github/browsers.sha256: one
# checksum for each folder, over the checksums of its files. Empty files are the
# markers of Playwright and do not count. After an update of playwright-go this
# fails and prints the new lines; docs/development.md says how to check them.
# usage: assert-browsers.sh [cache folder] [checksum file]
set -euo pipefail
cache="${1:-$HOME/.cache}"
want="${2:-$(dirname "$0")/../browsers.sha256}"

found=$(
  cd "$cache"
  for dir in ms-playwright/*-* ms-playwright-go/*; do
    [ -d "$dir" ] || continue
    sums=$(cd "$dir" && find . -type f -size +0c -print0 | LC_ALL=C sort -z | xargs -0 sha256sum)
    printf '%s  %s\n' "$(sha256sum <<<"$sums" | cut -d' ' -f1)" "$dir"
  done
)
if [ -z "$found" ] || ! diff <(grep -v '^#' "$want") - <<<"$found" >&2; then
  echo "FAIL: the downloads of playwright-go do not match $want; found:" >&2
  echo "$found" >&2
  exit 1
fi
echo "ok: the downloads of playwright-go have the expected checksums"
