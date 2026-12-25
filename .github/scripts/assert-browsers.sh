#!/usr/bin/env bash
# Compares downloads of playwright-go with .github/browsers.sha256: one checksum
# for each folder, over the checksums of its files. Empty files are the markers
# of Playwright and do not count. After an update of playwright-go this fails
# and prints the new lines; docs/development.md says how to check them.
# usage: assert-browsers.sh <ms-playwright-go|ms-playwright> [cache folder] [checksum file]
#        The first is the driver, the second has the browsers.
set -euo pipefail
shopt -s nullglob
group=$1
cache="${2:-$HOME/.cache}"
manifest="${3:-$(dirname "$0")/../browsers.sha256}"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# folder_sum <folder>. Each step is checked: errexit does not reach into "$()".
folder_sum() {
  local names sums total
  names=$(cd "$1" && find . -type f -size +0c) || return 1
  [ -n "$names" ] || return 1
  sums=$(cd "$1" && LC_ALL=C sort <<<"$names" | tr '\n' '\0' | xargs -0 sha256sum) || return 1
  total=$(sha256sum <<<"$sums") || return 1
  echo "${total%% *}"
}

all=$(cat "$manifest") || fail "cannot read $manifest"
want=$(awk -v group="$group/" '$1 != "#" && index($2, group) == 1' <<<"$all") || fail "cannot read $manifest"
[ -n "$want" ] || fail "$manifest has nothing for $group"
found=
for dir in "$cache/$group"/*/; do
  dir=${dir%/}
  sum=$(folder_sum "$dir") || fail "cannot read all files of $dir"
  found+="${found:+$'\n'}$sum  $group/${dir##*/}"
done
if [ "$found" != "$want" ]; then
  fail "$group does not match $manifest; found:"$'\n'"$found"
fi
echo "ok: $group has the expected checksums"
