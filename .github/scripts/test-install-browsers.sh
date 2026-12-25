#!/usr/bin/env bash
# Runs assert-browsers.sh and install-browsers.sh with made-up downloads. A
# stand-in for go writes them and notes every call.
set -euo pipefail
scripts=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
driver=ms-playwright-go browsers=ms-playwright
export HOME="$work/home" CALLS="$work/calls" CONTENT="$work/content"
cache="$HOME/.cache"
sums="$work/repo/.github/browsers.sha256"
mkdir -p "$work/bin" "$work/repo/.github/scripts" "$CONTENT"
cp "$scripts/assert-browsers.sh" "$scripts/install-browsers.sh" "$work/repo/.github/scripts/"

# stub <command> <body>: a stand-in in front of PATH; unstub removes it.
stub() {
  printf '#!/usr/bin/env bash\n%s\n' "$2" >"$work/bin/$1"
  chmod +x "$work/bin/$1"
}
unstub() { rm "$work/bin/$1"; }

# expect <status> <text> <what> <script> [argument...]
expect() {
  local want=$1 text=$2 what=$3 out status=0
  shift 3
  out=$(PATH="$work/bin:$PATH" "$work/repo/.github/scripts/$1" "${@:2}" 2>&1) || status=$?
  if [ "$status" != "$want" ] || ! grep -qF -- "$text" <<<"$out"; then
    echo "FAIL: $what: status $status, output: $out" >&2
    exit 1
  fi
  echo "ok: $what"
}

# download: what the two calls of go write, as they do in CI.
download() {
  rm -rf "$cache"
  mkdir -p "$cache/$driver/1.0/package" "$cache/$browsers/chromium-1/bin"
  echo "node" >"$cache/$driver/1.0/node"
  echo "cli" >"$cache/$driver/1.0/package/cli js" # a name with a space
  echo "shell" >"$cache/$browsers/chromium-1/bin/shell"
  : >"$cache/$browsers/chromium-1/INSTALLATION_COMPLETE"
}
# manifest: fills browsers.sha256 with what is there now.
manifest() {
  local group out
  echo "# comment" >"$sums"
  for group in "$driver" "$browsers"; do
    echo "none  $group/none" >"$work/none"
    out=$("$work/repo/.github/scripts/assert-browsers.sh" "$group" "$cache" "$work/none" 2>&1 || true)
    grep -E '^[0-9a-f]{64}  ' <<<"$out" >>"$sums"
  done
}
download
manifest

expect 0 "ok: $driver" "the expected driver" assert-browsers.sh $driver
expect 0 "ok: $browsers" "the expected browser" assert-browsers.sh $browsers
echo more >"$cache/$browsers/chromium-1/bin/added"
expect 1 "does not match" "an added file" assert-browsers.sh $browsers
download
echo other >"$cache/$browsers/chromium-1/bin/shell"
expect 1 "does not match" "a changed file" assert-browsers.sh $browsers
rm -r "${cache:?}/$browsers"
expect 1 "does not match" "a missing download" assert-browsers.sh $browsers
download
expect 1 "nothing for other" "a group without a checksum" assert-browsers.sh other
expect 1 "cannot read" "a missing manifest" assert-browsers.sh $driver "$cache" "$work/nothing"

# Each reader first gives the right output, and then fails.
for reader in find sort sha256sum xargs; do
  stub $reader "PATH=\${PATH#*:}; $reader \"\$@\"; exit 2"
  expect 1 "cannot read all files" "$reader fails after its output" assert-browsers.sh $driver
  unstub $reader
done
# shellcheck disable=SC2016 # the stand-in expands it
stub cat 'PATH=${PATH#*:}; cat "$@"; exit 2'
expect 1 "cannot read" "the manifest reader fails after its output" assert-browsers.sh $driver
unstub cat

# The installer must not start a driver that was not verified.
mv "$cache" "$CONTENT/good"
# shellcheck disable=SC2016 # the stand-in expands it
stub go '
echo "$*" >>"$CALLS"
mkdir -p "$HOME/.cache"
case "$*" in
  *e2e/driver*) cp -R "$CONTENT/good/ms-playwright-go" "$HOME/.cache/"
    [ -z "${BAD_DRIVER:-}" ] || echo changed >"$HOME/.cache/ms-playwright-go/1.0/node" ;;
  *playwright\ install*) cp -R "$CONTENT/good/ms-playwright" "$HOME/.cache/" ;;
esac'
expect 0 "ok: $browsers" "an installation" install-browsers.sh
[ "$(grep -c 'playwright install' "$CALLS")" = 1 ] || { echo "FAIL: the browser was not installed" >&2; exit 1; }
rm -rf "$cache" "$CALLS"
BAD_DRIVER=1 expect 1 "$driver does not match" "an installation with a changed driver" install-browsers.sh
if grep -q 'playwright install' "$CALLS"; then
  echo "FAIL: a changed driver was started" >&2
  exit 1
fi
echo "ok: the changed driver was not started"
