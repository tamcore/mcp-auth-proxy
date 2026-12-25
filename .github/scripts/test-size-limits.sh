#!/usr/bin/env bash
# Runs the checks of file and function length on made-up files at the limit, over
# it and, for files, with a reader that fails. Needs golangci-lint.
set -euo pipefail
scripts=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/bin" "$work/files" "$work/funcs"

# expect <status> <text> <what> <command...>
expect() {
  local want=$1 text=$2 what=$3 out status=0
  shift 3
  out=$("$@" 2>&1) || status=$?
  if [ "$status" != "$want" ] || ! grep -qF -- "$text" <<<"$out"; then
    echo "FAIL: $what: status $status, output: $out" >&2
    exit 1
  fi
  echo "ok: $what"
}
# blank <count>: a Go file with this many lines.
blank() {
  echo "package a"
  awk -v n="$1" 'BEGIN { for (i = 1; i < n; i++) print "//" }'
}
# fail_after <command>: the command gives its output and then fails.
fail_after() {
  # shellcheck disable=SC2016 # the stand-in expands it
  printf '#!/usr/bin/env bash\nPATH=${PATH#*:}\n%s "$@"\nexit 2\n' "$1" >"$work/bin/$1"
  chmod +x "$work/bin/$1"
}

cd "$work/files"
expect 1 "no Go files" "a folder without Go files" "$scripts/assert-file-length.sh"
blank 400 >"a b.go"
expect 0 "" "a file with 400 lines" "$scripts/assert-file-length.sh"
for reader in find awk; do
  fail_after "$reader"
  expect 1 "cannot" "$reader fails after its output" env PATH="$work/bin:$PATH" "$scripts/assert-file-length.sh"
  rm "$work/bin/$reader"
done
blank 401 >"a b.go"
expect 1 "a b.go has 401 lines" "a file with 401 lines" "$scripts/assert-file-length.sh"

# lint <lines>: checks a function with this many lines in its body.
lint() {
  {
    printf 'package main\n\nfunc main() {\n'
    awk -v n="$1" 'BEGIN { for (i = 0; i < n; i++) print "\tprintln()" }'
    printf '}\n'
  } >main.go
  golangci-lint run -c "$scripts/../../.golangci.yml"
}
cd "$work/funcs"
printf 'module example.invalid/size\n\ngo 1.24\n' >go.mod
expect 0 "0 issues" "a function with 50 lines" lint 50
expect 1 "(51 > 50) (funlen)" "a function with 51 lines" lint 51
