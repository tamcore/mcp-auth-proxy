#!/usr/bin/env bash
# Fails if a Go file in the current directory has more than 400 lines, or if a
# file cannot be read.
set -euo pipefail
readonly limit=400

files=$(find . -name '*.go') || { echo "::error::cannot list the Go files" >&2; exit 1; }
[ -n "$files" ] || { echo "::error::no Go files found" >&2; exit 1; }
status=0
while IFS= read -r file; do
  lines=$(awk 'END { print NR }' "$file") || { echo "::error::cannot read $file" >&2; exit 1; }
  if [ "$lines" -gt "$limit" ]; then
    echo "::error::$file has $lines lines, the limit is $limit" >&2
    status=1
  fi
done <<<"$files"
exit "$status"
