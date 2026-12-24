#!/usr/bin/env bash
# Fails if a Go file in the current directory has more than 400 lines.
set -euo pipefail

long="$(find . -name '*.go' -exec awk 'END { if (NR > 400) print FILENAME ": " NR " lines" }' {} \;)"
if [ -n "${long}" ]; then
  echo "::error::Go files over the limit of 400 lines:"
  echo "${long}"
  exit 1
fi
