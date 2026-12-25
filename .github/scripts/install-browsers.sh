#!/usr/bin/env bash
# Installs Chromium for the e2e suite. The installer of the browser is the
# Playwright driver, which is a download too: it is verified before its first
# start, and the browser before the tests.
# No --with-deps: the runner image already has Chrome's shared libraries, and apt
# mirrors are a frequent source of flakes.
set -euo pipefail
cd "$(dirname "$0")/../.."
go run -tags e2e ./e2e/driver
.github/scripts/assert-browsers.sh ms-playwright-go
go run github.com/mxschmitt/playwright-go/cmd/playwright install --only-shell chromium
.github/scripts/assert-browsers.sh ms-playwright
