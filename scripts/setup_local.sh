#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -m venv .venv-v2
.venv-v2/bin/python -m pip install --upgrade pip==26.3
.venv-v2/bin/python -m pip install -r requirements-qa.lock
.venv-v2/bin/python -m pip install -e . --no-deps --no-build-isolation
if command -v npm >/dev/null 2>&1; then
  npm ci --ignore-scripts
else
  .venv-v2/bin/python scripts/bootstrap_npm.py
  node private/tooling/npm/package/bin/npm-cli.js ci --ignore-scripts
fi
PLAYWRIGHT_BROWSERS_PATH="$PWD/private/playwright" node node_modules/playwright/cli.js install chromium
