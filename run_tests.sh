#!/usr/bin/env bash
#
# run_tests.sh — run the full test suite. This is the gate for committing changes:
# a change is only considered successful and ready to commit when this passes.
#
# The package uses a src layout and may not be installed, so this script puts src/
# on PYTHONPATH and runs pytest from the repo root. Extra arguments are passed
# through to pytest, e.g.:
#
#   ./run_tests.sh                                 # full suite
#   ./run_tests.sh tests/test_config.py -k records # a subset

set -euo pipefail

cd "$(dirname "$0")"

if ! python3 -c 'import pytest' >/dev/null 2>&1; then
    echo "error: pytest is not installed; run: pip install -e '.[dev]'" >&2
    exit 1
fi

PYTHONPATH=src exec python3 -m pytest "$@"