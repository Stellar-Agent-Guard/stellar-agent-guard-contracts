#!/usr/bin/env bash
# Runs the shell-script regression tests in tests/scripts/test-*.sh.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
status=0

for test_script in "${ROOT_DIR}"/tests/scripts/test-*.sh; do
    echo "── $(basename "$test_script") ──"
    if ! bash "$test_script"; then
        status=1
    fi
done

if [[ $status -ne 0 ]]; then
    echo "FAIL: one or more script regression tests failed." >&2
    exit 1
fi

echo "All script regression tests passed."
