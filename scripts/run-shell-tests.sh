#!/usr/bin/env bash
# Runs every scripts/tests/*.test.sh in its own bash process (issue #761).
#
# Usage: ./scripts/run-shell-tests.sh
# Exit codes: 0 = every suite passed, 1 = at least one suite failed or no suite
#             was found.

set -uo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
readonly TEST_DIR="${ROOT_DIR}/scripts/tests"

if [[ ! -d "$TEST_DIR" ]]; then
    echo "ERROR: shell test directory not found: $TEST_DIR" >&2
    exit 1
fi

suites=0
failed_suites=0
declare -a failed_names=()

shopt -s nullglob
for test_file in "${TEST_DIR}"/*.test.sh; do
    suites=$((suites + 1))
    echo
    echo "════════════════════════════════════════════════════════════"
    echo "  ${test_file#"$ROOT_DIR"/}"
    echo "════════════════════════════════════════════════════════════"
    if bash "$test_file"; then
        :
    else
        failed_suites=$((failed_suites + 1))
        failed_names+=("$(basename "$test_file")")
    fi
done

if [[ "$suites" -eq 0 ]]; then
    echo "ERROR: no *.test.sh suites found in ${TEST_DIR}" >&2
    exit 1
fi

echo
echo "════════════════════════════════════════════════════════════"
if [[ "$failed_suites" -eq 0 ]]; then
    echo "  Shell tests: ${suites}/${suites} suites passed"
    exit 0
fi
echo "  Shell tests: ${failed_suites}/${suites} suites failed: ${failed_names[*]}"
exit 1
