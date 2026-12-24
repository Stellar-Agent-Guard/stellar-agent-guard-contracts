#!/usr/bin/env bash
# shellcheck disable=SC2034 # RUN_OUT/RUN_STATUS/RUN_ERR are read by the sourcing test file
# Minimal assertion harness for the repository shell scripts (issue #761).
#
# Sourced by scripts/tests/*.test.sh and driven by scripts/run-shell-tests.sh.
# There is deliberately no external dependency (no bats, no npm): the checks
# run on a stock GitHub runner and locally with nothing installed.
#
# A test file sources this file, calls `begin_test` before each case, uses the
# `assert_*` helpers, and ends with `finish` (non-zero when any assertion
# failed). Every case runs in its own `mktemp` work directory, removed by the
# EXIT trap, so no case can see another case's files.

TEST_NAME=""
TESTS_PASSED=0
TESTS_FAILED=0

begin_test() {
    TEST_NAME="$1"
    printf '\n[TEST] %s\n' "$TEST_NAME"
}

_assert_pass() {
    printf '[ ok ] %s\n' "$1"
    TESTS_PASSED=$((TESTS_PASSED + 1))
}

_assert_fail() {
    printf '[FAIL] %s\n' "$1" >&2
    TESTS_FAILED=$((TESTS_FAILED + 1))
}

assert_eq() {
    local expected="$1" actual="$2" message="$3"
    if [[ "$expected" == "$actual" ]]; then
        _assert_pass "$message"
    else
        _assert_fail "$message (expected '$expected', got '$actual')"
    fi
}

assert_contains() {
    local haystack="$1" needle="$2" message="$3"
    if [[ "$haystack" == *"$needle"* ]]; then
        _assert_pass "$message"
    else
        _assert_fail "$message (output does not contain '$needle')"
    fi
}

assert_not_contains() {
    local haystack="$1" needle="$2" message="$3"
    if [[ "$haystack" != *"$needle"* ]]; then
        _assert_pass "$message"
    else
        _assert_fail "$message (output unexpectedly contains '$needle')"
    fi
}

# Fresh isolated work directory, deleted when the test file exits.
new_workdir() {
    WORK_DIR="$(mktemp -d)"
    trap 'rm -rf "$WORK_DIR"' EXIT
}

# Run a command, capturing stdout (RUN_OUT), stderr (RUN_ERR) and exit status
# (RUN_STATUS) without letting a non-zero status abort the suite.
run() {
    local err_file
    err_file="$(mktemp)"
    RUN_STATUS=0
    RUN_OUT="$("$@" 2>"$err_file")" || RUN_STATUS=$?
    RUN_ERR="$(cat "$err_file")"
    rm -f "$err_file"
}

# Run a command from `$1` (any directory), capturing stdout/stderr/status the
# same way `run` does.
run_in_dir() {
    local directory="$1"
    shift
    local err_file
    err_file="$(mktemp)"
    RUN_STATUS=0
    RUN_OUT="$(cd "$directory" && "$@" 2>"$err_file")" || RUN_STATUS=$?
    RUN_ERR="$(cat "$err_file")"
    rm -f "$err_file"
}

# Copy a repository script into `$WORK_DIR/scripts` so the copy derives its
# ROOT_DIR from the isolated tree instead of the real repository.
install_script() {
    local source_script="$1"
    mkdir -p "$WORK_DIR/scripts"
    cp "$source_script" "$WORK_DIR/scripts/"
    printf '%s\n' "$WORK_DIR/scripts/$(basename "$source_script")"
}

finish() {
    printf '\nSummary: %d passed, %d failed\n' "$TESTS_PASSED" "$TESTS_FAILED"
    [[ "$TESTS_FAILED" -eq 0 ]]
}
