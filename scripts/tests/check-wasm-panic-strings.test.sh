#!/usr/bin/env bash
# Tests for scripts/check-wasm-panic-strings.sh (issue #761): missing inputs,
# clean artifacts, unallowlisted panic strings, and exact allowlist matches.

set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$HERE/lib.sh"

REPO_ROOT="$(cd "$HERE/../.." && pwd)"
readonly REPO_ROOT
readonly SCRIPT="${REPO_ROOT}/scripts/check-wasm-panic-strings.sh"

if ! command -v strings >/dev/null 2>&1; then
    echo "SKIP: the 'strings' utility is required to exercise this script" >&2
    exit 0
fi

new_workdir
ARTIFACT="$WORK_DIR/artifact.wasm"
ALLOWLIST="$WORK_DIR/allowlist.txt"
printf 'harmless diagnostics only\n' > "$ARTIFACT"

begin_test "a missing artifact is a setup error"
run bash "$SCRIPT" "$WORK_DIR/absent.wasm" "$ALLOWLIST"
assert_eq 2 "$RUN_STATUS" "missing artifact exits 2"
assert_contains "$RUN_ERR" "WASM artifact not found" "error names the missing artifact"

begin_test "a missing allowlist is a setup error"
printf 'panicked at\n' > "$ARTIFACT"
run bash "$SCRIPT" "$ARTIFACT" "$WORK_DIR/absent-allowlist.txt"
assert_eq 2 "$RUN_STATUS" "missing allowlist exits 2"
assert_contains "$RUN_ERR" "allowlist not found" "error names the missing allowlist"

begin_test "a clean artifact passes"
printf 'harmless diagnostics only\n' > "$ARTIFACT"
printf '# no exceptions\n' > "$ALLOWLIST"
run bash "$SCRIPT" "$ARTIFACT" "$ALLOWLIST"
assert_eq 0 "$RUN_STATUS" "clean artifact exits 0"
assert_contains "$RUN_OUT" "No panic/unwrap diagnostic strings" "output confirms the clean scan"

begin_test "an unallowlisted panic string fails"
printf 'panicked at src/lib.rs:1:1\n' > "$ARTIFACT"
run bash "$SCRIPT" "$ARTIFACT" "$ALLOWLIST"
assert_eq 1 "$RUN_STATUS" "panic string exits 1"
assert_contains "$RUN_ERR" "Unallowlisted panic/unwrap diagnostic strings" "error lists the finding"

begin_test "an exactly allowlisted panic string passes"
printf 'panicked at\n# the exact string above is the only exception\n' > "$ALLOWLIST"
run bash "$SCRIPT" "$ARTIFACT" "$ALLOWLIST"
assert_eq 0 "$RUN_STATUS" "allowlisted artifact exits 0"
assert_contains "$RUN_OUT" "explicitly allowlisted" "output confirms the exception"
printf '# no exceptions\n' > "$ALLOWLIST"

finish
