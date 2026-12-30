#!/usr/bin/env bash
# Tests for scripts/check-wasm-size.sh (issue #761): argument parsing, artifact
# and budget validation, and the over/under budget exit codes. A minimal
# 8-byte WASM header is enough to exercise the size path without a build.

set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$HERE/lib.sh"

REPO_ROOT="$(cd "$HERE/../.." && pwd)"
readonly REPO_ROOT
readonly SCRIPT="${REPO_ROOT}/scripts/check-wasm-size.sh"

new_workdir
WASM="$WORK_DIR/minimal.wasm"
printf '\x00asm\x01\x00\x00\x00' > "$WASM"
readonly WASM

write_budget() {
    printf '%s\n' "bytes=$1" > "$WORK_DIR/budget.txt"
}

begin_test "help prints usage and exits 0"
run "$SCRIPT" --help
assert_eq 0 "$RUN_STATUS" "--help exits 0"
assert_contains "$RUN_OUT" "Usage:" "--help prints the usage block"

begin_test "an unknown argument is a usage error"
run "$SCRIPT" --bogus
assert_eq 2 "$RUN_STATUS" "unknown argument exits 2"
assert_contains "$RUN_ERR" "unknown argument: --bogus" "error names the argument"

begin_test "a flag without a value is a usage error"
run "$SCRIPT" --wasm
assert_eq 2 "$RUN_STATUS" "--wasm without a value exits 2"
assert_contains "$RUN_ERR" "--wasm requires a path" "error explains the missing path"

begin_test "a missing artifact is a setup error"
run "$SCRIPT" --wasm "$WORK_DIR/absent.wasm" --budget "$WASM"
assert_eq 2 "$RUN_STATUS" "missing artifact exits 2"
assert_contains "$RUN_ERR" "WASM artifact not found" "error names the missing artifact"

begin_test "a missing budget file is a setup error"
write_budget 100
run "$SCRIPT" --wasm "$WASM" --budget "$WORK_DIR/absent-budget.txt"
assert_eq 2 "$RUN_STATUS" "missing budget exits 2"
assert_contains "$RUN_ERR" "budget file not found" "error names the missing budget"

begin_test "an artifact within budget passes"
write_budget 100
run "$SCRIPT" --wasm "$WASM" --budget "$WORK_DIR/budget.txt"
assert_eq 0 "$RUN_STATUS" "within budget exits 0"
assert_contains "$RUN_OUT" "within the committed size budget" "output confirms the pass"

begin_test "an artifact over budget fails"
write_budget 4
run "$SCRIPT" --wasm "$WASM" --budget "$WORK_DIR/budget.txt"
assert_eq 1 "$RUN_STATUS" "over budget exits 1"
assert_contains "$RUN_ERR" "over the committed budget" "error reports the overspend"

begin_test "two bytes lines in the budget are a setup error"
printf 'bytes=10\nbytes=20\n' > "$WORK_DIR/budget.txt"
run "$SCRIPT" --wasm "$WASM" --budget "$WORK_DIR/budget.txt"
assert_eq 2 "$RUN_STATUS" "duplicate budget entries exit 2"
assert_contains "$RUN_ERR" "exactly one" "error explains the single-entry rule"

begin_test "a non-numeric budget is a setup error"
write_budget many
run "$SCRIPT" --wasm "$WASM" --budget "$WORK_DIR/budget.txt"
assert_eq 2 "$RUN_STATUS" "malformed budget exits 2"
assert_contains "$RUN_ERR" "not a positive integer" "error explains the numeric rule"

begin_test "a non-WASM artifact is a setup error"
write_budget 100
printf 'not wasm at all\n' > "$WORK_DIR/not-wasm.bin"
run "$SCRIPT" --wasm "$WORK_DIR/not-wasm.bin" --budget "$WORK_DIR/budget.txt"
assert_eq 2 "$RUN_STATUS" "non-WASM artifact exits 2"
assert_contains "$RUN_ERR" "not a valid WebAssembly binary" "error names the invalid artifact"

finish
