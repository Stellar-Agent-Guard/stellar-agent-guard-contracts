#!/usr/bin/env bash
# Tests for the argument handling of the remaining verification scripts
# (issue #761): check-fixture-vocab.sh and check-spec-coverage.sh must fail with
# their documented usage/setup exit code (2) instead of continuing.

set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$HERE/lib.sh"

REPO_ROOT="$(cd "$HERE/../.." && pwd)"
readonly REPO_ROOT
readonly VOCAB_SCRIPT="${REPO_ROOT}/scripts/check-fixture-vocab.sh"
readonly SPEC_SCRIPT="${REPO_ROOT}/scripts/check-spec-coverage.sh"

new_workdir

begin_test "check-fixture-vocab help exits 0"
run "$VOCAB_SCRIPT" --help
assert_eq 0 "$RUN_STATUS" "--help exits 0"
assert_contains "$RUN_OUT" "Usage:" "--help prints the usage block"

begin_test "check-fixture-vocab rejects unknown arguments"
run "$VOCAB_SCRIPT" --bogus
assert_eq 2 "$RUN_STATUS" "unknown argument exits 2"
assert_contains "$RUN_ERR" "unknown argument: --bogus" "error names the argument"

begin_test "check-fixture-vocab requires a value for --root"
run "$VOCAB_SCRIPT" --root
assert_eq 2 "$RUN_STATUS" "--root without a value exits 2"
assert_contains "$RUN_ERR" "--root requires a directory" "error explains the missing value"

begin_test "check-fixture-vocab rejects an inaccessible --root"
run "$VOCAB_SCRIPT" --root "$WORK_DIR/absent-directory"
assert_eq 2 "$RUN_STATUS" "missing root exits 2"
assert_contains "$RUN_ERR" "cannot access root directory" "error names the missing root"

begin_test "check-spec-coverage requires an existing SPEC file"
run "$SPEC_SCRIPT" "$WORK_DIR/absent-SPEC.md" "${REPO_ROOT}/src/types.rs"
assert_eq 2 "$RUN_STATUS" "missing SPEC exits 2"
assert_contains "$RUN_ERR" "SPEC file not found" "error names the missing SPEC"

begin_test "check-spec-coverage requires an existing types file"
run "$SPEC_SCRIPT" "${REPO_ROOT}/SPEC.md" "$WORK_DIR/absent-types.rs"
assert_eq 2 "$RUN_STATUS" "missing types file exits 2"
assert_contains "$RUN_ERR" "Types file not found" "error names the missing types file"

finish
