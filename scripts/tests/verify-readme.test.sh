#!/usr/bin/env bash
# Tests for scripts/verify-readme.sh (issue #761): the test-count claim, the
# fixture-index hashes, the wasm artifact requirement, and the working
# directory `cargo test` runs in. `cargo` is replaced by a test double so the
# suite stays fast and does not depend on the toolchain.

set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$HERE/lib.sh"

REPO_ROOT="$(cd "$HERE/../.." && pwd)"
readonly REPO_ROOT
readonly SOURCE_SCRIPT="${REPO_ROOT}/scripts/verify-readme.sh"

new_workdir
SCRIPT="$(install_script "$SOURCE_SCRIPT")"
readonly SCRIPT
mkdir -p "$WORK_DIR/bin" "$WORK_DIR/tests/fixtures" \
    "$WORK_DIR/target/wasm32v1-none/release" "$WORK_DIR/elsewhere"

TX_HASH="1111111111111111111111111111111111111111111111111111111111111111"
CONTRACT_ID="CBLQLJAG72M4XQRJMQHSKYIFVHQD7LNTNOQH2GRMCMBWMSLBSLTGTJC7"
readonly TX_HASH CONTRACT_ID

cat > "$WORK_DIR/bin/cargo" <<'STUB'
#!/usr/bin/env bash
set -uo pipefail
printf '%s\n' "$PWD" >> "${STUB_CARGO_CWD_LOG:-/dev/null}"
if [[ "${STUB_CARGO_EXIT:-0}" -ne 0 ]]; then
    echo "cargo: simulated failure" >&2
    exit "${STUB_CARGO_EXIT}"
fi
for count in ${STUB_CARGO_PASS_COUNTS:-3 2}; do
    printf 'test result: ok. %s passed; 0 failed; 0 ignored\n' "$count"
done
STUB
chmod +x "$WORK_DIR/bin/cargo"

make_tree() {
    local claimed_tests="$1"
    printf '# Example\n\nThe suite passes %s tests today.\n\nPhase-1 tx: %s\nGuard contract: %s\n' \
        "$claimed_tests" "$TX_HASH" "$CONTRACT_ID" > "$WORK_DIR/README.md"
    printf 'tx %s\ncontract %s\n' "$TX_HASH" "$CONTRACT_ID" > "$WORK_DIR/tests/fixtures/index"
    : > "$WORK_DIR/target/wasm32v1-none/release/stellar_agent_guard_contracts.wasm"
}

verify_readme() {
    run env PATH="$WORK_DIR/bin:$PATH" \
        STUB_CARGO_EXIT="$STUB_CARGO_EXIT" \
        STUB_CARGO_PASS_COUNTS="$STUB_CARGO_PASS_COUNTS" \
        STUB_CARGO_CWD_LOG="$STUB_CARGO_CWD_LOG" \
        "$SCRIPT"
}

STUB_CARGO_EXIT=0
STUB_CARGO_PASS_COUNTS="3 2"
STUB_CARGO_CWD_LOG="$WORK_DIR/cargo-cwd.log"

begin_test "matching test count and fixture hashes pass"
make_tree 5
verify_readme
assert_eq 0 "$RUN_STATUS" "consistent README exits 0"
assert_contains "$RUN_OUT" "README test count is 5" "output confirms the summed test count"

begin_test "a wrong test count fails"
make_tree 4
verify_readme
assert_eq 1 "$RUN_STATUS" "wrong test count exits 1"
assert_contains "$RUN_OUT" "README test count claims" "error names the stale count"

begin_test "a failing cargo test fails the claim"
make_tree 5
STUB_CARGO_EXIT=1
verify_readme
assert_eq 1 "$RUN_STATUS" "cargo failure exits 1"
assert_contains "$RUN_OUT" "cargo test could not run" "error explains the missing evidence"
STUB_CARGO_EXIT=0

begin_test "a missing wasm artifact fails"
make_tree 5
rm -f "$WORK_DIR/target/wasm32v1-none/release/stellar_agent_guard_contracts.wasm"
verify_readme
assert_eq 1 "$RUN_STATUS" "missing wasm exits 1"
assert_contains "$RUN_OUT" "Wasm artifact is missing" "error names the missing artifact"

begin_test "a missing fixture index fails"
make_tree 5
rm -f "$WORK_DIR/tests/fixtures/index"
verify_readme
assert_eq 1 "$RUN_STATUS" "missing fixture index exits 1"
assert_contains "$RUN_OUT" "Fixture index is missing" "error names the missing index"

begin_test "a fixture hash absent from the README fails"
make_tree 5
printf 'tx %s\n' "2222222222222222222222222222222222222222222222222222222222222222" \
    > "$WORK_DIR/tests/fixtures/index"
verify_readme
assert_eq 1 "$RUN_STATUS" "unlisted fixture hash exits 1"
assert_contains "$RUN_OUT" "missing from README" "error names the unlisted hash"

begin_test "cargo test runs in the script's repository, not the caller's directory"
make_tree 5
: > "$STUB_CARGO_CWD_LOG"
run_in_dir "$WORK_DIR/elsewhere" env PATH="$WORK_DIR/bin:$PATH" \
    STUB_CARGO_EXIT="$STUB_CARGO_EXIT" \
    STUB_CARGO_PASS_COUNTS="$STUB_CARGO_PASS_COUNTS" \
    STUB_CARGO_CWD_LOG="$STUB_CARGO_CWD_LOG" "$SCRIPT"
assert_eq 0 "$RUN_STATUS" "invoked from another directory exits 0"
assert_eq "$WORK_DIR" "$(cat "$STUB_CARGO_CWD_LOG")" "cargo test ran in the repository root"

finish
