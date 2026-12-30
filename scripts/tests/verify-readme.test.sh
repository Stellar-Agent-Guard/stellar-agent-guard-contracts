#!/usr/bin/env bash
# Tests for scripts/verify-readme.sh (issue #761): the `test-count` marker
# contract, `--test-output` reuse, argument handling, the fixture-index claims,
# the wasm artifact requirement, and the working directory `cargo test` runs in.
# `cargo` is replaced by a test double so the suite stays fast and needs no
# toolchain.
#
# The script is invoked through `bash` (as CI does) because it is committed
# without the executable bit.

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
printf '%s\n' "$*" >> "${STUB_CARGO_ARGS_LOG:-/dev/null}"
if [[ "${STUB_CARGO_EXIT:-0}" -ne 0 ]]; then
    echo "cargo: simulated failure" >&2
    exit "${STUB_CARGO_EXIT}"
fi
for count in ${STUB_CARGO_PASS_COUNTS:-3 2}; do
    printf 'test result: ok. %s passed; 0 failed; 0 ignored\n' "$count"
done
STUB
chmod +x "$WORK_DIR/bin/cargo"

# make_tree <marker> writes a README carrying `<!-- test-count: <marker> -->`
# (no marker when <marker> is `none`, two markers when it is `two`), the
# fixture index and the wasm artifact the script requires.
make_tree() {
    local marker="$1"
    case "$marker" in
        none) printf '# Example\n\nThe suite is green.\n' > "$WORK_DIR/README.md" ;;
        two)  printf '# Example\n\n<!-- test-count: 5 -->\n<!-- test-count: 7 -->\n\n5 tests.\n' \
                  > "$WORK_DIR/README.md" ;;
        *)    printf '# Example\n\n<!-- test-count: %s -->\n\n%s tests.\n' "$marker" "$marker" \
                  > "$WORK_DIR/README.md" ;;
    esac
    printf 'Phase-1 tx: %s\nGuard contract: %s\n' "$TX_HASH" "$CONTRACT_ID" >> "$WORK_DIR/README.md"
    printf 'tx %s\ncontract %s\n' "$TX_HASH" "$CONTRACT_ID" > "$WORK_DIR/tests/fixtures/index"
    : > "$WORK_DIR/target/wasm32v1-none/release/stellar_agent_guard_contracts.wasm"
}

verify_readme() {
    run env PATH="$WORK_DIR/bin:$PATH" \
        STUB_CARGO_EXIT="$STUB_CARGO_EXIT" \
        STUB_CARGO_PASS_COUNTS="$STUB_CARGO_PASS_COUNTS" \
        STUB_CARGO_CWD_LOG="$STUB_CARGO_CWD_LOG" \
        STUB_CARGO_ARGS_LOG="$STUB_CARGO_ARGS_LOG" \
        bash "$SCRIPT" "$@"
}

STUB_CARGO_EXIT=0
STUB_CARGO_PASS_COUNTS="3 2"
STUB_CARGO_CWD_LOG="$WORK_DIR/cargo-cwd.log"
STUB_CARGO_ARGS_LOG="$WORK_DIR/cargo-args.log"

begin_test "matching test-count marker and fixture claims pass"
make_tree 5
verify_readme
assert_eq 0 "$RUN_STATUS" "consistent README exits 0"
assert_contains "$RUN_OUT" "README test count is 5" "output confirms the summed test count"

begin_test "a marker that disagrees with cargo test fails"
make_tree 4
verify_readme
assert_eq 1 "$RUN_STATUS" "stale marker exits 1"
assert_contains "$RUN_OUT" "test-count marker claims 4, cargo test reports 5" "error names the stale marker"

begin_test "a README without the marker fails"
make_tree none
verify_readme
assert_eq 1 "$RUN_STATUS" "missing marker exits 1"
assert_contains "$RUN_OUT" "exactly one <!-- test-count: N --> marker, found 0" "error asks for one marker"

begin_test "a README with two markers fails"
make_tree two
verify_readme
assert_eq 1 "$RUN_STATUS" "duplicate marker exits 1"
assert_contains "$RUN_OUT" "exactly one <!-- test-count: N --> marker, found 2" "error names the marker count"

begin_test "a failing cargo test fails the claim"
make_tree 5
STUB_CARGO_EXIT=1
verify_readme
assert_eq 1 "$RUN_STATUS" "cargo failure exits 1"
assert_contains "$RUN_OUT" "cargo test --locked could not run" "error explains the missing evidence"
STUB_CARGO_EXIT=0

begin_test "--test-output reuses an existing passing report instead of rerunning cargo"
make_tree 5
: > "$STUB_CARGO_CWD_LOG"
printf 'test result: ok. 3 passed; 0 failed\n' > "$WORK_DIR/passed.txt"
printf 'test result: ok. 2 passed; 0 failed\n' >> "$WORK_DIR/passed.txt"
verify_readme --test-output "$WORK_DIR/passed.txt"
assert_eq 0 "$RUN_STATUS" "reused passing report exits 0"
assert_contains "$RUN_OUT" "README test count is 5" "reused report still verifies the marker"
assert_eq "" "$(cat "$STUB_CARGO_CWD_LOG")" "cargo was not invoked when a report is supplied"

begin_test "--test-output rejects a report that recorded failures"
make_tree 5
printf 'test result: FAILED. 4 passed; 1 failed\n' > "$WORK_DIR/failed.txt"
verify_readme --test-output "$WORK_DIR/failed.txt"
assert_eq 1 "$RUN_STATUS" "reused failing report exits 1"
assert_contains "$RUN_OUT" "contains failures" "error explains the rejected report"

begin_test "--test-output with a missing file fails"
make_tree 5
verify_readme --test-output "$WORK_DIR/absent.txt"
assert_eq 1 "$RUN_STATUS" "missing report exits 1"
assert_contains "$RUN_OUT" "test output file not found" "error names the missing report"

begin_test "an unknown argument is a usage error"
make_tree 5
verify_readme --bogus
assert_eq 2 "$RUN_STATUS" "unknown argument exits 2"
assert_contains "$RUN_ERR" "usage:" "usage line is printed to stderr"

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
: > "$STUB_CARGO_ARGS_LOG"
run_in_dir "$WORK_DIR/elsewhere" env PATH="$WORK_DIR/bin:$PATH" \
    STUB_CARGO_EXIT="$STUB_CARGO_EXIT" \
    STUB_CARGO_PASS_COUNTS="$STUB_CARGO_PASS_COUNTS" \
    STUB_CARGO_CWD_LOG="$STUB_CARGO_CWD_LOG" \
    STUB_CARGO_ARGS_LOG="$STUB_CARGO_ARGS_LOG" bash "$SCRIPT"
assert_eq 0 "$RUN_STATUS" "invoked from another directory exits 0"
assert_eq "$WORK_DIR" "$(cat "$STUB_CARGO_CWD_LOG")" "cargo test ran in the repository root"
assert_contains "$(cat "$STUB_CARGO_ARGS_LOG")" "--locked" "cargo runs against the lockfile"

finish
