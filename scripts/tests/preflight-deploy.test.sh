#!/usr/bin/env bash
# Tests for scripts/preflight-deploy.sh (issue #696).
#
# `agent-tx` and `jq` are stubbed so these tests exercise the script's stderr
# capture and cleanup logic without a built binary or a live network. The stub
# fails with a guard-specific message so concurrent invocations can prove their
# diagnostics stay isolated, and `TMPDIR` points at a per-test directory so
# leftover temp files are detected.
#
# Usage: ./scripts/tests/preflight-deploy.test.sh

set -uo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT="${ROOT_DIR}/scripts/preflight-deploy.sh"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

STUB_BIN="$TMP_DIR/bin"
mkdir -p "$STUB_BIN"

# Valid StrKey addresses reused as fixtures.
GUARD_A="CBLQLJAG72M4XQRJMQHSKYIFVHQD7LNTNOQH2GRMCMBWMSLBSLTGTJC7"
GUARD_B="CCYIRHS5OIVHEBKM27BDOPS6N3XKJSBQW2JAAV2F47GJH4C7ESLYGKVM"
ADMIN="GDUYLFVFLVISVOM5FK5KTBA446VQQ7NBRRFMLNLKLISKL26LJGKUVRRX"
NETWORK="testnet"

failures=0

pass() { echo "ok: $1"; }
fail() { echo "FAIL: $1" >&2; failures=$((failures + 1)); }

write_stubs() {
    cat >"$STUB_BIN/agent-tx" <<'STUB'
#!/usr/bin/env bash
guard=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --guard) guard="$2"; shift 2 ;;
        *) shift ;;
    esac
done
if [[ "${STUB_VERIFY_FAIL:-0}" == "1" ]]; then
    sleep "${STUB_SLEEP:-0}"
    echo "stub verify failure for ${guard}" >&2
    exit "${STUB_VERIFY_EXIT:-1}"
fi
printf '{"stub":true}\n'
exit 0
STUB
    cat >"$STUB_BIN/jq" <<'STUB'
#!/usr/bin/env bash
filter="${2:-}"
case "$filter" in
    ".initialized"*) echo true ;;
    ".admin"*) echo "${STUB_ADMIN:?}" ;;
    ".agent_pubkey"*) echo "null" ;;
    ".policy_hash"*) echo "null" ;;
    ".status.has_policy"*) echo true ;;
    ".status.admin_frozen"*) echo false ;;
    ".status.paused"*) echo false ;;
    ".status.heartbeat_expired"*) echo false ;;
    ".status.outside_active_window"*) echo false ;;
    ".network"*) echo "${STUB_NETWORK:-testnet}" ;;
    ".ledger"*) echo 12345 ;;
    *) echo "null" ;;
esac
STUB
    chmod +x "$STUB_BIN/agent-tx" "$STUB_BIN/jq"
}

# run_preflight <guard> <out> <err> <fail> <sleep> <verify-exit>
# Runs the script with TMPDIR set to RUN_TMP and the stubs on PATH.
run_preflight() {
    local guard="$1" out="$2" err="$3" fail_flag="$4" sleep_secs="$5" verify_exit="$6"
    PATH="$STUB_BIN:$PATH" \
        STUB_ADMIN="$ADMIN" \
        STUB_NETWORK="$NETWORK" \
        STUB_VERIFY_FAIL="$fail_flag" \
        STUB_SLEEP="$sleep_secs" \
        STUB_VERIFY_EXIT="$verify_exit" \
        TMPDIR="$RUN_TMP" \
        "$SCRIPT" --guard "$guard" --network "$NETWORK" --admin "$ADMIN" >"$out" 2>"$err"
}

expect_status() {
    local actual="$1" expected="$2" name="$3"
    if [[ "$actual" == "$expected" ]]; then
        pass "$name (exit $expected)"
    else
        fail "$name: expected exit $expected, got $actual"
    fi
}

expect_contains() {
    local file="$1" pattern="$2" name="$3"
    if grep -qF -- "$pattern" "$file"; then
        pass "$name"
    else
        fail "$name: expected to find '$pattern'"
        sed 's/^/    output: /' "$file" >&2
    fi
}

expect_not_contains() {
    local file="$1" pattern="$2" name="$3"
    if grep -qF -- "$pattern" "$file"; then
        fail "$name: unexpectedly found '$pattern'"
        sed 's/^/    output: /' "$file" >&2
    else
        pass "$name"
    fi
}

expect_no_temp_files() {
    local name="$1"
    if compgen -G "$RUN_TMP/preflight-deploy.*" >/dev/null; then
        fail "$name: leftover temp files in $RUN_TMP"
        ls -l "$RUN_TMP" >&2
    else
        pass "$name"
    fi
}

write_stubs

# 1. Success path cleans up its temp file and exits 0.
RUN_TMP="$TMP_DIR/tmp-success"
mkdir -p "$RUN_TMP"
run_preflight "$GUARD_A" "$TMP_DIR/success.out" "$TMP_DIR/success.err" 0 0 0
expect_status "$?" 0 "successful preflight exits 0"
expect_no_temp_files "successful preflight removes its temp file"

# 2. Generic verify failure keeps the exit code and prints stderr.
RUN_TMP="$TMP_DIR/tmp-failure"
mkdir -p "$RUN_TMP"
run_preflight "$GUARD_A" "$TMP_DIR/failure.out" "$TMP_DIR/failure.err" 1 0 1
expect_status "$?" 1 "verify failure preserves exit code 1"
expect_contains "$TMP_DIR/failure.err" "stub verify failure for $GUARD_A" \
    "verify failure surfaces captured stderr"
expect_no_temp_files "failed preflight removes its temp file"

# 3. RPC failure (exit 3) keeps its dedicated exit code and stderr message.
RUN_TMP="$TMP_DIR/tmp-rpc"
mkdir -p "$RUN_TMP"
run_preflight "$GUARD_A" "$TMP_DIR/rpc.out" "$TMP_DIR/rpc.err" 1 0 3
expect_status "$?" 3 "RPC failure exits 3"
expect_contains "$TMP_DIR/rpc.err" "stub verify failure for $GUARD_A" \
    "RPC failure surfaces captured stderr"
expect_no_temp_files "RPC failure removes its temp file"

# 4. Concurrent runs keep their stderr separate and leave no temp files.
RUN_TMP="$TMP_DIR/tmp-concurrent"
mkdir -p "$RUN_TMP"
run_preflight "$GUARD_A" "$TMP_DIR/a.out" "$TMP_DIR/a.err" 1 0.3 1 &
pid_a=$!
run_preflight "$GUARD_B" "$TMP_DIR/b.out" "$TMP_DIR/b.err" 1 0.3 1 &
pid_b=$!
wait "$pid_a"
rc_a=$?
wait "$pid_b"
rc_b=$?

expect_status "$rc_a" 1 "concurrent run A preserves exit code 1"
expect_status "$rc_b" 1 "concurrent run B preserves exit code 1"
expect_contains "$TMP_DIR/a.err" "stub verify failure for $GUARD_A" \
    "concurrent run A sees its own stderr"
expect_not_contains "$TMP_DIR/a.err" "$GUARD_B" \
    "concurrent run A does not see run B stderr"
expect_contains "$TMP_DIR/b.err" "stub verify failure for $GUARD_B" \
    "concurrent run B sees its own stderr"
expect_not_contains "$TMP_DIR/b.err" "$GUARD_A" \
    "concurrent run B does not see run A stderr"
expect_no_temp_files "concurrent preflights remove their temp files"

if [[ $failures -gt 0 ]]; then
    echo "$failures test(s) failed" >&2
    exit 1
fi
echo "all tests passed"
