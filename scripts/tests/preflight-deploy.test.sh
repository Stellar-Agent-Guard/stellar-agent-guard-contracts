#!/usr/bin/env bash
# Tests for scripts/preflight-deploy.sh (issue #761): argument parsing, invalid
# inputs, documented exit codes, and the success/failure paths. `agent-tx` is
# replaced by a controlled test double, so no network or secret is involved.

set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$HERE/lib.sh"

REPO_ROOT="$(cd "$HERE/../.." && pwd)"
readonly REPO_ROOT
readonly SCRIPT="${REPO_ROOT}/scripts/preflight-deploy.sh"

new_workdir
mkdir -p "$WORK_DIR/bin"

# Test double for tools/agent-tx: records its argv, prints the configured
# `verify --json` payload, and exits with the configured status.
cat > "$WORK_DIR/bin/agent-tx" <<'STUB'
#!/usr/bin/env bash
set -uo pipefail
printf '%s\n' "$*" >> "${STUB_ARGS_LOG:-/dev/null}"
if [[ -n "${STUB_VERIFY_STDERR:-}" ]]; then
    printf '%s\n' "$STUB_VERIFY_STDERR" >&2
fi
if [[ -n "${STUB_VERIFY_JSON:-}" ]]; then
    printf '%s\n' "$STUB_VERIFY_JSON"
else
    printf '{}\n'
fi
exit "${STUB_VERIFY_EXIT:-0}"
STUB
chmod +x "$WORK_DIR/bin/agent-tx"

GUARD="C$(printf 'A%.0s' {1..55})"
ADMIN="G$(printf 'A%.0s' {1..55})"
OTHER_ADMIN="G$(printf 'B%.0s' {1..55})"
HASH="$(printf 'a%.0s' {1..64})"
ARGS_LOG="$WORK_DIR/agent-tx-args.log"

healthy_json() {
    local admin="$1"
    printf '{"initialized":true,"admin":"%s","agent_pubkey":"%s","policy_hash":"%s","network":"testnet","ledger":42,"status":{"has_policy":true,"admin_frozen":false,"paused":false,"heartbeat_expired":false,"outside_active_window":false}}' \
        "$admin" "$HASH" "$HASH"
}

preflight() {
    run env PATH="$WORK_DIR/bin:$PATH" STUB_ARGS_LOG="$ARGS_LOG" \
        STUB_VERIFY_JSON="$STUB_JSON" STUB_VERIFY_EXIT="$STUB_EXIT" \
        STUB_VERIFY_STDERR="$STUB_STDERR" "$SCRIPT" "$@"
}

STUB_JSON="$(healthy_json "$ADMIN")"
STUB_EXIT=0
STUB_STDERR=""

# ── Usage and argument parsing ───────────────────────────────────────────────

begin_test "help prints usage and exits 0"
preflight --help
assert_eq 0 "$RUN_STATUS" "--help exits 0"
assert_contains "$RUN_OUT" "Usage:" "--help prints the usage block"

begin_test "no arguments is a usage error"
preflight
assert_eq 2 "$RUN_STATUS" "missing --guard exits 2"
assert_contains "$RUN_ERR" "--guard is required" "error names the missing --guard"

begin_test "missing --admin is a usage error"
preflight --guard "$GUARD"
assert_eq 2 "$RUN_STATUS" "missing --admin exits 2"
assert_contains "$RUN_ERR" "--admin is required" "error names the missing --admin"

begin_test "unknown flag is a usage error"
preflight --bogus
assert_eq 2 "$RUN_STATUS" "unknown flag exits 2"
assert_contains "$RUN_ERR" "Unknown flag: --bogus" "error names the unknown flag"

begin_test "flag without a value is a usage error, not an unbound variable"
preflight --guard
assert_eq 2 "$RUN_STATUS" "--guard without a value exits 2"
assert_contains "$RUN_ERR" "--guard requires a value" "error explains the missing value"

begin_test "a following flag is not swallowed as a value"
preflight --guard --admin "$ADMIN"
assert_eq 2 "$RUN_STATUS" "--guard --admin exits 2"
assert_contains "$RUN_ERR" "--guard requires a value" "error explains the missing value"

# ── Invalid inputs ─────────────────────────────────────────────────────────

begin_test "malformed contract address is rejected"
preflight --guard not-a-contract --admin "$ADMIN"
assert_eq 2 "$RUN_STATUS" "malformed --guard exits 2"
assert_contains "$RUN_ERR" "not a valid C... StrKey" "error names the contract ID check"
assert_not_contains "$RUN_OUT" "agent-tx verify completed" "no network check runs for a malformed guard"

begin_test "malformed admin address is rejected"
preflight --guard "$GUARD" --admin not-an-account
assert_eq 2 "$RUN_STATUS" "malformed --admin exits 2"
assert_contains "$RUN_ERR" "not a valid G... StrKey" "error names the account ID check"

begin_test "malformed optional policy hash is rejected"
preflight --guard "$GUARD" --admin "$ADMIN" --policy-hash nothex
assert_eq 2 "$RUN_STATUS" "malformed --policy-hash exits 2"
assert_contains "$RUN_ERR" "not 64 lowercase hex" "error names the policy hash check"

begin_test "malformed optional agent pubkey is rejected"
preflight --guard "$GUARD" --admin "$ADMIN" --agent-pubkey nothex
assert_eq 2 "$RUN_STATUS" "malformed --agent-pubkey exits 2"
assert_contains "$RUN_ERR" "not 64 lowercase hex" "error names the agent pubkey check"

begin_test "unknown network is rejected unless --rpc-url overrides it"
preflight --guard "$GUARD" --admin "$ADMIN" --network localnet
assert_eq 2 "$RUN_STATUS" "unknown --network exits 2"
assert_contains "$RUN_ERR" "not a known preset" "error names the network presets"

# ── Dependency checks ─────────────────────────────────────────────────────

begin_test "missing agent-tx is a usage error"
run env PATH="/usr/bin:/bin" STUB_ARGS_LOG="$ARGS_LOG" "$SCRIPT" \
    --guard "$GUARD" --admin "$ADMIN"
assert_eq 2 "$RUN_STATUS" "missing agent-tx exits 2"
assert_contains "$RUN_ERR" "agent-tx not found on PATH" "error explains the missing tool"

# ── Success and failure paths ─────────────────────────────────────────────

begin_test "healthy deployment passes every check"
preflight --guard "$GUARD" --admin "$ADMIN" --policy-hash "$HASH"
assert_eq 0 "$RUN_STATUS" "healthy state exits 0"
assert_contains "$RUN_OUT" "All checks passed" "summary reports success"

begin_test "missing policy fails the preflight"
STUB_JSON='{"initialized":true,"admin":"'"$ADMIN"'","policy_hash":"'"$HASH"'","network":"testnet","ledger":42,"status":{"has_policy":false,"admin_frozen":false,"paused":false,"heartbeat_expired":false,"outside_active_window":false}}'
preflight --guard "$GUARD" --admin "$ADMIN"
assert_eq 1 "$RUN_STATUS" "has_policy=false exits 1"
assert_contains "$RUN_ERR" "No policy installed" "output names the failed check"
STUB_JSON="$(healthy_json "$ADMIN")"

begin_test "admin mismatch fails the preflight"
STUB_JSON="$(healthy_json "$OTHER_ADMIN")"
preflight --guard "$GUARD" --admin "$ADMIN"
assert_eq 1 "$RUN_STATUS" "admin mismatch exits 1"
assert_contains "$RUN_ERR" "Admin MISMATCH" "output names the mismatch"
STUB_JSON="$(healthy_json "$ADMIN")"

begin_test "RPC transport failure keeps its dedicated exit code"
STUB_EXIT=3
STUB_STDERR="rpc: connection refused"
preflight --guard "$GUARD" --admin "$ADMIN"
assert_eq 3 "$RUN_STATUS" "agent-tx exit 3 maps to preflight exit 3"
assert_contains "$RUN_ERR" "RPC failure" "output names the RPC failure"
assert_contains "$RUN_ERR" "connection refused" "agent-tx stderr is surfaced"
STUB_EXIT=0
STUB_STDERR=""

begin_test "--rpc-url is forwarded as a single quoted argument"
: > "$ARGS_LOG"
preflight --guard "$GUARD" --admin "$ADMIN" --rpc-url 'https://example.test/rpc?x=1'
assert_eq 0 "$RUN_STATUS" "custom RPC endpoint exits 0"
assert_contains "$(cat "$ARGS_LOG")" "--rpc-url https://example.test/rpc?x=1" \
    "agent-tx receives --rpc-url and the URL unmodified"

finish
