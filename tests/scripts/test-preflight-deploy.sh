#!/usr/bin/env bash
# Regression tests for scripts/preflight-deploy.sh (issue #762).
#
# A stub agent-tx mirrors resolve_endpoint's rule that --network and --rpc-url
# cannot be passed together, and records its exact argv so the test can assert
# that custom URLs and passphrases arrive as single arguments.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT="${ROOT_DIR}/scripts/preflight-deploy.sh"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

GUARD="CAYJZT4XH5SWDXNR7MZJCCUBIDAT2KZDDUTZ7OZQEMKCPJGD4P3X4CU7"
ADMIN="GDUYLFVFLVISVOM5FK5KTBA446VQQ7NBRRFMLNLKLISKL26LJGKUVRRX"
POLICY_HASH="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
AGENT_PUBKEY="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

mkdir -p "${TMP_DIR}/bin"

cat > "${TMP_DIR}/bin/agent-tx" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$@" > "${STUB_ARGS_FILE:?}"
has_network=0
has_rpc=0
for arg in "$@"; do
    [[ "$arg" == "--network" ]] && has_network=1
    [[ "$arg" == "--rpc-url" ]] && has_rpc=1
done
if [[ $has_network -eq 1 && $has_rpc -eq 1 ]]; then
    echo "conflicting network selection: --network and --rpc-url both name an endpoint" >&2
    exit 1
fi
printf '%s\n' '{"json":"stub"}'
STUB

cat > "${TMP_DIR}/bin/jq" <<'STUB'
#!/usr/bin/env bash
filter="${!#}"
case "$filter" in
    '.initialized // "null"') echo true ;;
    '.admin // "null"') echo "GDUYLFVFLVISVOM5FK5KTBA446VQQ7NBRRFMLNLKLISKL26LJGKUVRRX" ;;
    '.agent_pubkey // "null"') echo "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ;;
    '.policy_hash // "null"') echo "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" ;;
    '.status.has_policy // "null"') echo true ;;
    '.status.admin_frozen // "null"') echo false ;;
    '.status.paused // "null"') echo false ;;
    '.status.heartbeat_expired // "null"') echo false ;;
    '.status.outside_active_window // "null"') echo false ;;
    '.network // "null"') echo "${STUB_NETWORK:-null}" ;;
    '.ledger // "null"') echo 123456 ;;
    *) echo "unexpected jq filter: $filter" >&2; exit 1 ;;
esac
STUB

chmod +x "${TMP_DIR}/bin/agent-tx" "${TMP_DIR}/bin/jq"

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

# 1. Preset network behavior is unchanged: --network is forwarded, no --rpc-url.
args1="${TMP_DIR}/args-preset"
PATH="${TMP_DIR}/bin:${PATH}" \
STUB_ARGS_FILE="$args1" \
STUB_NETWORK=testnet \
bash "$SCRIPT" \
    --guard "$GUARD" \
    --network testnet \
    --admin "$ADMIN" \
    --policy-hash "$POLICY_HASH" \
    --agent-pubkey "$AGENT_PUBKEY" >/dev/null

printf '%s\n' \
    verify \
    --guard "$GUARD" \
    --network testnet \
    --json > "${TMP_DIR}/expected-preset"

if ! diff -u "${TMP_DIR}/expected-preset" "$args1"; then
    fail "preset network forwarded unexpected agent-tx arguments"
fi

# 2. Custom endpoint: omit --network, keep the URL as one argument, and forward
#    the custom network passphrase as one argument.
args2="${TMP_DIR}/args-custom"
CUSTOM_URL="http://127.0.0.1:8000/soroban rpc?x=1"
CUSTOM_PASSPHRASE="Local Network ; 2026"
PATH="${TMP_DIR}/bin:${PATH}" \
STUB_ARGS_FILE="$args2" \
STUB_NETWORK=null \
bash "$SCRIPT" \
    --guard "$GUARD" \
    --rpc-url "$CUSTOM_URL" \
    --network-passphrase "$CUSTOM_PASSPHRASE" \
    --admin "$ADMIN" \
    --policy-hash "$POLICY_HASH" \
    --agent-pubkey "$AGENT_PUBKEY" >/dev/null

printf '%s\n' \
    verify \
    --guard "$GUARD" \
    --rpc-url "$CUSTOM_URL" \
    --network-passphrase "$CUSTOM_PASSPHRASE" \
    --json > "${TMP_DIR}/expected-custom"

if ! diff -u "${TMP_DIR}/expected-custom" "$args2"; then
    fail "custom endpoint forwarded unexpected agent-tx arguments"
fi

if grep -Fxq -- "--network" "$args2"; then
    fail "custom endpoint must not pass --network to agent-tx verify"
fi

echo "PASS: preflight-deploy.sh endpoint argument regression tests"
