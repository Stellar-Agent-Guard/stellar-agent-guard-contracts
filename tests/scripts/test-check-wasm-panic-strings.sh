#!/usr/bin/env bash
# Regression tests for scripts/check-wasm-panic-strings.sh (issue #758).
#
# The stub `strings` behaves like macOS/BSD strings: it rejects the GNU-only
# `--` separator and file operands. The script must read the WASM artifact via
# stdin, so it works with both GNU binutils and BSD strings.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT="${ROOT_DIR}/scripts/check-wasm-panic-strings.sh"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

mkdir -p "${TMP_DIR}/bin"

cat > "${TMP_DIR}/bin/strings" <<'STUB'
#!/usr/bin/env bash
for arg in "$@"; do
    case "$arg" in
        --)
            echo "strings stub: GNU '--' separator is not supported" >&2
            exit 2
            ;;
        -*)
            ;;
        *)
            echo "strings stub: file operands are not supported; pipe input via stdin" >&2
            exit 2
            ;;
    esac
done
# Emulate `strings` output: one printable string per line, no NUL bytes.
tr '\0' '\n'
STUB
chmod +x "${TMP_DIR}/bin/strings"

artifact="${TMP_DIR}/contract.wasm"
printf 'ok\0panicked at src/engine.rs:1:1\0more data\0' > "$artifact"

allowlist="${TMP_DIR}/allowlist.txt"
printf '# allowlisted\npanicked at\n' > "$allowlist"

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

# 1. Allowlisted diagnostic passes and proves stdin is used (the stub would
#    reject `--` or a filename operand).
out="$(PATH="${TMP_DIR}/bin:${PATH}" bash "$SCRIPT" "$artifact" "$allowlist")"
if [[ "$out" != *"allowlisted"* ]]; then
    fail "expected allowlisted result, got: $out"
fi

# 2. An unallowlisted diagnostic still fails with exit 1.
printf 'something else\n' > "$allowlist"
status=0
PATH="${TMP_DIR}/bin:${PATH}" bash "$SCRIPT" "$artifact" "$allowlist" >/dev/null 2>&1 || status=$?
if [[ $status -ne 1 ]]; then
    fail "expected exit 1 for unallowlisted panic string, got $status"
fi

# 3. A clean artifact passes with exit 0.
printf 'no diagnostics here\0' > "$artifact"
status=0
PATH="${TMP_DIR}/bin:${PATH}" bash "$SCRIPT" "$artifact" "$allowlist" >/dev/null || status=$?
if [[ $status -ne 0 ]]; then
    fail "expected exit 0 for clean artifact, got $status"
fi

echo "PASS: check-wasm-panic-strings.sh portable strings invocation tests"
