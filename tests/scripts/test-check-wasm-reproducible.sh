#!/usr/bin/env bash
# Regression tests for scripts/check-wasm-reproducible.sh (issue #765).
#
# The safety rule: REPRO_WORK_DIR may only name a directory strictly inside the
# repository's target/ directory, with no `..` components and no symlinked path
# component. Unsafe values must exit 2 before rm -rf runs.

set -euo pipefail
unset REPRO_WORK_DIR

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT="${ROOT_DIR}/scripts/check-wasm-reproducible.sh"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# A minimal fake repository root: rust-toolchain.toml, a deterministic cargo
# stub that creates the release WASM, and rustc for the version banner.
FIXTURE="${TMP_DIR}/repo"
mkdir -p "${FIXTURE}/bin" "${FIXTURE}/target"
printf '[toolchain]\nchannel = "test"\n' > "${FIXTURE}/rust-toolchain.toml"

cat > "${FIXTURE}/bin/cargo" <<'STUB'
#!/usr/bin/env bash
if [[ "${1:-}" == "--version" ]]; then
    echo "cargo 1.99.0 (stub)"
    exit 0
fi
target_dir="${CARGO_TARGET_DIR:?}"
mkdir -p "${target_dir}/wasm32v1-none/release"
printf 'deterministic wasm bytes\n' > "${target_dir}/wasm32v1-none/release/stellar_agent_guard_contracts.wasm"
STUB

cat > "${FIXTURE}/bin/rustc" <<'STUB'
#!/usr/bin/env bash
echo "rustc 1.99.0 (stub)"
STUB

chmod +x "${FIXTURE}/bin/cargo" "${FIXTURE}/bin/rustc"

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

run_script() {
    (cd "$FIXTURE" && PATH="${FIXTURE}/bin:${PATH}" bash "$SCRIPT" "$@")
}

# Sentinel outside target/: unsafe overrides must never delete it.
sentinel_dir="${TMP_DIR}/keep"
mkdir -p "$sentinel_dir"
printf 'precious\n' > "${sentinel_dir}/important.txt"

assert_rejected() {
    local label="$1"
    local work_dir="$2"
    local status=0
    (
        cd "$FIXTURE"
        PATH="${FIXTURE}/bin:${PATH}" REPRO_WORK_DIR="$work_dir" bash "$SCRIPT"
    ) >/dev/null 2>&1 || status=$?
    if [[ $status -ne 2 ]]; then
        fail "${label}: expected exit 2, got ${status}"
    fi
    if [[ ! -f "${sentinel_dir}/important.txt" ]]; then
        fail "${label}: sentinel outside target/ was deleted"
    fi
}

assert_rejected "absolute path outside target/" "$sentinel_dir"
assert_rejected "parent traversal" "target/../keep"
assert_rejected "traversal from absolute path" "${FIXTURE}/target/../keep"
assert_rejected "target itself" "target"
assert_rejected "target slash" "target/"
assert_rejected "root slash" "/"

# Symlink inside target/ pointing outside must be rejected, including a child
# reached through the symlinked parent component.
ln -s "$sentinel_dir" "${FIXTURE}/target/escape-link"
assert_rejected "symlink under target" "target/escape-link"
assert_rejected "child through symlinked parent" "target/escape-link/child"

# A safe override with spaces is accepted and produces matching hashes.
status=0
(
    cd "$FIXTURE"
    PATH="${FIXTURE}/bin:${PATH}" REPRO_WORK_DIR="target/with space" bash "$SCRIPT"
) >"${TMP_DIR}/spaced.out" 2>&1 || status=$?
if [[ $status -ne 0 ]]; then
    cat "${TMP_DIR}/spaced.out" >&2
    fail "safe override with spaces failed with exit ${status}"
fi
if [[ ! -d "${FIXTURE}/target/with space/a" ]]; then
    fail "expected build directory inside target/with space"
fi

# The default path uses an internally created unique directory and cleans it on
# exit.
before="$(find "${FIXTURE}/target" -maxdepth 1 -name 'repro-check.*' | wc -l | tr -d ' ')"
status=0
run_script >"${TMP_DIR}/default.out" 2>&1 || status=$?
if [[ $status -ne 0 ]]; then
    cat "${TMP_DIR}/default.out" >&2
    fail "default reproducible run failed with exit ${status}"
fi
after="$(find "${FIXTURE}/target" -maxdepth 1 -name 'repro-check.*' | wc -l | tr -d ' ')"
if [[ "$before" != "$after" ]]; then
    fail "default temp directory was not cleaned up"
fi

echo "PASS: check-wasm-reproducible.sh REPRO_WORK_DIR safety tests"
