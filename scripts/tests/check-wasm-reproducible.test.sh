#!/usr/bin/env bash
# Tests for scripts/check-wasm-reproducible.sh (issue #766).
#
# `cargo` and `rustc` are stubbed so these tests exercise the script's own
# logic — working-tree detection, provenance reporting, exit codes — without a
# wasm toolchain or a real build. The stub writes a fixed artifact, so a
# passing run means the script's orchestration is correct, not that the crate
# is reproducible.
#
# Usage: ./scripts/tests/check-wasm-reproducible.test.sh

set -uo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT="${ROOT_DIR}/scripts/check-wasm-reproducible.sh"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

STUB_BIN="$TMP_DIR/bin"
STUB_LOG="$TMP_DIR/cargo.log"
OUT_FILE="$TMP_DIR/stdout.txt"
ERR_FILE="$TMP_DIR/stderr.txt"
mkdir -p "$STUB_BIN"

failures=0

pass() { echo "ok: $1"; }
fail() { echo "FAIL: $1" >&2; failures=$((failures + 1)); }

write_stubs() {
    cat >"$STUB_BIN/cargo" <<'STUB'
#!/usr/bin/env bash
if [[ "${1:-}" == "--version" ]]; then
    echo "cargo 1.99.0 (stub)"
    exit 0
fi
[[ -n "${STUB_LOG:-}" ]] && echo "$*" >>"$STUB_LOG"
target="${CARGO_TARGET_DIR:?CARGO_TARGET_DIR not set}"
out="$target/wasm32v1-none/release/stellar_agent_guard_contracts.wasm"
mkdir -p "$(dirname "$out")"
if [[ -n "${STUB_VARY:-}" ]]; then
    echo "${target##*/}" >"$out"
else
    echo "stub wasm" >"$out"
fi
STUB
    cat >"$STUB_BIN/rustc" <<'STUB'
#!/usr/bin/env bash
echo "rustc 1.99.0 (stub)"
STUB
    chmod +x "$STUB_BIN/cargo" "$STUB_BIN/rustc"
}

# make_repo <name> creates a fixture with the script, a pinned-toolchain file,
# and one commit, then prints its path.
make_repo() {
    local dir="$TMP_DIR/$1"
    mkdir -p "$dir/scripts"
    cp "$SCRIPT" "$dir/scripts/check-wasm-reproducible.sh"
    printf '[toolchain]\nchannel = "stub"\n' >"$dir/rust-toolchain.toml"
    printf '/target\n' >"$dir/.gitignore"
    git -C "$dir" init -q -b main
    git -C "$dir" add -A
    git -C "$dir" -c user.name=test -c user.email=test@example.com commit -qm "init"
    printf '%s\n' "$dir"
}

# run_check <dir> [args...] runs the script in <dir> and prints its exit code.
run_check() {
    local dir="$1"
    shift
    (
        cd "$dir" || exit 99
        PATH="$STUB_BIN:$PATH" ./scripts/check-wasm-reproducible.sh "$@"
    ) >"$OUT_FILE" 2>"$ERR_FILE"
    printf '%s\n' "$?"
}

expect_status() {
    local actual="$1" expected="$2" name="$3"
    if [[ "$actual" == "$expected" ]]; then
        pass "$name (exit $expected)"
    else
        fail "$name: expected exit $expected, got $actual"
        sed 's/^/    stdout: /' "$OUT_FILE" >&2
        sed 's/^/    stderr: /' "$ERR_FILE" >&2
    fi
}

expect_stdout() {
    local pattern="$1" name="$2"
    if grep -qF -- "$pattern" "$OUT_FILE"; then
        pass "$name"
    else
        fail "$name: stdout missing '$pattern'"
        sed 's/^/    stdout: /' "$OUT_FILE" >&2
    fi
}

expect_stderr() {
    local pattern="$1" name="$2"
    if grep -qF -- "$pattern" "$ERR_FILE"; then
        pass "$name"
    else
        fail "$name: stderr missing '$pattern'"
        sed 's/^/    stderr: /' "$ERR_FILE" >&2
    fi
}

expect_empty_file() {
    local file="$1" name="$2"
    if [[ ! -s "$file" ]]; then
        pass "$name"
    else
        fail "$name: expected no output"
        sed 's/^/    got: /' "$file" >&2
    fi
}

write_stubs

# --- clean tree: the reported hash is tied to HEAD --------------------------
repo="$(make_repo clean-tree)"
status="$(run_check "$repo")"
expect_status "$status" 0 "clean tree passes"
expect_stdout "tree:      clean" "clean tree is reported as clean"
expect_stdout "commit:    $(git -C "$repo" rev-parse --short HEAD)" "clean tree reports HEAD"
expect_stdout "tied_to_commit=true" "clean tree result is tied to a commit"
expect_stdout "OK: both builds produced" "clean tree prints the determinism verdict"

# --- dirty tracked file: refuse to label a commit ---------------------------
repo="$(make_repo dirty-tracked)"
printf '# local edit\n' >>"$repo/rust-toolchain.toml"
: >"$STUB_LOG"
status="$(run_check "$repo")"
expect_status "$status" 3 "modified tracked file fails"
expect_stderr "uncommitted change" "dirty failure explains the uncommitted change"
expect_stderr "HEAD is $(git -C "$repo" rev-parse --short HEAD)" "dirty failure names HEAD"
expect_empty_file "$OUT_FILE" "dirty failure writes nothing to stdout"
expect_empty_file "$STUB_LOG" "dirty tree is rejected before any build"

# --- untracked file: also dirty --------------------------------------------
repo="$(make_repo dirty-untracked)"
printf 'scratch\n' >"$repo/NOTES.md"
status="$(run_check "$repo")"
expect_status "$status" 3 "untracked file fails"
expect_stderr "NOTES.md" "dirty failure lists the offending path"

# --- --allow-dirty: still checks determinism, labels the result -------------
repo="$(make_repo allow-dirty)"
printf '# local edit\n' >>"$repo/rust-toolchain.toml"
status="$(run_check "$repo" --allow-dirty)"
expect_status "$status" 0 "--allow-dirty still runs the check"
expect_stdout "tree:      dirty" "--allow-dirty reports the tree as dirty"
expect_stdout "tied_to_commit=false" "--allow-dirty result is not tied to a commit"
expect_stderr "cannot be used as provenance evidence" "--allow-dirty warns about provenance"

# --- hashes disagree: the original failure mode still works -----------------
repo="$(make_repo mismatched)"
status="$(STUB_VARY=1 run_check "$repo")"
expect_status "$status" 1 "different hashes fail"
expect_stderr "produced different bytes" "mismatch names the cause"
expect_stdout "status=mismatch" "mismatch summary is machine-readable"

# --- not a git checkout: checked, but nothing to tie the hash to ------------
plain="$TMP_DIR/plain-dir"
mkdir -p "$plain/scripts"
cp "$SCRIPT" "$plain/scripts/check-wasm-reproducible.sh"
printf '[toolchain]\nchannel = "stub"\n' >"$plain/rust-toolchain.toml"
status="$(run_check "$plain")"
expect_status "$status" 0 "non-git directory still runs the check"
expect_stdout "tree:      unknown" "non-git directory reports an unknown tree"
expect_stdout "tied_to_commit=false" "non-git result is not tied to a commit"
expect_stderr "not a git checkout" "non-git directory warns"

# --- arguments --------------------------------------------------------------
repo="$(make_repo arguments)"
status="$(run_check "$repo" --bogus)"
expect_status "$status" 2 "unknown argument is a usage error"
status="$(run_check "$repo" --help)"
expect_status "$status" 0 "--help exits successfully"
expect_stdout "Usage: ./scripts/check-wasm-reproducible.sh" "--help prints usage"

echo
if [[ "$failures" -eq 0 ]]; then
    echo "all checks passed"
    exit 0
fi

echo "$failures check(s) failed" >&2
exit 1
