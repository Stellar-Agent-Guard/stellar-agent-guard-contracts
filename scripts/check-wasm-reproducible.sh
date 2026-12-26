#!/usr/bin/env bash
# scripts/check-wasm-reproducible.sh
#
# Issue #67: prove that two clean builds of the same working tree produce
# byte-identical contract WASM. Each build runs in its own CARGO_TARGET_DIR,
# so the second build shares no artifact with the first — a cached rlib, a
# stale fingerprint, or a leftover object file cannot make the check pass.
#
# Runs on CI (job `wasm-reproducible`) and is the same command a contributor
# runs locally, so "CI says it is reproducible" and "I can reproduce it" are
# the same statement. The toolchain comes from `rust-toolchain.toml`, which
# rustup applies automatically; nothing here pins a version of its own.
#
# Issue #766: a hash is only evidence when it is tied to a tree. The commit in
# the output describes the builds only if the working tree matches it, so the
# tree is checked with `git status --porcelain` first. A dirty tree fails the
# run (exit 3) instead of printing a commit hash the built bytes do not
# correspond to; `--allow-dirty` keeps the determinism check usable
# mid-change and labels the result as not tied to a commit.
#
# Safety rule (issue #765): the script removes only a dedicated directory that
# is strictly inside this repository's target/ directory. By default it creates
# a unique target/repro-check.XXXXXX directory and removes it on exit. A
# caller-supplied REPRO_WORK_DIR is accepted only when it names a child of
# target/ with no ".." components and no symlink anywhere on its path; any
# other value is rejected before any cleanup runs. All paths are quoted, so
# directories with spaces are handled safely.
#
# Usage: ./scripts/check-wasm-reproducible.sh [--allow-dirty]
#        REPRO_WORK_DIR="target/with space" ./scripts/check-wasm-reproducible.sh
#   --allow-dirty  build a modified tree anyway; the result is reported as
#                  `tree=dirty` and `tied_to_commit=false`.
# Exit codes: 0 = both builds agree on a clean tree, 1 = hashes differ or a
#             build failed, 2 = usage/internal error or unsafe REPRO_WORK_DIR,
#             3 = working tree is dirty.

set -euo pipefail

TARGET="wasm32v1-none"
ARTIFACT="stellar_agent_guard_contracts.wasm"
ROOT_DIR="$(pwd -P)"

usage() {
    cat <<'EOF'
Usage: ./scripts/check-wasm-reproducible.sh [--allow-dirty]

Builds the contract WASM twice in separate target directories and compares the
SHA-256 of the two artifacts. Fails if the working tree has uncommitted
changes, because the reported commit would not describe the built bytes.

  --allow-dirty   run the determinism check on a modified tree; the result is
                  reported as tree=dirty with tied_to_commit=false
  -h, --help      show this message

Set REPRO_WORK_DIR to reuse a directory under target/; by default a unique
target/repro-check.XXXXXX directory is created and removed on exit.

Exit codes: 0 both builds agree, 1 hashes differ or a build failed,
            2 usage/internal error or unsafe REPRO_WORK_DIR,
            3 dirty working tree.
EOF
}

allow_dirty=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --allow-dirty)
            allow_dirty=1
            ;;
        -h | --help)
            usage
            exit 0
            ;;
        *)
            echo "ERROR: unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
    shift
done

if ! command -v cargo >/dev/null 2>&1; then
    echo "ERROR: cargo not found on PATH (rustup with the pinned toolchain required)" >&2
    exit 2
fi

if [[ ! -f rust-toolchain.toml ]]; then
    echo "ERROR: rust-toolchain.toml not found; run this from the repository root" >&2
    exit 2
fi

TARGET_ROOT="${ROOT_DIR}/target"

# Validate a caller-supplied REPRO_WORK_DIR and print its normalized absolute
# path. Any path outside target/, any traversal component, and any symlink on
# the path cause exit 2 before rm -rf can run.
validate_work_dir() {
    local raw="$1"
    local path
    local component
    local probe
    local relative
    local old_ifs

    if [[ -z "$raw" ]]; then
        echo "ERROR: REPRO_WORK_DIR must not be empty" >&2
        return 2
    fi

    if [[ "/${raw}/" == *"/../"* ]]; then
        echo "ERROR: REPRO_WORK_DIR must stay inside target/: refusing '$raw' (contains '..')" >&2
        return 2
    fi

    if [[ "$raw" == /* ]]; then
        path="$raw"
    else
        path="${ROOT_DIR}/${raw}"
    fi

    # Collapse repeated slashes and drop any trailing slash.
    while [[ "$path" == *"//"* ]]; do
        path="${path//"//"/"/"}"
    done
    path="${path%/}"

    local target_prefix="${TARGET_ROOT}/"
    if [[ "$path" != "${target_prefix}"* ]]; then
        echo "ERROR: REPRO_WORK_DIR must be a child of ${TARGET_ROOT}/: refusing '$raw'" >&2
        return 2
    fi

    relative="${path#"${target_prefix}"}"
    if [[ -z "$relative" ]]; then
        echo "ERROR: REPRO_WORK_DIR must name a directory inside ${TARGET_ROOT}/, not target/ itself" >&2
        return 2
    fi

    if [[ -L "$TARGET_ROOT" ]]; then
        echo "ERROR: ${TARGET_ROOT} is a symlink; refusing to clean through it" >&2
        return 2
    fi

    probe="${TARGET_ROOT}"
    old_ifs="$IFS"
    IFS='/'
    set -f
    for component in $relative; do
        if [[ -z "$component" || "$component" == "." ]]; then
            continue
        fi
        probe="${probe}/${component}"
        if [[ -L "$probe" ]]; then
            echo "ERROR: REPRO_WORK_DIR traverses symlink ${probe}; refusing '$raw'" >&2
            return 2
        fi
    done
    set +f
    IFS="$old_ifs"

    printf '%s\n' "$path"
}

WORK_DIR=""
if [[ -n "${REPRO_WORK_DIR:-}" ]]; then
    if ! WORK_DIR="$(validate_work_dir "$REPRO_WORK_DIR")"; then
        exit 2
    fi
fi

# Build once into $1 and print the artifact's SHA-256 on stdout.
build_once() {
    local target_dir="$1"
    CARGO_TARGET_DIR="$target_dir" cargo build --release --locked --target "$TARGET"
    sha256sum "$target_dir/$TARGET/release/$ARTIFACT" | cut -d' ' -f1
}

# Identify the tree the builds will be attributed to. A hash recorded against a
# commit is only meaningful while the working tree still matches that commit.
commit=""
commit_short=""
tree_state="unknown"
dirty_list=""

if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    commit="$(git rev-parse HEAD 2>/dev/null || true)"
    if [[ -z "$commit" ]]; then
        echo "ERROR: cannot resolve HEAD in this git checkout" >&2
        exit 2
    fi
    commit_short="$(git rev-parse --short HEAD 2>/dev/null || true)"
    dirty_list="$(git status --porcelain 2>/dev/null || true)"
    if [[ -n "$dirty_list" ]]; then
        tree_state="dirty"
    else
        tree_state="clean"
    fi
fi

if [[ "$tree_state" == "dirty" && "$allow_dirty" -eq 0 ]]; then
    dirty_count="$(printf '%s\n' "$dirty_list" | wc -l | tr -d '[:space:]')"
    {
        echo "ERROR: working tree has ${dirty_count} uncommitted change(s), so no"
        echo "       commit describes the bytes this check would build."
        echo "       HEAD is ${commit_short} (${commit}), but the build output does"
        echo "       not correspond to it until the changes are committed:"
        echo ""
        printf '%s\n' "$dirty_list" | head -n 20 | sed 's/^/       /'
        if [[ "$dirty_count" -gt 20 ]]; then
            echo "       ... and $((dirty_count - 20)) more"
        fi
        echo ""
        echo "       Commit or stash the changes and re-run. To check build"
        echo "       determinism mid-change without recording provenance, re-run"
        echo "       with --allow-dirty."
    } >&2
    exit 3
fi

if [[ -n "$WORK_DIR" ]]; then
    rm -rf -- "$WORK_DIR"
    mkdir -p -- "$WORK_DIR"
else
    mkdir -p -- "$TARGET_ROOT"
    WORK_DIR="$(mktemp -d "${TARGET_ROOT}/repro-check.XXXXXX")"
    trap 'rm -rf -- "$WORK_DIR"' EXIT
fi

echo "toolchain: $(rustc --version)"
echo "cargo:     $(cargo --version)"
echo "target:    $TARGET"
echo "commit:    ${commit_short:-none}"
echo "tree:      ${tree_state}"

if [[ "$tree_state" == "dirty" ]]; then
    echo "WARN: building a dirty tree (--allow-dirty); the result is not tied to" >&2
    echo "      ${commit_short} and cannot be used as provenance evidence." >&2
elif [[ "$tree_state" == "unknown" ]]; then
    echo "WARN: not a git checkout; the result is not tied to any commit." >&2
fi

first="$(build_once "$WORK_DIR/a")"
second="$(build_once "$WORK_DIR/b")"

echo "build A: $first"
echo "build B: $second"

if [[ "$first" != "$second" ]]; then
    echo "FAIL: two clean builds of the same tree produced different bytes." >&2
    echo "      A: $first" >&2
    echo "      B: $second" >&2
    echo "      The toolchain is pinned in rust-toolchain.toml; a difference here" >&2
    echo "      means something in the build environment is not deterministic." >&2
    echo "summary: commit=${commit:-none} tree=${tree_state} sha256=none tied_to_commit=false status=mismatch"
    exit 1
fi

tied_to_commit="false"
if [[ "$tree_state" == "clean" ]]; then
    tied_to_commit="true"
fi

# This compares two builds of the same working tree, so it proves the build is
# deterministic — it does NOT prove the tree matches a release tag. Compare
# against a published hash by checking out that tag and reading the
# `provenance.txt` the release workflow publishes alongside the checksum.
echo "OK: both builds produced $first"
if [[ "$tied_to_commit" == "true" ]]; then
    echo "    $first is the WASM hash of commit ${commit_short}."
else
    echo "    $first belongs to a ${tree_state} tree; it is not the hash of any commit."
fi
echo "summary: commit=${commit:-none} tree=${tree_state} sha256=${first} tied_to_commit=${tied_to_commit} status=reproducible"
