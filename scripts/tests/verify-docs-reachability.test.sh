#!/usr/bin/env bash
# Tests for scripts/verify-docs-reachability.sh (issue #761): reachable pages,
# orphan pages, allowlisted pages, dangling SUMMARY links, and a missing
# SUMMARY. Every case builds a throwaway docs tree; the real docs/ is never
# touched.

set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$HERE/lib.sh"

REPO_ROOT="$(cd "$HERE/../.." && pwd)"
readonly REPO_ROOT
readonly SOURCE_SCRIPT="${REPO_ROOT}/scripts/verify-docs-reachability.sh"

new_workdir
SCRIPT="$(install_script "$SOURCE_SCRIPT")"
readonly SCRIPT
DOCS="$WORK_DIR/docs"

make_docs_tree() {
    rm -rf "$DOCS"
    mkdir -p "$DOCS"
    printf '# Summary\n\n- [Intro](intro.md)\n- [Guide](guide.md)\n' > "$DOCS/SUMMARY.md"
    printf '# Intro\n' > "$DOCS/intro.md"
    printf '# Guide\n' > "$DOCS/guide.md"
}

begin_test "every page reachable passes"
make_docs_tree
run "$SCRIPT"
assert_eq 0 "$RUN_STATUS" "reachable docs exit 0"
assert_contains "$RUN_OUT" "is reachable from SUMMARY.md" "output confirms reachability"

begin_test "an orphan page fails"
make_docs_tree
printf '# Orphan\n' > "$DOCS/orphan.md"
run "$SCRIPT"
assert_eq 1 "$RUN_STATUS" "orphan page exits 1"
assert_contains "$RUN_OUT" "orphan.md is not reachable" "error names the orphan page"

begin_test "an allowlisted orphan page passes"
make_docs_tree
printf '# Orphan\n' > "$DOCS/orphan.md"
printf '# Orphan is linked from the README instead\norphan.md\n' > "$DOCS/.summary-allowlist"
run "$SCRIPT"
assert_eq 0 "$RUN_STATUS" "allowlisted page exits 0"
assert_contains "$RUN_OUT" "intentionally allowlisted" "output confirms the allowlist entry"

begin_test "an allowlist entry for a missing file fails"
make_docs_tree
printf 'ghost.md\n' > "$DOCS/.summary-allowlist"
run "$SCRIPT"
assert_eq 1 "$RUN_STATUS" "stale allowlist entry exits 1"
assert_contains "$RUN_OUT" "Allowlist entry does not exist" "error names the stale entry"

begin_test "a SUMMARY link to a missing file fails"
make_docs_tree
printf '# Summary\n\n- [Intro](intro.md)\n- [Missing](missing.md)\n' > "$DOCS/SUMMARY.md"
run "$SCRIPT"
assert_eq 1 "$RUN_STATUS" "dangling SUMMARY link exits 1"
assert_contains "$RUN_OUT" "missing.md' does not exist" "error names the dangling link"

begin_test "a missing SUMMARY fails"
rm -f "$DOCS/SUMMARY.md"
run "$SCRIPT"
assert_eq 1 "$RUN_STATUS" "missing SUMMARY exits 1"
assert_contains "$RUN_ERR" "SUMMARY.md not found" "error names the missing SUMMARY"

finish
