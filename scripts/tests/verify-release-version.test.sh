#!/usr/bin/env bash
# Tests for scripts/verify-release-version.sh (issue #761): tag resolution,
# matching and mismatching tags, and the documented failure paths. Each case
# copies the script into an isolated tree with its own Cargo.toml, so the real
# repository version and tags are never involved.

set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$HERE/lib.sh"

REPO_ROOT="$(cd "$HERE/../.." && pwd)"
readonly REPO_ROOT
readonly SOURCE_SCRIPT="${REPO_ROOT}/scripts/verify-release-version.sh"

new_workdir
SCRIPT="$(install_script "$SOURCE_SCRIPT")"
readonly SCRIPT

printf '[package]\nname = "example"\nversion = "1.2.3"\n' > "$WORK_DIR/Cargo.toml"

# Never inherit a tag from the CI runner's own environment.
verify_version() {
    run env -u GITHUB_REF -u GITHUB_REF_NAME -u GITHUB_EVENT_NAME "$SCRIPT" "$@"
}

begin_test "matching tag passes"
verify_version v1.2.3
assert_eq 0 "$RUN_STATUS" "matching tag exits 0"
assert_contains "$RUN_OUT" "SUCCESS" "output confirms the match"

begin_test "mismatched tag fails"
verify_version v9.9.9
assert_eq 1 "$RUN_STATUS" "mismatched tag exits 1"
assert_contains "$RUN_ERR" "does not match Cargo.toml version" "error explains the mismatch"

begin_test "tag from GITHUB_REF is used when no argument is given"
run env -u GITHUB_REF_NAME -u GITHUB_EVENT_NAME GITHUB_REF=refs/tags/v1.2.3 "$SCRIPT"
assert_eq 0 "$RUN_STATUS" "GITHUB_REF tag exits 0"
assert_contains "$RUN_OUT" "SUCCESS" "output confirms the match"

begin_test "no resolvable tag is a notice, not a failure"
verify_version
assert_eq 0 "$RUN_STATUS" "no tag exits 0"
assert_contains "$RUN_OUT" "Notice" "output explains that no tag was detected"

begin_test "missing Cargo.toml is an error"
mv "$WORK_DIR/Cargo.toml" "$WORK_DIR/Cargo.toml.bak"
verify_version v1.2.3
assert_eq 1 "$RUN_STATUS" "missing Cargo.toml exits 1"
assert_contains "$RUN_ERR" "Cargo.toml not found" "error names the missing file"
mv "$WORK_DIR/Cargo.toml.bak" "$WORK_DIR/Cargo.toml"

begin_test "Cargo.toml without a package version is an error"
printf '[package]\nname = "example"\n' > "$WORK_DIR/Cargo.toml"
verify_version v1.2.3
assert_eq 1 "$RUN_STATUS" "unparsable version exits 1"
assert_contains "$RUN_ERR" "Could not extract package version" "error names the missing version"
printf '[package]\nname = "example"\nversion = "1.2.3"\n' > "$WORK_DIR/Cargo.toml"

finish
