#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
readonly README="${ROOT_DIR}/README.md"
readonly FIXTURE_INDEX="${ROOT_DIR}/tests/fixtures/index"
readonly WASM="${ROOT_DIR}/target/wasm32v1-none/release/stellar_agent_guard_contracts.wasm"

pass=0
fail=0
info=0

check_pass() {
  printf '[PASS] %s\n' "$1"
  pass=$((pass + 1))
}

check_fail() {
  printf '[FAIL] %s\n' "$1"
  fail=$((fail + 1))
}

check_info() {
  printf '[INFO] %s\n' "$1"
  info=$((info + 1))
}

printf 'README claim verification\n'
printf '%s\n' '=========================='

# The README test-count claim is a single explicit marker
# (`<!-- test-count: N -->`, issue #753), never scraped from prose: an
# unrelated "N tests" phrase elsewhere in the file must not change the
# expected count, and zero or multiple markers are themselves a failure.
mapfile -t count_markers < <(grep -Eo '<!-- test-count: [0-9]+ -->' "$README" || true)
expected_count=""
if [[ "${#count_markers[@]}" -eq 1 ]]; then
  expected_count="$(printf '%s' "${count_markers[0]}" | grep -Eo '[0-9]+')"
fi

# Reuse an existing test run when the caller already produced one (CI tees
# its `cargo test` step to a file and passes it here), instead of rerunning
# the whole suite in the same job. Accepts `--test-output FILE` or the
# VERIFY_README_TEST_OUTPUT environment variable; with neither, runs
# `cargo test` itself as before.
test_output_file="${VERIFY_README_TEST_OUTPUT:-}"
if [[ "${1:-}" == "--test-output" ]]; then
  test_output_file="${2:?--test-output needs a file path}"
elif [[ $# -gt 0 ]]; then
  printf 'usage: %s [--test-output FILE]\n' "$0" >&2
  exit 2
fi

test_output="$(mktemp)"
trap 'rm -f "$test_output"' EXIT

test_run_ok=0
if [[ -n "$test_output_file" ]]; then
  if [[ -f "$test_output_file" ]]; then
    cp "$test_output_file" "$test_output"
    # A reused report only counts if the suite actually passed in it.
    if grep -qE 'test result: FAILED' "$test_output"; then
      check_fail "reused test output (${test_output_file}) contains failures, so the README test-count claim was not verified"
    else
      test_run_ok=1
    fi
  else
    check_fail "test output file not found: ${test_output_file}"
  fi
elif (cd "$ROOT_DIR" && cargo test --locked 2>&1) | tee "$test_output" >/dev/null; then
  # Anchor cargo to the repository this script belongs to: the marker and the
  # fixture index are read from $ROOT_DIR, so a test run started in the caller's
  # directory could verify a different tree against those claims.
  test_run_ok=1
else
  check_fail "cargo test --locked could not run, so the README test-count claim was not verified"
fi

if [[ "$test_run_ok" -eq 1 ]]; then
  actual_count="$(sed -nE 's/.*test result: ok\. ([0-9]+) passed.*/\1/p' "$test_output" | awk '{total += $1} END {print total + 0}')"
  if [[ -z "$expected_count" ]]; then
    check_fail "README must contain exactly one <!-- test-count: N --> marker, found ${#count_markers[@]}"
  elif [[ "$actual_count" == "$expected_count" ]]; then
    check_pass "README test count is ${actual_count}"
  else
    check_fail "README test-count marker claims ${expected_count}, cargo test reports ${actual_count}"
  fi
fi

if [[ -f "$WASM" ]]; then
  wasm_hash="$(sha256sum "$WASM" | awk '{print $1}')"
  check_info "Built Wasm SHA-256 is ${wasm_hash}; deterministic builds are checked separately"
else
  check_fail "Wasm artifact is missing; run cargo build --release --locked --target wasm32v1-none"
fi

if [[ -f "$FIXTURE_INDEX" ]]; then
  missing_hashes=0
  while read -r kind value; do
    [[ "$kind" == "tx" ]] || continue
    if grep -Fq "$value" "$README"; then
      continue
    fi
    printf '[FAIL] Fixture transaction hash is missing from README: %s\n' "$value"
    missing_hashes=$((missing_hashes + 1))
  done < "$FIXTURE_INDEX"
  if [[ "$missing_hashes" -eq 0 ]]; then
    check_pass "Fixture transaction hashes match tests/fixtures/index"
  else
    fail=$((fail + missing_hashes))
  fi

  missing_ids=0
  while read -r kind value; do
    [[ "$kind" == "contract" ]] || continue
    if grep -Fq "$value" "$README"; then
      continue
    fi
    printf '[FAIL] Fixture contract ID is missing from README: %s\n' "$value"
    missing_ids=$((missing_ids + 1))
  done < "$FIXTURE_INDEX"
  if [[ "$missing_ids" -eq 0 ]]; then
    check_pass "Fixture contract IDs match tests/fixtures/index"
  else
    fail=$((fail + missing_ids))
  fi
else
  check_fail "Fixture index is missing: ${FIXTURE_INDEX}"
fi

if command -v stellar >/dev/null 2>&1 && [[ -n "${STELLAR_README_NETWORK:-}" ]]; then
  check_info "Network verification requested for ${STELLAR_README_NETWORK}; use the configured read-only fixture command"
else
  check_info "Network claims were not queried: stellar CLI/network access is intentionally optional in CI"
fi

printf '\nSummary: %d passed, %d failed, %d informational\n' "$pass" "$fail" "$info"
if [[ "$fail" -ne 0 ]]; then
  exit 1
fi