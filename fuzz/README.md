# Fuzz targets

This crate fuzzes three entry surfaces under `fuzz/fuzz_targets/`:

| Target | Entry surface | Corpus directory | Artifact directory | CI workflow |
|---|---|---|---|---|
| `check_auth_full_path` | `PolicyEngine::__check_auth` with valid Ed25519 signature and hostile auth-context vectors | `fuzz/corpus/check_auth_full_path/` | `fuzz/artifacts/check_auth_full_path/` | `.github/workflows/fuzz.yml` (`check-auth-fuzz-artifacts`) |
| `policy_config_deserialization` | `ScVal::from_xdr` + `validate_policy_config_scval` + §8 validation | `fuzz/corpus/policy_config_deserialization/` | `fuzz/artifacts/policy_config_deserialization/` | `.github/workflows/ci.yml` (`policy-config-fuzz-artifacts`) |
| `heartbeat_input` | `PolicyEngine::__check_auth` dead-man-switch freshness with malformed auth contexts | `fuzz/corpus/heartbeat_input/` | `fuzz/artifacts/heartbeat_input/` | `.github/workflows/fuzz.yml` (`heartbeat-input`) |

Every target runs bounded by the fuzzer's `-max_len`/`-max_total_time`, and a
panic is treated as a finding: reproduce it from the artifact, minimize it, and
keep the minimized input in the committed corpus.

## Running locally

Install `cargo-fuzz` once (`nightly` is required by libFuzzer):

```bash
cargo install cargo-fuzz@0.13.2 --locked
```

### `check_auth_full_path`

Calls the real `PolicyEngine::__check_auth` entry point with a valid Ed25519
signature and hostile auth-context vectors. The committed seed is intentionally
small; libFuzzer expands it into empty, duplicate, mixed, and 32-context inputs
during the smoke run.

Bounded 60-second smoke run (matches `.github/workflows/fuzz.yml`):

```bash
cargo +nightly fuzz run check_auth_full_path --fuzz-dir fuzz -- -max_total_time=60
```

The committed seed is intentionally small; libFuzzer expands it into empty,
duplicate, mixed, and 32-context inputs during the smoke run.

### `policy_config_deserialization`

Decodes arbitrary bytes as an XDR `ScVal` (bounded depth/length) and runs the
production `validate_policy_config_scval` path. Invalid XDR is a normal
rejection; malformed policy shapes must map to the stable `InvalidConfig` error,
never a trap.

Seed valid empty and non-empty `PolicyConfig` XDR inputs, then run the bounded 60-second fuzz loop (matches `.github/workflows/ci.yml`):

```bash
cargo +nightly run --manifest-path fuzz/Cargo.toml --bin seed-policy-config
cargo +nightly fuzz run policy_config_deserialization -- -max_total_time=60 -max_len=4096
```

#### Minimized malformed-`ScVal` fixtures

Three minimized malformed shapes are committed twice: as corpus entries and as
byte-identical fixtures under `tests/fixtures/malformed-scval/`, described by
`tests/fixtures/malformed-scval/manifest.json`. The
`minimized_malformed_scval_fixtures_fail_stably_with_invalid_config` unit test
locks their size, their byte equality with the corpus, and their stable
`InvalidConfig` rejection. To replay one directly against the target:

```bash
cargo +nightly fuzz run policy_config_deserialization --fuzz-dir fuzz -- \
  tests/fixtures/malformed-scval/assets-bool-element.xdr
```

### `heartbeat_input`

Fuzzes dead-man-switch freshness together with malformed authorization
contexts, through the real `__check_auth` path (signature verification plus the
production decision engine). Input layout (little-endian; missing bytes read as
zero):

```text
byte 0        flags: bit0 admin_frozen, bit1 install policy,
                     bit2 paused, bit3 active_from gate in the future
bytes 1..5    u32 dms_grace_secs
bytes 5..13   u64 LastHeartbeat (0 = never)
bytes 13..21  u64 ledger timestamp
byte 21       context count (mod 17)
then 2 bytes per context: shape selector (mod 9), parameter byte
```

Shapes cover `heartbeat` with 0/1/2 args, `self_lock`, another self-function, a
valid transfer, malformed `transfer`/`transfer_from` arity or types, and an
unknown contract. The target models the account-gate precedence (missing policy
→ `NoPolicy`, then freeze → dead-man → pause → active window) and asserts the
exact stable error, so a changed precedence or an unstable error is a finding
too. Input over 4096 bytes and more than 16 contexts are ignored to keep host
work bounded.

Regenerate the seed corpus, then run the bounded smoke test:

```bash
cargo run --manifest-path fuzz/Cargo.toml --bin seed-heartbeat
cargo +nightly fuzz run heartbeat_input --fuzz-dir fuzz -- -max_total_time=60 -max_len=4096
```

Seeds: fresh/expired/frozen heartbeats, a paused transfer, malformed heartbeat
and transfer contexts, and an unknown contract.

## Reproducing and minimizing findings

When a target fails in CI, download the uploaded workflow artifact
(`check-auth-fuzz-artifacts` or `policy-config-fuzz-artifacts`), or for
`heartbeat_input` copy the artifact from `fuzz/artifacts/heartbeat_input/`,
place the file under the target's artifact directory, and replay it directly:

```bash
# check_auth_full_path
cargo +nightly fuzz run check_auth_full_path --fuzz-dir fuzz fuzz/artifacts/check_auth_full_path/<artifact>

# policy_config_deserialization
cargo +nightly fuzz run policy_config_deserialization -- fuzz/artifacts/policy_config_deserialization/<artifact>

# heartbeat_input
cargo +nightly fuzz run heartbeat_input --fuzz-dir fuzz -- fuzz/artifacts/heartbeat_input/<artifact>
```

Before inspecting or promoting a finding, minimize it with `tmin` so redundant bytes are stripped while preserving the crash or failure condition:

```bash
# check_auth_full_path
cargo +nightly fuzz tmin check_auth_full_path --fuzz-dir fuzz fuzz/artifacts/check_auth_full_path/<artifact>

# policy_config_deserialization
cargo +nightly fuzz tmin policy_config_deserialization fuzz/artifacts/policy_config_deserialization/<artifact>

# heartbeat_input
cargo +nightly fuzz tmin heartbeat_input --fuzz-dir fuzz -- fuzz/artifacts/heartbeat_input/<artifact>
```

`tmin` overwrites the artifact with the minimized bytes. Copy that file into
`fuzz/corpus/<target>/` with a descriptive name in the same PR as the fix, and
reference it from the PR description so the regression is reproducible without
the original artifact. If the minimized input is a malformed policy `ScVal`,
also add it to `tests/fixtures/malformed-scval/` and update the manifest.

---

## Corpus triage and retention policy

A fuzz corpus is only useful if maintainers can reproduce, review, and retain meaningful findings without accumulating opaque binary blobs.

### When minimized artifacts become regression fixtures

1. **Always promote bug-revealing inputs to deterministic tests.** Once a crash, timeout, OOM, or model mismatch (`result.is_ok() != model_decide(input)`) is minimized, decode what the input triggered and add a deterministic unit or integration test (for example in `src/integration_tests.rs`, `src/engine.rs`, or `tests/policyconfig_scval_encoding.rs`).
2. **Do not commit raw crash artifacts.** Never leave `fuzz/artifacts/<target>/crash-*`, `timeout-*`, or `oom-*` files in git history; deterministic Rust tests are the permanent regression gate run by `cargo test`.
3. **Retain a minimized corpus seed only for hard-to-reach parser or boundary shapes.** Commit a minimized input under `fuzz/corpus/<target>/` only when:
   - it exercises a specific malformed wire/XDR shape or edge-case vector that `seed-policy-config` or random mutation is unlikely to hit quickly in a 60-second CI run;
   - it uses a descriptive, human-readable kebab-case filename (never a raw SHA-1 hash); and
   - it has a short rationale entry in the [Retained corpus inventory](#retained-corpus-inventory) below.

### How to prune noise

- **Never commit ad-hoc libFuzzer output dumps.** Local `fuzz run` sessions generate thousands of SHA-1-named inputs in `fuzz/corpus/<target>/` and transient seed files (`valid_empty_policy`, `valid_nonempty_policy`) from `seed-policy-config`. Keep those untracked or discard them (`git clean` / `cmin`) before opening a PR.
- **Deduplicate with `cmin` before retaining anything.** Run corpus minimization (`cargo +nightly fuzz cmin <target> --fuzz-dir fuzz`) to drop inputs that contribute zero unique coverage edges.
- **Delete retired corpus files when superseded.** If a seed's code path is covered by `seed-policy-config` or deterministic tests and removing it does not reduce fuzz coverage of distinct error/guard branches, delete it and remove its entry from the table below.
- **Clean transient artifacts after triage.** Remove local `fuzz/artifacts/<target>/` files once the underlying bug is fixed and verified by a regression test.

### Retained corpus inventory

Every committed file in `fuzz/corpus/` has an explicit rationale:

| File | Size | Rationale |
|---|---|---|
| `fuzz/corpus/check_auth_full_path/seed` | 8 B | Minimal deterministic seed from which libFuzzer mutates empty, duplicate, mixed, and 32-context authorization vectors. |
| `fuzz/corpus/policy_config_deserialization/invalid-assets-bool-element` | 544 B | Malformed `PolicyConfig` `ScVal::Map` XDR whose `assets` vector contains a `ScVal::Bool` element instead of an `Address`, pinning the `scval_vec_is_addresses` pre-conversion guard against SDK `ConversionError` aborts. |
| `fuzz/corpus/policy_config_deserialization/invalid-assets-muxed-account` | 712 B | Malformed `PolicyConfig` `ScVal::Map` XDR whose `assets` vector contains a `ScAddress::MuxedAccount`, verifying deterministic `Error::InvalidConfig` rejection instead of a conversion panic. |
| `fuzz/corpus/policy_config_deserialization/invalid-policy-field-symbol` | 504 B | Malformed `PolicyConfig` `ScVal::Map` XDR with a mistyped field symbol (`allow_any_reciPient`), pinning deterministic rejection of unexpected map keys. |
| `fuzz/corpus/heartbeat_input/active-window-max-timestamp` | 33 B | `u64::MAX` ledger timestamp with the active-window gate selected, pinning the fuzzer setup's use of `active_until` when no future `active_from` can be represented. |
| `fuzz/corpus/heartbeat_input/allowed-fresh-heartbeat` | 24 B | Fresh dead-man-switch clock within grace with an admitted `heartbeat` context, pinning the allowed path through account-gate precedence. |
| `fuzz/corpus/heartbeat_input/denied-expired-heartbeat` | 24 B | Grace elapsed before the ledger timestamp, pinning `HeartbeatExpired` and that a heartbeat cannot self-revive. |
| `fuzz/corpus/heartbeat_input/denied-frozen-heartbeat` | 24 B | Admin freeze beats a fresh dead-man-switch clock, pinning freeze precedence over `heartbeat`. |
| `fuzz/corpus/heartbeat_input/denied-malformed-contexts` | 30 B | Heartbeat with spurious args, a wrong-arity `transfer`, and a bad `transfer_from` argument type in one batch, pinning default-deny for malformed contexts. |
| `fuzz/corpus/heartbeat_input/denied-paused-transfer` | 24 B | Paused account with a valid `transfer` in the same batch, pinning the pause gate ahead of transfer dispatch. |
| `fuzz/corpus/heartbeat_input/denied-unknown-contract` | 24 B | Unknown target contract with a fresh clock, pinning default-deny for unregistered contracts. |
