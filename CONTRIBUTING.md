# Contributing to stellar-agent-guard-contracts

We welcome contributions! Here's how to get started.

> **Heads up:** this is a **security contract that gates fund movement**. Changes
> to policy semantics, the decision table, or the auth path have real financial
> blast radius. Small changes deserve as much care as big ones.

## Development Setup

```bash
# Clone the repo
git clone https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts.git
cd stellar-agent-guard-contracts

# The toolchain is pinned in rust-toolchain.toml (channel + wasm32v1-none target
# + clippy/rustfmt). rustup applies it automatically from this directory, so
# every cargo command below runs on the pinned compiler — install it once with
# `rustup toolchain install`, or just run a cargo command and let rustup do it.

# ── The local gate: the commands CI runs, in CI's order ──────────────────
# These are the commands `.github/workflows/ci.yml` job `ci` runs. Run the
# whole block before opening a PR — a branch that is green here is the branch
# CI sees. If you change the gate, change this block, the README's Testing &
# CI section, and the workflow in the same PR.

# 1. Dependency security and license policy
# Install cargo-deny once, then check dependencies against deny.toml.
cargo install --locked cargo-deny@0.22.2
cargo deny check
# Install cargo-deny once, then check every lockfile against deny.toml
# (see "Dependency policy coverage" below).
cargo install --locked cargo-deny
for crate in . tools/agent-tx benches fuzz; do
  cargo deny --all-features --locked --manifest-path "$crate/Cargo.toml" --config deny.toml check
done

# 2. Format check
cargo fmt --check

# 3. Clippy. The `-D warnings` flag makes this a gate; without it the
#    `[lints.clippy] all/pedantic = "deny"` groups still print as warnings.
cargo clippy --all-targets --all-features --locked -- -D warnings

# 4. Unit + integration tests
cargo test --locked
#    Adding or removing tests? Update the single `<!-- test-count: N -->`
#    marker and the totals in README.md's Testing & CI section in the same
#    PR. scripts/verify-readme.sh parses only that marker, sums the
#    `test result: ok. N passed` lines, and fails CI if they disagree.

# 4b. The same suite under the release profile (issue #121). The shipped
#     artifact is release-mode wasm, so CI runs `cargo test --release --locked` as well:
#     it compiles the test binaries with [profile.release] (opt-level = "z",
#     LTO, panic = "abort", overflow-checks = true), which is where an
#     overflow-only or panic-path regression would otherwise hide.
#     ~2s on a warm target dir, ~2min the first time the release graph builds.
cargo test --release --locked

# 5. Public API documentation, warnings denied
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked

# 6. Build the contract wasm (Soroban 27 targets wasm32v1-none)
cargo build --release --locked --target wasm32v1-none

# 7. Check the release WASM for panic/unwrap strings
bash scripts/check-wasm-panic-strings.sh

# 7b. Regression tests for the preflight and release-gate shell scripts
bash tests/scripts/run.sh

# 8. Audit README claims, verify docs reachability, and check that the
#    enforcement-scope statement matches across SPEC §2, README, and
#    docs/enforcement-scope.md.
scripts/verify-readme.sh
scripts/verify-docs-reachability.sh
scripts/check-enforcement-scope.sh

# 9. tools/agent-tx is a separate cargo project (its own Cargo.toml and
#    Cargo.lock — not a workspace member), so steps 1-8 never see it. CI gates
#    it explicitly with the same four commands; run them here too, because the
#    build alone does not run its tests.
cargo fmt --manifest-path tools/agent-tx/Cargo.toml --check
cargo clippy --manifest-path tools/agent-tx/Cargo.toml --all-targets --locked -- -D warnings
cargo test --manifest-path tools/agent-tx/Cargo.toml --locked
cargo build --release --manifest-path tools/agent-tx/Cargo.toml --locked

# 10. benches/ is likewise a separate cargo project (its own Cargo.toml and
#     Cargo.lock), so steps 1-8 never see it and benchmark code can rot
#     against contract API changes unnoticed. CI formats, lints, and
#     compiles/tests it explicitly (issue #745); run the same here.
cargo fmt --manifest-path benches/Cargo.toml --check
cargo clippy --manifest-path benches/Cargo.toml --all-targets --locked -- -D warnings
cargo test --manifest-path benches/Cargo.toml --locked
```

For the focused policy mutation check (duration bound, recipient allowlist, and
pause), run `python3 scripts/check-policy-mutations.py`. It applies mutants and
builds in a temporary copy without changing the working tree; see
[`docs/contributing.md`](docs/contributing.md#policy-validation-mutation-check)
for the exact mutation/test pairs.

Two CI jobs sit outside the `ci` job and are not merge requirements. Run the
determinism check when you touch the build; the `msrv` job is proven by CI (see
[Minimum supported Rust version](#minimum-supported-rust-version-msrv) below).

```bash
# Builds twice in clean target dirs and diffs SHA-256 — the `wasm-reproducible` job.
./scripts/check-wasm-reproducible.sh
```

It exits 3 on a dirty tree, because a hash that is not tied to a commit is not
evidence. Use `--allow-dirty` while iterating if you only want the determinism
signal; its output is labelled `tied_to_commit=false`.

The script's own tests stub `cargo`/`rustc` and run without a toolchain:

```bash
./scripts/tests/check-wasm-reproducible.test.sh
```

One CI step has no separate command: the **unwrap/expect guard** greps
`src/lib.rs`, `src/types.rs`, and the non-test halves of `src/engine.rs` and
`src/window.rs` for `.unwrap(`/`.expect(`, and fails the job if it finds any
(see Coding Standards item 1). Keep that rule in mind while editing enforcement
code; CI enforces it even if no test catches it.

### Dependency policy coverage

The repository root is not a cargo workspace: each crate below is its own cargo
project with its own `Cargo.lock`, so `cargo deny check` at the root says nothing
about the others. Both the blocking gate (`.github/workflows/ci.yml`, job `ci`)
and the weekly non-blocking report (`.github/workflows/dependency-risk.yml`) run
cargo-deny once per crate, all against the root [`deny.toml`](deny.toml):

| Crate | Lockfile | Why it is covered |
|---|---|---|
| root contract | `Cargo.lock` | The shipped contract and its tests |
| `tools/agent-tx` | `tools/agent-tx/Cargo.lock` | Signs and submits guard authorization entries |
| `benches` | `benches/Cargo.lock` | Runs on contributor machines |
| `fuzz` | `fuzz/Cargo.lock` | Runs in CI and on contributor machines |

No committed lockfile is excluded. Every run checks advisories, bans, licenses,
and sources with all features enabled, and `--locked` rejects a lockfile that no
longer matches its manifest.

- **Fixing a finding:** update the affected lockfile, for example
  `cargo update --manifest-path fuzz/Cargo.toml -p serde_json`. Updating the root
  lockfile does not update the nested ones. Add a `deny.toml` exception only when
  no fixed version is reachable, with a reason and a review date.
- **Adding a crate with its own `Cargo.lock`:** add it to the steps and cache key
  in `ci.yml`, the loop and cache key in `dependency-risk.yml`, the command above,
  and this table.

### Release-mode integration tests (issue #605)

Debug and release builds can differ in optimizer behavior and panic-string
output, so run the highest-value enforcement tests once with release settings
before opening a PR that touches `__check_auth`, the decision engine, or the
storage layout:

```bash
# Reproducible from a clean checkout with the pinned toolchain.
cargo test --release integration_tests:: -- --test-threads=1
```

The filter selects the host-routed integration suite (`src/integration_tests.rs`,
compiled as `crate::integration_tests`), which exercises the real entry points
and enforcement scenarios rather than the pure-engine unit tests. The release
profile applies `opt-level = "z"`, LTO, `overflow-checks = true`,
`debug-assertions = false`, and `panic = "abort"` to contract code, so this run
catches arithmetic and assertion behavior that a debug-only run can mask.
`--test-threads=1` keeps failure output in a stable order. The full debug gate
(`cargo test`) still covers the unit and fuzz-fixture suites; this command is an
additional, not a replacement, check.

The pin is what makes the released WASM hash verifiable: a `stable` toolchain
would move and change the bytes without any change to the repository. Bumping
`channel` in `rust-toolchain.toml` changes the released artifact hash, so do it
in its own commit (issue #67).

### Minimum supported Rust version (MSRV)

`Cargo.toml` declares `rust-version = "1.91.0"`, and the `msrv` job in
`.github/workflows/ci.yml` installs exactly that release — including the
`wasm32v1-none` target — and runs clippy, `cargo test`, and the wasm build on
it. The job reads the field from `Cargo.toml`, so changing that one value is
what changes what CI proves; there is no second hardcoded version to forget.
`cargo fmt` deliberately stays on the pinned channel in the `ci` job: rustfmt
output is version-sensitive, and one formatter authority avoids two
contradictory definitions of "formatted" (issue #410).

The floor comes from the dependency graph, not from preference: `soroban-sdk`
27.0.6 itself declares `rust-version = "1.91.0"`. If a dependency bump needs a
newer compiler:

1. Raise `rust-version` in the same PR as the bump — never as a drive-by — and
   say why in the PR body.
2. Update every version claim: the `README.md` badge, `docs/installation.md`,
   and this section.
3. Update [`SECURITY.md` § Verified against](SECURITY.md#verified-against),
   because the security model is verified against a specific toolchain and
   SDK, not against "Rust" in general.
4. Let the `msrv` CI leg prove the new floor before merging.

Do **not** declare a lower MSRV than the graph supports. Before issue #410 this
repository declared 1.85 while `soroban-sdk` required 1.91, so a contributor's
first `cargo build` failed on a version the README called supported.

### Pinned cargo tools

`--locked` pins a tool's dependencies, not the tool, so CI also names an exact
version of each cargo tool it installs (issue #760):

| Tool | Pinned in | Also stated in |
|---|---|---|
| `cargo-fuzz` | `CARGO_FUZZ_VERSION` in `ci.yml` and `fuzz.yml` | this file, `fuzz/README.md` |
| `cargo-deny` | `CARGO_DENY_VERSION` in `dependency-risk.yml`, and the `cargo-deny-action` release in `ci.yml` | this file |
| `cargo-cyclonedx` | `CARGO_CYCLONEDX_VERSION` in `release.yml` | `docs/verification.md` |

To bump one:

1. Read the tool's changelog and check that its `rust-version` is not newer than
   the pinned `channel` in `rust-toolchain.toml`.
2. Change every place in its row, in one commit for that tool alone. The cache
   keys include the version, so they roll over by themselves.
   `cargo test --test tool_pins` fails on an unpinned install or on two versions
   of one tool.
3. For `cargo-deny`, move both pins together: the action's `Dockerfile` states the
   version it bundles (`deny_version`). Dependabot bumps only the action, so add
   the matching `CARGO_DENY_VERSION` change to its PR. No test can see inside the
   action's image.
4. For `cargo-cyclonedx`, generate the SBOM with the old and the new version using
   the command in `release.yml`, and put the diff in the PR body. Consumers parse
   `sbom.cdx.json`, so a change in its format or component list belongs in the
   release notes.

### Documentation site (GitBook)

The published docs at
<https://soroban-cost-estimator.gitbook.io/stellar-agent-guard-contracts/> are
synced from this repository by GitBook Git Sync — there is no build or deploy
workflow in `.github/workflows/`. What gets synced, what triggers a sync, how
to preview a change, who can publish, and which file wins between
`gitbook-docs.yaml` and `docs/SUMMARY.md` are documented in
[`docs/README.md`](docs/README.md). Read that before adding, moving, or renaming
a page; after any such change, run `scripts/verify-docs-reachability.sh`.

The `stellar` CLI cannot sign Soroban authorization entries whose address is a
contract. Heartbeat testing uses the guard contract's own address, so the CLI
cannot submit a heartbeat; use `agent-tx` for this path. See the
[`agent-tx` usage guide](tools/agent-tx/README.md) for commands and options.

## PolicyConfig deserialization fuzzing

The bounded CI smoke run seeds valid empty and non-empty policies and fuzzes the ScVal XDR decoder plus the production §8 validation path for 60 seconds. It rejects malformed XDR, maps malformed policy values to the stable InvalidConfig error, and treats any panic as a fuzz finding.

Install cargo-fuzz with `cargo install cargo-fuzz@0.13.2 --locked`, then run locally:

    cargo run --manifest-path fuzz/Cargo.toml --bin seed-policy-config
    cargo +nightly fuzz run policy_config_deserialization -- -max_total_time=600 -max_len=4096

The corpus is stored under fuzz/corpus/policy_config_deserialization; minimized failures are written under fuzz/artifacts/policy_config_deserialization.

## Performance regression threshold (issue #612)

Changes to the decision engine (`src/engine.rs`), the rolling window (`src/window.rs`), or any hot-path called from `__check_auth` require a performance review when they increase the worst-case CPU instruction count beyond the documented baseline.

### Baselines

| Scenario | Baseline (instructions) | Source |
|---|---|---|
| Worst-case decision path (escape off, 2×256 recipient sweep) | ≤ 100 000 000 | `DECISION_PATH_CPU_BUDGET` in `benches/worst_case_decision_path.rs` |
| Worst-case decision path (escape on, 1×256 sweep + window) | documented in bench output | same benchmark |
| Maximum-bounds `validate_config` | documented in bench output | `benches/policy_deserialization.rs` |

The `engine::tests::worst_case_decision_path_measured_cost` unit test asserts the escape-off path stays under `DECISION_PATH_CPU_BUDGET`; CI fails it automatically. Policy-deserialization cost has no unit-test assertion today — the bench is the documented reference.

### Review trigger

A PR that **increases** the instruction count of any benchmarked scenario by more than **10 %** above its baseline must include:

1. The new bench output in the PR body.
2. A written justification (new feature, security fix, or external dependency bump).
3. An updated baseline constant or comment in the bench file when the new figure becomes the new floor.

### How to run the benchmarks

```bash
# Decision-path worst case (the one CI's unit test gates)
cargo run --manifest-path benches/Cargo.toml --bin worst_case_decision_path

# Policy deserialization at minimum / typical / maximum bounds
cargo run --manifest-path benches/Cargo.toml --bin policy_deserialization

# Denial-path gas at each gate
cargo run --manifest-path benches/Cargo.toml --bin denial_path_gas
```

Instruction counts come from the Soroban test environment's cost estimator. On-chain costs include host overhead not measured here; the budgets and thresholds are conservative enough to absorb that overhead while still surfacing significant regressions.

## Clean Build Artifacts

```bash
# Clean root workspace (contract + all members)
cargo clean

# Clean agent-tx tool specifically
cargo clean --manifest-path tools/agent-tx/Cargo.toml
```

This removes all `target/` directories and `*.wasm` artifacts. The `.gitignore` is configured to exclude these from version control.

## Coding Standards

1. **No `unwrap()` / `expect()` / indexing without bounds in contract code** —
   the contract runs in the host with `panic = "abort"`; failures on the
   authorization path must be deliberate `panic_with_error!` calls that surface
   as stable `Error` reasons (SPEC §7), never accidental traps.
   CI scans the release WASM for panic/unwrap diagnostic strings as a backstop;
   a clean scan does not prove the absence of panic paths or replace code review.
   The authorization path also has no external call surface today — see
   [SPEC §10.4](SPEC.md#104-reentrancy--no-external-call-surface-in-__check_auth)
   before adding any cross-contract call to `__check_auth` or its callees.
2. **Every policy change must update SPEC.md and the tests together** — the
   decision table (SPEC §4/§6) and the enforcement-scope statement (SPEC §2)
   must stay word-for-word consistent with the code; that consistency is
   a review requirement, not a nicety. Scope *wording* itself is single-sourced:
   edit the canonical paragraph in SPEC §2, then paste the identical paragraph
   into the README and `docs/enforcement-scope.md` (each keeps its
   `full statement: SPEC §2` link). `scripts/check-enforcement-scope.sh` runs in
   the `ci` job and fails on any divergence, so the three copies are mechanically
   word-for-word, not by convention. Copies in sibling repositories
   (`stellar-agent-guard-sdk`, `stellar-agent-guard-dashboard`) are out of scope
   here; they are tracked in their own issue trackers.

   The decision table is single-sourced too, and mechanically so (issue #76):
   [`decision-table.json`](decision-table.json) is the source of truth, the SPEC
   §4 table is rendered from it, and `tests/decision_table.rs` fails `cargo test`
   — therefore CI — when the JSON, the SPEC §4 table, the README walkthrough, the
   `Error` enum, and `src/engine.rs` drift apart. When you change what a call can
   be blocked with, the order is: `src/engine.rs` → `decision-table.json` (row,
   reason, and the test that pins it) → paste the rendered row into SPEC §4 →
   run `cargo test`. Adding an `Error::` branch without a JSON row fails the
   build on purpose.
3. **`clippy::all` and `clippy::pedantic` clean** — enforced in CI with
   `-D warnings`.
4. **`cargo fmt` clean** — enforced in CI.
5. **Doc comments on every public function** stating what it authorizes or
   changes, and which storage keys it touches.
6. **Testnet-proof pattern:** behavior that changes what `__check_auth` admits
   or blocks should add a unit/integration test **and**, where it is a user-
   visible enforcement change, be recorded in the testnet proof plan
   ([`tests/fixtures/README.md`](tests/fixtures/README.md) **and** its machine-readable twin
   [`tests/fixtures/index.json`](tests/fixtures/index.json)) per the Phase-1 exit-criteria pattern. The two
   files are cross-checked by [`tests/fixtures_index.rs`](tests/fixtures_index.rs), so editing one without
   the other fails `cargo test`.

   - **User-visible enforcement changes (proof entry required):**
     - *Decision-table changes:* modifying what `__check_auth` admits or blocks, or changing error codes, event topics, or diagnostic data emitted on allow or deny.
     - *Storage-layout & key-schema changes:* modifying storage keys, types, footprint, or TTL management (these probably require an entry because they alter on-chain state persistence, footprint, or contract upgrade/migration compatibility observable by callers).
     - *Policy/guard rules:* adding, modifying, or removing policy constraints, guards, or authorization paths.
   - **Changes not user-visible (no proof entry required):**
     - *Gas/CPU/memory optimizations:* pure internal performance tuning where admit/block outcomes, storage layouts, and emitted events remain identical.
     - *Documentation & formatting:* comments, documentation, and formatting updates.
     - *Internal refactorings:* restructuring internal helper functions or test-only harness code with zero external behavioral change or storage impact.
   - **Evidence bar & responsibility:**
     - A proof entry requires an on-chain testnet transaction hash (`tx hash`) plus captured event/diagnostic output (`topics: [event_auth_checked, <outcome>, <reason>]`), matching the exact format defined in [`tests/fixtures/README.md`](tests/fixtures/README.md) and recorded in `tests/fixtures/index.json`.
     - The PR author proposing the change is responsible for capturing and recording the testnet proof entry (using `tools/agent-tx` or standard Soroban CLI against testnet). When live testnet credentials or deployment fixtures are maintainer-gated during release/verification, the author provides the reproducible simulation script and rationale in the PR, and maintainers record the live hashes upon verification.
   - **Impractical on testnet (fallback rationale):**
     - If an enforcement-affecting change is impractical or non-deterministic to reproduce on live public testnet (e.g. extreme timestamp/ledger boundaries, race conditions, or host resource-exhaustion edge cases):
       1. Provide a comprehensive deterministic unit or host-routed integration test ([`src/integration_tests.rs`](src/integration_tests.rs)) exercising the exact enforcement path in the Soroban test environment (`Env`).
       2. Include a clear written rationale in the PR description and proof plan documentation detailing why live testnet reproduction is impractical and how the unit/integration tests conclusively verify the invariant.
   - See [`tests/fixtures/README.md`](tests/fixtures/README.md) and [`SPEC.md` §11](SPEC.md#11-testnet-proof-plan-scenarios-18-five-proven-three-planned) for scenario definitions and fixture schemas.
7. **Denial-reason messages:** `docs/reason-glossary.md` is the canonical
   message-content source for SDK/UI work — map new user-facing denial text to
   its agent/operator/auditor columns instead of inventing new phrasing.
8. **Host-routed integration tests:** When testing policy enforcement, write
   tests that exercise the real Soroban host authorization pipeline in
   `src/integration_tests.rs` rather than testing under blanket mock auth.
   Tests asserting enforcement must use `Harness::enforce()` or `GuardScenario`
   (`set_auths`) so `__check_auth` is genuinely exercised. See the full
   walkthrough and the short contributor checklist (approved helpers plus a negative
   example) in [`docs/contributing.md`](docs/contributing.md#writing-host-routed-integration-tests)
   and the module header of [`src/integration_tests.rs`](src/integration_tests.rs).
9. **Adding a new Error variant:** Adding a denial reason touches at least five
   places — the enum, the `reason()` mapping, the decision site & `decision-table.json`,
   the SPEC §4/§6/§7 tables, and the event vocabulary (`auth-checked-vocabulary.json`
   and `docs/reason-glossary.md`). Discriminants are frozen on mainnet/testnet and
   strictly follow the 'append, never insert' convention. See the
   [end-to-end checklist](#how-to-add-a-new-error-variant-end-to-end) below and the
   comprehensive walkthrough in
   [`docs/contributing.md`](docs/contributing.md#how-to-add-a-new-error-variant-end-to-end).
10. **`#[contracttype]` field names and declaration order are wire format** — a
   `contracttype` struct is encoded as an `ScVal` map keyed by field names, its
   generated decoder reads entries positionally against the sorted field list, and
   its XDR shape follows declaration order. Renaming or reordering a field on
   `PolicyConfig`, `ProtocolRule`, `WindowState`, `SpendEntry`, `Status`, or any
   other `#[contracttype]` is therefore a breaking change for hard-coded encoders,
   the `policy_hash` stream, and off-chain decoders, even though it compiles
   cleanly. Call such a change out in the PR body — and for `PolicyConfig` update
   `policy.schema.json` and SPEC §3.2 in the same PR — with
   `tests/policyconfig_scval_encoding.rs` and `tests/abi_snapshot.rs`
   (regenerate via `UPDATE_SNAPSHOTS=1 cargo test --test abi_snapshot`) as the
   enforcement gate. The `0 = disabled` sentinel on `per_tx_cap`, `window_cap`,
   `dms_grace_secs`, and `protocol_calls_per_window` is defined once, by the
   `PolicyConfig::*_enabled()` accessors — read it through them, never by
   comparing raw fields, so the contract and the docs agree on one definition.

## How to read this codebase

Start with the policy model, then follow an authorization from its decision
logic through the ledger to the contract boundary:

1. [`src/types.rs`](src/types.rs) — Shared policy and ledger types, parsed
   calls, storage keys, bounds, and stable error codes. `PolicyConfig`'s
   canonical policy hash uses ScVal XDR with sorted symbol keys, so changing a
   policy field changes its hash; keep numeric `Error` discriminants stable as
   well (see the [Error variant checklist](#how-to-add-a-new-error-variant-end-to-end),
   [`tests/policy_hash_encoding.rs`](tests/policy_hash_encoding.rs), and the
   `error_code_discriminant_stability_spec_7` test in this module).
2. [`src/engine.rs`](src/engine.rs) — Pure evaluation of the host's auth
   contexts against policy and account state. It classifies calls and applies
   fail-closed gates, allowlists, caps, and staged window/rate-limit checks;
   `SPEC.md` §§4 and 6 describe the decision rules.
3. [`src/window.rs`](src/window.rs) — In-memory rolling spend and protocol-call
   ledgers: pruning, admission, bounded entry merging, and state conversion.
   Its rolling-boundary behavior is covered by
   `ledger_second_changes_window_membership_at_boundary` in this module.
4. [`src/lib.rs`](src/lib.rs) — The Soroban contract shell: lifecycle and
   storage, loading the authorization snapshot, calling the engine, and
   persisting successful ledger changes. Keep policy decisions in the engine
   and ledger mechanics in the window module; this boundary also implements
   the host-facing custom-account interface.

Two invariants deserve particular care. Authorization is fail-closed: a
missing policy blocks, and the host-facing signature verification precedes
policy evaluation; see `no_policy_is_default_deny_on_chain` and
`auth_verification_order_initialized_account_valid_signature_no_policy_yields_no_policy`
in [`src/integration_tests.rs`](src/integration_tests.rs). Window admissions
are staged and committed only if every context passes, so a rejected batch
cannot consume spend budget; see
`failed_multi_context_batch_never_commits_staged_window_admissions` in
[`src/engine.rs`](src/engine.rs) and
[`src/integration_tests.rs`](src/integration_tests.rs).

`__check_auth` is not a project-designed endpoint: the Soroban host calls the
`CustomAccountInterface` method with its required shape. Here,
`Self::Signature = BytesN<64>` and `Self::Error = Error`; the method is:

```rust
fn __check_auth(
   env: Env,
   signature_payload: soroban_sdk::crypto::Hash<32>,
   signatures: Self::Signature,
   auth_contexts: soroban_sdk::Vec<Context>,
) -> Result<(), Error>
```

The `Context` enum is also defined by the SDK and includes contract calls and
host-function contract-creation contexts. Do not casually change this ABI or
assume the project can redefine the SDK's context types. See the exact
implementation in [`src/lib.rs`](src/lib.rs) and the SDK contract recorded in
[SPEC §1.1](SPEC.md#11-sdk-and-host-surface-this-is-built-on-soroban-sdk-27).
Host exposure of both contract-creation context variants is exercised by
`contract_creation_denied_through_real_host_path` in
[`src/integration_tests.rs`](src/integration_tests.rs).

## Architecture decision records (ADRs)

[`docs/adr/`](docs/adr/README.md) records the mechanism decisions that took real
reasoning, including the alternatives rejected and the observable conditions that
would reopen them. Read the [ADR index](docs/adr/README.md) before proposing a
change to the mechanism; if you are re-litigating a settled decision, cite the ADR
and say which revisit condition has changed.

The settled decisions recorded so far:

1. [ADR-0001](docs/adr/0001-custom-account-abstraction-over-wrapper-contract.md) —
   Soroban Custom Account Abstraction rather than a wrapper contract.
2. [ADR-0002](docs/adr/0002-rolling-window-over-fixed-bucket.md) — a genuinely
   rolling spend window rather than a fixed bucket.
3. [ADR-0003](docs/adr/0003-ed25519-single-key-over-multisig-v1.md) — one
   registered Ed25519 key in v1 rather than multi-sig.
4. [ADR-0004](docs/adr/0004-deny-by-default-classification.md) — deny-by-default
   classification of auth contexts.

When a change introduces a new settled decision, copy the template from the ADR
index into `docs/adr/NNNN-short-title.md` and add it to the index. Never rewrite an
accepted ADR to change its decision: add a new ADR and mark the old one
`Superseded by ADR-NNNN`.

## How to add a new Error variant end-to-end

Adding a new denial reason touches at least five places across the repository: the enum, the `reason()` mapping, the decision site & `decision-table.json`, the `SPEC.md` §4/§6/§7 tables, and the consumer event vocabulary. Forgetting any one of these breaks CI.

### The Discriminant-Freeze Rule & 'Append, Never Insert' Convention
- **Frozen discriminants:** Numeric error codes (`Error(Contract, #N)`) are consumed by off-chain tooling, indexing pipelines, and SDKs (`stellar-agent-guard-sdk`). Once assigned, discriminants are permanently frozen on testnet and mainnet. Never renumber, repurpose, or delete an existing variant.
- **Group partitioning:**
  - `1..=9`: Generic & lifecycle errors (next free: `7`).
  - `10..=19`: Account-level gates (next free: `15`).
  - `20..=39`: Per-call decisions & context classification (next free: `34`).
- **'Append, never insert':** Always allocate the next free number in the appropriate group. Never insert between existing codes or shift discriminants down.

### End-to-End Checklist
1. **`src/types.rs` (`pub enum Error`)**: Declare the variant with doc comments and assign the next free discriminant in its group.
2. **`src/types.rs` (`reason()` and `from_block_reason`)**:
   - Map variant to its lower_snake_case symbol in `Error::reason()`.
   - Add variant to `all_errors` in `Error::from_block_reason()`.
3. **Decision site & `decision-table.json`**:
   - Return the error at its enforcement site (`src/engine.rs` or `src/lib.rs`).
   - If returned by the engine, add or update the row in `decision-table.json` under `"reasons"` with the pinning test name.
4. **`SPEC.md` §4 and §6**:
   - Paste the rendered table row from `decision-table.json` into the SPEC §4 table.
   - Document semantics, precedence, and argument parsing rules in SPEC §6.
5. **`SPEC.md` §7 and §7.1**:
   - Add a row in the SPEC §7.1 mapping table (`| Code | Variant | Reason Symbol | Reachable in check()? | Rationale |`).
   - Add the variant into the `pub enum Error` code block in SPEC §7.
6. **Event vocabulary & glossary**:
   - Add outcome entry to `tests/fixtures/auth-checked-vocabulary.json` (topics: `["event_auth_checked", "blocked", symbol]`).
   - Add entry to `docs/reason-glossary.md` with agent guidance (no evasion!), operator action, and auditor note.
7. **Tests**:
   - In `src/types.rs`, add variant to `all_errors` and the match arm in `error_code_discriminant_stability_spec_7()`.
   - Add unit test for the decision site in `src/engine.rs`.
   - Add host-routed integration test in `src/integration_tests.rs` asserting the exact reason string.

### Verification Commands
- **Deny-list CI check**: `./scripts/check-spec-coverage.sh` (validates coverage in SPEC §4/§6, the §7 enum, and the §7.1 mapping table's codes and reason symbols). Runs in the `ci` job.
- **Decision-table drift check**: `cargo test --test decision_table` (ensures `decision-table.json`, SPEC §4, and engine agree).
- **Auth-checked vocabulary check**: `cargo test --test auth_checked_vocabulary` (verifies `auth-checked-vocabulary.json` coverage).
- **Discriminant stability check**: `cargo test error_code_discriminant_stability_spec_7`.
- **ABI snapshot check**: Update the committed baseline with `UPDATE_SNAPSHOTS=1 cargo test --test abi_snapshot`, then inspect with `git diff tests/snapshots/abi_snapshot.txt`.
- **Local build & lints**: `cargo fmt --check && cargo clippy --all-targets --all-features --locked && cargo test --locked`.

For the full detailed walkthrough, see [`docs/contributing.md`](docs/contributing.md#how-to-add-a-new-error-variant-end-to-end).

## Commit Discipline (strict)

`PolicyConfig` changes must update `policy.schema.json` and its conformance test in the same
PR. The Rust contract remains authoritative; the schema is the tooling/editor fast-feedback
layer and must not silently diverge. Policy JSON shown in Markdown is checked against the
schema too; label each example as described in
[Policy JSON examples](docs/contributing.md#policy-json-examples).

1. **One commit per logical unit.** A bug fix, a feature, a doc change, a test
   change — each is its own commit. Do **not** batch unrelated fixes into one
   commit "because they're small" — `git log` must be able to distinguish one
   logical fix from a pile of incidental changes. This is a standing project
   rule (see the Phase 1 review, item A2).
2. Conventional commit format: `type(scope): description`
   (e.g. `fix(window): use addition-form expiry to avoid low-timestamp underflow`).
3. Rebase onto the latest `main` before pushing.
4. Ensure the full local gate passes — run the block in
   [Development Setup](#development-setup) before pushing; it is the command
   list CI runs, `agent-tx` included.

## Pull Request Process

1. Open the PR against `main`. Merge protection is the `main-protection`
   **ruleset**, recorded in this repository (not only in GitHub settings) at
   [`.github/rulesets/main-protection.json`](.github/rulesets/main-protection.json)
   and explained in [`.github/BRANCH_PROTECTION.md`](.github/BRANCH_PROTECTION.md).
   It requires the status check named exactly `ci`, so the `ci` job key in
   `.github/workflows/ci.yml` must not be renamed — a rename means no check by
   that name is ever reported and **every** PR waits forever. It also requires
   your branch to be up to date with `main` before merging. `msrv` and
   `wasm-reproducible` are not required checks.
   The ruleset only takes effect when a maintainer applies it in GitHub
   settings; the committed JSON is the reviewable record, and a change to the
   intended protection is a PR to that file plus this section.
2. One approving review required. A push after approval dismisses it, so
   re-request review after pushing.
3. Describe the *why* in the PR body: what was broken/wrong, what the fix does,
   and — for enforcement changes — how it was verified (tests, and testnet
   evidence where applicable). Use the
   [`.github/pull_request_template.md`](.github/pull_request_template.md)
   checklist when opening the PR; its *Why* section and enforcement-impact item
   make this rule and the SPEC/test co-change rule reviewable at a glance.

## Required security review on the enforcement path

`.github/CODEOWNERS` assigns the enforcement path — `src/` (`engine.rs`,
`window.rs`, `lib.rs`, `types.rs`), `.github/workflows/`, and `SECURITY.md` — to
the maintainer (`@aigbagbobila`). These paths require an approving review from a
security-literate reviewer before merge; this is automatic via CODEOWNERS, not
reviewer memory (CONTRIBUTING's opening warning).

Enabling the ruleset so this review is required to merge is a repo-settings
change for the maintainer and is tracked in the PR for this change. It is out of
scope for a contributor PR to flip repository settings.

## Keeping your PR mergeable

This repo has a security-sensitive backlog and several PRs touching `engine.rs` in parallel; merge conflicts pile up fast. Keep your branch cheap to rebase:

- **One logical unit per PR.** A bug fix, a doc change, a workflow --- each its own branch and PR. Small branches have a small conflict surface.
- **Rebase onto `main` early and often**, not just once before opening the PR.
- **Draft PRs get a nudge, not a close.** A draft that hasn't moved in 14 days gets a warning comment; if it's still stalled 7 days later it's closed (see `.github/workflows/stale.yml`). Issues are never auto-closed --- the backlog is curated by maintainers.

## Project Structure

```
src/
  lib.rs             # Contract: lifecycle, admin, __check_auth (CustomAccount)
  engine.rs          # Pure decision table over auth Contexts (SPEC §4/§6)
  window.rs          # Genuinely rolling spend window (lazy prune, bounded)
  types.rs           # Policy model, storage keys, errors, parsed-call enum
  integration_tests.rs # Host-routed tests incl. real Ed25519 auth signatures
examples/
  agent_pubkey.rs    # Derive raw Ed25519 pubkey (hex) from a Stellar secret key,
                     #   off-chain only: deterministic SEP-0023/RFC 8032
                     #   derivation, but it does NOT prove the agent runtime
                     #   signs with that key (see the file's trust-boundary docs)
  agent-loop.md      # Narrative example of the 24/7 agent runtime loop
                     #   (heartbeat, pre-flight, blocked-reason handling, DMS)
tools/
  agent-tx/          # Sign+submit helper for the custom-account address. See agent-tx/README.md for install, usage, secret handling, and what it is for.
tests/fixtures/      # Real testnet evidence (tx hashes, contract IDs, events)
tests/decision_table.rs  # Drift gate: SPEC §4 ↔ decision-table.json ↔ engine
tests/policy_docs.rs     # Labeled policy JSON in the docs ↔ policy.schema.json
decision-table.json  # Machine-readable source of truth for the SPEC §4 table
rust-toolchain.toml  # Pinned toolchain: reproducible WASM hashes (issue #67)
SPEC.md              # Architecture specification (mechanism is settled)
```

## Issue backlog

Scoped issues with Summary / Acceptance Criteria / Tech Stack live in the
[issue tracker](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/issues);
each carries exactly one type label (`bug`, `enhancement`, `documentation`, or
`question`) and one `complexity: trivial|small|medium|large` label. Good first
tasks for the Drips Stellar Wave contributor sprints.

### Triage labels and ownership

Triage is public for normal defects, features, documentation, and questions. It
is deliberately **not** public for vulnerabilities: see [Security reports are
never triaged publicly](#security-reports-are-never-triaged-publicly) before
asking for reproduction details.

The type label comes from the issue template, so a reporter does not need to
know the taxonomy in advance:

| Label | Use for | Template | Triage outcome |
|---|---|---|---|
| `bug` | Something in the repository is broken or behaves differently from SPEC/README | [Bug report](.github/ISSUE_TEMPLATE/bug.md) | Confirm reproduction, then add one complexity label |
| `enhancement` | A new feature, API, workflow, or behavior change | [Feature request](.github/ISSUE_TEMPLATE/feature.md) | Confirm the proposed scope and acceptance criteria, then add one complexity label |
| `documentation` | A docs-only correction or addition; the change does not alter contract behavior | Bug or feature template (the reporter may not know it is docs-only) | Add one complexity label; link the affected page and SUMMARY entry |
| `question` | Usage, policy-design, or contributing questions that are not a defect or a committed feature | [Question](.github/ISSUE_TEMPLATE/question.md) | Answer or point to the owning doc; close when answered, or convert to `bug`/`enhancement` if it exposes work |

Complexity is always exactly one of `complexity: trivial`, `complexity: small`,
`complexity: medium`, or `complexity: large` (the labels include the space after
the colon). Maintainers may also add `good first issue`, `help wanted`, or
`Stellar Wave` when the issue is suitable for a contributor sprint; those are
routing aids, not a substitute for the type and complexity labels.

Ownership follows [`.github/CODEOWNERS`](.github/CODEOWNERS), not the labels.
The enforcement path (`src/`, `.github/workflows/`, and `SECURITY.md`) is owned
by the maintainer and requires a security-literate approving review even when
the issue is labelled `complexity: trivial`; a label never lowers that review
bar. Maintainers own triage: apply the labels, ask for the missing reproduction
or acceptance criteria, and route security reports away from public discussion.

#### Security reports are never triaged publicly

Do **not** open a public issue for a suspected vulnerability and do not add a
public label to one. Follow [SECURITY.md](SECURITY.md#reporting-a-vulnerability)
and use the private GitHub security advisory:

<https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/security/advisories/new>

If a report that contains vulnerability details lands in the public tracker,
maintainers should not ask for exploit details there. Move the discussion to a
private advisory, redact or close the public issue with a neutral note, and keep
the advisory as the only record. The issue-template picker also surfaces the
private route (see [`.github/ISSUE_TEMPLATE/config.yml`](.github/ISSUE_TEMPLATE/config.yml)).

### Complexity labels

Complexity describes the **implementation and review burden** of an issue, not
the number of lines in its diff. A ten-line change to the authorization path can
be more demanding than a 300-line documentation edit, because it needs deeper
reasoning, more tests, and a more careful reviewer. When self-selecting work,
weigh both expected effort **and** the risk of getting it wrong.

| Label | Expected effort | Scope and risk |
|---|---|---|
| `complexity: trivial` | ≤ 0.5 day | Very small, isolated changes with minimal risk |
| `complexity: small` | Approximately 1 day | Limited changes with straightforward validation |
| `complexity: medium` | 2–3 days | Multiple files or components requiring meaningful testing and review |
| `complexity: large` | Multi-day | Broad, risky, architectural, or security-sensitive changes |

What the labels mean in practice:

- **`complexity: trivial`** — a typo, a broken link, a narrow script fix, or a
  documentation clarification. One area of the repository, no behavior change,
  and a reviewer can verify it by reading the diff. Example: #116 (document
  this complexity taxonomy).
- **`complexity: small`** — a contained change with an obvious test story, such
  as moving documented configuration into standalone files or tightening one
  CI message. You touch a few files, but no enforcement semantics move.
  Example: #150 (extract the policy presets into loadable JSON files).
- **`complexity: medium`** — several files or components, a new CI gate, or a
  change that needs fixtures plus reviewer judgment about edge cases. Example:
  #68 (WASM size budget) and #128 (version-aware fixture reason vocabulary).
- **`complexity: large`** — broad or security-sensitive work: changes to
  `__check_auth`, the decision table, policy semantics, signature handling, or
  cross-cutting release/reproducibility guarantees. It needs design review,
  adversarial tests, and often SPEC updates. Examples: the reproducible-build
  ratchet (#67) and policy-window semantics changes such as #289.

Rules of thumb for self-selection:

- If you cannot yet explain how the change will be verified, treat it as one
  level harder than it first looks.
- If the issue touches fund movement, authorization, or policy validation, the
  risk level — not the diff size — decides the label.
- If you are unsure between two labels, pick the smaller one and ask in the
  issue; maintainers can widen the scope, but an underestimated `large` task is
  hard to finish well.

## Dependency drift check

When bumping `soroban-sdk` version in `Cargo.toml`, you **must** re-verify
SPEC §1.1 quotes against the new SDK source (`src/auth.rs`, `src/custom_account.rs`).
Update the version comment in `Cargo.toml` and the SPEC §1.1 header accordingly.
Also update the SDK row in
[`SECURITY.md` § Verified against](SECURITY.md#verified-against), which names
the protocol and SDK the security model was actually verified against — a bump
without that update leaves a security document claiming a version that is no
longer the one in `Cargo.lock`. This is the mechanical ratchet preventing
silent auth-semantics drift.

Dependabot (`.github/dependabot.yml`, weekly, Cargo + GitHub Actions) files
update PRs against `main` the same as any contributor PR: they must pass the
full `ci` gate (see the local-gate block above: fmt, clippy with `-D warnings`,
tests, rustdoc, both builds, the verification scripts, and the `agent-tx`
gates) — the [`main-protection` ruleset](.github/BRANCH_PROTECTION.md) requires
the `ci` check, so a dependabot PR cannot merge green-skipped. `soroban-sdk`
majors are isolated in their own group because they can break the ABI; review
those with the SPEC §1.1 re-verification above.
