# Contributing

We welcome contributions. Here's how to get started.

> **Heads up:** this is a **security contract that gates fund movement**. Changes to policy semantics, the decision table, or the auth path have real financial blast radius. Small changes deserve as much care as big ones.

## Development setup

The canonical version of this section — with the full annotated gate — is
[CONTRIBUTING.md](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/CONTRIBUTING.md#development-setup).
These are the commands CI runs, in CI's order:

```bash
# Clone the repo
git clone https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts.git
cd stellar-agent-guard-contracts

# Format check
cargo fmt --check

# Lint. `-D warnings` is what makes this a gate (CI fails on warnings)
cargo clippy --all-targets --all-features -- -D warnings

# Run tests (unit + integration, no network needed)
cargo test
# Run the same suite under the release profile: the shipped wasm is built with
# --release, so CI tests both (issue #121)
cargo test --release

# Public API docs, warnings denied
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps

# Build the contract WASM (Soroban 27 targets wasm32v1-none)
cargo build --release --target wasm32v1-none

# README claim audit + docs link check + enforcement-scope drift check
scripts/verify-readme.sh
scripts/verify-docs-reachability.sh
scripts/check-enforcement-scope.sh

# tools/agent-tx is a separate cargo project: fmt, clippy, test, build
cargo fmt --manifest-path tools/agent-tx/Cargo.toml --check
cargo clippy --manifest-path tools/agent-tx/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path tools/agent-tx/Cargo.toml
cargo build --release --manifest-path tools/agent-tx/Cargo.toml
```

## Policy validation mutation check

Run the focused mutation check with:

```bash
python3 scripts/check-policy-mutations.py
```

The script makes three deliberate source mutations in a temporary repository
copy and runs the corresponding existing unit/host-routed test:

| Mutation | Test expected to fail |
|---|---|
| Bypass the `window_secs` upper bound | `window_and_dms_upper_bounds_rejected` |
| Bypass the recipient allowlist | `recipient_allowlist_enforced_and_escaped` |
| Ignore the policy pause flag | `paused_policy_blocks_host_routed_transfer_without_spending_window` |

Each mutant must be **killed** (the named test fails); a surviving mutant or a
test/build error fails the script. It prints killed and surviving counts for
review and keeps both source edits and Cargo build artifacts in the temporary
directory, leaving the working tree and its build cache untouched.

## Coding standards

1. **No `unwrap()` / `expect()` / indexing without bounds in contract code** — the contract runs in the host with `panic = "abort"`; failures on the authorization path must be deliberate `panic_with_error!` calls that surface as stable `Error` reasons, never accidental traps.

2. **Every policy change must update SPEC.md and the tests together** — the decision table and the enforcement-scope statement must stay word-for-word consistent with the code; that consistency is enforced, not merely reviewed. Scope wording is single-sourced in SPEC §2: edit the canonical paragraph there, then paste the identical paragraph into the README and `docs/enforcement-scope.md`. `scripts/check-enforcement-scope.sh` fails the `ci` job when the three copies diverge.

3. **`clippy::all` and `clippy::pedantic` clean** — enforced in CI with `-D warnings`.

4. **`cargo fmt` clean** — enforced in CI.

5. **Doc comments on every public function** stating what it authorizes or changes, and which storage keys it touches.

6. **Testnet-proof pattern:** behavior that changes what `__check_auth` admits or blocks should add a unit/integration test **and**, where it is a user-visible enforcement change, be recorded in the testnet proof plan ([`tests/fixtures/README.md`](../tests/fixtures/README.md) **and** its machine-readable twin [`tests/fixtures/index.json`](../tests/fixtures/index.json) — the two are cross-checked by [`tests/fixtures_index.rs`](../tests/fixtures_index.rs)).

   - **User-visible enforcement changes (proof entry required):**
     - *Decision-table changes:* modifying what `__check_auth` admits or blocks, or changing error codes, event topics, or diagnostic data emitted on allow or deny.
     - *Storage-layout & key-schema changes:* modifying storage keys, types, footprint, or TTL management (these probably require an entry because they alter on-chain state persistence, footprint, or contract upgrade/migration compatibility observable by callers).
     - *Policy/guard rules:* adding, modifying, or removing policy constraints, guards, or authorization paths.
   - **Changes not user-visible (no proof entry required):**
     - *Gas/CPU/memory optimizations:* pure internal performance tuning where admit/block outcomes, storage layouts, and emitted events remain identical.
     - *Documentation & formatting:* comments, documentation, and formatting updates.
     - *Internal refactorings:* restructuring internal helper functions or test-only harness code with zero external behavioral change or storage impact.
   - **Evidence bar & responsibility:**
     - A proof entry requires an on-chain testnet transaction hash (`tx hash`) plus captured event/diagnostic output (`topics: [event_auth_checked, <outcome>, <reason>]`), matching the exact format defined in [`tests/fixtures/README.md`](../tests/fixtures/README.md) and recorded in `tests/fixtures/index.json`.
     - The PR author proposing the change is responsible for capturing and recording the testnet proof entry (using `tools/agent-tx` or standard Soroban CLI against testnet). When live testnet credentials or deployment fixtures are maintainer-gated during release/verification, the author provides the reproducible simulation script and rationale in the PR, and maintainers record the live hashes upon verification.
   - **Impractical on testnet (fallback rationale):**
     - If an enforcement-affecting change is impractical or non-deterministic to reproduce on live public testnet (e.g. extreme timestamp/ledger boundaries, race conditions, or host resource-exhaustion edge cases):
       1. Provide a comprehensive deterministic unit or host-routed integration test ([`src/integration_tests.rs`](../src/integration_tests.rs)) exercising the exact enforcement path in the Soroban test environment (`Env`).
       2. Include a clear written rationale in the PR description and proof plan documentation detailing why live testnet reproduction is impractical and how the unit/integration tests conclusively verify the invariant.
   - See [`tests/fixtures/README.md`](../tests/fixtures/README.md) and [`SPEC.md` §11](../SPEC.md#11-testnet-proof-plan-scenarios-18-five-proven-three-planned) for scenario definitions and fixture schemas.

7. **Host-routed integration tests:** When testing policy enforcement, write tests that exercise the real Soroban host authorization pipeline in `src/integration_tests.rs` rather than testing under blanket mock auth. Tests asserting enforcement must use `Harness::enforce()` or `GuardScenario` (`set_auths`) so `__check_auth` is genuinely exercised. See [Writing host-routed integration tests](#writing-host-routed-integration-tests) below.

8. **Adding a new Error variant:** Adding a denial reason touches at least five places — the enum, the `reason()` mapping, the decision site & `decision-table.json`, the SPEC §4/§6/§7 tables, and the event vocabulary (`auth-checked-vocabulary.json` and `docs/reason-glossary.md`). Discriminants are frozen on mainnet/testnet and strictly follow the 'append, never insert' convention. See [How to add a new Error variant end-to-end](#how-to-add-a-new-error-variant-end-to-end) below.

## Writing host-routed integration tests

Writing a host-routed test in `src/integration_tests.rs` is the most valuable test a contributor can add and traditionally the highest-friction, because Soroban custom-account authorization construction is non-obvious and easy to get subtly wrong (wrong nonce, stale expiration, mismatched invocation tree).

Unlike unit tests in `src/engine.rs` (which directly invoke `decide()` over mock contexts), integration tests exercise the real Soroban host authorization pipeline: calling `from.require_auth()`, having the host route into `PolicyEngine::__check_auth`, verifying cryptographic signatures, evaluating policy rules, and enforcing ledger updates.

### Contributor checklist

Before opening a PR that claims to test enforcement, confirm each line:

- [ ] The test lives in `src/integration_tests.rs` and drives the real host pipeline, not `engine::decide()` or another helper called directly.
- [ ] Setup (`initialize`, `install_policy`) happens in mock mode; the asserted operation runs only after `h.enforce(entry)` or one of the approved runners below. `mock_all_auths()` is not active when you assert a verdict.
- [ ] You used an approved harness helper: `Harness::new()`, `h.base_policy()`, `h.install_policy(&cfg)` / `h.set_policy_enforcing(&cfg)`, `h.transfer_invocation(..)`, `h.guard_entry(&root)`, `h.enforce(entry)`, `h.transfer(..)`, `h.transfer_expect_blocked(..)`, `h.transfer_blocked_reason(..)`, `h.invoke_check_auth_context(..)` (for call shapes the mock asset cannot route), `h.invoke_check_auth_transfer(..)` (exact `Result` of `__check_auth`), or the declarative `GuardScenario` builder.
- [ ] A denial test asserts the exact reason (`GuardError::X.reason()` or the exact `Err(Ok(GuardError::X))`), not just "it failed".
- [ ] The test would fail if enforcement were removed: ask what happens if `__check_auth` returned `Ok(())` unconditionally.

#### Negative example: why a direct helper test is not enough

```rust
// Insufficient (illustrative sketch, not a real test in this repo): this only
// proves the decision function's arithmetic.
#[test]
fn per_tx_cap_direct_helper_only() {
    let policy = cap_policy(500);
    let verdicts = engine::decide(&env, &policy, &contexts, now);
    assert!(verdicts.iter().any(|v| v.is_block()));
}
```

This passes even if `__check_auth` never calls `decide()`, if the signature check runs after policy, if the snapshot is loaded from the wrong storage key, if an event is not emitted, or if the real host rejects the entry before the contract runs. It also runs without nonces, expiration, invocation-tree matching or the `from.require_auth()` routing that production traffic goes through. The same scenario written host-routed (see the worked examples below) fails in every one of those cases. Direct `decide()` tests are still the right tool for exhaustive truth-table coverage in `src/engine.rs`; they complement, and never replace, a host-routed test for each enforced rule.

### 1. How Soroban host authorization works

When a contract call (such as `MockAsset::transfer(from, to, amount)`) executes `from.require_auth()`, the Soroban host validates authority for `from`:

1. **Host constructs the preimage**: The host creates a `HashIdPreimage::SorobanAuthorization` struct with four fields:
   - `network_id`: SHA-256 digest of the Stellar network passphrase (e.g. `Test SDF Network ; September 2015`). Prevents signatures created for testnet from being valid on mainnet.
   - `nonce`: An `i64` sequence number tracked per address. Prevents replaying an authorization payload on the same network.
   - `signature_expiration_ledger`: A `u32` ledger sequence after which the authorization entry expires (`ledger.sequence() + max_ttl` in our harness).
   - `invocation`: A `SorobanAuthorizedInvocation` representing the exact function call tree (contract address, function name, arguments as `ScVal`, and child `sub_invocations`).
2. **Host computes payload hash**: The host encodes the preimage to XDR and takes the SHA-256 digest (`[u8; 32]`).
3. **Host routes to `__check_auth`**: The host invokes `PolicyEngine::__check_auth(signature_payload, signatures, auth_contexts)`.
4. **Guard verifies signature and policy**:
   - The contract verifies the Ed25519 signature against `signature_payload` using the registered agent public key.
   - The contract evaluates policy rules via `engine::decide()` on `auth_contexts`.
   - If either check fails, `__check_auth` returns an error (or traps) and the host aborts the transaction with an authorization error.

### 2. `mock_all_auths()` vs `set_auths()`: The critical distinction

Soroban's test environment (`Env`) operates in one of two auth modes:

| Mode | Behavior | When to Use |
|---|---|---|
| **`env.mock_all_auths()`** (Mock Mode) | All `require_auth()` calls succeed unconditionally. Signature verification is bypassed and `__check_auth` is **never executed**. | **Test setup only**: initializing contracts, setting up policies (`initialize`, `set_policy`, `revoke_policy`). |
| **`env.set_auths(&[entries])`** (Enforcing Mode) | Blanket mocking is disabled. The host matches invocations against the provided `SorobanAuthorizationEntry` records, verifies nonces/expiration, and calls `__check_auth`. | **Guarded operations**: any test asserting that a transaction is permitted or blocked by policy. |

> [!WARNING]
> **Common pitfall**: Never assert that a policy blocks or admits an operation while `mock_all_auths()` is active! Because `__check_auth` is bypassed under `mock_all_auths()`, `require_auth()` will always succeed, creating false passes.
>
> Once `enforce()` or `set_auths()` is called, the environment remains in enforcing mode. Any subsequent admin call in the same test must either provide an admin auth entry (via `Harness::set_policy_enforcing`) or explicitly re-enable mocking via `h.env.mock_all_auths()`.

### 3. Reusable test helpers in `Harness`

New tests should reuse the helpers provided by `Harness` (`src/integration_tests.rs`):

| Category | Helper | Purpose |
|---|---|---|
| **Setup & Lifecycle** | `Harness::new()` | Initializes env, registers `MockAdmin`, `MockAsset`, `PolicyEngine`, generates agent keypair, runs `initialize()`. |
| | `Harness::base_policy()` | Returns a standard baseline policy with `MockAsset` and allowed recipient `h.recv`. |
| | `h.install_policy(&cfg)` | Installs policy in mock mode. |
| | `h.set_policy_enforcing(&cfg)` | Updates policy when already in enforcing mode. |
| **Invocations** | `h.transfer_invocation(from, to, amount)` | Constructs `SorobanAuthorizedInvocation` for `MockAsset::transfer`. |
| | `h.heartbeat_invocation()` | Constructs invocation for `heartbeat()`. |
| | `h.invocation(contract, fn, args)` | Low-level invocation builder for arbitrary contracts/methods. |
| **Auth Entries** | `h.guard_entry(&root)` | Hashes preimage, signs with agent key, bumps nonce, returns `SorobanAuthorizationEntry`. |
| | `h.guard_entry_with(key, &root)` | Signs with an arbitrary key (for testing wrong or rotated keys). |
| | `h.admin_entry(&root)` | Builds auth entry for `MockAdmin` (void signature). |
| **Execution** | `h.enforce(entry)` | Calls `env.set_auths(&[entry])`, activating enforcing mode. |
| | `h.transfer(to, amount)` | High-level: builds entry, enforces, executes transfer, asserts success. |
| | `h.transfer_expect_blocked(to, amount)` | High-level: builds entry, enforces, executes transfer, asserts panic. |
| | `h.transfer_blocked_reason(to, amount)` | High-level: executes and returns panic string containing `Error::reason()`. |
| | `h.heartbeat()` / `h.heartbeat_expect_blocked()` | High-level heartbeat runners in enforcing mode. |
| | `h.unfreeze()` | Admin unfreeze in enforcing mode. |

### 4. Minimal worked example

Here is how to write a new host-routed test from scratch:

```rust
#[test]
fn example_host_routed_cap_test() {
    // 1. Initialize harness (starts in mock mode for setup)
    let mut h = Harness::new();

    // 2. Configure policy while in mock mode
    let mut policy = h.base_policy();
    policy.per_tx_cap = 500;
    h.install_policy(&policy);

    // 3. Construct the authorized invocation the host will route
    let root = h.transfer_invocation(&h.guard, &h.recv, 600);

    // 4. Build signed auth entry (hashes HashIdPreimage, signs with agent key, bumps nonce)
    let entry = h.guard_entry(&root);

    // 5. Flip the environment from mocking to enforcing mode with the signed entry
    h.enforce(entry);

    // 6. Execute the guarded call and assert host rejection
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        MockAssetClient::new(&h.env, &h.asset).transfer(&h.guard, &h.recv, &600);
    }));
    assert!(res.is_err(), "expected transfer exceeding per_tx_cap to be blocked");
}
```

Or using the concise helper:

```rust
#[test]
fn example_host_routed_concise() {
    let mut h = Harness::new();
    let mut policy = h.base_policy();
    policy.per_tx_cap = 500;
    h.install_policy(&policy);

    let log = h.transfer_blocked_reason(&h.recv, 600);
    assert!(log.contains(GuardError::PerTxCapExceeded.reason()));
}
```

### 5. High-level scenario testing and the scenario matrix

When adding tests that correspond to the policy decision table (SPEC §4), prefer the declarative `GuardScenario` builder (`src/integration_tests.rs`):

```rust
GuardScenario::new()
    .policy(|p| p.per_tx_cap = 500)
    .expect_transfer(&recv, 200)
    .expect_block(GuardError::PerTxCapExceeded, &recv, 600);
```

Before adding new test cases, cross-reference [Scenario Matrix](scenario-matrix.md) and [`decision-table.json`](../decision-table.json) to see which cells are already covered and which gaps need coverage.

## How to add a new Error variant end-to-end

A new denial reason is the most common feature a contributor will want to implement, but adding a reason touches at least five distinct places across the repository:
1. The `Error` enum variant in `src/types.rs`.
2. The `reason()` string mapping and `from_block_reason()` in `src/types.rs`.
3. The decision site returning it (`src/engine.rs` or `src/lib.rs`) and `decision-table.json`.
4. The semantic decision tables and classification rules in `SPEC.md` §4 and §6.
5. The public surface error table in `SPEC.md` §7.1 and the `pub enum Error` code block in §7.
6. The consumer event vocabulary in `tests/fixtures/auth-checked-vocabulary.json` and `docs/reason-glossary.md`.
7. The tests: discriminant stability (`error_code_discriminant_stability_spec_7`), unit tests, decision-table test, ABI snapshot, and host-routed integration test.

Omitting any of these places will fail CI (the deny-list script, the decision-table drift test, or the ABI snapshot test). This guide walks through the requirements in execution order.

### 1. The discriminant-freeze rule & 'append, never insert' convention

Soroban contract errors surface in transaction results, client SDKs, and telemetry as numeric codes: `Error(Contract, #N)`. Off-chain decoders — specifically `stellar-agent-guard-sdk` (`src/reasons.ts`), indexers, and dashboards — rely on numeric discriminants being completely stable.

> [!IMPORTANT]
> **Discriminant-Freeze Rule**: Once assigned, numeric discriminants are **permanently frozen** on testnet and mainnet. Renumbering any code silently corrupts error decoding across all consumers. Never renumber, repurpose, or delete an existing variant.

Discriminants are partitioned into fixed numerical groups:

| Group | Discriminant Range | Description & Examples | Next Free Discriminant |
|---|---|---|---|
| **Generic & Lifecycle** | `1..=9` | Signer authorization, initialization, administrative preconditions, and config validation (e.g. `Unauthorized = 1`, `AlreadyInitialized = 2`, `NotInitialized = 3`, `InvalidConfig = 4`, `InvalidAmount = 5`, `NoPendingAdmin = 6`). | **`7`** |
| **Account-Level Gates** | `10..=19` | Global gates evaluated before per-context classification (e.g. `AdminFrozen = 10`, `HeartbeatExpired = 11`, `NoPolicy = 12`, `Paused = 13`, `OutsideActiveWindow = 14`). | **`15`** |
| **Per-Call Decisions** | `20..=39` | Context-level policy rules, allowlists, caps, rolling windows, and rate limits (e.g. `AssetNotAllowed = 20` ... `ProtocolCallRateExceeded = 30`, `DecisionInvariantViolation = 31`, `AssetFnNotAllowed = 32`, `TooManyAuthContexts = 33`). | **`34`** |

> [!WARNING]
> **'Append, Never Insert' Convention**: Always allocate the **next free integer at the tail of the appropriate group**. Never insert between existing values or shift existing numbers down.

---

### 2. End-to-end checklist (in exact order)

#### Step 1: Declare the enum variant in `src/types.rs`
- Add the new variant to `pub enum Error` with a doc comment describing the condition.
- Assign the next free discriminant within its group range (e.g. `7` for lifecycle, `15` for account gates, `34` for per-call decisions).
- Follow the 'append, never insert' convention.

```rust
// src/types.rs
pub enum Error {
    // ...
    /// One authorization contains more contexts than the engine evaluates.
    TooManyAuthContexts = 33,
    /// Detailed description of the new condition.
    NewVariant = 34,
}
```

#### Step 2: Implement reason string mappings in `src/types.rs`
- Add a match arm in `Error::reason(self) -> &'static str` returning a stable, lower_snake_case symbol string:
  ```rust
  Self::NewVariant => "new_variant",
  ```
- Add `Self::NewVariant` to the `all_errors` array in `Error::from_block_reason(&Symbol) -> Option<Self>` so bidirectional reason-symbol conversion works cleanly.

#### Step 3: Implement the decision site & update `decision-table.json`
- Emit the error at its decision site:
  - In `src/engine.rs`: for policy gates or per-context classification (returning `Err(Error::NewVariant)` or `Blocked(Error::NewVariant)`).
  - In `src/lib.rs`: for lifecycle/entrypoint preconditions (using `panic_with_error!(&env, Error::NewVariant)`).
- If the error is emitted by the policy engine (`src/engine.rs`), update [`decision-table.json`](../decision-table.json):
  - Add or update the row under `"rows"`.
  - Add the error variant under `"reasons"` (e.g. `{"error": "NewVariant", "tests": ["my_test_name"]}`).
  - `tests/decision_table.rs` will fail `cargo test` if `src/engine.rs` contains an `Error::` branch that is not recorded in `decision-table.json`.

#### Step 4: Update `SPEC.md` §4 and §6 tables
- **SPEC §4 (Decision table)**: If `decision-table.json` was updated, paste the rendered row verbatim into the SPEC §4 markdown table.
- **SPEC §6 (Classification rules)**: Document the evaluation semantics in the corresponding subsection (§6.1 for self-calls, §6.2 for asset calls, §6.3 for protocol calls, §6.4 for default-deny, or §6.6 for admin errors), including condition order, precedence, and argument constraints.

#### Step 5: Update `SPEC.md` §7 and §7.1 error table
- **SPEC §7.1 (Error mapping table)**: Add a row to the table:
  ```markdown
  | 34 | `NewVariant` | `new_variant` | Yes | Description of when and where it is evaluated. |
  ```
  Indicate whether it is reachable via `check()` preflight reads (`Yes` or `No`, with rationale if unreachable).
- **SPEC §7 (`pub enum Error` code block)**: Add `NewVariant = 34,` into the markdown code block.
- *Why:* The deny-list CI check (`scripts/check-spec-coverage.sh`) requires that every variant appears in SPEC §4 or §6, *exactly once* in the SPEC §7 enum listing, and *exactly once* in the §7.1 mapping table with the code and reason symbol declared in `src/types.rs`.

#### Step 6: Update event vocabulary and glossaries
- **Consumer vocabulary fixture**: Update [`tests/fixtures/auth-checked-vocabulary.json`](../tests/fixtures/auth-checked-vocabulary.json) by adding an outcome entry under `"outcomes"`:
  ```json
  {
    "error_variant": "NewVariant",
    "code": 34,
    "symbol": "new_variant",
    "topics": ["event_auth_checked", "blocked", "new_variant"],
    "data": {
      "type": "Map",
      "fields": [
        {"name": "context_index", "type": "u32"},
        {"name": "revision", "type": "u64"}
      ]
    },
    "spec_ref": "§4"
  }
  ```
  (`tests/auth_checked_vocabulary.rs` enforces that this fixture matches `src/types.rs` exactly).
- **Reason glossary**: Add a row to [`docs/reason-glossary.md`](reason-glossary.md) with:
  - `reason symbol` (`new_variant`)
  - `code` (`34`)
  - `what was attempted`
  - `agent guidance` (must obey the no-evasion rule: halt, align with policy, or escalate)
  - `operator action` (actionable remediation steps)
  - `auditor note` (what the reason proves at time T)
  - `SPEC ref`

#### Step 7: Update tests & pin the new discriminant
- **Discriminant stability test**: In `src/types.rs`, add `Error::NewVariant` to `all_errors` and add its match arm `(34, "new_variant")` inside `error_code_discriminant_stability_spec_7()`.
- **Engine unit test**: Add a unit test in `src/engine.rs` asserting that the decision site produces `Blocked(Error::NewVariant)` or `Err(Error::NewVariant)`.
- **Host-routed integration test**: Add an integration test in `src/integration_tests.rs` (using `Harness` or `GuardScenario`) asserting that the host rejects the transaction with the exact reason symbol (e.g. `assert!(log.contains(GuardError::NewVariant.reason()))`).

---

### 3. How to verify local changes

Run the following verification checks in order before submitting your pull request:

1. **Deny-list CI check**:
   ```bash
   ./scripts/check-spec-coverage.sh
   ```
   Fails if any variant is absent from SPEC §4/§6, absent from or duplicated in the §7 enum listing, or absent/duplicated/drifting in the §7.1 mapping table. Runs in the `ci` job.

2. **Decision-table drift check**:
   ```bash
   cargo test --test decision_table
   ```
   Fails if `decision-table.json`, SPEC §4, `README.md`, or `src/engine.rs` drift apart.

3. **Auth-checked vocabulary check**:
   ```bash
   cargo test --test auth_checked_vocabulary
   ```
   Fails if `tests/fixtures/auth-checked-vocabulary.json` drifts from `src/types.rs`.

4. **Discriminant stability assertion**:
   ```bash
   cargo test error_code_discriminant_stability_spec_7
   ```
   Ensures the numeric code matches SPEC §7 and the exhaustive pattern match passes.

5. **ABI snapshot check**:
   The public ABI snapshot (`tests/snapshots/abi_snapshot.txt`) is verified by `tests/abi_snapshot.rs`. Because adding an error variant is an intentional public ABI addition, update the committed snapshot:
   ```bash
   UPDATE_SNAPSHOTS=1 cargo test --test abi_snapshot
   ```
   Then inspect with `git diff tests/snapshots/abi_snapshot.txt` to verify that only the expected new error and discriminant were appended.

6. **Full local test & lint suite**:
   ```bash
   cargo fmt --check
   cargo clippy --all-targets --all-features
   cargo test
   ```

## Commit discipline (strict)

1. **One commit per logical unit.** A bug fix, a feature, a doc change, a test change — each is its own commit. Do **not** batch unrelated fixes into one commit "because they're small" — `git log` must be able to distinguish one logical fix from a pile of incidental changes.

2. **Conventional commit format:** `type(scope): description`
   (e.g. `fix(window): use addition-form expiry to avoid low-timestamp underflow`)

3. **Rebase** onto the latest `main` before pushing.

4. **Ensure CI passes** (fmt, clippy, tests, both builds).

## Pull request process

1. Open the PR against `main`. The `ci` status check is required by the
   `main-protection` ruleset, which is recorded in-repo in
   [`.github/rulesets/main-protection.json`](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/.github/rulesets/main-protection.json)
   and described in
   [`.github/BRANCH_PROTECTION.md`](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/.github/BRANCH_PROTECTION.md).
   The job key must stay named exactly `ci`; renaming it leaves every PR waiting
   for a check that is never reported.
2. One approving review required; a new push dismisses it, so re-request review
   after pushing.
3. Describe the *why* in the PR body: what was broken/wrong, what the fix does, and — for enforcement changes — how it was verified (tests, and testnet evidence where applicable).

## Policy JSON examples

`cargo test --test policy_docs`, part of the `cargo test` step in the `ci` job,
validates the policies shown in Markdown against
[`policy.schema.json`](../policy.schema.json). Put a label directly above every
fenced block that shows one, either as a `json` block or as an inline
`--config '{...}'` argument. A block that shows a policy without a label fails.

| Label | Use for |
|---|---|
| `<!-- policy-json: valid -->` | An example readers may copy. It must be complete: no `...`. |
| `<!-- policy-json: invalid: TEXT -->` | An example the schema must reject. `TEXT` must appear in an error; `/window_secs` matches an error at that field. |
| `<!-- policy-json: skip: REASON -->` | A historical capture, a fragment, or a policy only the contract can reject. |

For example:

````markdown
<!-- policy-json: valid -->
```json
{ ...the complete policy... }
```
````

- Write placeholders as `<NAME_ID>` for a contract, `<NAME_G>` for an account, and
  `<AMOUNT>` or `<BALANCE>` for an amount. The test fills them in.
- Do not edit a dated live capture to match a newer schema. Label it `skip` and
  tell the reader what it predates.
- `valid` means schema-valid. The contract also enforces rules the schema cannot
  express, such as `active_until > active_from`.

## Documentation changes and GitBook sync

The docs site is published by GitBook's Git Sync integration; no workflow in
this repository builds or deploys it. The full model is in
[`docs/README.md`](README.md#documentation-site--how-it-is-built-previewed-and-published);
this section is the contributor-facing checklist plus the one step that needs a
maintainer.

### Source of truth

| What | File | Authority |
|---|---|---|
| Contract behavior | [`SPEC.md`](../SPEC.md) | **Normative.** Behavior, error codes, events, storage and invariants land here first. |
| Explanatory pages | `docs/**/*.md` | Explanatory only; they never define behavior. |
| Site structure | [`gitbook-docs.yaml`](../gitbook-docs.yaml) | The repository-side mapping of sections/spaces to source directories. A space's `key` is its permanent identity. |
| Repository table of contents | [`docs/SUMMARY.md`](SUMMARY.md) and [`docs/.summary-allowlist`](.summary-allowlist) | Checked by CI; not read by GitBook today, because it sits below the mapped space root. |

### Sync trigger

A push to the branch connected in GitBook — `main` today — is imported by
GitBook. A documentation change is therefore live only after its PR merges; a
green `ci` check publishes nothing. The connected branch and sync direction
live in the GitBook app, not in this repository.

### Preview path

1. **Markdown review** — render the file on GitHub or in your editor.
2. **Repository gate** — run `scripts/verify-docs-reachability.sh` (CI runs it
   too). It fails when a `docs/` page is not linked from `docs/SUMMARY.md` and
   not allowlisted, or when a `SUMMARY.md` link dangles.
3. **Site layout** — GitBook attaches a preview status with its own URL to PRs
   against the synced branch. PRs from forks do not get one by default, so a
   fork contributor relies on Markdown review plus a maintainer-run preview
   from a branch in this repository when layout matters.

### Publisher responsibility

Contributors write the change and open the PR; merging to `main` publishes it.
Only maintainers with access to the GitBook site can change
`gitbook-docs.yaml`, configure Git Sync (connected branch, sync direction, fork
previews), or edit the site in the GitBook editor.

### Maintainer handoff

A documentation PR is not finished at merge, and a layout-sensitive one is not
verified by `ci`. Before closing the PR, a maintainer must:

1. Confirm the merge landed on the branch GitBook is connected to (`main`); a
   docs change on any other branch stays unpublished.
2. Open the site's GitBook sync log and confirm the import succeeded. A failed
   import leaves the live site on the previous revision.
3. For a change to `gitbook-docs.yaml`, a space `path`, or a space `title`,
   check the resulting URLs on the live site. A changed `key` creates a new
   space and detaches the old one, so it needs explicit maintainer sign-off and
   is not a routine docs edit.
4. If GitBook is configured one-way (GitHub → GitBook), remember that editor
   changes do not return to the repository: the repository remains the source
   of truth, so the change must be committed here instead.

Until step 2 is confirmed, treat the published site as unchanged regardless of
how green the PR was.

## Project structure

```
src/
  lib.rs               # Contract: lifecycle, admin, __check_auth (CustomAccount)
  engine.rs            # Pure decision table over auth Contexts
  window.rs            # Genuinely rolling spend window (lazy prune, bounded)
  types.rs             # Policy model, storage keys, errors, parsed-call enum
  integration_tests.rs # Host-routed tests incl. real Ed25519 auth signatures
examples/
  agent_pubkey.rs      # Derive raw Ed25519 pubkey from a Stellar secret key
tools/
  agent-tx/            # Sign+submit helper for the custom-account address
tests/fixtures/        # Real testnet evidence (tx hashes, contract IDs, events)
docs/                  # GitBook documentation site
SPEC.md                # Architecture specification (mechanism is settled)
```

## Issue backlog

Scoped issues with Summary / Acceptance Criteria / Tech Stack live in the [issue tracker](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/issues); each carries one type label (`bug`, `enhancement`, `documentation`, or `question`) and one `complexity: trivial|small|medium|large` label. The full triage taxonomy, ownership rules, and the private route for security reports are in [CONTRIBUTING.md § Issue backlog](../CONTRIBUTING.md#issue-backlog).
