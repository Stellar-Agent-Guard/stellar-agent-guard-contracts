//! Contract-level integration tests (SPEC §11).
//!
//! These drive the *real host routing*: `require_auth` on the guard contract
//! makes the host invoke `PolicyEngine::__check_auth` with a signature payload
//! computed by the host over the authorized invocation. Each test signs that
//! exact payload with the registered agent's Ed25519 key (replicating the
//! protocol's `HashIdPreimage::SorobanAuthorization` hashing), attaches it as
//! `SorobanCredentials::Address`, and runs the call in **enforcing** auth
//! mode (`Env::set_auths`). A blocked policy decision therefore surfaces as a
//! failed `require_auth`, exactly as it would on-chain.
//!
//! # Mechanics of Host-Routed Testing
//!
//! Writing a host-routed test requires understanding how Soroban routes and
//! verifies authorization for custom accounts:
//!
//! 1. **The Preimage the Host Hashes**:
//!    When a contract (or host function) invokes `from.require_auth()`, the
//!    Soroban host constructs a `HashIdPreimage::SorobanAuthorization`
//!    containing:
//!    - `network_id`: SHA-256 hash of the Stellar network passphrase (e.g.
//!      Testnet vs Mainnet), preventing cross-network signature replay.
//!    - `nonce`: An `i64` sequence number tracked per address, preventing replay
//!      of identical authorizations within the network.
//!    - `signature_expiration_ledger`: A `u32` ledger sequence after which the
//!      authorization entry expires. In the harness, this is set via
//!      `ledger.sequence() + max_ttl`.
//!    - `invocation`: A `SorobanAuthorizedInvocation` specifying the target
//!      contract address, function name, arguments (`VecM<ScVal>`), and any
//!      child `sub_invocations`.
//!
//! 2. **Why the Signature Covers the Preimage**:
//!    The host writes the `HashIdPreimage` to XDR and computes its SHA-256
//!    digest. It then calls the custom account's `__check_auth` method, passing
//!    this 32-byte hash as `signature_payload`. The guard contract uses
//!    `env.crypto().ed25519_verify()` to assert that the provided signature
//!    was signed by the registered agent's Ed25519 public key over that exact
//!    32-byte payload. Only after cryptographic verification passes does the
//!    guard evaluate the policy rules against the invocation contexts.
//!
//! 3. **The Role of the Nonce**:
//!    The nonce ensures replay protection. The host rejects stale, out-of-order,
//!    or reused nonces. In `Harness`, `self.guard_nonce` and `self.admin_nonce`
//!    are monotonically incremented each time an entry is generated via
//!    `guard_entry()` or `admin_entry()`. Reusing an entry or failing to increment
//!    the nonce triggers an immediate host rejection.
//!
//! 4. **Invocation Trees and Sub-invocations**:
//!    `SorobanAuthorizedInvocation` captures the call tree. For direct calls
//!    to the guard (e.g. `heartbeat`), the invocation targets the guard directly
//!    with empty sub-invocations. For Stellar Asset Contract (SAC) transfers,
//!    the invocation targets `MockAsset::transfer(guard, to, amount)`. When
//!    the contract call triggers further contract calls that also require auth,
//!    they must be included in `sub_invocations`. A mismatch between the
//!    invocation tree in the auth entry and what the host observes causes the
//!    host to fail authorization before `__check_auth` is reached.
//!
//! # Env Modes: `mock_all_auths()` vs `set_auths()`
//!
//! This is the single most common source of confusion in the test harness:
//!
//! - **`env.mock_all_auths()` (Blanket Mocking)**:
//!   Bypasses all signature verification and completely skips calling
//!   `__check_auth`. Every `require_auth()` unconditionally succeeds.
//!   *When correct*: Test setup and administrative configuration
//!   (`initialize`, `set_policy`, `revoke_policy`). `Harness::new()` enters
//!   mock mode during setup so tests do not need to hand-craft signatures
//!   just to initialize state.
//!   *The trap*: Testing guarded operations under mock mode is a false positive!
//!   Policy checks will never execute. Never assert that a transfer or policy
//!   block works while `mock_all_auths()` is active.
//!
//! - **`env.set_auths(&[entries])` / `Harness::enforce(entry)` (Enforcing Mode)**:
//!   Flips the `Env` from mocking mode into strict enforcing mode for the
//!   specified authorization entries. The host will look up matching entries,
//!   validate nonces and expiration, and invoke `PolicyEngine::__check_auth`.
//!   *When correct*: All tests asserting that an operation is allowed or
//!   blocked by policy or signature validation.
//!   *The trap*: Once `set_auths` is called, subsequent calls without matching
//!   auth entries will fail. If you need to perform admin ops after entering
//!   enforcing mode, use `Harness::set_policy_enforcing()` (which provides an
//!   admin entry) or call `h.env.mock_all_auths()` to explicitly re-enable mocking.
//!
//! # Available Harness Helpers to Reuse
//!
//! When writing new integration tests, reuse these existing building blocks:
//!
//! | Category | Helper | Purpose |
//! |---|---|---|
//! | **Setup** | `Harness::new()` | Initializes env, registers `MockAdmin`, `MockAsset`, `PolicyEngine`, generates agent keypair, runs `initialize()`. |
//! | | `Harness::base_policy()` | Returns a standard baseline policy with `MockAsset` and allowed recipient `h.recv`. |
//! | | `h.install_policy(&cfg)` | Installs policy in mock mode. |
//! | | `h.set_policy_enforcing(&cfg)` | Updates policy when already in enforcing mode. |
//! | | `Harness::new_enforced_auth()` | Fresh registration under *real* host auth: `initialize` runs with an explicit admin entry and no `mock_all_auths()` call. |
//! | **Invocations** | `h.transfer_invocation(from, to, amount)` | Constructs `SorobanAuthorizedInvocation` for `MockAsset::transfer`. |
//! | | `h.heartbeat_invocation()` | Constructs invocation for `heartbeat()`. |
//! | | `h.invocation(contract, fn, args)` | Low-level invocation builder for arbitrary contracts/methods. |
//! | **Auth Entries** | `h.guard_entry(&root)` | Hashes preimage, signs with agent key, bumps nonce, returns `SorobanAuthorizationEntry`. |
//! | | `h.guard_entry_with(key, &root)` | Signs with an arbitrary key (for testing wrong or rotated keys). |
//! | | `h.admin_entry(&root)` | Builds auth entry for `MockAdmin` (void signature). |
//! | | `h.non_admin_entry(account, &root)` | Builds auth entry for an arbitrary (non-admin) account. |
//! | **Execution** | `h.enforce(entry)` | Calls `env.set_auths(&[entry])`, activating enforcing mode. |
//! | | `h.transfer(to, amount)` | High-level: builds entry, enforces, executes transfer, asserts success. |
//! | | `h.transfer_expect_blocked(to, amount)` | High-level: compares preflight's expected reason with the host-routed failure. |
//! | | `h.transfer_blocked_reason(to, amount)` | Same check, returning the host panic log. |
//! | | `h.heartbeat()` / `h.heartbeat_expect_blocked(reason)` | High-level heartbeat runners in enforcing mode. |
//! | | `h.unfreeze()` | Admin unfreeze in enforcing mode. |
//!
//! # Minimal Worked Example
//!
//! Adding a new host-routed test using `Harness`:
//!
//! ```rust,ignore
//! #[test]
//! fn test_transfer_above_per_tx_cap_blocked_host_routed() {
//!     // 1. Initialize harness (starts in mock mode for setup)
//!     let mut h = Harness::new();
//!
//!     // 2. Configure policy while still in mock mode
//!     let mut policy = h.base_policy();
//!     policy.per_tx_cap = 100; // max 100 stroops per tx
//!     h.install_policy(&policy);
//!
//!     // 3. Construct the authorized invocation the host will route
//!     let root = h.transfer_invocation(&h.guard, &h.recv, 150);
//!
//!     // 4. Build and sign the auth entry (increments nonce, computes preimage hash, signs with Ed25519)
//!     let entry = h.guard_entry(&root);
//!
//!     // 5. Flip the environment from mocking to enforcing mode with the signed entry
//!     h.enforce(entry);
//!
//!     // 6. Invoke the SAC transfer; host routes through __check_auth, which rejects the cap breach
//!     let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
//!         MockAssetClient::new(&h.env, &h.asset).transfer(&h.guard, &h.recv, &150);
//!     }));
//!     assert!(res.is_err(), "transfer exceeding per-tx cap must be blocked by host require_auth");
//! }
//! ```
//!
//! Or using the high-level helper `h.transfer_blocked_reason()`:
//!
//! ```rust,ignore
//! #[test]
//! fn test_transfer_above_cap_concise() {
//!     let mut h = Harness::new();
//!     let mut policy = h.base_policy();
//!     policy.per_tx_cap = 100;
//!     h.install_policy(&policy);
//!
//!     let log = h.transfer_blocked_reason(&h.recv, 150);
//!     assert!(log.contains(GuardError::PerTxCapExceeded.reason()));
//! }
//! ```
//!
//! # Declarative Scenarios and the Shared Scenario Matrix
//!
//! For multi-step scenarios or tests mapped to the SPEC §4 decision table,
//! use the `GuardScenario` builder (issue #63):
//!
//! ```rust,ignore
//! GuardScenario::new()
//!     .policy(|p| p.per_tx_cap = 100)
//!     .expect_transfer(&recv, 50)
//!     .expect_block(GuardError::PerTxCapExceeded, &recv, 150);
//! ```
//!
//! Cross-reference `docs/scenario-matrix.md` (the canonical scenario matrix)
//! and `decision-table.json` when adding tests to ensure every decision-table
//! row and call kind is accounted for.
//!
//! # Helper Contracts
//!
//! - `MockAsset` plays a Stellar Asset Contract: `transfer(from, to, amount)`
//!   and `transfer_from(spender, from, to, amount)` call `require_auth()` on the
//!   authorizing party (`from` for `transfer`, `spender` for `transfer_from`),
//!   so authorizing a transfer from the guard routes through the guard's
//!   `__check_auth` with the real context shape (the four-argument form lets
//!   the host build the `transfer_from` arg list — issue #370).
//! - `MockAdmin` is a trivial custom account (`Signature = ()`, always
//!   approves) so admin calls can be enforced in the same env without key
//!   material.
//! - `MockDeployer` exercises host contract creation routing (`CreateContractV2HostFn`).
//!
//! Protocol allowlist coverage (SPEC §6.3): `ProtocolRule.fns` has three
//! states — `None` (any fn on that contract), `Some(list)` with a match, and
//! `Some(list)` without a match. Unit tests pin the classification order;
//! host-routed tests below cover allowed, denied, wildcard, and unknown
//! protocol calls with real authorization entries.

use crate::types::{
    AssetCap, BatchTransfer, CheckResult, DataKey, DmsHealthStatus, Error as GuardError,
    PolicyConfig, PolicyRuleId, ProtocolRule, RecipientCap, ValidationOutcome, WindowState,
};
use crate::{AuthSnapshot, PolicyEngine, PolicyEngineClient};

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use soroban_sdk::auth::{Context, ContractContext, CustomAccountInterface};
use soroban_sdk::testutils::{storage::Persistent as _, Address as _, Events as _, Ledger as _};
use soroban_sdk::xdr::{
    self, ContractCostType, HashIdPreimage, HashIdPreimageSorobanAuthorization, InvokeContractArgs,
    Limited, Limits, ScBytes, ScSymbol, ScVal, SorobanAddressCredentials,
    SorobanAuthorizationEntry, SorobanAuthorizedFunction, SorobanAuthorizedInvocation,
    SorobanCredentials, WriteXdr,
};
use soroban_sdk::{
    contract, contractimpl, vec, Address, BytesN, Env, FromVal, IntoVal, InvokeError, Symbol,
    TryFromVal, Val,
};
use std::format;

/// A `ScVal::Symbol` built from a plain string (event names / map keys).
fn symbol_val(s: &str) -> ScVal {
    ScVal::Symbol(ScSymbol::try_from(std::vec::Vec::from(s)).unwrap())
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> std::string::String {
    if let Some(message) = payload.downcast_ref::<std::string::String>() {
        return message.clone();
    }
    if let Some(message) = payload.downcast_ref::<&str>() {
        return std::string::String::from(*message);
    }
    panic!("expected a string panic payload from the blocked host invocation");
}

/// Off-chain reproduction of the contract's key fingerprint (SPEC §9):
/// `sha256(pubkey)[0..8]`, as the `ScVal::Bytes` an event data map carries.
fn fingerprint(pubkey: &[u8; 32]) -> ScVal {
    let digest = Sha256::digest(pubkey);
    ScVal::Bytes(ScBytes::try_from(digest[..8].to_vec()).unwrap())
}

/// `(at, expires_at)` recorded by the most recent `heartbeat` event (SPEC §9).
/// Returns `None` when no heartbeat event has been published yet.
fn last_heartbeat_payload(env: &Env) -> Option<(u64, u64)> {
    let want = ScVal::Symbol(ScSymbol::try_from(std::vec::Vec::from("event_heartbeat")).unwrap());
    let recorded = env.events().all();
    let found = recorded.events().iter().rfind(
        |e| matches!(&e.body, xdr::ContractEventBody::V0(v0) if v0.topics.first() == Some(&want)),
    )?;
    let xdr::ContractEventBody::V0(v0) = &found.body;
    let xdr::ScVal::Map(Some(map)) = &v0.data else {
        panic!("event_heartbeat data must be a Map");
    };
    let read = |name: &str| -> u64 {
        let key = symbol_val(name);
        let entry = map
            .0
            .iter()
            .find(|e| e.key == key)
            .unwrap_or_else(|| panic!("event_heartbeat data is missing `{name}`"));
        let xdr::ScVal::U64(value) = entry.val else {
            panic!(
                "event_heartbeat `{name}` must be a U64, got {:?}",
                entry.val
            )
        };
        value
    };
    Some((read("at"), read("expires_at")))
}

/// Number of `heartbeat` events published by the last contract invocation.
fn heartbeat_event_count(env: &Env) -> usize {
    let want = ScVal::Symbol(ScSymbol::try_from(std::vec::Vec::from("event_heartbeat")).unwrap());
    env.events()
        .all()
        .events()
        .iter()
        .filter(|e| {
            matches!(&e.body, xdr::ContractEventBody::V0(v0) if v0.topics.first() == Some(&want))
        })
        .count()
}

// ── Storage-read accounting (issue #135) ─────────────────────────────────
//
// How the read set of one authorization is measured here.
//
// The host exposes **no per-`get_contract_data` counter**. Its storage map is
// read-through cached and is deliberately *not* reset between invocations
// ("the storage itself shouldn't be reset, as it's treated as the ledger state
// before invocation"), so the second read of a key is a pure cache hit that
// emits no separately countable event, and `ContractCostType` has no
// storage-read variant at all. A counting `SnapshotSource` cannot recover it
// either: the source is only consulted on a cache *miss*, i.e. once per key.
//
// Two exact quantities are observable, and they are what this module uses:
//
// * `MemCmp` budget charges. A storage read adds a constant, strictly positive
//   number of them, so "charges consumed" is a linear read counter. Because
//   the comparison work is bounded and independent of the stored value, a
//   measured total is only attributable to a read *count* when the measured
//   code does nothing else — which is precisely the case for the isolated
//   `AuthSnapshot::load` measurement in
//   `authorization_reads_each_storage_key_exactly_once`.
// * `resources().memory_read_entries`, the host's own footprint accounting:
//   the number of distinct ledger entries an invocation put in its footprint,
//   i.e. how many storage *keys* it read. This is host-reported and exact, and
//   it pins the read *set* of a real `__check_auth` frame.

/// `MemCmp` charges consumed by the frame currently executing.
fn memcmp_charges(env: &Env) -> i64 {
    env.cost_estimate()
        .budget()
        .tracker(ContractCostType::MemCmp)
        .iterations
        .try_into()
        .expect("MemCmp charges fit in i64")
}

/// One persistent read plus the same TTL refresh performed by `persist_get`.
/// Kept inline in the test reference so the cost comparison includes all host
/// work associated with reading a present key.
fn reference_persist_get<T: soroban_sdk::TryFromVal<Env, Val>>(
    env: &Env,
    key: &DataKey,
) -> Option<T> {
    let value = env.storage().persistent().get(key)?;
    let max_ttl = env.storage().max_ttl();
    env.storage()
        .persistent()
        .extend_ttl(key, max_ttl / 2, max_ttl);
    Some(value)
}

/// `MemCmp` charges consumed by the four persistent keys an authorization
/// reads, with the same TTL refresh semantics — the exact reference for
/// `AuthSnapshot::load`.
///
/// Deliberately *not* `load_ledger`-style shared code: this is an independent
/// restatement of the audited read set, so the test comparing the two detects
/// drift in either direction.
fn reference_snapshot_reads(env: &Env, guard: &Address) -> i64 {
    env.as_contract(guard, || {
        let before = memcmp_charges(env);
        let _: Option<PolicyConfig> = reference_persist_get(env, &DataKey::Policy);
        let _: Option<bool> = reference_persist_get(env, &DataKey::AdminFrozen);
        let _: Option<u64> = reference_persist_get(env, &DataKey::LastHeartbeat);
        let _: Option<WindowState> = reference_persist_get(env, &DataKey::Window);
        memcmp_charges(env) - before
    })
}

/// What the host charged one `__check_auth` frame.
#[derive(Debug, Clone, Copy)]
struct AuthMeters {
    /// Distinct ledger entries the frame put in its footprint.
    memory_read_entries: i32,
    /// `MemCmp` charges for the whole frame.
    memcmp: i64,
}

/// Host accounting for one `__check_auth` frame, used by the allocation
/// regression test (issue #585).
#[derive(Debug, Clone, Copy)]
struct AllocMeters {
    /// Bytes the frame allocated through the host's metered allocator.
    mem_bytes: i64,
    /// CPU instructions charged to the frame.
    instructions: i64,
}

/// Number of events named `name` emitted by the **most recent** top-level
/// invocation (SPEC §9).
///
/// `env.events().all()` exposes one invocation's event log, not a cumulative
/// history: a new top-level call replaces it. Assert event content directly
/// after the call that should have produced it.
fn event_count(env: &Env, name: &str) -> usize {
    let want = symbol_val(name);
    env.events()
        .all()
        .events()
        .iter()
        .filter(|e| matches!(&e.body, xdr::ContractEventBody::V0(v0) if v0.topics.first() == Some(&want)))
        .count()
}

/// Was an event named `name` emitted by the most recent invocation with exactly
/// this topic list?
///
/// `#[contractevent]` prepends the event name to the topic list, so `expected`
/// starts with the event name itself — this asserts the full SPEC §9 topic
/// layout, not just that "something" was emitted.
fn has_event_with_topics(env: &Env, name: &str, expected: &[&str]) -> bool {
    let want = symbol_val(name);
    env.events()
        .all()
        .events()
        .iter()
        .filter(|e| matches!(&e.body, xdr::ContractEventBody::V0(v0) if v0.topics.first() == Some(&want)))
        .any(|e| {
            let xdr::ContractEventBody::V0(v0) = &e.body;
            v0.topics.len() == expected.len()
                && expected
                    .iter()
                    .enumerate()
                    .all(|(i, topic)| v0.topics.get(i) == Some(&symbol_val(topic)))
        })
}

/// The `revision` field of the only event named `name` in the most recent
/// invocation's log (SPEC §9). Panics when the event is absent, carries no
/// map, or has no `revision`.
fn last_event_revision(env: &Env, name: &str) -> u64 {
    let want = symbol_val(name);
    let all = env.events().all();
    let found = all
        .events()
        .iter()
        .rev()
        .find(|e| matches!(&e.body, xdr::ContractEventBody::V0(v0) if v0.topics.first() == Some(&want)))
        .unwrap_or_else(|| panic!("no `{name}` event was emitted"));
    let xdr::ContractEventBody::V0(v0) = &found.body;
    let ScVal::Map(Some(map)) = &v0.data else {
        panic!("`{name}` data must be a Map");
    };
    let entry = map
        .0
        .iter()
        .find(|e| e.key == symbol_val("revision"))
        .unwrap_or_else(|| panic!("`{name}` data must carry revision"));
    match entry.val {
        ScVal::U64(revision) => revision,
        ref other => panic!("`{name}` revision must be a U64, got {other:?}"),
    }
}

/// Raw persisted `ScVal` for `key`, read as the contract.
///
/// This is the exact stored value the authorization path would load, compared
/// without any decoding step — so "unchanged" means byte-identical storage, not
/// merely equal after a round-trip through a Rust struct (issue #360).
fn stored_scval(env: &Env, guard: &Address, key: &DataKey) -> Option<ScVal> {
    env.as_contract(guard, || {
        env.storage()
            .persistent()
            .get::<DataKey, Val>(key)
            .map(|value| ScVal::from_val(env, &value))
    })
}

// ── Test contracts ───────────────────────────────────────────────────────

fn mock_balances_key(env: &Env) -> Symbol {
    Symbol::new(env, "balances")
}

fn mock_load_balances(env: &Env) -> soroban_sdk::Map<Address, i128> {
    let key = mock_balances_key(env);
    env.storage()
        .persistent()
        .get(&key)
        .unwrap_or_else(|| soroban_sdk::Map::new(env))
}

fn mock_save_balances(env: &Env, balances: &soroban_sdk::Map<Address, i128>) {
    let key = mock_balances_key(env);
    env.storage().persistent().set(&key, balances);
}

/// Test-only mock SAC token with per-holder balance tracking (issue #361).
///
/// Stores balances in `env.storage().persistent()` using a `Map<Address, i128>`.
/// Using `env.storage()` directly with an unbounded `Map` inside a mock contract
/// is fine in tests (where storage cost and TTL/rent are not production concerns),
/// but **do not copy this pattern into shipped contract code** — production
/// Soroban contracts must bound collection sizes and manage persistent TTLs
/// explicitly (SPEC §3/§9.5).
#[contract]
pub struct MockAsset;

#[contractimpl]
#[allow(clippy::needless_pass_by_value)] // contract ABI requires owned args
impl MockAsset {
    /// Seeds `holder` with `initial_balance`, replacing any prior balance.
    /// Test-only setup helper (no auth required).
    ///
    /// # Panics
    ///
    /// Panics if `initial_balance` is negative.
    pub fn initialize(env: Env, holder: Address, initial_balance: i128) {
        assert!(initial_balance >= 0, "negative initial balance");
        let mut balances = mock_load_balances(&env);
        balances.set(holder, initial_balance);
        mock_save_balances(&env, &balances);
    }

    /// Credits `amount` to `to`'s balance. Test-only setup helper (no auth).
    ///
    /// # Panics
    ///
    /// Panics if `amount` is negative or overflows `i128`.
    pub fn mint(env: Env, to: Address, amount: i128) {
        assert!(amount >= 0, "negative mint amount");
        let mut balances = mock_load_balances(&env);
        let current = balances.get(to.clone()).unwrap_or(0);
        let updated = current.checked_add(amount).expect("balance overflow");
        balances.set(to, updated);
        mock_save_balances(&env, &balances);
    }

    /// Returns the current balance of `holder` (`0` if never funded).
    pub fn balance(env: Env, holder: Address) -> i128 {
        mock_load_balances(&env).get(holder).unwrap_or(0)
    }

    /// SAC-shaped `transfer`: requires auth from the sender, then moves
    /// `amount` from `from` to `to`, failing on insufficient funds. The guard
    /// contract is `from`, so `from.require_auth()` routes through
    /// `__check_auth` before any balance changes.
    ///
    /// # Panics
    ///
    /// Panics if `amount <= 0`, if `from` has insufficient balance, or if the
    /// recipient balance overflows `i128`.
    pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {
        from.require_auth();
        assert!(amount > 0, "non-positive transfer");
        let mut balances = mock_load_balances(&env);
        let sender_balance = balances.get(from.clone()).unwrap_or(0);
        assert!(
            sender_balance >= amount,
            "insufficient mock balance: has {sender_balance}, tried to transfer {amount}"
        );
        balances.set(from, sender_balance - amount);
        let recipient_balance = balances.get(to.clone()).unwrap_or(0);
        let credited = recipient_balance
            .checked_add(amount)
            .expect("balance overflow");
        balances.set(to.clone(), credited);
        mock_save_balances(&env, &balances);
        #[allow(deprecated)] // test-only helper; not part of the shipped surface
        env.events()
            .publish((Symbol::new(&env, "transfer_ok"),), (to, amount));
    }

    /// SAC-shaped `transfer_from(spender, from, to, amount)` (SEP-41, issue #370):
    /// requires auth from `spender` — the allowance spender authorized by the
    /// guard — then moves `amount` from `from` to `to`, failing on insufficient
    /// funds.
    ///
    /// The recipient and amount positions are what matter for policy coverage:
    /// the guard reads the recipient from args[2] and the amount from args[3]
    /// (SPEC §6.2), so a host-routed `transfer_from` is the only way to exercise
    /// those offsets against an argument list the *host* built. Allowance
    /// accounting is deliberately not modelled; authorization is taken from
    /// `spender` alone.
    ///
    /// # Panics
    ///
    /// Panics if `amount <= 0`, if `from` has insufficient balance, or if the
    /// recipient balance overflows `i128`.
    pub fn transfer_from(env: Env, spender: Address, from: Address, to: Address, amount: i128) {
        spender.require_auth();
        assert!(amount > 0, "non-positive transfer_from");
        let mut balances = mock_load_balances(&env);
        let sender_balance = balances.get(from.clone()).unwrap_or(0);
        assert!(
            sender_balance >= amount,
            "insufficient mock balance: has {sender_balance}, tried to transfer_from {amount}"
        );
        balances.set(from, sender_balance - amount);
        let recipient_balance = balances.get(to.clone()).unwrap_or(0);
        let credited = recipient_balance
            .checked_add(amount)
            .expect("balance overflow");
        balances.set(to.clone(), credited);
        mock_save_balances(&env, &balances);
        #[allow(deprecated)] // test-only helper; not part of the shipped surface
        env.events()
            .publish((Symbol::new(&env, "transfer_from_ok"),), (to, amount));
    }

    /// Touches no storage at all. Calibration point for the fixed entry that
    /// `memory_read_entries` reports for every invocation of a registered
    /// contract, on top of whatever storage entries the frame actually read.
    pub fn ping() {}
}

#[contract]
pub struct MockProtocol;

#[contractimpl]
impl MockProtocol {
    pub fn swap(account: &Address) {
        account.require_auth();
    }

    pub fn deposit(account: &Address) {
        account.require_auth();
    }
}

/// Issue #340 research probe: an allowlisted protocol whose function pulls a
/// *second* authorization from the guarded account for a nested SAC transfer.
/// The guarded account authorizes `route` (its root context) and, inside that
/// frame, `MockAsset::transfer` calls `account.require_auth()` again.
#[contract]
pub struct MockNestedRouter;

#[contractimpl]
impl MockNestedRouter {
    pub fn route(env: &Env, account: &Address, asset: &Address, to: &Address, amount: i128) {
        account.require_auth();
        MockAssetClient::new(env, asset).transfer(account, to, &amount);
    }

    pub fn route_two(
        env: &Env,
        account: &Address,
        asset: &Address,
        first_to: &Address,
        first_amount: i128,
        second_to: &Address,
        second_amount: i128,
    ) {
        account.require_auth();
        let asset_client = MockAssetClient::new(env, asset);
        asset_client.transfer(account, first_to, &first_amount);
        asset_client.transfer(account, second_to, &second_amount);
    }
}

/// Admin account contract: approves every authorization it is asked to
/// verify (`Signature = ()`, no key material needed in tests).
#[contract]
pub struct MockAdmin;

#[contractimpl]
#[allow(
    clippy::needless_pass_by_value, // trait ABI requires owned args
    clippy::used_underscore_binding // trait-required params, deliberately unused
)]
impl CustomAccountInterface for MockAdmin {
    type Signature = ();
    type Error = GuardError;

    #[allow(clippy::used_underscore_binding)] // trait-required params, deliberately unused
    fn __check_auth(
        _env: Env,
        _signature_payload: soroban_sdk::crypto::Hash<32>,
        _signatures: Self::Signature,
        _auth_contexts: soroban_sdk::Vec<Context>,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// Test helper contract to initiate contract deployment on behalf of another
/// address. This exercises the real Soroban host authorization path for contract
/// creation from within a contract invocation frame.
#[contract]
pub struct MockDeployer;

#[contractimpl]
impl MockDeployer {
    pub fn deploy_v2(
        env: &Env,
        deployer: &Address,
        salt: &BytesN<32>,
        wasm_hash: &BytesN<32>,
    ) -> Address {
        env.deployer()
            .with_address(deployer.clone(), salt.clone())
            .deploy_v2(wasm_hash.clone(), ())
    }

    pub fn deploy_with_ctor(
        env: &Env,
        deployer: &Address,
        salt: &BytesN<32>,
        wasm_hash: &BytesN<32>,
        arg: i128,
    ) -> Address {
        env.deployer()
            .with_address(deployer.clone(), salt.clone())
            .deploy_v2(wasm_hash.clone(), (arg,))
    }
}

// ── Harness ──────────────────────────────────────────────────────────────

struct Harness {
    env: Env,
    guard: Address,
    admin: Address,
    asset: Address,
    protocol: Address,
    other_protocol: Address,
    agent: SigningKey,
    recv: Address,
    other: Address,
    guard_nonce: i64,
    admin_nonce: i64,
}

impl Harness {
    fn new() -> Self {
        Self::with_env(Env::default())
    }

    fn with_short_persistent_ttl() -> Self {
        let env = Env::default();
        env.ledger().set_min_persistent_entry_ttl(2);
        env.ledger().set_max_entry_ttl(10);
        // Exercise the host's max-TTL semantics away from ledger sequence 0.
        env.ledger().set_sequence_number(1_000);
        Self::with_env(env)
    }

    fn with_env(env: Env) -> Self {
        let agent = SigningKey::from_bytes(&[7u8; 32]);
        let admin = env.register(MockAdmin, ());
        let asset = env.register(MockAsset, ());
        let protocol = env.register(MockProtocol, ());
        let other_protocol = env.register(MockProtocol, ());
        let guard = env.register(PolicyEngine, ());
        // Seed the guard with a large mock balance so policy-focused tests do
        // not fail on mock liquidity; balance-conservation tests override this.
        let asset_client = MockAssetClient::new(&env, &asset);
        asset_client.initialize(&guard, &1_000_000_000);
        // Recipients/others are arbitrary addresses used only as data.
        let recv = Address::generate(&env);
        let other = Address::generate(&env);

        // soroban-sdk 27 test env defaults to *enforcing* auth: `require_auth`
        // only passes with explicit entries. The default harness intentionally
        // uses blanket mocking for the rest of the suite because the majority of
        // tests care about policy behavior, not the auth bootstrap path; this is
        // the documented exception for the suite, not an accidental omission.
        // A dedicated test can choose explicit `set_auths` entries to verify the
        // real `require_auth` flow when admin/agent semantics matter.
        env.mock_all_auths();
        let client = PolicyEngineClient::new(&env, &guard);
        let pk = agent.verifying_key().to_bytes();
        client.initialize(&admin, &BytesN::from_array(&env, &pk));

        Harness {
            env,
            guard,
            admin,
            asset,
            protocol,
            other_protocol,
            agent,
            recv,
            other,
            guard_nonce: 1,
            admin_nonce: 1,
        }
    }

    /// Fresh registration under real host auth: initialize and the first policy
    /// set both require explicit admin entries, with no blanket `mock_all_auths`
    /// call in this harness.
    fn new_enforced_auth() -> Self {
        let env = Env::default();
        let agent = SigningKey::from_bytes(&[7u8; 32]);
        let admin = env.register(MockAdmin, ());
        let asset = env.register(MockAsset, ());
        let protocol = env.register(MockProtocol, ());
        let other_protocol = env.register(MockProtocol, ());
        let guard = env.register(PolicyEngine, ());
        let asset_client = MockAssetClient::new(&env, &asset);
        asset_client.initialize(&guard, &1_000_000_000);
        let recv = Address::generate(&env);
        let other = Address::generate(&env);

        let mut h = Harness {
            env,
            guard,
            admin,
            asset,
            protocol,
            other_protocol,
            agent,
            recv,
            other,
            guard_nonce: 1,
            admin_nonce: 1,
        };

        let pk = h.agent.verifying_key().to_bytes();
        let init_root = h.invocation(
            &h.guard,
            "initialize",
            std::vec![
                h.admin.clone().into_val(&h.env),
                BytesN::from_array(&h.env, &pk).into_val(&h.env),
            ],
        );
        let init_entry = {
            let h = &mut h;
            h.admin_entry(&init_root)
        };
        h.env.set_auths(&[init_entry]);
        PolicyEngineClient::new(&h.env, &h.guard)
            .initialize(&h.admin, &BytesN::from_array(&h.env, &pk));

        h
    }

    /// Base policy: asset = `MockAsset`, one allowed recipient, no caps.
    fn base_policy(&self) -> PolicyConfig {
        PolicyConfig {
            per_tx_cap: 0,
            window_secs: 86_400,
            window_cap: 0,
            assets: soroban_sdk::vec![&self.env, self.asset.clone()],
            protocols: soroban_sdk::Vec::new(&self.env),
            recipients: soroban_sdk::vec![&self.env, self.recv.clone()],
            recipient_window_caps: soroban_sdk::Vec::new(&self.env),
            asset_caps: soroban_sdk::Vec::new(&self.env),
            blocked_recipients: soroban_sdk::Vec::new(&self.env),
            allow_any_recipient: false,
            active_from: 0,
            active_until: 0,
            paused: false,
            dms_grace_secs: 0,
            protocol_calls_per_window: 0,
        }
    }

    fn set_time(&self, ts: u64) {
        self.env.ledger().set_timestamp(ts);
    }

    // ── Admin ops (mock mode: before any `set_auths`) ────────────────────
    fn install_policy(&self, cfg: &PolicyConfig) {
        PolicyEngineClient::new(&self.env, &self.guard).set_policy(&cfg.clone());
    }

    fn revoke_policy(&self) {
        PolicyEngineClient::new(&self.env, &self.guard).revoke_policy();
    }

    // ── Auth-entry construction ──────────────────────────────────────────

    fn invocation(
        &self,
        contract: &Address,
        fn_name: &str,
        args: std::vec::Vec<Val>,
    ) -> SorobanAuthorizedInvocation {
        self.invocation_with_subs(contract, fn_name, args, std::vec::Vec::new())
    }

    /// Build an invocation with an explicit sub-invocation tree. The host
    /// requires the declared tree to match the calls that actually execute, so
    /// a nested `require_auth` must be declared here as a child of the frame
    /// that performs it (issue #340).
    fn invocation_with_subs(
        &self,
        contract: &Address,
        fn_name: &str,
        args: std::vec::Vec<Val>,
        subs: std::vec::Vec<SorobanAuthorizedInvocation>,
    ) -> SorobanAuthorizedInvocation {
        let sc_args: std::vec::Vec<ScVal> = args
            .into_iter()
            .map(|v| xdr::ScVal::from_val(&self.env, &v))
            .collect();
        SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: xdr::ScAddress::from(contract),
                function_name: ScSymbol::try_from(fn_name.as_bytes().to_vec()).unwrap(),
                args: xdr::VecM::try_from(sc_args).unwrap(),
            }),
            sub_invocations: xdr::VecM::try_from(subs).unwrap(),
        }
    }

    fn transfer_invocation(
        &self,
        from: &Address,
        to: &Address,
        amount: i128,
    ) -> SorobanAuthorizedInvocation {
        let args = std::vec![
            from.clone().into_val(&self.env),
            to.clone().into_val(&self.env),
            amount.into_val(&self.env),
        ];
        self.invocation(&self.asset, "transfer", args)
    }

    /// Auth invocation for `MockAsset::transfer_from(spender, from, to, amount)`
    /// (SEP-41, SPEC §6.2) — the host builds this four-argument list, so args[0]
    /// is the spender and args[2] / args[3] are the recipient / amount positions
    /// the guard actually parses (issue #370).
    fn transfer_from_invocation(
        &self,
        spender: &Address,
        from: &Address,
        to: &Address,
        amount: i128,
    ) -> SorobanAuthorizedInvocation {
        let args = std::vec![
            spender.clone().into_val(&self.env),
            from.clone().into_val(&self.env),
            to.clone().into_val(&self.env),
            amount.into_val(&self.env),
        ];
        self.invocation(&self.asset, "transfer_from", args)
    }

    fn heartbeat_invocation(&self) -> SorobanAuthorizedInvocation {
        self.invocation(&self.guard, "heartbeat", std::vec![])
    }

    fn unfreeze_invocation(&self) -> SorobanAuthorizedInvocation {
        self.invocation(&self.guard, "unfreeze", std::vec![])
    }

    fn freeze_invocation(&self) -> SorobanAuthorizedInvocation {
        self.invocation(&self.guard, "freeze", std::vec![])
    }

    fn self_lock_invocation(&self) -> SorobanAuthorizedInvocation {
        self.invocation(&self.guard, "self_lock", std::vec![])
    }

    fn propose_admin_invocation(&self, new_admin: &Address) -> SorobanAuthorizedInvocation {
        self.invocation(
            &self.guard,
            "propose_admin_rotation",
            std::vec![new_admin.clone().into_val(&self.env)],
        )
    }

    fn confirm_admin_invocation(&self) -> SorobanAuthorizedInvocation {
        self.invocation(&self.guard, "confirm_admin_rotation", std::vec![])
    }

    fn cancel_admin_invocation(&self) -> SorobanAuthorizedInvocation {
        self.invocation(&self.guard, "cancel_admin_rotation", std::vec![])
    }

    fn set_policy_invocation(&self, cfg: &PolicyConfig) -> SorobanAuthorizedInvocation {
        self.invocation(
            &self.guard,
            "set_policy",
            std::vec![cfg.clone().into_val(&self.env)],
        )
    }

    fn increase_window_cap_invocation(&self, new_cap: i128) -> SorobanAuthorizedInvocation {
        self.invocation(
            &self.guard,
            "increase_window_cap",
            std::vec![new_cap.into_val(&self.env)],
        )
    }

    fn revoke_policy_invocation(&self) -> SorobanAuthorizedInvocation {
        self.invocation(&self.guard, "revoke_policy", std::vec![])
    }

    // ── Targeted patch entrypoints (issue #303) ─────────────────────

    /// Adds `recipient` to the policy allowlist via targeted patch.
    /// Validates the resulting full config before writing; a duplicate or
    /// self-addressed recipient is rejected fail-closed (state unchanged).
    fn add_recipient_invocation(&self, recipient: &Address) -> SorobanAuthorizedInvocation {
        self.invocation(
            &self.guard,
            "add_recipient",
            std::vec![recipient.clone().into_val(&self.env)],
        )
    }

    /// Removes `recipient` from the policy allowlist via targeted patch.
    /// A no-op (recipient not present) leaves storage, revision, and events untouched.
    fn remove_recipient_invocation(&self, recipient: &Address) -> SorobanAuthorizedInvocation {
        self.invocation(
            &self.guard,
            "remove_recipient",
            std::vec![recipient.clone().into_val(&self.env)],
        )
    }

    fn rotate_agent_key_invocation(&self, new_pubkey: &BytesN<32>) -> SorobanAuthorizedInvocation {
        self.invocation(
            &self.guard,
            "rotate_agent_key",
            std::vec![new_pubkey.clone().into_val(&self.env)],
        )
    }

    fn create_contract_invocation(
        &self,
        salt: &BytesN<32>,
        wasm_hash: &BytesN<32>,
    ) -> SorobanAuthorizedInvocation {
        SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::CreateContractV2HostFn(
                xdr::CreateContractArgsV2 {
                    contract_id_preimage: xdr::ContractIdPreimage::Address(
                        xdr::ContractIdPreimageFromAddress {
                            address: xdr::ScAddress::from(&self.guard),
                            salt: xdr::Uint256(salt.to_array()),
                        },
                    ),
                    executable: xdr::ContractExecutable::Wasm(xdr::Hash(wasm_hash.to_array())),
                    constructor_args: xdr::VecM::default(),
                },
            ),
            sub_invocations: xdr::VecM::default(),
        }
    }

    fn create_contract_with_ctor_invocation(
        &self,
        salt: &BytesN<32>,
        wasm_hash: &BytesN<32>,
        ctor_arg: i128,
    ) -> SorobanAuthorizedInvocation {
        let val: Val = ctor_arg.into_val(&self.env);
        let sc_val = xdr::ScVal::from_val(&self.env, &val);
        SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::CreateContractV2HostFn(
                xdr::CreateContractArgsV2 {
                    contract_id_preimage: xdr::ContractIdPreimage::Address(
                        xdr::ContractIdPreimageFromAddress {
                            address: xdr::ScAddress::from(&self.guard),
                            salt: xdr::Uint256(salt.to_array()),
                        },
                    ),
                    executable: xdr::ContractExecutable::Wasm(xdr::Hash(wasm_hash.to_array())),
                    constructor_args: xdr::VecM::try_from(std::vec![sc_val]).unwrap(),
                },
            ),
            sub_invocations: xdr::VecM::default(),
        }
    }

    fn signature_expiration_ledger(&self) -> u32 {
        self.env
            .ledger()
            .sequence()
            .saturating_add(self.env.storage().max_ttl())
    }

    fn payload(&self, nonce: i64, invocation: &SorobanAuthorizedInvocation) -> [u8; 32] {
        let preimage = HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization {
            network_id: xdr::Hash(self.env.ledger().network_id().to_array()),
            nonce,
            signature_expiration_ledger: self.signature_expiration_ledger(),
            invocation: invocation.clone(),
        });
        let mut buf: std::vec::Vec<u8> = std::vec::Vec::new();
        preimage
            .write_xdr(&mut Limited::new(&mut buf, Limits::none()))
            .unwrap();
        Sha256::digest(&buf).into()
    }

    /// Build an auth entry for the guard signed by the agent's key over the
    /// host-computed signature payload.
    fn guard_entry(&mut self, root: &SorobanAuthorizedInvocation) -> SorobanAuthorizationEntry {
        let key = self.agent.clone(); // entry builder takes &mut self
        self.guard_entry_with(&key, root)
    }

    /// Build a guard auth entry signed by an arbitrary key — for tests that
    /// must present a rotated-out or never-registered key to the account.
    fn guard_entry_with(
        &mut self,
        key: &SigningKey,
        root: &SorobanAuthorizedInvocation,
    ) -> SorobanAuthorizationEntry {
        let nonce = self.guard_nonce;
        self.guard_nonce += 1;
        let payload = self.payload(nonce, root);
        let sig = key.sign(&payload).to_bytes();
        let signature_expiration_ledger = self.signature_expiration_ledger();
        SorobanAuthorizationEntry {
            credentials: SorobanCredentials::Address(SorobanAddressCredentials {
                address: xdr::ScAddress::from(&self.guard),
                nonce,
                signature_expiration_ledger,
                signature: ScVal::Bytes(ScBytes::try_from(sig.to_vec()).unwrap()),
            }),
            root_invocation: root.clone(),
        }
    }

    /// Build an auth entry for the (signature-less) admin account.
    fn admin_entry(&mut self, root: &SorobanAuthorizedInvocation) -> SorobanAuthorizationEntry {
        let nonce = self.admin_nonce;
        self.admin_nonce += 1;
        let signature_expiration_ledger = self.signature_expiration_ledger();
        SorobanAuthorizationEntry {
            credentials: SorobanCredentials::Address(SorobanAddressCredentials {
                address: xdr::ScAddress::from(&self.admin),
                nonce,
                signature_expiration_ledger,
                signature: ScVal::Void,
            }),
            root_invocation: root.clone(),
        }
    }

    /// Build an auth entry for an arbitrary custom account (e.g. non-admin `MockAdmin`).
    fn non_admin_entry(
        &self,
        account: &Address,
        root: &SorobanAuthorizedInvocation,
    ) -> SorobanAuthorizationEntry {
        let signature_expiration_ledger = self.signature_expiration_ledger();
        SorobanAuthorizationEntry {
            credentials: SorobanCredentials::Address(SorobanAddressCredentials {
                address: xdr::ScAddress::from(account),
                nonce: 1,
                signature_expiration_ledger,
                signature: ScVal::Void,
            }),
            root_invocation: root.clone(),
        }
    }

    /// Switch the env into enforcing auth mode with exactly one entry.
    fn enforce(&mut self, entry: SorobanAuthorizationEntry) {
        self.env.set_auths(&[entry]);
    }

    // ── Guarded operations (enforcing) ───────────────────────────────────

    fn transfer(&mut self, to: &Address, amount: i128) {
        let root = self.transfer_invocation(&self.guard, to, amount);
        let entry = self.guard_entry(&root);
        self.enforce(entry);
        MockAssetClient::new(&self.env, &self.asset).transfer(&self.guard, to, &amount);
    }

    fn transfer_expect_blocked(&mut self, to: &Address, amount: i128) {
        self.transfer_blocked_reason(to, amount);
    }

    /// Signed `transfer_from` expected to be allowed, with the guard as spender
    /// (SEP-41, issue #10). `from` is the allowance holder; the guard is
    /// deliberately not an allowlisted recipient: a `transfer_from` that read
    /// args[0] as the recipient would block here, so the #370 offset check
    /// still holds.
    fn transfer_from(&mut self, from: &Address, to: &Address, amount: i128) {
        let spender = self.guard.clone();
        let root = self.transfer_from_invocation(&spender, from, to, amount);
        let entry = self.guard_entry(&root);
        self.enforce(entry);
        MockAssetClient::new(&self.env, &self.asset).transfer_from(&spender, from, to, &amount);
    }

    /// Signed `transfer_from` expected to be blocked, returning the host log.
    /// The expected reason comes from the pre-flight `check` (the same
    /// asset/recipient/amount decision path; the guard is the spender and the
    /// holder is not what the guard scores).
    fn transfer_from_blocked_reason(
        &mut self,
        from: &Address,
        to: &Address,
        amount: i128,
    ) -> std::string::String {
        let expected =
            match PolicyEngineClient::new(&self.env, &self.guard).check(&self.asset, to, &amount) {
                CheckResult::Blocked(reason) => GuardError::from_block_reason(&reason)
                    .unwrap_or_else(|| {
                        panic!("preflight returned an unknown block reason {reason:?}")
                    }),
                CheckResult::Allowed => {
                    panic!("expected preflight to block the transfer_from")
                }
            };

        let spender = self.guard.clone();
        let root = self.transfer_from_invocation(&spender, from, to, amount);
        let entry = self.guard_entry(&root);
        self.enforce(entry);
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            MockAssetClient::new(&self.env, &self.asset).transfer_from(&spender, from, to, &amount);
        }));
        let log = match res {
            Err(payload) => panic_message(payload.as_ref()),
            Ok(()) => panic!("expected the transfer_from to be blocked"),
        };
        assert!(
            log.contains(expected.reason()),
            "expected block reason {}, but the host log was: {log}",
            expected.reason()
        );
        log
    }

    /// Signed transfer *expected to be blocked*, returning the host error log so
    /// a caller can assert **which** reason blocked it (mirrors
    /// `heartbeat_with_expect_blocked`). The expected reason comes from the
    /// permissionless preflight and must match the host-routed failure.
    fn transfer_blocked_reason(&mut self, to: &Address, amount: i128) -> std::string::String {
        let expected =
            match PolicyEngineClient::new(&self.env, &self.guard).check(&self.asset, to, &amount) {
                CheckResult::Blocked(reason) => GuardError::from_block_reason(&reason)
                    .unwrap_or_else(|| {
                        panic!("preflight returned an unknown block reason {reason:?}")
                    }),
                CheckResult::Allowed => panic!("expected preflight to block the transfer"),
            };
        assert_eq!(
            self.emitted_blocked_auth(expected.reason()),
            1,
            "preflight must emit exactly one blocked auth_checked event for {}",
            expected.reason()
        );

        let root = self.transfer_invocation(&self.guard, to, amount);
        let entry = self.guard_entry(&root);
        self.enforce(entry);
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            MockAssetClient::new(&self.env, &self.asset).transfer(&self.guard, to, &amount);
        }));
        let log = match res {
            Err(payload) => panic_message(payload.as_ref()),
            Ok(()) => panic!("expected the transfer to be blocked"),
        };
        assert!(
            log.contains(expected.reason()),
            "expected block reason {}, but the host log was: {log}",
            expected.reason()
        );
        log
    }

    fn protocol_call(&mut self, contract: &Address, function: &str) {
        let root = self.invocation(
            contract,
            function,
            std::vec![self.guard.clone().into_val(&self.env)],
        );
        let entry = self.guard_entry(&root);
        self.enforce(entry);
        match function {
            "swap" => MockProtocolClient::new(&self.env, contract).swap(&self.guard),
            "deposit" => MockProtocolClient::new(&self.env, contract).deposit(&self.guard),
            _ => panic!("unsupported MockProtocol function {function}"),
        }
    }

    fn protocol_call_expect_blocked(
        &mut self,
        contract: &Address,
        function: &str,
        expected: GuardError,
    ) {
        let root = self.invocation(
            contract,
            function,
            std::vec![self.guard.clone().into_val(&self.env)],
        );
        let entry = self.guard_entry(&root);
        self.enforce(entry);
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match function {
            "swap" => MockProtocolClient::new(&self.env, contract).swap(&self.guard),
            "deposit" => MockProtocolClient::new(&self.env, contract).deposit(&self.guard),
            _ => panic!("unsupported MockProtocol function {function}"),
        }));
        let log = match res {
            Err(payload) => panic_message(payload.as_ref()),
            Ok(()) => panic!("expected protocol call to be blocked"),
        };
        assert!(
            log.contains(expected.reason()),
            "expected protocol block reason {}, but the host log was: {log}",
            expected.reason()
        );
    }

    fn heartbeat(&mut self) {
        let root = self.heartbeat_invocation();
        let entry = self.guard_entry(&root);
        self.enforce(entry);
        PolicyEngineClient::new(&self.env, &self.guard).heartbeat();
    }

    fn heartbeat_expect_blocked(&mut self, expected: GuardError) {
        let root = self.heartbeat_invocation();
        let entry = self.guard_entry(&root);
        self.enforce(entry);
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            PolicyEngineClient::new(&self.env, &self.guard).heartbeat();
        }));
        let log = match res {
            Err(payload) => panic_message(payload.as_ref()),
            Ok(()) => panic!("expected the heartbeat to be blocked"),
        };
        assert!(
            log.contains(expected.reason()),
            "expected heartbeat block reason {}, but the host log was: {log}",
            expected.reason()
        );
    }

    fn heartbeat_with(&mut self, key: &SigningKey) {
        let root = self.heartbeat_invocation();
        let entry = self.guard_entry_with(key, &root);
        self.enforce(entry);
        PolicyEngineClient::new(&self.env, &self.guard).heartbeat();
    }

    /// Send a heartbeat signed by a specific key and assert the guard blocks
    /// it. Returns the panic payload (the host's `HostError` event log), so
    /// callers can assert which reason blocked it — e.g. a signature failure
    /// vs the DMS `HeartbeatExpired`.
    fn heartbeat_with_expect_blocked(&mut self, key: &SigningKey) -> std::string::String {
        let root = self.heartbeat_invocation();
        let entry = self.guard_entry_with(key, &root);
        self.enforce(entry);
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            PolicyEngineClient::new(&self.env, &self.guard).heartbeat();
        }));
        if let Err(payload) = res {
            panic_message(payload.as_ref())
        } else {
            panic!("expected the heartbeat to be blocked")
        }
    }

    fn unfreeze(&mut self) {
        let root = self.unfreeze_invocation();
        let entry = self.admin_entry(&root);
        self.enforce(entry);
        PolicyEngineClient::new(&self.env, &self.guard).unfreeze();
    }

    /// Agent-initiated `self_lock` (issue #306), signed with the agent key and
    /// routed through `__check_auth`.
    fn self_lock(&mut self) {
        let root = self.self_lock_invocation();
        let entry = self.guard_entry(&root);
        self.enforce(entry);
        PolicyEngineClient::new(&self.env, &self.guard).self_lock();
    }

    /// Attempt an agent-signed `unfreeze`: the admin-only path must reject it,
    /// so the account stays locked.
    fn agent_signed_unfreeze_expect_failure(&mut self) {
        let root = self.unfreeze_invocation();
        let entry = self.guard_entry(&root);
        self.enforce(entry);
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            PolicyEngineClient::new(&self.env, &self.guard).unfreeze();
        }));
        assert!(
            res.is_err(),
            "the agent must not be able to clear its own self-lock"
        );
    }

    /// `set_policy` once the harness has entered enforcing auth mode: the
    /// plain `install_policy` relies on mock auth and would be rejected.
    fn set_policy_enforcing(&mut self, cfg: &PolicyConfig) {
        let root = self.set_policy_invocation(cfg);
        let entry = self.admin_entry(&root);
        self.enforce(entry);
        PolicyEngineClient::new(&self.env, &self.guard).set_policy(cfg);
    }

    fn increase_window_cap(&mut self, new_cap: i128) {
        let root = self.increase_window_cap_invocation(new_cap);
        let entry = self.admin_entry(&root);
        self.enforce(entry);
        let client = PolicyEngineClient::new(&self.env, &self.guard);
        client.increase_window_cap(&new_cap);
    }

    fn balance(&self, holder: &Address) -> i128 {
        MockAssetClient::new(&self.env, &self.asset).balance(holder)
    }

    fn set_asset_balance(&self, holder: &Address, initial_balance: i128) {
        let client = MockAssetClient::new(&self.env, &self.asset);
        client.initialize(holder, &initial_balance);
    }

    fn mint_asset(&self, to: &Address, amount: i128) {
        let client = MockAssetClient::new(&self.env, &self.asset);
        client.mint(to, &amount);
    }

    fn status(&self) -> crate::types::Status {
        PolicyEngineClient::new(&self.env, &self.guard).status()
    }

    fn status_at(&self, as_of: u64) -> crate::types::Status {
        PolicyEngineClient::new(&self.env, &self.guard).status_at(&as_of)
    }

    /// The persisted rolling-window ledger (SPEC §3), or `None` when the
    /// `Window` entry does not exist at all. Read as the contract so it sees
    /// exactly the bytes `__check_auth` would load.
    fn stored_window(&self) -> Option<crate::types::WindowState> {
        self.env.as_contract(&self.guard, || {
            self.env
                .storage()
                .persistent()
                .get::<DataKey, crate::types::WindowState>(&DataKey::Window)
        })
    }

    /// Did the guard emit an `auth_checked` event with `result = allowed`?
    /// `#[contractevent]` prepends the event name to the topic list, so the
    /// `result` topic (SPEC §9) is at index 1 and the reason at index 2. An
    /// allowed decision carries the real `ok` reason symbol, never an empty one
    /// (issue #300).
    fn emitted_allowed_auth(&self) -> bool {
        let want = ScVal::Symbol(ScSymbol::try_from(std::vec::Vec::from("allowed")).unwrap());
        let reason = symbol_val("ok");
        self.env
            .events()
            .all()
            .events()
            .iter()
            .any(|e| match &e.body {
                xdr::ContractEventBody::V0(v0) => {
                    v0.topics.get(1) == Some(&want) && v0.topics.get(2) == Some(&reason)
                }
            })
    }

    /// Count allowed `auth_checked` events (one per admitted auth context).
    fn emitted_allowed_auth_count(&self) -> usize {
        let allowed = symbol_val("allowed");
        let event_name = symbol_val("event_auth_checked");
        self.env
            .events()
            .all()
            .events()
            .iter()
            .filter(|event| match &event.body {
                xdr::ContractEventBody::V0(v0) => {
                    v0.topics.first() == Some(&event_name) && v0.topics.get(1) == Some(&allowed)
                }
            })
            .count()
    }

    /// Count blocked `auth_checked` events with the requested reason topic.
    fn emitted_blocked_auth(&self, reason: &str) -> usize {
        let blocked = symbol_val("blocked");
        let reason = symbol_val(reason);
        let event_name = symbol_val("event_auth_checked");
        self.env
            .events()
            .all()
            .events()
            .iter()
            .filter(|event| match &event.body {
                xdr::ContractEventBody::V0(v0) => {
                    v0.topics.first() == Some(&event_name)
                        && v0.topics.get(1) == Some(&blocked)
                        && v0.topics.get(2) == Some(&reason)
                }
            })
            .count()
    }

    /// Run one real, agent-signed transfer authorization and return the host's
    /// accounting for it.
    ///
    /// `try_invoke_contract_check_auth` calls `__check_auth` as the *root*
    /// invocation, so the budget trackers and the invocation resources describe
    /// exactly that frame and nothing else. Going through
    /// `MockAsset::transfer` + `require_auth` instead would nest it under the
    /// asset call and mix the two frames' costs together.
    fn measure_authorization(&mut self, to: &Address, amount: i128) -> AuthMeters {
        let root = self.transfer_invocation(&self.guard, to, amount);
        let nonce = self.guard_nonce;
        self.guard_nonce += 1;
        let payload = self.payload(nonce, &root);
        let sig = self.agent.sign(&payload).to_bytes();

        let mut args: soroban_sdk::Vec<Val> = soroban_sdk::Vec::new(&self.env);
        args.push_back(self.guard.clone().into_val(&self.env)); // from
        args.push_back(to.clone().into_val(&self.env));
        args.push_back(amount.into_val(&self.env));
        let contexts = vec![
            &self.env,
            Context::Contract(ContractContext {
                contract: self.asset.clone(),
                fn_name: Symbol::new(&self.env, "transfer"),
                args,
            }),
        ];

        let payload = BytesN::<32>::from_array(&self.env, &payload);
        let signature: Val = BytesN::<64>::from_array(&self.env, &sig).into_val(&self.env);
        self.env
            .try_invoke_contract_check_auth::<GuardError>(
                &self.guard,
                &payload,
                signature,
                &contexts,
            )
            .expect("the harness policy allows this transfer");

        let detailed = self
            .env
            .host()
            .get_detailed_last_invocation_resources()
            .expect("the check_auth frame is metered");
        AuthMeters {
            memory_read_entries: detailed.resources.memory_read_entries,
            memcmp: memcmp_charges(&self.env),
        }
    }

    /// Same as `measure_authorization`, but tolerates the default-deny answer:
    /// with no policy installed the frame is expected to be rejected, and the
    /// point of the measurement is what it read *before* rejecting.
    fn measure_blocking_authorization(&mut self, to: &Address, amount: i128) -> AuthMeters {
        let root = self.transfer_invocation(&self.guard, to, amount);
        let nonce = self.guard_nonce;
        self.guard_nonce += 1;
        let payload = self.payload(nonce, &root);
        let sig = self.agent.sign(&payload).to_bytes();

        let mut args: soroban_sdk::Vec<Val> = soroban_sdk::Vec::new(&self.env);
        args.push_back(self.guard.clone().into_val(&self.env));
        args.push_back(to.clone().into_val(&self.env));
        args.push_back(amount.into_val(&self.env));
        let contexts = vec![
            &self.env,
            Context::Contract(ContractContext {
                contract: self.asset.clone(),
                fn_name: Symbol::new(&self.env, "transfer"),
                args,
            }),
        ];

        let payload = BytesN::<32>::from_array(&self.env, &payload);
        let signature: Val = BytesN::<64>::from_array(&self.env, &sig).into_val(&self.env);
        let outcome = self.env.try_invoke_contract_check_auth::<GuardError>(
            &self.guard,
            &payload,
            signature,
            &contexts,
        );
        assert!(
            matches!(outcome, Err(Ok(GuardError::NoPolicy))),
            "an account with no policy is default-deny, got {outcome:?}"
        );

        let detailed = self
            .env
            .host()
            .get_detailed_last_invocation_resources()
            .expect("the check_auth frame is metered");
        AuthMeters {
            memory_read_entries: detailed.resources.memory_read_entries,
            memcmp: memcmp_charges(&self.env),
        }
    }

    /// Run one real, agent-signed transfer authorization and return its
    /// outcome with the host's memory and instruction accounting for that
    /// root `__check_auth` frame (issue #585). Unlike `measure_authorization`
    /// this accepts either verdict, so allow and deny paths share one probe.
    fn measure_allocation(
        &mut self,
        to: &Address,
        amount: i128,
    ) -> (Result<(), Result<GuardError, InvokeError>>, AllocMeters) {
        let root = self.transfer_invocation(&self.guard, to, amount);
        let context = self.transfer_context(&self.guard, to, amount);
        let outcome = self.invoke_check_auth_context(&root, context);
        let detailed = self
            .env
            .host()
            .get_detailed_last_invocation_resources()
            .expect("the check_auth frame is metered");
        (
            outcome,
            AllocMeters {
                mem_bytes: detailed.resources.mem_bytes,
                instructions: detailed.resources.instructions,
            },
        )
    }

    /// Invoke `__check_auth` directly via host routing and return the exact outcome:
    /// `Ok(())` on authorization success,
    /// `Err(Ok(err))` if `__check_auth` returned contract error `err`, or
    /// `Err(Err(InvokeError::Abort))` if host verification trapped (e.g. invalid signature).
    fn invoke_check_auth_transfer(
        &mut self,
        guard: &Address,
        signer: &SigningKey,
        to: &Address,
        amount: i128,
    ) -> Result<(), Result<GuardError, InvokeError>> {
        let root = self.transfer_invocation(guard, to, amount);
        let nonce = self.guard_nonce;
        self.guard_nonce += 1;
        let payload = self.payload(nonce, &root);
        let sig = signer.sign(&payload).to_bytes();

        let mut args: soroban_sdk::Vec<Val> = soroban_sdk::Vec::new(&self.env);
        args.push_back(guard.clone().into_val(&self.env));
        args.push_back(to.clone().into_val(&self.env));
        args.push_back(amount.into_val(&self.env));
        let contexts = vec![
            &self.env,
            Context::Contract(ContractContext {
                contract: self.asset.clone(),
                fn_name: Symbol::new(&self.env, "transfer"),
                args,
            }),
        ];

        let payload = BytesN::<32>::from_array(&self.env, &payload);
        let signature: Val = BytesN::<64>::from_array(&self.env, &sig).into_val(&self.env);
        self.env
            .try_invoke_contract_check_auth::<GuardError>(guard, &payload, signature, &contexts)
    }

    /// Build a raw SAC `transfer` auth context with an explicit `from` party.
    fn transfer_context(&self, from: &Address, to: &Address, amount: i128) -> Context {
        let args = vec![
            &self.env,
            from.clone().into_val(&self.env),
            to.clone().into_val(&self.env),
            amount.into_val(&self.env),
        ];
        Context::Contract(ContractContext {
            contract: self.asset.clone(),
            fn_name: Symbol::new(&self.env, "transfer"),
            args,
        })
    }

    /// Build a raw SAC `transfer_from` auth context in SEP-41 order
    /// `(spender, from, to, amount)` with explicit parties.
    fn transfer_from_context(
        &self,
        spender: &Address,
        from: &Address,
        to: &Address,
        amount: i128,
    ) -> Context {
        let args = vec![
            &self.env,
            spender.clone().into_val(&self.env),
            from.clone().into_val(&self.env),
            to.clone().into_val(&self.env),
            amount.into_val(&self.env),
        ];
        Context::Contract(ContractContext {
            contract: self.asset.clone(),
            fn_name: Symbol::new(&self.env, "transfer_from"),
            args,
        })
    }

    /// Sign a host-computed invocation and invoke `__check_auth` over exactly
    /// the supplied contexts. Used for call shapes the mock asset cannot route
    /// itself (a non-guard `from`, or `transfer_from`).
    fn invoke_check_auth_context(
        &mut self,
        root: &SorobanAuthorizedInvocation,
        context: Context,
    ) -> Result<(), Result<GuardError, InvokeError>> {
        let nonce = self.guard_nonce;
        self.guard_nonce += 1;
        let payload = self.payload(nonce, root);
        let sig = self.agent.sign(&payload).to_bytes();
        let contexts = vec![&self.env, context];
        let guard = self.guard.clone();
        self.invoke_check_auth_raw(&guard, &payload, &sig, &contexts)
    }

    /// Invoke `__check_auth` with explicit raw payload and raw signature bytes.
    fn invoke_check_auth_raw(
        &self,
        guard: &Address,
        payload_bytes: &[u8; 32],
        sig_bytes: &[u8; 64],
        contexts: &soroban_sdk::Vec<Context>,
    ) -> Result<(), Result<GuardError, InvokeError>> {
        let payload = BytesN::<32>::from_array(&self.env, payload_bytes);
        let signature: Val = BytesN::<64>::from_array(&self.env, sig_bytes).into_val(&self.env);
        self.env
            .try_invoke_contract_check_auth::<GuardError>(guard, &payload, signature, contexts)
    }

    /// The fixed entry `memory_read_entries` reports for *every* invocation of
    /// a registered contract, independent of how much storage the frame reads.
    /// Calibrated against an entry point that reads nothing, so the per-key
    /// read counts asserted on a real authorization are read off the host's
    /// footprint accounting rather than hard-coded.
    fn footprint_constant(&self) -> i32 {
        MockAssetClient::new(&self.env, &self.asset).ping();
        self.footprint_entries()
    }

    fn footprint_entries(&self) -> i32 {
        self.env
            .host()
            .get_detailed_last_invocation_resources()
            .map_or(0, |d| d.resources.memory_read_entries)
    }

    /// The `(old, new)` key fingerprints carried by the most recent
    /// `agent_rotated` event (SPEC §9), as raw `ScVal`s. Panics if the event
    /// is absent or malformed.
    fn agent_rotated_fingerprints(&self) -> (ScVal, ScVal) {
        let event_name = symbol_val("event_agent_rotated");
        for event in self.env.events().all().events().iter().rev() {
            let xdr::ContractEventBody::V0(v0) = &event.body;
            if v0.topics.first() != Some(&event_name) {
                continue;
            }
            let ScVal::Map(Some(map)) = &v0.data else {
                panic!("agent_rotated data is not a map");
            };
            let mut old = None;
            let mut new = None;
            for entry in &map.0 {
                if entry.key == symbol_val("old_fingerprint") {
                    old = Some(entry.val.clone());
                } else if entry.key == symbol_val("new_fingerprint") {
                    new = Some(entry.val.clone());
                }
            }
            return (
                old.expect("agent_rotated is missing old_fingerprint"),
                new.expect("agent_rotated is missing new_fingerprint"),
            );
        }
        panic!("no agent_rotated event was emitted");
    }

    /// The address pair carried by the most recent admin-rotation event with
    /// the given name (SPEC §7.2 / §9), as raw `ScVal`s. Panics if the event
    /// is absent or malformed.
    fn admin_rotation_event(&self, event: &str, first: &str, second: &str) -> (ScVal, ScVal) {
        let want = symbol_val(event);
        for e in self.env.events().all().events().iter().rev() {
            let xdr::ContractEventBody::V0(v0) = &e.body;
            if v0.topics.first() != Some(&want) {
                continue;
            }
            let ScVal::Map(Some(map)) = &v0.data else {
                panic!("{event} data is not a map");
            };
            let mut a = None;
            let mut b = None;
            for entry in &map.0 {
                if entry.key == symbol_val(first) {
                    a = Some(entry.val.clone());
                } else if entry.key == symbol_val(second) {
                    b = Some(entry.val.clone());
                }
            }
            return (
                a.unwrap_or_else(|| panic!("{event} is missing {first}")),
                b.unwrap_or_else(|| panic!("{event} is missing {second}")),
            );
        }
        panic!("no {event} event was emitted");
    }

    /// The on-chain `Admin` / `PendingAdmin` slots, read directly from the
    /// guard's instance storage.
    fn stored_admins(&self) -> (Option<Address>, Option<Address>) {
        self.env.as_contract(&self.guard, || {
            let instance = self.env.storage().instance();
            (
                instance.get(&DataKey::Admin),
                instance.get(&DataKey::PendingAdmin),
            )
        })
    }
}

// ── Full lifecycle under real host auth (issue #438) ──────────────────────
//
// The rest of this suite mocks auth on purpose (see the harness header):
// most tests care about policy *behaviour*, not about how the account is
// authorized, and hand-signing every admin call would bury that intent.
//
// The blanket mock hides a whole class of regressions, though: a
// `require_auth` that no longer matches the recorded admin, an auth entry
// built against the wrong invocation tree, a signature over the wrong
// payload. None of them can show up while `mock_all_auths()` short-circuits
// every authorization.
//
// The test below closes that gap for the registration path. It runs the
// whole lifecycle — `initialize`, `set_policy`, and an agent-signed
// transfer — under *real* host auth, with explicit `set_auths` entries and
// no `mock_all_auths()` call anywhere in the flow.

/// A fresh registration must be usable end to end under real host auth: the
/// admin authorizes `initialize` and `set_policy`, the agent authorizes a
/// guarded transfer, and the installed policy decides it.
#[test]
fn full_lifecycle_runs_under_real_host_auth() {
    // 1. Registration under a real admin auth entry.
    let mut h = Harness::new_enforced_auth();
    let (admin, pending) = h.stored_admins();
    assert_eq!(
        admin,
        Some(h.admin.clone()),
        "initialize must store the admin that authorized it"
    );
    assert_eq!(
        pending, None,
        "no admin rotation is pending after initialize"
    );
    assert!(
        !h.status().has_policy,
        "a fresh registration has no policy yet"
    );

    // 2. Policy install under a real admin auth entry.
    let mut p = h.base_policy();
    p.per_tx_cap = 50;
    h.set_policy_enforcing(&p);
    let status = h.status();
    assert!(status.has_policy, "set_policy must install the policy");
    assert_eq!(
        status.policy_revision, 1,
        "the first policy install is revision 1"
    );

    // 3. An agent-signed transfer under the installed policy is allowed.
    let recv = h.recv.clone();
    h.transfer(&recv, 20);
    assert!(
        h.emitted_allowed_auth(),
        "the guarded transfer must be decided by the policy, not mocked away"
    );

    // 4. The same policy blocks an over-cap transfer in the same lifecycle.
    let reason = h.transfer_blocked_reason(&recv, 51);
    assert!(
        reason.contains("per_tx_cap_exceeded"),
        "an over-cap transfer must be blocked with the cap reason, got {reason}"
    );

    // 5. The admin authorization is enforced, not merely present: an entry
    //    belonging to a different account must not be able to set a policy.
    let impostor = h.env.register(MockAdmin, ());
    let root = h.set_policy_invocation(&p);
    let entry = h.non_admin_entry(&impostor, &root);
    h.enforce(entry);
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        PolicyEngineClient::new(&h.env, &h.guard).set_policy(&p);
    }));
    assert!(
        res.is_err(),
        "a non-admin entry must not be able to install a policy"
    );
    assert_eq!(
        h.status().policy_revision,
        1,
        "the rejected install must leave the installed policy untouched"
    );
}

// ── GuardScenario: declarative scenario builder (issue #63) ──────────────
//
// Each call maps 1:1 onto a step of the SPEC §11 scenario walkthrough, so a
// scenario reads as one block instead of repeating harness wiring:
//
//   | Builder call                        | SPEC §11 step                                |
//   |-------------------------------------|----------------------------------------------|
//   | `GuardScenario::new()`              | deploy guard + MockAsset, register agent key |
//   | `.at(t)`                            | advance the ledger clock to timestamp `t`     |
//   | `.policy(|p| { .. })`              | install/modify the policy (`set_policy`)     |
//   | `.expect_transfer(&to, amt)`        | signed SAC transfer expected **Allowed**     |
//   | `.expect_block(reason, &to, amt)`   | signed SAC transfer expected **Blocked(reason)** |
//   | `.heartbeat()` / `.heartbeat_blocked()` / `.unfreeze()` | agent/admin ops under enforcing auth |
//
// `expect_block` asserts the *reason*, not just the verdict, by matching the
// host log a blocked `require_auth` produces (the same technique as
// `heartbeat_with_expect_blocked`). Building consumes `self`, so a scenario is
// a single expression.
struct GuardScenario {
    h: Harness,
}

impl GuardScenario {
    fn new() -> Self {
        Self { h: Harness::new() }
    }

    /// Advance the ledger clock to `ts`.
    fn at(self, ts: u64) -> Self {
        self.h.set_time(ts);
        self
    }

    /// Install a policy built from the harness base policy and mutated by `f`.
    fn policy(self, f: impl FnOnce(&mut PolicyConfig)) -> Self {
        let mut p = self.h.base_policy();
        f(&mut p);
        self.h.install_policy(&p);
        self
    }

    /// A signed SAC transfer expected to be **Allowed**.
    fn expect_transfer(mut self, to: &Address, amount: i128) -> Self {
        self.h.transfer(to, amount);
        self
    }

    /// A signed SAC transfer expected to be **Blocked** for `reason`.
    fn expect_block(mut self, reason: GuardError, to: &Address, amount: i128) -> Self {
        let expected = reason.reason();
        let log = self.h.transfer_blocked_reason(to, amount);
        assert!(
            log.contains(expected),
            "expected block reason {expected:?}, but the host log was: {log}"
        );
        self
    }

    /// A signed heartbeat expected to be **Allowed**.
    fn heartbeat(mut self) -> Self {
        self.h.heartbeat();
        self
    }

    /// A signed heartbeat expected to be **Blocked**.
    fn heartbeat_blocked(mut self, reason: GuardError) -> Self {
        self.h.heartbeat_expect_blocked(reason);
        self
    }

    /// Admin `unfreeze` under enforcing auth (the DMS reversal path, SPEC §5).
    fn unfreeze(mut self) -> Self {
        self.h.unfreeze();
        self
    }

    fn recipient(&self) -> Address {
        self.h.recv.clone()
    }

    fn other(&self) -> Address {
        self.h.other.clone()
    }

    fn status(&self) -> crate::types::Status {
        self.h.status()
    }

    /// Shared env handle, for event assertions that read `env.events()`.
    fn env(&self) -> &Env {
        &self.h.env
    }

    /// Assert the guard emitted an `auth_checked` event with `result = allowed`.
    fn assert_allowed_auth_emitted(&self) -> &Self {
        assert!(
            self.h.emitted_allowed_auth(),
            "expected an allowed auth_checked event"
        );
        self
    }
}

// ── Scenarios ────────────────────────────────────────────────────────────

#[test]
fn lifecycle_initialize_once_then_status() {
    let h = Harness::new();
    // Second initialize must fail even under mock auth.
    let client = PolicyEngineClient::new(&h.env, &h.guard);
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.initialize(&h.admin, &BytesN::from_array(&h.env, &[9u8; 32]));
    }));
    assert!(res.is_err(), "initialize must be exactly-once");

    let st = client.status();
    assert!(!st.has_policy);
    assert_eq!(st.policy_revision, 0);
    assert!(!st.admin_frozen);
    assert!(!st.heartbeat_expired);
    assert_eq!(st.now, 0);
}

/// Issue #339: a freshly initialized account reports the policy-model format
/// version it was built against, and the constant itself is pinned so a bump
/// is a deliberate, reviewed act rather than a silent release change.
#[test]
fn policy_format_version_is_recorded_at_initialize() {
    let h = Harness::new();
    let client = PolicyEngineClient::new(&h.env, &h.guard);

    assert_eq!(client.policy_version(), crate::POLICY_FORMAT_VERSION);
    let stored: Option<u32> = h.env.as_contract(&h.guard, || {
        h.env.storage().instance().get(&DataKey::PolicyVersion)
    });
    assert_eq!(
        stored,
        Some(crate::POLICY_FORMAT_VERSION),
        "initialize must write the format version to instance storage"
    );
    assert_eq!(
        crate::POLICY_FORMAT_VERSION,
        1,
        "bumping POLICY_FORMAT_VERSION is a deliberate change: update SPEC §3/§7, \
         its version-policy paragraph, and this assertion together"
    );
}

/// Issue #339: the read never traps and reports `0` (never a valid format
/// version) on an account that has not been initialized.
#[test]
fn policy_format_version_is_zero_before_initialize() {
    let env = Env::default();
    let guard = env.register(PolicyEngine, ());
    let client = PolicyEngineClient::new(&env, &guard);

    assert_eq!(client.policy_version(), 0);
}

// ── Issue #340 research spike: nested / sub-invocation authorizations ────
//
// Does the host collapse a protocol's nested `require_auth` on the account
// into the parent context, hide it, or deliver it as a separate context to
// `__check_auth`? `MockNestedRouter::route` is an allowlisted protocol call
// that performs a second `require_auth` from the same account for a nested
// SAC transfer. The declared auth tree is `route` -> `transfer`.

/// Builds the auth tree for `MockNestedRouter::route(guard, asset, to, amount)`
/// with the nested `MockAsset::transfer(guard, to, amount)` declared as a
/// sub-invocation, exactly as the host requires for the nested authorization.
fn nested_route_invocation(
    h: &Harness,
    router: &Address,
    to: &Address,
    amount: i128,
) -> SorobanAuthorizedInvocation {
    let nested = h.transfer_invocation(&h.guard, to, amount);
    h.invocation_with_subs(
        router,
        "route",
        std::vec![
            h.guard.clone().into_val(&h.env),
            h.asset.clone().into_val(&h.env),
            to.clone().into_val(&h.env),
            amount.into_val(&h.env),
        ],
        std::vec![nested],
    )
}

fn policy_allowing_router(h: &Harness, router: &Address) -> PolicyConfig {
    let mut policy = h.base_policy();
    policy.protocols = vec![
        &h.env,
        ProtocolRule {
            contract: router.clone(),
            fns: Some(vec![&h.env, Symbol::new(&h.env, "route")]),
            paused: false,
        },
    ];
    policy
}

/// The nested `require_auth` is **visible**: the host delivers it as its own
/// entry in `auth_contexts` (one guard decision, and therefore one
/// `auth_checked` event, per context). A collapsed or hidden nested context
/// would produce exactly one allowed event for this invocation.
#[test]
fn nested_authorization_is_delivered_as_a_separate_auth_context() {
    let mut h = Harness::new();
    let router = h.env.register(MockNestedRouter, ());
    h.install_policy(&policy_allowing_router(&h, &router));

    let recv = h.recv.clone();
    let root = nested_route_invocation(&h, &router, &recv, 10);
    let entry = h.guard_entry(&root);
    h.enforce(entry);
    MockNestedRouterClient::new(&h.env, &router).route(&h.guard, &h.asset, &recv, &10);

    assert_eq!(
        h.emitted_allowed_auth_count(),
        2,
        "the outer protocol call and its nested SAC transfer must each be \
         evaluated as a separate context (issue #340)"
    );
}

/// The nested context is not merely visible — it is **enforced**. The outer
/// protocol call is allowlisted, but the nested transfer targets a recipient
/// outside the allowlist, so the whole authorization must be rejected with the
/// nested context's reason. This is the property that makes fine-grained v2
/// enforcement possible.
#[test]
fn nested_authorization_is_evaluated_against_policy() {
    let mut h = Harness::new();
    let router = h.env.register(MockNestedRouter, ());
    h.install_policy(&policy_allowing_router(&h, &router));

    let other = h.other.clone();
    let root = nested_route_invocation(&h, &router, &other, 10);
    let entry = h.guard_entry(&root);
    h.enforce(entry);
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        MockNestedRouterClient::new(&h.env, &router).route(&h.guard, &h.asset, &other, &10);
    }));
    let log = match res {
        Err(payload) => panic_message(payload.as_ref()),
        Ok(()) => panic!("the nested transfer to a non-allowlisted recipient must be blocked"),
    };
    assert!(
        log.contains("recipient_not_allowed"),
        "the nested context must be judged by the guard's policy, but the host log was: {log}"
    );
}

#[test]
fn persistent_read_refreshes_ttl_below_half_life() {
    let h = Harness::with_short_persistent_ttl();
    h.set_time(1_000);
    h.install_policy(&h.base_policy());

    let client = PolicyEngineClient::new(&h.env, &h.guard);
    let initial_sequence = h.env.ledger().sequence();
    h.env.ledger().set_sequence_number(initial_sequence + 6);

    assert!(client.policy().is_some());
    let policy_ttl = h.env.as_contract(&h.guard, || {
        h.env.storage().persistent().get_ttl(&DataKey::Policy)
    });
    assert_eq!(
        policy_ttl, 10,
        "a successful read should restore the TTL to max"
    );
}

#[test]
fn archived_policy_window_and_heartbeat_restore_without_resetting_limits() {
    let mut h = Harness::with_short_persistent_ttl();
    let recv = h.recv.clone();
    let mut policy = h.base_policy();
    policy.window_cap = 100;
    policy.dms_grace_secs = 60;
    h.set_time(1_000);
    h.install_policy(&policy);
    h.set_time(1_010);
    h.transfer(&recv, 80);

    // Let Policy, Window, LastHeartbeat, and AdminFrozen all pass their
    // deliberately short test TTL. Protocol 23+ restores archived persistent
    // entries from the invocation's restore footprint before contract code.
    let expired_sequence = h.env.ledger().sequence() + 11;
    h.env.ledger().set_sequence_number(expired_sequence);

    let client = PolicyEngineClient::new(&h.env, &h.guard);
    assert_eq!(client.policy(), Some(policy));

    // The check does not change spend accounting but succeeds as an invocation,
    // so it commits TTL refreshes. The 80 units in Window must still block 30.
    let detail = h.env.as_contract(&h.guard, || {
        PolicyEngine::check_detailed(h.env.clone(), h.asset.clone(), recv.clone(), 30)
    });
    assert_eq!(
        detail.result,
        CheckResult::Blocked(Symbol::new(&h.env, "window_cap_exceeded"))
    );

    let status = client.status();
    assert!(!status.admin_frozen);
    assert_eq!(status.last_heartbeat, 1_000);
    h.set_time(1_100);
    assert!(client.status().heartbeat_expired);

    let ttls = h.env.as_contract(&h.guard, || {
        let persistent = h.env.storage().persistent();
        (
            persistent.get_ttl(&DataKey::Policy),
            persistent.get_ttl(&DataKey::Window),
            persistent.get_ttl(&DataKey::LastHeartbeat),
            persistent.get_ttl(&DataKey::AdminFrozen),
        )
    });
    assert_eq!(ttls, (10, 10, 10, 10));
}

#[test]
fn allowed_transaction_succeeds() {
    let s = GuardScenario::new();
    let recv = s.recipient();
    let s = s.policy(|_| {}).at(1_000).expect_transfer(&recv, 50);
    s.assert_allowed_auth_emitted();
    assert!(!s.status().heartbeat_expired);
}

#[test]
fn detailed_check_reports_exact_headroom_and_effective_caps() {
    let mut h = Harness::new();
    let mut policy = h.base_policy();
    policy.per_tx_cap = 75;
    policy.window_cap = 100;
    h.install_policy(&policy);
    h.set_time(1_000);
    let recv = h.recv.clone();
    h.transfer(&recv, 40);

    let detail = h.env.as_contract(&h.guard, || {
        PolicyEngine::check_detailed(h.env.clone(), h.asset.clone(), recv.clone(), 10)
    });
    assert_eq!(detail.result, CheckResult::Allowed);
    assert_eq!(detail.remaining_window, Some(60));
    assert_eq!(detail.per_tx_cap, Some(75));
    assert_eq!(detail.effective_per_tx_cap, Some(75));
    assert_eq!(detail.effective_window_cap, Some(100));
}

#[test]
fn detailed_check_reports_none_for_disabled_caps() {
    let h = Harness::new();
    h.install_policy(&h.base_policy());
    let detail = h.env.as_contract(&h.guard, || {
        PolicyEngine::check_detailed(h.env.clone(), h.asset.clone(), h.recv.clone(), 10)
    });
    assert_eq!(detail.result, CheckResult::Allowed);
    assert_eq!(detail.remaining_window, None);
    assert_eq!(detail.per_tx_cap, None);
    assert_eq!(detail.effective_per_tx_cap, None);
    assert_eq!(detail.effective_window_cap, None);
}

/// Issue #348: the consumption read is defined (zeroed, never trapping) with
/// no policy installed — the default-deny state has no window to report.
#[test]
fn window_consumption_is_empty_without_a_policy() {
    let h = Harness::new();
    let client = PolicyEngineClient::new(&h.env, &h.guard);
    let wc = client.window_consumption();
    assert_eq!(wc.total, 0);
    assert_eq!(wc.entries, 0);
}

/// Issue #348: the read reports live consumption after zero, partial and full
/// use of the rolling window, and prunes expired entries on a rollover.
#[test]
fn window_consumption_tracks_spend_and_rolls_over() {
    let mut h = Harness::new();
    let mut policy = h.base_policy();
    policy.per_tx_cap = 100;
    policy.window_cap = 100;
    policy.window_secs = 60;
    h.install_policy(&policy);
    let recv = h.recv.clone();
    let client = PolicyEngineClient::new(&h.env, &h.guard);

    // Zero consumption: policy installed, nothing spent.
    h.set_time(1_000);
    let wc = client.window_consumption();
    assert_eq!((wc.total, wc.entries), (0, 0));

    // Partial consumption: one entry, expiring at 1000 + 60.
    h.transfer(&recv, 60);
    let wc = client.window_consumption();
    assert_eq!(wc.total, 60);
    assert_eq!(wc.entries, 1);

    // Full consumption: a second entry fills the cap.
    h.set_time(1_010);
    h.transfer(&recv, 40);
    let wc = client.window_consumption();
    assert_eq!(wc.total, 100);
    assert_eq!(wc.entries, 2);

    // Rollover: at 1060 the first entry is exactly expired, at 1070 the second
    // is too — the read prunes rather than replaying the cached total.
    h.set_time(1_060);
    let wc = client.window_consumption();
    assert_eq!((wc.total, wc.entries), (40, 1));

    h.set_time(1_070);
    let wc = client.window_consumption();
    assert_eq!((wc.total, wc.entries), (0, 0));
}

/// Issue #348: with the rolling window disabled, the read remains
/// well-defined and reports zero consumption.
#[test]
fn window_consumption_is_empty_when_window_disabled() {
    let h = Harness::new();
    let mut policy = h.base_policy();
    policy.window_secs = 0;
    h.install_policy(&policy);
    let client = PolicyEngineClient::new(&h.env, &h.guard);
    let wc = client.window_consumption();
    assert_eq!((wc.total, wc.entries), (0, 0));
}

#[test]
fn blocked_detailed_check_reports_headroom_without_writing_window() {
    let mut h = Harness::new();
    let mut policy = h.base_policy();
    policy.window_cap = 100;
    h.install_policy(&policy);
    h.set_time(1_000);
    let recv = h.recv.clone();
    h.transfer(&recv, 40);

    let first = h.env.as_contract(&h.guard, || {
        PolicyEngine::check_detailed(h.env.clone(), h.asset.clone(), recv.clone(), 70)
    });
    assert_eq!(
        first.result,
        CheckResult::Blocked(Symbol::new(&h.env, "window_cap_exceeded"))
    );
    assert_eq!(first.remaining_window, Some(60));
    let second = h.env.as_contract(&h.guard, || {
        PolicyEngine::check_detailed(h.env.clone(), h.asset.clone(), recv.clone(), 1)
    });
    assert_eq!(second.remaining_window, Some(60));
}

#[test]
fn batch_check_stages_admissions_and_matches_auth_outcome() {
    let mut h = Harness::new();
    let mut policy = h.base_policy();
    policy.window_cap = 100;
    h.install_policy(&policy);
    h.set_time(1_000);

    let first = BatchTransfer {
        to: h.recv.clone(),
        amount: 60,
    };
    let second = BatchTransfer {
        to: h.recv.clone(),
        amount: 50,
    };
    let batch = h.env.as_contract(&h.guard, || {
        PolicyEngine::check_batch(
            h.env.clone(),
            h.asset.clone(),
            soroban_sdk::vec![&h.env, first.clone(), second.clone()],
        )
    });
    assert_eq!(batch.verdicts.len(), 2);
    assert_eq!(batch.verdicts.get(0), Some(CheckResult::Allowed));
    assert_eq!(
        batch.verdicts.get(1),
        Some(CheckResult::Blocked(Symbol::new(
            &h.env,
            "window_cap_exceeded",
        )))
    );
    assert!(!batch.admissible);

    h.transfer(&h.recv.clone(), first.amount);
    let second_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        h.transfer(&h.recv.clone(), second.amount);
    }));
    assert!(
        second_result.is_err(),
        "the same staged window must reject the second transfer"
    );
}

#[test]
fn policy_revision_increments_across_set_and_revoke() {
    let h = Harness::new();
    let client = PolicyEngineClient::new(&h.env, &h.guard);

    // 0 pre-first-set
    let mut st = client.status();
    assert_eq!(st.policy_revision, 0);

    // 1 after set
    h.env.mock_all_auths();
    client.set_policy(&h.base_policy());
    st = client.status();
    assert_eq!(st.policy_revision, 1);

    // 2 after revoke
    h.env.mock_all_auths();
    client.revoke_policy();
    st = client.status();
    assert_eq!(st.policy_revision, 2);

    // 3 after second set
    h.env.mock_all_auths();
    client.set_policy(&h.base_policy());
    st = client.status();
    assert_eq!(st.policy_revision, 3);
}

#[test]
fn no_policy_is_default_deny_on_chain() {
    let s = GuardScenario::new();
    // initialize only — no policy ever installed.
    let recv = s.recipient();
    s.at(1_000).expect_block(GuardError::NoPolicy, &recv, 10);
}

/// Issue #299: `AuthSnapshot::load` resolves the installed policy before any
/// account-gate flag is read, so an account that is both admin-frozen and
/// policy-less reports `no_policy` — not `admin_frozen`. Pins the precedence
/// the reordered SPEC §4 table documents.
#[test]
fn frozen_and_no_policy_reports_no_policy_on_chain() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    h.set_time(1_000);
    h.env.mock_all_auths();
    PolicyEngineClient::new(&h.env, &h.guard).freeze();

    let log = h.transfer_blocked_reason(&recv, 10);
    assert!(
        log.contains(GuardError::NoPolicy.reason()),
        "a frozen, policy-less account must report no_policy; got: {log}"
    );
}

#[test]
fn per_tx_cap_violation_blocked_without_window_effect() {
    let s = GuardScenario::new();
    let recv = s.recipient();
    s.policy(|p| {
        p.per_tx_cap = 50;
        p.window_cap = 100; // also watch the window: blocked txs must not spend it
    })
    .at(1_000)
    .expect_transfer(&recv, 20) // ok: window total 20
    .expect_block(GuardError::PerTxCapExceeded, &recv, 60) // 60 > 50; window must stay 20
    .expect_transfer(&recv, 30) // total 50 — would fail if the blocked 60 had counted (110 > 100)
    .expect_transfer(&recv, 50) // total exactly 100
    .expect_block(GuardError::WindowCapExceeded, &recv, 1); // ledger genuinely full
}

/// SPEC §6.2 rule 4: `per_tx_cap` comparison is exclusive-of-blocking (inclusive cap):
/// a transfer with `amount == per_tx_cap` is admitted; `amount == per_tx_cap + 1` is
/// blocked with `per_tx_cap_exceeded`.
#[test]
fn per_tx_cap_boundary_admitted_at_cap_and_blocked_at_cap_plus_one() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let mut p = h.base_policy();
    p.per_tx_cap = 50;
    // Generous window cap so only the per-tx cap is exercised.
    p.window_cap = 1_000;
    h.install_policy(&p);
    h.set_time(1_000);

    // amount == per_tx_cap (50): admitted.
    h.transfer(&recv, 50);

    // amount == per_tx_cap + 1 (51): blocked with per_tx_cap_exceeded.
    let reason = h.transfer_blocked_reason(&recv, 51);
    assert!(
        reason.contains("per_tx_cap_exceeded"),
        "expected per_tx_cap_exceeded for amount == per_tx_cap + 1, got: {reason}"
    );

    // Preflight simulation check() also agrees on the boundary.
    let client = PolicyEngineClient::new(&h.env, &h.guard);
    assert_eq!(client.check(&h.asset, &recv, &50), CheckResult::Allowed);
    assert_eq!(
        client.check(&h.asset, &recv, &51),
        CheckResult::Blocked(Symbol::new(&h.env, "per_tx_cap_exceeded"))
    );
}

#[test]
fn rolling_window_cap_blocks_and_recovers_after_expiry() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let mut p = h.base_policy();
    p.window_secs = 100;
    p.window_cap = 50;
    h.install_policy(&p);

    h.set_time(0);
    h.transfer(&recv, 30); // ok
    h.set_time(50);
    h.transfer_expect_blocked(&recv, 30); // 60 > 50 within a 100s span
    h.set_time(150); // first spend (ts 0) has expired: 150-100 = 50 >= 0
    h.transfer(&recv, 30); // ok again -> window is genuinely rolling
}

/// SPEC §11 scenario 3, automated: cap hit → blocked → rollover restores
/// spending → exact-boundary membership.
///
/// The testnet proof (SPEC §11 scenario 3, fixture `tests/fixtures/README.md` §3)
/// used the same window — `window_secs = 60`, `window_cap = 150`, spend 50, then
/// 110 is blocked — but proving the window is *rolling* required waiting out the
/// 60-second window in wall-clock time. In the Soroban test env that wait is a
/// ledger-timestamp jump, so the scenario is deterministic and belongs in CI.
///
/// Sequence note: this is the dedicated minimal scenario-3 case. The exact-boundary
/// arithmetic is not re-derived here — it is pinned by the `src/window.rs` unit
/// fixtures `exact_boundary_semantics` (an entry at `ts + window_secs == now` is
/// exactly expired) and `prune_boundary_is_addition_form_at_zero_timestamp` — and
/// multi-rollover budget recovery belongs to
/// `agent_runtime_lifecycle_simulation_continuous_heartbeat_loop_and_spends`.
/// This test only asserts the rollover as observed through the contract boundary
/// (`auth_checked` admit/deny plus `status().window_remaining`).
#[test]
fn spec_11_scenario_3_window_rollover_restores_spending() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let mut p = h.base_policy();
    // The window the live fixture used: a 150-unit cap over a 60-second window.
    // `per_tx_cap` is set to 150 (the largest value §8 allows with that window
    // cap) rather than the fixture's historical 1000, which current validation
    // rejects as `PerTxCapExceedsWindowCap`; no transfer below trips it.
    p.per_tx_cap = 150;
    p.window_secs = 60;
    p.window_cap = 150;
    h.install_policy(&p);

    // Away from timestamp 0, so the boundary is the addition form
    // (`ts + window_secs`) rather than a saturated subtraction.
    let t0 = 1_000_000u64;
    h.set_time(t0);

    // §11 scenario 3, step 1 — a policy-respecting spend inside the window.
    h.transfer(&recv, 50);

    // Step 2 — the later transfer pushes the cumulative total past `window_cap`
    // and is blocked. The denied attempt does not consume budget (SPEC §6.0), so
    // headroom is still exactly the admitted 50.
    h.transfer_expect_blocked(&recv, 110); // 50 + 110 = 160 > 150
    assert_eq!(h.status().window_remaining, Some(100)); // 150 - 50

    // Step 3 — still inside the window: the admission at `t0` is live, so the
    // identical transfer stays blocked. This is the retention half of the
    // boundary rule the `src/window.rs` fixtures pin.
    h.set_time(t0 + p.window_secs - 1);
    h.transfer_expect_blocked(&recv, 110);
    assert_eq!(h.status().window_remaining, Some(100));

    // Step 4 — `window_secs + 1`: the spend admitted at `t0` has aged out, so
    // the same transfer is admitted now. This is the rollover the testnet run
    // had to wait 60 real seconds for.
    h.set_time(t0 + p.window_secs + 1);
    h.transfer(&recv, 110);
    assert_eq!(h.status().window_remaining, Some(40)); // 150 - 110

    // Step 5 — exact-boundary membership for the *new* admission: one second
    // before `admitted_at + window_secs` it still counts, so 41 is over the cap
    // and blocked...
    let admitted_at = t0 + p.window_secs + 1;
    h.set_time(admitted_at + p.window_secs - 1);
    h.transfer_expect_blocked(&recv, 41); // 110 + 41 = 151 > 150
    assert_eq!(h.status().window_remaining, Some(40));

    // ...and at exactly `admitted_at + window_secs` it is expired (SPEC §3.1:
    // `ts + window_secs == now`), so the full cap is available again. That is
    // rolling-window membership, not a fixed-bucket reset.
    h.set_time(admitted_at + p.window_secs);
    h.transfer(&recv, 150);
    assert_eq!(h.status().window_remaining, Some(0));
}

#[test]
fn disabled_window_cap_writes_no_window_entries() {
    // Issue #20: `window_cap = 0` disables the rolling window, so a caps-only
    // policy (per_tx_cap set, window off) must not accrue spend rows —
    // otherwise every allowed transfer would grow persistent storage forever.
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let mut p = h.base_policy();
    p.per_tx_cap = 100; // caps-only policy
    p.window_cap = 0; // window disabled
    h.install_policy(&p);
    h.set_time(1_000);

    for _ in 0..5 {
        h.transfer(&recv, 10); // N allowed transfers
    }

    let window = h.env.as_contract(&h.guard, || {
        h.env
            .storage()
            .persistent()
            .get::<DataKey, crate::types::WindowState>(&DataKey::Window)
    });
    // The ledger is either absent or entirely empty: no global rows, no cached
    // total, and no per-recipient ledgers left behind.
    if let Some(w) = window {
        assert_eq!(w.total, 0);
        assert!(w.entries.is_empty(), "window disabled: no spend rows");
        assert!(w.recipients.is_empty());
    }
}

#[test]
fn enabled_window_cap_accrues_with_per_tx_cap_disabled() {
    // Issue #20, converse: with `per_tx_cap = 0` the rolling window still
    // accrues and enforces.
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let mut p = h.base_policy();
    p.per_tx_cap = 0; // per-tx cap disabled
    p.window_secs = 60;
    p.window_cap = 100;
    h.install_policy(&p);
    h.set_time(1_000);

    h.transfer(&recv, 40);
    h.transfer(&recv, 30); // same second -> coalesces into a single entry

    let window = h
        .env
        .as_contract(&h.guard, || {
            h.env
                .storage()
                .persistent()
                .get::<DataKey, crate::types::WindowState>(&DataKey::Window)
        })
        .expect("an enabled window must persist its ledger");
    assert_eq!(window.total, 70);
    assert_eq!(window.entries.len(), 1);

    h.transfer_expect_blocked(&recv, 31); // 70 + 31 = 101 > 100
}

/// Issue #360: `check()` is documented as a pure pre-flight (SPEC §7, §7.2)
/// and never calls `save_ledger`. Nothing else asserts that.
///
/// The purity claim is load-bearing: agents and SDKs call `check()` freely
/// before deciding whether to sign, so persisting the in-memory prune (or the
/// staged admission) from a read call would silently mutate a fund-holding
/// account's spend accounting. This test snapshots the raw stored values before
/// and after a `check()` whose in-memory prune genuinely changes the decision,
/// and asserts the persisted `Window`, `LastHeartbeat`, and `AdminFrozen` are
/// byte-identical.
#[test]
fn check_is_pure_and_writes_nothing_to_storage() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let mut p = h.base_policy();
    p.window_secs = 60;
    p.window_cap = 100;
    h.install_policy(&p);
    h.set_time(1_000);
    h.transfer(&recv, 30); // one spend row persisted at ts 1000

    // ts 1100: the ts-1000 row is outside the 60s window, so the check below
    // prunes it in memory — proof the local ledger really diverges from storage.
    h.set_time(1_100);
    let watched = [
        DataKey::Window,
        DataKey::LastHeartbeat,
        DataKey::AdminFrozen,
    ];
    let before: std::vec::Vec<Option<ScVal>> = watched
        .iter()
        .map(|key| stored_scval(&h.env, &h.guard, key))
        .collect();
    let status_before = h.status();

    let verdict = PolicyEngineClient::new(&h.env, &h.guard).check(&h.asset, &recv, &20);
    assert_eq!(
        verdict,
        CheckResult::Allowed,
        "the pruned in-memory ledger must still be the one `check` decides against"
    );

    let after: std::vec::Vec<Option<ScVal>> = watched
        .iter()
        .map(|key| stored_scval(&h.env, &h.guard, key))
        .collect();
    assert_eq!(
        before, after,
        "check() must not write Window, LastHeartbeat, or AdminFrozen"
    );
    assert_eq!(
        status_before,
        h.status(),
        "check() must leave the status() snapshot unchanged"
    );

    // The persisted window is still the original row: not pruned to empty, and
    // not carrying the 20 the check admitted locally.
    let window = h
        .stored_window()
        .expect("the original window row must still be persisted");
    assert_eq!(window.total, 30);
    assert_eq!(window.entries.len(), 1);
}

/// Issue #362: the two caps are independent (SPEC §6.2 rules 2 and 3) and `0`
/// disables one. This is the **window-only** configuration an operator choosing
/// a budget-only guard would install — window cap on, per-tx cap off. The
/// existing window tests all set `per_tx_cap` as well, so this combination was
/// only ever asserted incidentally.
#[test]
fn window_only_policy_admits_large_single_transfer_and_blocks_cumulative_overage() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let mut p = h.base_policy();
    p.per_tx_cap = 0; // per-tx cap disabled: budget-only guard
    p.window_secs = 86_400;
    p.window_cap = 1_000;
    h.install_policy(&p);
    h.set_time(1_000);

    // A single transfer far above any realistic per-transfer limit is admitted:
    // no per-tx cap exists and the window has room.
    h.transfer(&recv, 900);

    let detail = h.env.as_contract(&h.guard, || {
        PolicyEngine::check_detailed(h.env.clone(), h.asset.clone(), recv.clone(), 20)
    });
    assert_eq!(detail.result, CheckResult::Allowed);
    assert_eq!(
        detail.effective_per_tx_cap, None,
        "per_tx_cap = 0 must report no effective per-tx cap"
    );
    assert_eq!(
        detail.remaining_window,
        Some(100),
        "the window carries the entire guard"
    );

    // The cumulative overage — not a per-tx limit — is what the window blocks.
    let reason = h.transfer_blocked_reason(&recv, 101);
    assert!(
        reason.contains("window_cap_exceeded"),
        "expected window_cap_exceeded, got: {reason}"
    );
    h.transfer(&recv, 100); // fills the budget exactly: the blocked 101 never counted
}

/// Issue #362, converse: `per_tx_cap > 0` with `window_cap = 0`. Each transfer
/// is capped individually, but the window is never consulted and never written —
/// so the cumulative total is unbounded and no spend rows accrue.
#[test]
fn per_tx_only_policy_never_consults_or_writes_the_window() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let mut p = h.base_policy();
    p.per_tx_cap = 100;
    p.window_secs = 60;
    p.window_cap = 0; // rolling window disabled
    h.install_policy(&p);
    h.set_time(1_000);

    // Ten caps' worth of spend inside one window, all admitted: a consulted
    // window would have blocked the cumulative total long before this.
    for _ in 0..10 {
        h.transfer(&recv, 100);
    }

    // The window is never written when it is disabled.
    if let Some(window) = h.stored_window() {
        assert_eq!(window.total, 0);
        assert!(window.entries.is_empty(), "window disabled: no spend rows");
        assert!(window.recipients.is_empty());
        assert!(window.protocol_call_entries.is_empty());
    }
    assert_eq!(h.status().window_remaining, None);

    // The only cap that binds is the per-tx one, reporting its own reason.
    let reason = h.transfer_blocked_reason(&recv, 101);
    assert!(
        reason.contains("per_tx_cap_exceeded"),
        "expected per_tx_cap_exceeded, got: {reason}"
    );
}

/// Issue #363: `assets: []` is an accepted, documented configuration (SPEC §8)
/// — the account is inert for SAC transfers, but it is not frozen: allowlisted
/// protocol calls still authorize. This pins the documented `unknown_contract`
/// reason rather than leaving it to inference from the classification logic.
#[test]
fn empty_assets_policy_blocks_sac_transfers_but_allows_protocol_calls() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let mut p = h.base_policy();
    p.assets = soroban_sdk::Vec::new(&h.env);
    p.protocols = soroban_sdk::vec![
        &h.env,
        ProtocolRule {
            contract: h.protocol.clone(),
            fns: None,
            paused: false,
        },
    ];
    h.install_policy(&p);
    h.set_time(1_000);

    // No token is allowlisted, so every SAC transfer classifies as an unlisted
    // contract and is blocked with the documented reason, host-routed.
    let reason = h.transfer_blocked_reason(&recv, 5);
    assert!(
        reason.contains(GuardError::UnknownContract.reason()),
        "expected unknown_contract for a SAC transfer under empty assets, got: {reason}"
    );
    assert!(
        !h.emitted_allowed_auth(),
        "an inert assets list must not admit any SAC transfer"
    );

    // Protocol calls are governed by `protocols`, not `assets`: still allowed.
    h.protocol_call(&h.protocol.clone(), "swap");
    assert!(
        h.emitted_allowed_auth(),
        "an allowlisted protocol call must remain authorized with an empty assets list"
    );
}

/// Issue #363, recovery half: the inert state is staging, not a trap. A later
/// `set_policy` that adds the asset makes the identical transfer admissible.
#[test]
fn empty_assets_policy_is_recoverable_by_adding_an_asset() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    h.set_time(1_000);
    let mut p = h.base_policy();
    p.assets = soroban_sdk::Vec::new(&h.env);
    h.install_policy(&p);

    let reason = h.transfer_blocked_reason(&recv, 5);
    assert!(
        reason.contains(GuardError::UnknownContract.reason()),
        "expected unknown_contract before the asset is added, got: {reason}"
    );

    // The same transfer, after the asset is allowlisted, parses as an
    // AssetTransfer and is admitted through the real host authorization path.
    let mut revived = p.clone();
    revived.assets = soroban_sdk::vec![&h.env, h.asset.clone()];
    h.set_policy_enforcing(&revived);
    h.transfer(&recv, 5);
    assert!(
        h.emitted_allowed_auth(),
        "adding the asset must make the inert policy functional again"
    );
}

/// Issue #370: `transfer_from` argument positions were covered only by engine
/// unit tests against hand-built contexts. This drives a real four-argument
/// `MockAsset::transfer_from` through host routing, so the arg list the guard
/// parses is the one the host constructed.
///
/// The guard is the spender at args[0] (SEP-41, issue #10) and `from` is a
/// different allowance holder at args[1]. The guard is deliberately *not* an
/// allowlisted recipient: if the parser read the recipient from args[0] or
/// args[1] instead of args[2], the admitted case below would block with
/// `recipient_not_allowed`.
#[test]
fn transfer_from_host_routed_admits_under_caps_and_blocks_over_cap() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let from = h.other.clone();
    h.mint_asset(&from, 200);
    let mut p = h.base_policy();
    p.per_tx_cap = 100;
    p.window_cap = 1_000;
    h.install_policy(&p);
    h.set_time(1_000);

    // Under both caps, allowlisted recipient (args[2]), third-party holder not allowlisted.
    h.transfer_from(&from, &recv, 40);
    assert!(
        h.emitted_allowed_auth(),
        "an authorized transfer_from under both caps must be admitted and emit allowed"
    );
    assert_eq!(
        h.balance(&from),
        160,
        "the admitted transfer_from must move funds from the args[1] holder"
    );
    assert_eq!(
        h.stored_window().map(|window| window.total),
        Some(40),
        "the admitted transfer_from must debit the window with the args[3] amount"
    );

    // Over the per-tx cap: blocked with the cap reason, window unchanged.
    let reason = h.transfer_from_blocked_reason(&from, &recv, 101);
    assert!(
        reason.contains("per_tx_cap_exceeded"),
        "expected per_tx_cap_exceeded for an over-cap transfer_from, got: {reason}"
    );
    assert_eq!(
        h.stored_window().map(|window| window.total),
        Some(40),
        "a blocked transfer_from must not spend the window"
    );
}

#[test]
fn recipient_allowlist_blocked() {
    let s = GuardScenario::new();
    let recv = s.recipient();
    let other = s.other();
    s.policy(|_| {}) // only the harness recipient is allowlisted
        .at(1_000)
        .expect_block(GuardError::RecipientNotAllowed, &other, 5)
        .expect_transfer(&recv, 5); // allowlisted recipient still fine
}

/// Issue #369: the recipient allowlist accepts any `Address`, including a
/// contract address (the common case for paying a protocol/router). Pin the
/// host-routed path for both admission and denial.
#[test]
fn recipient_allowlist_accepts_contract_address() {
    let mut h = Harness::new();
    let contract_recv = h.env.register(MockProtocol, ());
    let other_contract = h.env.register(MockProtocol, ());
    let mut p = h.base_policy();
    p.recipients = soroban_sdk::vec![&h.env, contract_recv.clone()];
    h.install_policy(&p);
    h.set_time(1_000);

    h.transfer(&contract_recv, 10);
    assert!(
        h.emitted_allowed_auth(),
        "a contract address present in `recipients` must be admitted"
    );

    let reason = h.transfer_blocked_reason(&other_contract, 10);
    assert!(
        reason.contains("recipient_not_allowed"),
        "a different contract address must be blocked with recipient_not_allowed, got: {reason}"
    );
}

#[test]
fn blocked_recipient_wins_over_escape_hatch() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let other = h.other.clone();
    let mut p = h.base_policy();
    // With the escape hatch on, any recipient would be allowed — except the
    // explicit denylist. `other` is neither allowed nor in the blocklist by
    // default, so it would pass under `allow_any_recipient`.
    p.allow_any_recipient = true;
    p.blocked_recipients = soroban_sdk::vec![&h.env, other.clone()];
    h.install_policy(&p);
    h.set_time(1_000);

    // Denylist beats the escape hatch.
    h.transfer_expect_blocked(&other, 5);
    // Non-blocked recipients still pass through the escape hatch.
    h.transfer(&recv, 5);
}

#[test]
fn test_only_decision_trace_covers_allow_deny_and_malformed_paths() {
    use crate::engine::{decide_traced, AccountState, AssetTransferGate, Decision, DecisionGate};
    use crate::window::Ledger;

    let h = Harness::new();
    let recv = h.recv.clone();
    let other = h.other.clone();
    let policy = h.base_policy();
    let transfer_context = |recipient: &Address| {
        h.env.as_contract(&h.guard, || {
            crate::policy_engine_type::transfer_context(&h.env, &h.asset, recipient, 5)
        })
    };
    let state = AccountState {
        admin_frozen: false,
        last_heartbeat: 0,
    };
    let prefix = [
        DecisionGate::AdminFrozen,
        DecisionGate::PolicyPresent,
        DecisionGate::DeadManSwitch,
        DecisionGate::Paused,
        DecisionGate::ActiveWindow,
        DecisionGate::Classified,
    ];

    let mut ledger = Ledger::empty(&h.env);
    let (verdicts, trace) = decide_traced(
        &h.env,
        &h.guard,
        Some(&policy),
        &state,
        &mut ledger,
        1_000,
        soroban_sdk::vec![&h.env, transfer_context(&recv)],
    );
    assert_eq!(verdicts, std::vec![Decision::Allowed]);
    let mut expected = prefix.to_vec();
    expected.extend([
        DecisionGate::Transfer(AssetTransferGate::AssetPaused),
        DecisionGate::Transfer(AssetTransferGate::PositiveAmount),
        DecisionGate::Transfer(AssetTransferGate::RecipientNotBlocked),
        DecisionGate::Transfer(AssetTransferGate::RecipientAllowed),
        DecisionGate::Transfer(AssetTransferGate::PerTxCap),
        DecisionGate::Transfer(AssetTransferGate::WindowCap),
        DecisionGate::Allowed,
    ]);
    assert_eq!(trace.contexts, std::vec![expected]);

    let mut ledger = Ledger::empty(&h.env);
    let (verdicts, trace) = decide_traced(
        &h.env,
        &h.guard,
        Some(&policy),
        &state,
        &mut ledger,
        1_000,
        soroban_sdk::vec![&h.env, transfer_context(&other)],
    );
    assert_eq!(
        verdicts,
        std::vec![Decision::Blocked(GuardError::RecipientNotAllowed)]
    );
    let mut expected = prefix.to_vec();
    expected.extend([
        DecisionGate::Transfer(AssetTransferGate::AssetPaused),
        DecisionGate::Transfer(AssetTransferGate::PositiveAmount),
        DecisionGate::Transfer(AssetTransferGate::RecipientNotBlocked),
        DecisionGate::Transfer(AssetTransferGate::RecipientAllowed),
    ]);
    assert_eq!(trace.contexts, std::vec![expected]);

    let malformed = Context::Contract(ContractContext {
        contract: h.asset.clone(),
        fn_name: Symbol::new(&h.env, "transfer"),
        args: soroban_sdk::Vec::new(&h.env),
    });
    let mut ledger = Ledger::empty(&h.env);
    let (verdicts, trace) = decide_traced(
        &h.env,
        &h.guard,
        Some(&policy),
        &state,
        &mut ledger,
        1_000,
        soroban_sdk::vec![&h.env, malformed],
    );
    assert_eq!(
        verdicts,
        std::vec![Decision::Blocked(GuardError::UnknownContract)]
    );
    let mut expected = prefix.to_vec();
    expected.push(DecisionGate::UnknownContract);
    assert_eq!(trace.contexts, std::vec![expected]);
}

#[test]
fn blocked_recipients_contradiction_rejected_at_set_policy() {
    let h = Harness::new();
    let client = PolicyEngineClient::new(&h.env, &h.guard);
    let mut p = h.base_policy();
    p.recipients = soroban_sdk::vec![&h.env, h.recv.clone(), h.other.clone()];
    p.blocked_recipients = soroban_sdk::vec![&h.env, h.other.clone()];

    h.env.mock_all_auths();
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.set_policy(&p);
    }));
    assert!(
        res.is_err(),
        "contradictory recipient config must be rejected"
    );
}

#[test]
fn allow_any_recipient_escape_hatch_still_capped() {
    let mut h = Harness::new();
    let other = h.other.clone();
    let mut p = h.base_policy();
    p.allow_any_recipient = true;
    p.per_tx_cap = 100;
    h.install_policy(&p);
    h.set_time(1_000);
    h.transfer(&other, 5); // non-allowlisted recipient passes
    h.transfer_expect_blocked(&other, 101); // but the cap still binds
}

/// Issue #47: the escape hatch skips *only* the recipient allowlist. With
/// `allow_any_recipient = true` and an empty recipient list (so the list
/// contents cannot be doing any work in either direction), an arbitrary
/// recipient within caps is Allowed, while over-cap transfers are still
/// blocked with the exact cap reason — a refactor that accidentally skipped
/// cap enforcement under the flag would fail here.
#[test]
fn allow_any_recipient_with_empty_list_still_enforces_both_caps() {
    let mut h = Harness::new();
    let other = h.other.clone();
    let mut p = h.base_policy();
    p.allow_any_recipient = true;
    p.recipients = soroban_sdk::Vec::new(&h.env); // empty: the flag alone admits
    p.per_tx_cap = 100;
    p.window_secs = 86_400;
    p.window_cap = 100;
    h.install_policy(&p);
    h.set_time(1_000);

    // Within both caps: pre-flight says Allowed and the real `__check_auth`
    // path admits the transfer to an address on no list anywhere.
    let verdict = h.env.as_contract(&h.guard, || {
        PolicyEngine::check(h.env.clone(), h.asset.clone(), other.clone(), 40)
    });
    assert_eq!(verdict, CheckResult::Allowed);
    h.transfer(&other, 40); // window total 40

    // Over per-tx cap: the exact reason is PerTxCapExceeded (rule order in
    // `decide`: per-tx before window), and the on-chain path blocks.
    let verdict = h.env.as_contract(&h.guard, || {
        PolicyEngine::check(h.env.clone(), h.asset.clone(), other.clone(), 101)
    });
    assert_eq!(
        verdict,
        CheckResult::Blocked(Symbol::new(&h.env, "per_tx_cap_exceeded"))
    );
    h.transfer_expect_blocked(&other, 101); // window must stay 40
    h.transfer(&other, 60); // ok: window total exactly 100, proves 101 never counted

    // Over window cap (per-tx fine): the exact reason is WindowCapExceeded.
    let verdict = h.env.as_contract(&h.guard, || {
        PolicyEngine::check(h.env.clone(), h.asset.clone(), other.clone(), 1)
    });
    assert_eq!(
        verdict,
        CheckResult::Blocked(Symbol::new(&h.env, "window_cap_exceeded"))
    );
    h.transfer_expect_blocked(&other, 1);
}

/// Issue #351 decision: an empty `recipients` list with `allow_any_recipient`
/// **false** stays *accepted* — the paused watch-only baseline is exactly this
/// shape — but it is inert, so `set_policy` records the dedicated
/// `event_policy_no_recipient` warning (pinned in
/// `src/event_audit_tests.rs`) instead of leaving the state silent. The dry run
/// agrees with the write: this is a valid, installable policy.
#[test]
fn empty_recipients_without_escape_hatch_is_accepted_but_inert_for_transfers() {
    let mut h = Harness::new();
    let mut p = h.base_policy();
    p.recipients = soroban_sdk::Vec::new(&h.env);
    p.allow_any_recipient = false;
    p.paused = false;

    let client = PolicyEngineClient::new(&h.env, &h.guard);
    assert_eq!(
        client.dry_run_set_policy(&p),
        ValidationOutcome::Valid,
        "the inert combination is accepted, not rejected (issue #351)"
    );
    h.install_policy(&p);
    assert!(client.policy().is_some(), "the policy must install cleanly");

    // Inert for transfers: no destination can ever pass the allowlist, so the
    // account is blocked at the recipient gate on every SAC transfer.
    h.set_time(1_000);
    let recv = h.recv.clone();
    assert_eq!(
        client.check(&h.asset, &recv, &10),
        CheckResult::Blocked(Symbol::new(&h.env, "recipient_not_allowed"))
    );
    h.transfer_expect_blocked(&recv, 10);
}

/// Issue #317: `check()`'s synthetic context must be a faithful replica of the
/// context the host hands `__check_auth` for the real transfer — SAC
/// `transfer(from, to, amount)` with `from` = the guarded account, not the
/// token address.
///
/// Nothing in the decision table reads `args[0]` today, so a wrong slot
/// changes no verdict; the shape is pinned here so the
/// `from`-is-the-guarded-account validation (issue #10) can land on top of a
/// pre-flight path that already agrees with on-chain authorization. The second
/// half of the test runs the identical transfer through both paths and asserts
/// the same verdict — one allowed, one blocked.
#[test]
fn check_and_check_auth_agree_on_the_synthetic_transfer_context() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let other = h.other.clone();
    h.install_policy(&h.base_policy());
    h.set_time(1_000);

    // 1. Shape: the synthetic context is `transfer(from, to, amount)` with
    //    `from` = the account that would authorize it.
    let synthetic = h.env.as_contract(&h.guard, || {
        crate::policy_engine_type::transfer_context(&h.env, &h.asset, &recv, 5)
    });
    let Context::Contract(ContractContext {
        contract,
        fn_name,
        args,
    }) = synthetic
    else {
        panic!("preflight must build a contract-call context");
    };
    assert_eq!(contract, h.asset, "the synthetic call targets the SAC");
    assert_eq!(fn_name, Symbol::new(&h.env, "transfer"));
    assert_eq!(args.len(), 3, "SAC transfer arity is exactly 3");
    let slot = |i: u32| {
        Address::try_from_val(&h.env, &args.get(i).expect("arg slot")).expect("address arg")
    };
    assert_eq!(
        slot(0),
        h.guard,
        "args[0] must be the guarded account (the SAC `from`), not the token address"
    );
    assert_eq!(slot(1), recv, "args[1] is the SAC `to`");
    assert_eq!(
        i128::try_from_val(&h.env, &args.get(2).expect("amount slot")).expect("i128 arg"),
        5,
        "args[2] is the SAC `amount`"
    );

    // 2. Allowed case: pre-flight and the host-routed authorization agree.
    let preflight = h.env.as_contract(&h.guard, || {
        PolicyEngine::check(h.env.clone(), h.asset.clone(), recv.clone(), 5)
    });
    assert_eq!(preflight, CheckResult::Allowed);
    h.transfer(&recv, 5); // `__check_auth` admits the identical transfer

    // 3. Blocked case: pre-flight names the same reason `__check_auth` does.
    let preflight = h.env.as_contract(&h.guard, || {
        PolicyEngine::check(h.env.clone(), h.asset.clone(), other.clone(), 5)
    });
    assert_eq!(
        preflight,
        CheckResult::Blocked(Symbol::new(&h.env, "recipient_not_allowed"))
    );
    // `transfer_expect_blocked` re-runs the pre-flight, asserts the host log
    // carries that same reason, and proves the blocked transfer moved nothing.
    h.transfer_expect_blocked(&other, 5);
}

#[test]
fn dead_man_switch_freeze_and_admin_reversal() {
    let s = GuardScenario::new();
    let recv = s.recipient();
    // Install at a realistic (non-zero) ledger time: `set_policy` starts the
    // DMS clock at install time, and the `LastHeartbeat != 0` sentinel (SPEC
    // §4 rule 2) is only meaningful off the epoch — ledger ts 0 would collide
    // with "never heartbeated".
    let s = s
        .at(1_000_000)
        .policy(|p| p.dms_grace_secs = 60) // LastHeartbeat = 1_000_000
        .at(1_000_010) // within grace: fine
        .expect_transfer(&recv, 5)
        .at(1_000_100) // grace (60s) elapsed
        .expect_block(GuardError::HeartbeatExpired, &recv, 5)
        .heartbeat_blocked(GuardError::HeartbeatExpired); // silence cannot self-revive (SPEC §5)

    // Admin unfreeze is the reversal path (SPEC §5). The DMS grace had
    // elapsed, so the admin's signature re-arms the liveness clock — the
    // event must carry `rearmed_dms: true` to make that side effect
    // auditable (SPEC §5 recorded decision).
    let s = s.unfreeze(); // sets LastHeartbeat = now (1_000_100)
    assert_unfrozen_event_rearmed(s.env(), true);
    s.heartbeat().at(1_000_100).expect_transfer(&recv, 5); // revived
}

/// Issue #318: A transaction bundling `[heartbeat, transfer]` against an expired
/// account is evaluated against the pre-transaction `LastHeartbeat`.
///
/// Every auth context in one `__check_auth` call shares a single state snapshot
/// loaded from storage before any context is executed. Even though the bundle contains
/// a heartbeat intended to revive the account, the dead-man gate (rule #3) evaluates
/// every context in the transaction against the existing pre-transaction storage snapshot.
/// Because the account is expired, `__check_auth` blocks the bundle with
/// `HeartbeatExpired`, the transaction is rejected, and `LastHeartbeat` in storage
/// is not updated.
#[test]
fn bundled_heartbeat_with_spend_blocked_when_heartbeat_expired() {
    let h = Harness::new();
    h.set_time(1_000_000);

    let mut p = h.base_policy();
    p.dms_grace_secs = 60;
    h.install_policy(&p);

    // Initial state: LastHeartbeat set to install time (1_000_000).
    assert_eq!(h.status().last_heartbeat, 1_000_000);
    assert!(!h.status().heartbeat_expired);

    // Advance time past the 60s DMS grace period (100 seconds elapsed).
    h.set_time(1_000_100);
    assert!(h.status().heartbeat_expired);

    // Construct a bundle containing [heartbeat, transfer].
    let ctx_heartbeat = Context::Contract(ContractContext {
        contract: h.guard.clone(),
        fn_name: Symbol::new(&h.env, "heartbeat"),
        args: soroban_sdk::Vec::new(&h.env),
    });

    let mut transfer_args: soroban_sdk::Vec<Val> = soroban_sdk::Vec::new(&h.env);
    transfer_args.push_back(h.guard.clone().into_val(&h.env));
    transfer_args.push_back(h.recv.clone().into_val(&h.env));
    transfer_args.push_back(10i128.into_val(&h.env));
    let ctx_transfer = Context::Contract(ContractContext {
        contract: h.asset.clone(),
        fn_name: Symbol::new(&h.env, "transfer"),
        args: transfer_args,
    });

    let contexts = soroban_sdk::vec![&h.env, ctx_heartbeat, ctx_transfer];

    // Sign the auth payload with the registered agent key.
    let payload_bytes = [77u8; 32];
    let sig = h.agent.sign(&payload_bytes).to_bytes();

    // Verify __check_auth returns Err(Ok(GuardError::HeartbeatExpired)).
    let outcome = h.invoke_check_auth_raw(&h.guard, &payload_bytes, &sig, &contexts);
    assert_eq!(outcome, Err(Ok(GuardError::HeartbeatExpired)));

    // Crucially assert that the blocked bundle does NOT update LastHeartbeat.
    let status = h.status();
    assert_eq!(status.last_heartbeat, 1_000_000);
    assert!(status.heartbeat_expired);

    // Verify direct storage read confirms LastHeartbeat remains unchanged.
    let stored_heartbeat = h.env.as_contract(&h.guard, || {
        h.env
            .storage()
            .persistent()
            .get::<DataKey, u64>(&DataKey::LastHeartbeat)
            .unwrap()
    });
    assert_eq!(stored_heartbeat, 1_000_000);
}

/// Reads the most recent `event_unfrozen` data map and asserts the value of
/// its `rearmed_dms` field (SPEC §5 / §9).
fn assert_unfrozen_event_rearmed(env: &Env, expected: bool) {
    let want = symbol_val("event_unfrozen");
    let all = env.events().all();
    let events = all.events();
    let event = events
        .iter()
        .rfind(|e| {
            matches!(&e.body, xdr::ContractEventBody::V0(v0) if v0.topics.first() == Some(&want))
        })
        .expect("event_unfrozen not found");
    let xdr::ContractEventBody::V0(v0) = &event.body;
    let ScVal::Map(Some(map)) = &v0.data else {
        panic!("event_unfrozen data must be a Map");
    };
    let entry = map
        .0
        .iter()
        .find(|entry| entry.key == symbol_val("rearmed_dms"))
        .expect("event_unfrozen must carry rearmed_dms");
    let rearmed = match &entry.val {
        ScVal::Bool(b) => *b,
        _ => panic!("event_unfrozen rearmed_dms must be a Bool"),
    };
    assert_eq!(
        rearmed, expected,
        "event_unfrozen rearmed_dms mismatch (LastHeartbeat side effect)"
    );
}

/// The admin brake cycle while the agent is live: a fresh heartbeat, then
/// `freeze` + `unfreeze` in the same ledger second. `LastHeartbeat` already
/// equals `now` at unfreeze time, so the event must carry `rearmed_dms:
/// false` — the flag distinguishes the two jobs `unfreeze` performs (SPEC §5).
#[test]
fn unfreeze_while_dms_fresh_emits_rearmed_dms_false() {
    let mut h = Harness::new();
    let mut p = h.base_policy();
    p.dms_grace_secs = 60;
    h.set_time(1_000_000);
    h.install_policy(&p); // LastHeartbeat = 1_000_000
    h.set_time(1_000_010);
    h.heartbeat(); // agent live: LastHeartbeat = 1_000_010, DMS fresh

    // Admin brake cycle in the same second as the heartbeat: unfreeze writes
    // `LastHeartbeat = now` but the value is already `now` — no re-arm.
    let client = PolicyEngineClient::new(&h.env, &h.guard);
    h.env.mock_all_auths();
    client.freeze();
    h.unfreeze();
    assert_unfrozen_event_rearmed(&h.env, false);
    assert_eq!(h.status().last_heartbeat, 1_000_010);
}

// ── Agent-initiated self-lock (issue #306) ──────────────────────────────
//
// `self_lock` is a capability *reduction*: the registered agent sets
// `AdminFrozen` through its own auth path, blocking every subsequent
// transaction — including further self-calls — and only the admin's
// `unfreeze` can revive the account (SPEC §5 / §6.1).

#[test]
fn agent_self_lock_blocks_subsequent_validly_signed_transfer() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    h.set_time(1_000);
    h.install_policy(&h.base_policy());
    // Capture the policy generation immediately: `events().all()` exposes one
    // invocation's log, not a cumulative history.
    let revision = last_event_revision(&h.env, "event_policy_set");
    // Baseline: this exact transfer is admitted before the lock.
    h.transfer(&recv, 10);

    h.self_lock();
    // Assert the event before any other invocation: `events().all()` exposes
    // only the most recent invocation's log.
    assert_eq!(
        last_event_revision(&h.env, "event_self_locked"),
        revision,
        "self_lock must emit its dedicated event under the policy generation it locked"
    );
    assert!(h.status().admin_frozen, "self_lock must set AdminFrozen");

    // Still a validly signed, policy-shaped transfer — and now blocked by the
    // account-level AdminFrozen gate before classification.
    let log = h.transfer_blocked_reason(&recv, 10);
    assert!(log.contains(GuardError::AdminFrozen.reason()));
}

#[test]
fn agent_cannot_undo_its_own_self_lock() {
    let mut h = Harness::new();
    h.set_time(1_000);
    h.install_policy(&h.base_policy());
    h.self_lock();

    // There is no agent-reachable unlock: the only reversal is admin
    // `unfreeze`, and an agent-signed attempt is rejected by admin auth.
    h.agent_signed_unfreeze_expect_failure();
    assert!(
        h.status().admin_frozen,
        "only the admin can clear AdminFrozen after a self-lock"
    );
}

#[test]
fn admin_unfreeze_reverses_agent_self_lock() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    h.set_time(1_000);
    h.install_policy(&h.base_policy());
    h.self_lock();
    h.transfer_expect_blocked(&recv, 10);

    h.unfreeze();
    assert!(
        !h.status().admin_frozen,
        "admin unfreeze clears the self-lock"
    );
    h.transfer(&recv, 10);
}

#[test]
fn refresh_deadman_records_auto_freeze_and_emits_event() {
    let mut h = Harness::new();
    let mut p = h.base_policy();
    p.dms_grace_secs = 60;
    h.set_time(1_000_000);
    h.install_policy(&p);

    // Within grace, refresh_deadman does nothing
    h.set_time(1_000_010);
    h.env.mock_all_auths();
    PolicyEngineClient::new(&h.env, &h.guard).refresh_deadman();
    // Verify no event emitted
    let mut events = std::vec::Vec::new();
    for e in h.env.events().all().events() {
        let soroban_sdk::xdr::ContractEventBody::V0(v0) = &e.body;
        let want_event = soroban_sdk::xdr::ScVal::Symbol(
            soroban_sdk::xdr::ScSymbol::try_from(std::vec::Vec::from("event_dms_auto_frozen"))
                .unwrap(),
        );
        if v0.topics.first() == Some(&want_event) {
            events.push(v0.topics.clone());
        }
    }
    assert_eq!(
        events.len(),
        0,
        "No event should be emitted when not expired"
    );

    // Grace elapsed, it should record and emit
    h.set_time(1_000_100);
    h.env.mock_all_auths();
    PolicyEngineClient::new(&h.env, &h.guard).refresh_deadman();

    let mut events2 = std::vec::Vec::new();
    for e in h.env.events().all().events() {
        let soroban_sdk::xdr::ContractEventBody::V0(v0) = &e.body;
        let want_event = soroban_sdk::xdr::ScVal::Symbol(
            soroban_sdk::xdr::ScSymbol::try_from(std::vec::Vec::from("event_dms_auto_frozen"))
                .unwrap(),
        );
        if v0.topics.first() == Some(&want_event) {
            events2.push(v0.topics.clone());
        }
    }
    assert_eq!(
        events2.len(),
        1,
        "Should emit exactly one auto-freeze event"
    );

    // Calling it again should no-op
    PolicyEngineClient::new(&h.env, &h.guard).refresh_deadman();
    let mut events3 = std::vec::Vec::new();
    for e in h.env.events().all().events() {
        let soroban_sdk::xdr::ContractEventBody::V0(v0) = &e.body;
        let want_event = soroban_sdk::xdr::ScVal::Symbol(
            soroban_sdk::xdr::ScSymbol::try_from(std::vec::Vec::from("event_dms_auto_frozen"))
                .unwrap(),
        );
        if v0.topics.first() == Some(&want_event) {
            events3.push(v0.topics.clone());
        }
    }
    assert_eq!(
        events3.len(),
        0,
        "Second call should be a no-op (no new events)"
    );

    // Ensure subsequent spends are still identically blocked (no change to lazy evaluation)
    let recv = h.recv.clone();
    h.transfer_expect_blocked(&recv, 5);
}

#[test]
fn admin_freeze_blocks_immediately_and_unfreeze_restores() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    h.install_policy(&h.base_policy());
    h.set_time(1_000);
    h.transfer(&recv, 5);

    // freeze() is an admin call; re-enable blanket mocking for it, then
    // re-enforce for the guard flow that follows.
    let client = PolicyEngineClient::new(&h.env, &h.guard);
    h.env.mock_all_auths();
    client.freeze();
    let st = h.status();
    assert!(st.admin_frozen);

    // Frozen: even a valid agent-signed transfer is blocked.
    h.transfer_expect_blocked(&recv, 5);
    assert!(h.status().admin_frozen);

    h.env.mock_all_auths();
    client.unfreeze();
    let st = h.status();
    assert!(!st.admin_frozen);
    h.transfer(&recv, 5); // restored
}

// ── Issue #48: the DMS timeline as one executable matrix (SPEC §5) ────────
//
// SPEC §5 rule #3 is a three-clause boolean — `grace > 0`, `LastHeartbeat != 0`
// and `now - LastHeartbeat > grace` — and every clause has its own edge. Those
// edges used to live in separate narrative tests, so nothing showed the whole
// timeline at once. `dms_timeline_edge_matrix` is the table-driven unit twin of
// SPEC §11 scenario 5: one runner, labelled scenarios, one assertion per row,
// and failure messages that name the row that moved.
//
// The timelines start at `DMS_T0`, not at ledger time 0, because installing a
// policy at ts 0 writes `LastHeartbeat = 0`, which is the encoding of "never
// heartbeated". Rather than route around that collision, scenario B pins what
// it means.

/// Base ledger timestamp for the timelines. Non-zero so `set_policy`'s clock arm
/// cannot be mistaken for the "never heartbeated" sentinel.
const DMS_T0: u64 = 1_000_000;
/// Grace used by the timeline scenarios (SPEC §5 recommends small values on
/// testnet proofs; the matrix only needs the expiry boundary to be reachable).
const DMS_GRACE: u64 = 100;
/// Amount spent by the `Spend*` rows. The base policy has no caps, so the only
/// gate that can refuse it is the account-level one under test.
const DMS_SPEND: i128 = 5;

/// One row of the matrix: the operation to perform, and for asserting rows the
/// expectation it must meet.
#[derive(Debug)]
enum DmsOp {
    /// `set_policy` with `dms_grace_secs = grace` at ledger timestamp `t`.
    /// Installing arms the clock: `LastHeartbeat = t`.
    Install { t: u64, grace: u64 },
    /// Advance the ledger clock and nothing else — time passing must not be
    /// able to reset the DMS, only to expire it.
    Time { t: u64 },
    /// An agent-signed transfer must be admitted.
    SpendOk,
    /// An agent-signed transfer must be blocked, naming the reason.
    SpendBlocked(&'static str),
    /// An agent-signed heartbeat must be admitted.
    HeartbeatOk,
    /// An agent-signed heartbeat must be blocked, naming the reason.
    HeartbeatBlocked(&'static str),
    /// Admin `freeze()`.
    Freeze,
    /// Admin `unfreeze()`: asserts the `rearmed_dms` event flag *and* the clock
    /// side effect it describes (SPEC §5 recorded decision).
    Unfreeze {
        rearmed_dms: bool,
        last_heartbeat: u64,
    },
    /// `status()` snapshot: the two DMS-ish flags plus the persisted clock.
    Status {
        admin_frozen: bool,
        heartbeat_expired: bool,
        last_heartbeat: u64,
    },
    /// `dms_health()` — the consumer-facing view, deliberately not the gate.
    Health(DmsHealthStatus),
}

/// A row is `(what it pins, what to do)`.
type DmsStep = (&'static str, DmsOp);

/// Runs a guarded transfer in enforcing auth mode and returns the block reason
/// from the host's error payload, or `None` when the call was admitted. The
/// failing frame rolls the `auth_checked` event back from the ledger events API,
/// so the payload is where the emitted reason is observable (same technique as
/// `rotate_agent_key_next_heartbeat_validity_spec_5_7`).
fn transfer_outcome(h: &mut Harness, to: &Address, amount: i128) -> Option<std::string::String> {
    let guard = h.guard.clone();
    let root = h.transfer_invocation(&guard, to, amount);
    let entry = h.guard_entry(&root);
    h.enforce(entry);
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        MockAssetClient::new(&h.env, &h.asset).transfer(&h.guard, to, &amount);
    }));
    match res {
        Ok(()) => None,
        Err(payload) => Some(
            payload
                .downcast_ref::<std::string::String>()
                .cloned()
                .unwrap_or_default(),
        ),
    }
}

/// `transfer_outcome` for the self-called `heartbeat`.
fn heartbeat_outcome(h: &mut Harness) -> Option<std::string::String> {
    let root = h.heartbeat_invocation();
    let entry = h.guard_entry(&root);
    h.enforce(entry);
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        PolicyEngineClient::new(&h.env, &h.guard).heartbeat();
    }));
    match res {
        Ok(()) => None,
        Err(payload) => Some(
            payload
                .downcast_ref::<std::string::String>()
                .cloned()
                .unwrap_or_default(),
        ),
    }
}

/// Walks one scenario. Every assertion carries `scenario / row` so a red test
/// points at the edge instead of at a line number.
#[allow(clippy::too_many_lines)] // the walk-through *is* the deliverable
fn run_dms_scenario(scenario: &str, steps: &[DmsStep]) {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    for (label, op) in steps {
        let at = || format!("{scenario} / {label}");
        match op {
            DmsOp::Install { t, grace } => {
                let mut p = h.base_policy();
                p.dms_grace_secs = *grace;
                h.set_time(*t);
                h.install_policy(&p);
            }
            DmsOp::Time { t } => h.set_time(*t),
            DmsOp::SpendOk => {
                if let Some(reason) = transfer_outcome(&mut h, &recv, DMS_SPEND) {
                    panic!(
                        "{}: expected the transfer to be admitted, blocked ({reason})",
                        at()
                    );
                }
            }
            DmsOp::SpendBlocked(want) => {
                let reason = transfer_outcome(&mut h, &recv, DMS_SPEND)
                    .unwrap_or_else(|| panic!("{}: expected the transfer to be blocked", at()));
                assert!(
                    reason.contains(want),
                    "{}: expected block reason `{want}`, got ({reason})",
                    at()
                );
            }
            DmsOp::HeartbeatOk => {
                if let Some(reason) = heartbeat_outcome(&mut h) {
                    panic!(
                        "{}: expected the heartbeat to be admitted, blocked ({reason})",
                        at()
                    );
                }
            }
            DmsOp::HeartbeatBlocked(want) => {
                let reason = heartbeat_outcome(&mut h)
                    .unwrap_or_else(|| panic!("{}: expected the heartbeat to be blocked", at()));
                assert!(
                    reason.contains(want),
                    "{}: expected block reason `{want}`, got ({reason})",
                    at()
                );
            }
            DmsOp::Freeze => {
                h.env.mock_all_auths();
                PolicyEngineClient::new(&h.env, &h.guard).freeze();
            }
            DmsOp::Unfreeze {
                rearmed_dms,
                last_heartbeat,
            } => {
                h.unfreeze();
                assert_unfrozen_event_rearmed(&h.env, *rearmed_dms);
                let st = h.status();
                assert_eq!(
                    st.last_heartbeat,
                    *last_heartbeat,
                    "{}: unfreeze must write LastHeartbeat = now",
                    at()
                );
                assert!(
                    !st.admin_frozen,
                    "{}: unfreeze must clear AdminFrozen",
                    at()
                );
            }
            DmsOp::Status {
                admin_frozen,
                heartbeat_expired,
                last_heartbeat,
            } => {
                let st = h.status();
                assert_eq!(st.admin_frozen, *admin_frozen, "{}: admin_frozen", at());
                assert_eq!(
                    st.heartbeat_expired,
                    *heartbeat_expired,
                    "{}: heartbeat_expired",
                    at()
                );
                assert_eq!(
                    st.last_heartbeat,
                    *last_heartbeat,
                    "{}: last_heartbeat (the persisted DMS clock)",
                    at()
                );
            }
            DmsOp::Health(expected) => {
                let got = PolicyEngineClient::new(&h.env, &h.guard).dms_health();
                assert_eq!(&got, expected, "{}: dms_health", at());
            }
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)] // the matrix is one row per edge by design
fn dms_timeline_edge_matrix() {
    // ── A: the SPEC §11 scenario 5 timeline ───────────────────────────────
    run_dms_scenario(
        "A: expiry, unrevivable silence, re-arm",
        &[
            (
                "set_policy with grace=100 arms the clock at install time",
                DmsOp::Install {
                    t: DMS_T0,
                    grace: DMS_GRACE,
                },
            ),
            ("t=+10", DmsOp::Time { t: DMS_T0 + 10 }),
            (
                "a fresh install is not expired",
                DmsOp::Status {
                    admin_frozen: false,
                    heartbeat_expired: false,
                    last_heartbeat: DMS_T0,
                },
            ),
            (
                "t=+10 is below the 80% warn band",
                DmsOp::Health(DmsHealthStatus::Ok),
            ),
            ("spend inside the grace is admitted", DmsOp::SpendOk),
            ("t=+50", DmsOp::Time { t: DMS_T0 + 50 }),
            ("a heartbeat re-attests liveness", DmsOp::HeartbeatOk),
            (
                "the clock moved to the heartbeat",
                DmsOp::Status {
                    admin_frozen: false,
                    heartbeat_expired: false,
                    last_heartbeat: DMS_T0 + 50,
                },
            ),
            ("t=+149", DmsOp::Time { t: DMS_T0 + 149 }),
            (
                "99 of 100s consumed is in the warn band",
                DmsOp::Health(DmsHealthStatus::Warn),
            ),
            (
                "and still admissible: expiry is > grace, not >= grace",
                DmsOp::SpendOk,
            ),
            ("t=+151", DmsOp::Time { t: DMS_T0 + 151 }),
            (
                "the grace elapsed, so time alone froze the account",
                DmsOp::Status {
                    admin_frozen: false,
                    heartbeat_expired: true,
                    last_heartbeat: DMS_T0 + 50,
                },
            ),
            (
                "the advisory view agrees",
                DmsOp::Health(DmsHealthStatus::Expired),
            ),
            (
                "spend is blocked with HeartbeatExpired",
                DmsOp::SpendBlocked("heartbeat_expired"),
            ),
            (
                "silence cannot self-revive: the heartbeat is blocked too",
                DmsOp::HeartbeatBlocked("heartbeat_expired"),
            ),
            (
                "a rejected heartbeat leaves the clock untouched",
                DmsOp::Status {
                    admin_frozen: false,
                    heartbeat_expired: true,
                    last_heartbeat: DMS_T0 + 50,
                },
            ),
            ("t=+160", DmsOp::Time { t: DMS_T0 + 160 }),
            (
                "unfreeze is the reversal: brake release + liveness attestation",
                DmsOp::Unfreeze {
                    rearmed_dms: true,
                    last_heartbeat: DMS_T0 + 160,
                },
            ),
            (
                "the re-armed clock is what status reports",
                DmsOp::Status {
                    admin_frozen: false,
                    heartbeat_expired: false,
                    last_heartbeat: DMS_T0 + 160,
                },
            ),
            ("t=+259", DmsOp::Time { t: DMS_T0 + 259 }),
            (
                "the re-armed window is a real one: 99s in, spend still works",
                DmsOp::SpendOk,
            ),
            ("t=+261", DmsOp::Time { t: DMS_T0 + 261 }),
            (
                "and it expires on its own terms 100s later",
                DmsOp::SpendBlocked("heartbeat_expired"),
            ),
        ],
    );

    // ── B: `LastHeartbeat == 0` means "clock not armed" ────────────────────
    // The gate's `!= 0` clause and `dms_health`'s sentinel check read the same
    // bytes and answer differently, on purpose: rule #3 never freezes an
    // account it has no attestation for, while the health view calls that state
    // Expired so consumers can alert. This scenario pins the asymmetry and the
    // moment the clock becomes armed.
    run_dms_scenario(
        "B: LastHeartbeat = 0 (never armed)",
        &[
            (
                "installing at ledger ts 0 stores the sentinel as the clock",
                DmsOp::Install {
                    t: 0,
                    grace: DMS_GRACE,
                },
            ),
            ("t=500_000", DmsOp::Time { t: 500_000 }),
            (
                "rule #3 cannot fire on the sentinel: not expired",
                DmsOp::Status {
                    admin_frozen: false,
                    heartbeat_expired: false,
                    last_heartbeat: 0,
                },
            ),
            (
                "dms_health still reports Expired",
                DmsOp::Health(DmsHealthStatus::Expired),
            ),
            ("spend is admitted", DmsOp::SpendOk),
            (
                "a heartbeat is admitted and replaces the sentinel",
                DmsOp::HeartbeatOk,
            ),
            (
                "the clock is now armed",
                DmsOp::Status {
                    admin_frozen: false,
                    heartbeat_expired: false,
                    last_heartbeat: 500_000,
                },
            ),
            ("t=500_101", DmsOp::Time { t: 500_101 }),
            (
                "once armed, the grace binds like any other",
                DmsOp::Status {
                    admin_frozen: false,
                    heartbeat_expired: true,
                    last_heartbeat: 500_000,
                },
            ),
            (
                "spend blocked with HeartbeatExpired",
                DmsOp::SpendBlocked("heartbeat_expired"),
            ),
            (
                "heartbeat blocked too",
                DmsOp::HeartbeatBlocked("heartbeat_expired"),
            ),
        ],
    );

    // ── C: `grace == 0` and the manual brake ──────────────────────────────
    // grace = 0 is how "disabled" is encoded: neither clause of rule #3 can be
    // satisfied, so no amount of silence expires the account. `freeze()` is the
    // operator's answer for that configuration, and it is checked *before* the
    // DMS — which is why an admin-frozen live agent sees `admin_frozen` for the
    // heartbeat as well.
    run_dms_scenario(
        "C: grace = 0 (disabled) + manual freeze",
        &[
            ("set_policy with grace=0 disables the switch", DmsOp::Install { t: DMS_T0, grace: 0 }),
            ("t=+10_000_000", DmsOp::Time { t: DMS_T0 + 10_000_000 }),
            ("far past any window, still nothing expired", DmsOp::Status { admin_frozen: false, heartbeat_expired: false, last_heartbeat: DMS_T0 }),
            ("health is Ok without consulting the clock", DmsOp::Health(DmsHealthStatus::Ok)),
            ("spend is admitted", DmsOp::SpendOk),
            ("heartbeat is admitted and still records the clock", DmsOp::HeartbeatOk),
            ("the clock tracks the heartbeat even when the DMS is off", DmsOp::Status { admin_frozen: false, heartbeat_expired: false, last_heartbeat: DMS_T0 + 10_000_000 }),
            ("freeze() is the brake, independent of the DMS", DmsOp::Freeze),
            ("frozen: the flag is what status reports", DmsOp::Status { admin_frozen: true, heartbeat_expired: false, last_heartbeat: DMS_T0 + 10_000_000 }),
            ("frozen: spend blocked with AdminFrozen", DmsOp::SpendBlocked("admin_frozen")),
            ("frozen: AdminFrozen is checked before the DMS, so heartbeats are blocked too", DmsOp::HeartbeatBlocked("admin_frozen")),
            ("t=+10_000_001", DmsOp::Time { t: DMS_T0 + 10_000_001 }),
            ("unfreeze clears the flag; the clock write is a re-arm only because a second passed", DmsOp::Unfreeze { rearmed_dms: true, last_heartbeat: DMS_T0 + 10_000_001 }),
            ("spend is restored", DmsOp::SpendOk),
        ],
    );
}

#[test]
fn wrong_signature_is_rejected_by_host_crypto() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    h.install_policy(&h.base_policy());
    h.set_time(1_000);

    // Build an entry signed by a *different* key than the registered agent.
    let wrong = SigningKey::from_bytes(&[42u8; 32]);
    let root = h.transfer_invocation(&h.guard, &recv, 5);
    let nonce = h.guard_nonce;
    h.guard_nonce += 1;
    let payload = h.payload(nonce, &root);
    let sig = wrong.sign(&payload).to_bytes();
    let signature_expiration_ledger = h.signature_expiration_ledger();
    let entry = SorobanAuthorizationEntry {
        credentials: SorobanCredentials::Address(SorobanAddressCredentials {
            address: xdr::ScAddress::from(&h.guard),
            nonce,
            signature_expiration_ledger,
            signature: ScVal::Bytes(ScBytes::try_from(sig.to_vec()).unwrap()),
        }),
        root_invocation: root,
    };
    h.env.set_auths(&[entry]);

    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        MockAssetClient::new(&h.env, &h.asset).transfer(&h.guard, &recv, &5);
    }));
    assert!(
        res.is_err(),
        "a signature by an unregistered key must not authorize"
    );

    // The registered agent still works afterwards.
    h.transfer(&recv, 5);
}

/// SPEC §10.1 / issue #576: a signed authorization binds to the full
/// invocation; changing recipient, asset, amount, or function invalidates it.
#[test]
fn signed_auth_cannot_be_replayed_with_changed_invocation_fields() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let other = h.other.clone();
    let mut p = h.base_policy();
    p.per_tx_cap = 100;
    p.window_cap = 1_000;
    p.recipients = soroban_sdk::vec![&h.env, recv.clone(), other.clone()];
    // A second allowlisted asset so "changed asset" is still policy-admissible.
    let other_asset = h.env.register(MockAsset, ());
    MockAssetClient::new(&h.env, &other_asset).initialize(&h.guard, &1_000_000_000);
    p.assets = soroban_sdk::vec![&h.env, h.asset.clone(), other_asset.clone()];
    h.install_policy(&p);
    h.set_time(1_000);

    let root_a = h.transfer_invocation(&h.guard, &recv, 5);
    let nonce = h.guard_nonce;
    h.guard_nonce += 1;
    let payload_a = h.payload(nonce, &root_a);
    let sig_a = h.agent.sign(&payload_a).to_bytes();
    let signature_expiration_ledger = h.signature_expiration_ledger();

    let assert_replay_blocked =
        |h: &Harness, label: &str, root_b: SorobanAuthorizedInvocation, invoke: &dyn Fn()| {
            let entry = SorobanAuthorizationEntry {
                credentials: SorobanCredentials::Address(SorobanAddressCredentials {
                    address: xdr::ScAddress::from(&h.guard),
                    nonce,
                    signature_expiration_ledger,
                    signature: ScVal::Bytes(ScBytes::try_from(sig_a.to_vec()).unwrap()),
                }),
                root_invocation: root_b,
            };
            h.env.set_auths(&[entry]);
            let err =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(invoke)).expect_err(label);
            let msg = panic_message(err.as_ref());
            assert!(
                msg.contains("failed ED25519 verification"),
                "{label}: expected stable host signature-verification rejection, got: {msg}"
            );
        };

    // Changed recipient.
    let changed_recipient = h.transfer_invocation(&h.guard, &other, 5);
    assert_ne!(payload_a, h.payload(nonce, &changed_recipient));
    let h_ref = &h;
    let recv_ref = other.clone();
    assert_replay_blocked(&h, "changed recipient", changed_recipient, &|| {
        MockAssetClient::new(&h_ref.env, &h_ref.asset).transfer(&h_ref.guard, &recv_ref, &5);
    });

    // Changed amount.
    let changed_amount = h.transfer_invocation(&h.guard, &recv, 6);
    assert_ne!(payload_a, h.payload(nonce, &changed_amount));
    let h_ref = &h;
    let recv_ref = recv.clone();
    assert_replay_blocked(&h, "changed amount", changed_amount, &|| {
        MockAssetClient::new(&h_ref.env, &h_ref.asset).transfer(&h_ref.guard, &recv_ref, &6);
    });

    // Changed asset (contract address in invocation).
    let changed_asset = h.invocation(
        &other_asset,
        "transfer",
        std::vec![
            h.guard.clone().into_val(&h.env),
            recv.clone().into_val(&h.env),
            5i128.into_val(&h.env),
        ],
    );
    assert_ne!(payload_a, h.payload(nonce, &changed_asset));
    let h_ref = &h;
    let recv_ref = recv.clone();
    let other_asset_ref = other_asset.clone();
    assert_replay_blocked(&h, "changed asset", changed_asset, &|| {
        MockAssetClient::new(&h_ref.env, &other_asset_ref).transfer(&h_ref.guard, &recv_ref, &5);
    });

    // Changed function.
    let changed_fn = h.invocation(
        &h.asset,
        "transfer_from",
        std::vec![
            h.guard.clone().into_val(&h.env),
            h.guard.clone().into_val(&h.env),
            recv.clone().into_val(&h.env),
            5i128.into_val(&h.env),
        ],
    );
    assert_ne!(payload_a, h.payload(nonce, &changed_fn));
    let h_ref = &h;
    let recv_ref = recv.clone();
    assert_replay_blocked(&h, "changed function", changed_fn, &|| {
        MockAssetClient::new(&h_ref.env, &h_ref.asset).transfer_from(
            &h_ref.guard,
            &h_ref.guard,
            &recv_ref,
            &5,
        );
    });

    // Control: original signed invocation still authorizes its own call.
    let honest = SorobanAuthorizationEntry {
        credentials: SorobanCredentials::Address(SorobanAddressCredentials {
            address: xdr::ScAddress::from(&h.guard),
            nonce,
            signature_expiration_ledger,
            signature: ScVal::Bytes(ScBytes::try_from(sig_a.to_vec()).unwrap()),
        }),
        root_invocation: root_a,
    };
    h.env.set_auths(&[honest]);
    MockAssetClient::new(&h.env, &h.asset).transfer(&h.guard, &recv, &5);
}

/// SPEC §10.1: a signature captured for tx A binds to A's host-computed
/// payload digest (invocation + nonce + expiry ledger + network) and cannot
/// authorize tx B — even though tx B is policy-admissible on its own, so
/// the only possible cause of rejection is the binding.
#[test]
fn captured_signature_cannot_authorize_different_tx() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    h.install_policy(&h.base_policy());
    h.set_time(1_000);

    // Tx A: the transfer the agent actually signed (policy-admissible).
    let root_a = h.transfer_invocation(&h.guard, &recv, 5);
    let nonce_a = h.guard_nonce;
    h.guard_nonce += 1;
    let payload_a = h.payload(nonce_a, &root_a);
    let sig_a = h.agent.sign(&payload_a).to_bytes();

    // Tx B: a different transfer — also admissible, once correctly signed.
    let root_b = h.transfer_invocation(&h.guard, &recv, 10);
    let nonce_b = h.guard_nonce;
    h.guard_nonce += 1;
    let payload_b = h.payload(nonce_b, &root_b);
    assert_ne!(
        payload_a, payload_b,
        "distinct transactions must produce distinct payload digests"
    );

    // Cross-context confusion: tx A's signature presented inside tx B's entry.
    let signature_expiration_ledger = h.signature_expiration_ledger();
    let replay = SorobanAuthorizationEntry {
        credentials: SorobanCredentials::Address(SorobanAddressCredentials {
            address: xdr::ScAddress::from(&h.guard),
            nonce: nonce_b,
            signature_expiration_ledger,
            signature: ScVal::Bytes(ScBytes::try_from(sig_a.to_vec()).unwrap()),
        }),
        root_invocation: root_b,
    };
    h.env.set_auths(&[replay]);
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        MockAssetClient::new(&h.env, &h.asset).transfer(&h.guard, &recv, &10);
    }));
    let err = res.expect_err("a signature captured for tx A must not authorize tx B");
    let msg = err
        .downcast_ref::<std::string::String>()
        .cloned()
        .unwrap_or_default();
    assert!(
        msg.contains("failed ED25519 verification"),
        "tx B must be rejected at signature verification, not by policy: {msg}"
    );

    // Control 1: the very same sig_a still authorizes tx A — it is valid,
    // just bound to A's payload.
    let honest_a = SorobanAuthorizationEntry {
        credentials: SorobanCredentials::Address(SorobanAddressCredentials {
            address: xdr::ScAddress::from(&h.guard),
            nonce: nonce_a,
            signature_expiration_ledger,
            signature: ScVal::Bytes(ScBytes::try_from(sig_a.to_vec()).unwrap()),
        }),
        root_invocation: root_a,
    };
    h.env.set_auths(&[honest_a]);
    MockAssetClient::new(&h.env, &h.asset).transfer(&h.guard, &recv, &5);

    // Control 2: tx B's shape passes policy when signed over its own payload —
    // so the rejection above was the signature binding, not the policy.
    h.transfer(&recv, 10);
}

/// SPEC §10.1: `__check_auth` step 1 verifies the signature against the
/// exact payload it is presented — the matching pair approves, the
/// cross-context mismatch traps before any policy evaluation.
#[test]
fn check_auth_binds_signature_to_the_exact_payload() {
    let h = Harness::new();
    let recv = h.recv.clone();
    h.install_policy(&h.base_policy());
    h.set_time(1_000);

    let root_a = h.transfer_invocation(&h.guard, &recv, 5);
    let root_b = h.transfer_invocation(&h.guard, &recv, 10);
    let payload_a = h.payload(1, &root_a);
    let payload_b = h.payload(2, &root_b);
    assert_ne!(payload_a, payload_b);

    // The agent's signature over tx A's payload only.
    let sig_a = h.agent.sign(&payload_a).to_bytes();
    let signatures = BytesN::from_array(&h.env, &sig_a);
    let contexts = soroban_sdk::vec![
        &h.env,
        Context::Contract(soroban_sdk::auth::ContractContext {
            contract: h.asset.clone(),
            fn_name: Symbol::new(&h.env, "transfer"),
            args: soroban_sdk::vec![
                &h.env,
                h.guard.into_val(&h.env),
                recv.into_val(&h.env),
                5i128.into_val(&h.env),
            ],
        }),
    ];

    let check = |payload: [u8; 32]| {
        let payload = BytesN::from_array(&h.env, &payload);
        h.env.as_contract(&h.guard, || {
            <PolicyEngine as CustomAccountInterface>::__check_auth(
                h.env.clone(),
                unsafe {
                    std::mem::transmute::<BytesN<32>, soroban_sdk::crypto::Hash<32>>(payload)
                },
                signatures.clone(),
                contexts.clone(),
            )
        })
    };

    // Matching pair: sig over payload A presented with payload A → approved.
    assert!(
        check(payload_a).is_ok(),
        "the signature over payload A must verify against payload A"
    );

    // Mismatch: the same signature presented with tx B's payload → trap.
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| check(payload_b)));
    assert!(
        res.is_err(),
        "a signature over payload A must not verify against payload B"
    );
}

/// SPEC §10.1: the agent's signature never satisfies the admin path —
/// `require_auth(Admin)` checks a different address's auth entry, so an
/// agent-signed payload whose root invocation is an admin-only call
/// confers no admin authority.
#[test]
fn agent_signature_does_not_confer_admin_authority() {
    let mut h = Harness::new();
    h.install_policy(&h.base_policy());
    h.set_time(1_000);

    // The agent signs a payload whose root invocation is an admin-only write.
    let root = h.unfreeze_invocation();
    let nonce = h.guard_nonce;
    h.guard_nonce += 1;
    let payload = h.payload(nonce, &root);
    let sig = h.agent.sign(&payload).to_bytes();
    let signature_expiration_ledger = h.signature_expiration_ledger();
    let entry = SorobanAuthorizationEntry {
        credentials: SorobanCredentials::Address(SorobanAddressCredentials {
            address: xdr::ScAddress::from(&h.guard),
            nonce,
            signature_expiration_ledger,
            signature: ScVal::Bytes(ScBytes::try_from(sig.to_vec()).unwrap()),
        }),
        root_invocation: root,
    };
    h.env.set_auths(&[entry]);

    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        PolicyEngineClient::new(&h.env, &h.guard).unfreeze();
    }));
    let err = res.expect_err("an agent-signed entry must not satisfy require_auth(Admin)");
    let msg = err
        .downcast_ref::<std::string::String>()
        .cloned()
        .unwrap_or_default();
    assert!(
        msg.contains("Unauthorized function call for address"),
        "the admin path must fail on the admin's missing authentication: {msg}"
    );

    // Control: the admin's own auth entry authorizes the identical call.
    h.unfreeze();
}

#[test]
fn initialize_rejects_all_zero_agent_pubkey() {
    let env = Env::default();
    env.mock_all_auths();
    let guard = env.register(PolicyEngine, ());
    let admin = env.register(MockAdmin, ());

    let err = try_contract_error(
        PolicyEngineClient::new(&env, &guard)
            .try_initialize(&admin, &BytesN::from_array(&env, &[0u8; 32])),
    );
    assert_eq!(err, GuardError::InvalidConfig);

    // Rejection must not partially initialize the account.
    let initialized: Option<bool> = env.as_contract(&guard, || {
        env.storage().instance().get(&DataKey::Initialized)
    });
    assert_ne!(initialized, Some(true));
}

#[test]
fn rotate_agent_key_rejects_all_zero_agent_pubkey() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    h.install_policy(&h.base_policy());
    h.set_time(1_000);

    let err = try_contract_error(
        PolicyEngineClient::new(&h.env, &h.guard)
            .try_rotate_agent_key(&BytesN::from_array(&h.env, &[0u8; 32])),
    );
    assert_eq!(err, GuardError::InvalidConfig);

    // Failed rotation must not change the stored key; the original key still works.
    h.transfer(&recv, 5);
}

#[test]
fn rotate_agent_key_event_carries_old_and_new_fingerprints() {
    let h = Harness::new();
    let old_pk = h.agent.verifying_key().to_bytes();
    let new_pk = SigningKey::from_bytes(&[11u8; 32])
        .verifying_key()
        .to_bytes();

    // First rotation: the `old` fingerprint is the key set at `initialize`.
    PolicyEngineClient::new(&h.env, &h.guard)
        .rotate_agent_key(&BytesN::from_array(&h.env, &new_pk));

    let (old_fp, new_fp) = h.agent_rotated_fingerprints();
    assert_eq!(old_fp, fingerprint(&old_pk));
    assert_eq!(new_fp, fingerprint(&new_pk));
    assert_ne!(old_fp, new_fp, "old and new keys must be distinguishable");
}

#[test]
fn rotated_agent_key_binds() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    h.install_policy(&h.base_policy());
    h.set_time(1_000);

    // Admin rotates the key before enforcement begins.
    let new_key = SigningKey::from_bytes(&[11u8; 32]);
    let new_pk = new_key.verifying_key().to_bytes();
    PolicyEngineClient::new(&h.env, &h.guard)
        .rotate_agent_key(&BytesN::from_array(&h.env, &new_pk));

    // Old agent key no longer authorizes.
    let old_root = h.transfer_invocation(&h.guard, &recv, 5);
    let old_nonce = h.guard_nonce;
    h.guard_nonce += 1;
    let old_payload = h.payload(old_nonce, &old_root);
    let old_sig = h.agent.sign(&old_payload).to_bytes();
    let signature_expiration_ledger = h.signature_expiration_ledger();
    let old_entry = SorobanAuthorizationEntry {
        credentials: SorobanCredentials::Address(SorobanAddressCredentials {
            address: xdr::ScAddress::from(&h.guard),
            nonce: old_nonce,
            signature_expiration_ledger,
            signature: ScVal::Bytes(ScBytes::try_from(old_sig.to_vec()).unwrap()),
        }),
        root_invocation: old_root,
    };
    h.env.set_auths(&[old_entry]);
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        MockAssetClient::new(&h.env, &h.asset).transfer(&h.guard, &recv, &5);
    }));
    assert!(res.is_err(), "rotated-out key must not authorize");

    // Swap the harness agent to the new key and confirm it works.
    h.agent = new_key;
    h.transfer(&recv, 5);
}

// ── Admin rotation (two-step handover, SPEC §7.2) ───────────────────

/// `ScVal` encoding of an `Address` as carried in admin-rotation event data.
fn addr_val(addr: &Address) -> ScVal {
    ScVal::Address(xdr::ScAddress::from(addr))
}

#[test]
fn admin_rotation_two_step_handover_keeps_policy_and_agent() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    h.install_policy(&h.base_policy());
    h.set_time(1_000);
    h.transfer(&recv, 5);

    let policy_before = PolicyEngineClient::new(&h.env, &h.guard).policy();
    let revision_before = h.status().policy_revision;
    let old_admin = h.admin.clone();
    let new_admin = Address::generate(&h.env);

    // Step 1: the current admin proposes. Nothing changes yet — the old admin
    // stays fully authoritative, so a typo'd proposal locks out nothing.
    // NOTE: the event lookup must come before any other host call
    // (`stored_admins` included): the test env reports only the most recent
    // top-level call's events.
    h.env.mock_all_auths();
    PolicyEngineClient::new(&h.env, &h.guard).propose_admin_rotation(&new_admin);
    let (by, proposed) = h.admin_rotation_event("event_admin_rotation_proposed", "by", "proposed");
    assert_eq!(by, addr_val(&old_admin));
    assert_eq!(proposed, addr_val(&new_admin));
    let (stored, pending) = h.stored_admins();
    assert_eq!(stored, Some(old_admin.clone()));
    assert_eq!(pending, Some(new_admin.clone()));

    // Step 2: the pending admin confirms (mocked auth stands in for the new
    // key's signature). Authority flips atomically; the slot is cleared.
    h.env.mock_all_auths();
    PolicyEngineClient::new(&h.env, &h.guard).confirm_admin_rotation();
    let (old, new) = h.admin_rotation_event("event_admin_rotated", "old", "new");
    assert_eq!(old, addr_val(&old_admin));
    assert_eq!(new, addr_val(&new_admin));
    let (stored, pending) = h.stored_admins();
    assert_eq!(stored, Some(new_admin.clone()));
    assert!(pending.is_none());

    // In-flight policy is untouched: same policy, same revision — and the
    // registered agent key still spends, proving the handover moved no
    // fund-moving power.
    let client = PolicyEngineClient::new(&h.env, &h.guard);
    assert_eq!(client.policy(), policy_before);
    assert_eq!(h.status().policy_revision, revision_before);
    h.transfer(&recv, 5);
}

#[test]
fn admin_rotation_old_admin_replay_fails() {
    let mut h = Harness::new();
    h.install_policy(&h.base_policy());
    let new_admin = Address::generate(&h.env);

    h.env.mock_all_auths();
    PolicyEngineClient::new(&h.env, &h.guard).propose_admin_rotation(&new_admin);
    PolicyEngineClient::new(&h.env, &h.guard).confirm_admin_rotation();
    let (stored, _) = h.stored_admins();
    assert_eq!(stored, Some(new_admin.clone()));

    // The old admin's authorization no longer satisfies any admin gate: an
    // enforcing call carrying only the old admin's entry is rejected, for both
    // freeze and a fresh proposal.
    let root = h.freeze_invocation();
    let entry = h.admin_entry(&root);
    h.enforce(entry);
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        PolicyEngineClient::new(&h.env, &h.guard).freeze();
    }));
    assert!(res.is_err(), "old-admin freeze must fail after handover");

    let next_admin = Address::generate(&h.env);
    let root = h.propose_admin_invocation(&next_admin);
    let entry = h.admin_entry(&root);
    h.enforce(entry);
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        PolicyEngineClient::new(&h.env, &h.guard).propose_admin_rotation(&next_admin);
    }));
    assert!(res.is_err(), "old-admin proposal must fail after handover");

    // The new admin is authoritative.
    h.env.mock_all_auths();
    let client = PolicyEngineClient::new(&h.env, &h.guard);
    client.freeze();
    assert!(h.status().admin_frozen);
    client.unfreeze();
    assert!(!h.status().admin_frozen);
}

#[test]
fn admin_rotation_only_pending_admin_can_confirm() {
    let mut h = Harness::new();
    let new_admin = Address::generate(&h.env);
    h.env.mock_all_auths();
    PolicyEngineClient::new(&h.env, &h.guard).propose_admin_rotation(&new_admin);

    // An entry from anyone else (here: the still-current admin) does not
    // satisfy `require_auth(pending)`.
    let root = h.confirm_admin_invocation();
    let entry = h.admin_entry(&root);
    h.enforce(entry);
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        PolicyEngineClient::new(&h.env, &h.guard).confirm_admin_rotation();
    }));
    assert!(res.is_err(), "non-pending confirmer must fail");

    // The proposal survives the failed attempt; the pending admin (mocked)
    // still completes it.
    let (stored, pending) = h.stored_admins();
    assert_eq!(stored, Some(h.admin.clone()));
    assert_eq!(pending, Some(new_admin.clone()));
    h.env.mock_all_auths();
    PolicyEngineClient::new(&h.env, &h.guard).confirm_admin_rotation();
    let (stored, pending) = h.stored_admins();
    assert_eq!(stored, Some(new_admin));
    assert!(pending.is_none());
}

#[test]
fn admin_rotation_rejects_uninitialized_account() {
    let env = Env::default();
    env.mock_all_auths();
    let guard = env.register(PolicyEngine, ());
    let new_admin = Address::generate(&env);
    let client = PolicyEngineClient::new(&env, &guard);

    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.propose_admin_rotation(&new_admin);
    }));
    assert!(res.is_err(), "propose before initialize must fail");
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.confirm_admin_rotation();
    }));
    assert!(res.is_err(), "confirm before initialize must fail");
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.cancel_admin_rotation();
    }));
    assert!(res.is_err(), "cancel before initialize must fail");
}

#[test]
fn admin_rotation_confirm_and_cancel_without_pending_fail_closed() {
    let h = Harness::new();
    h.install_policy(&h.base_policy());
    let client = PolicyEngineClient::new(&h.env, &h.guard);
    let revision_before = client.status().policy_revision;

    // No proposal exists: both completions fail with `NoPendingAdmin`.
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.confirm_admin_rotation();
    }));
    assert!(res.is_err(), "confirm with no pending rotation must fail");
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.cancel_admin_rotation();
    }));
    assert!(res.is_err(), "cancel with no pending rotation must fail");

    // Fail-closed: admin, pending slot, policy, and revision all unchanged.
    let (stored, pending) = h.stored_admins();
    assert_eq!(stored, Some(h.admin.clone()));
    assert!(pending.is_none());
    assert!(client.policy().is_some());
    assert_eq!(client.status().policy_revision, revision_before);
}

#[test]
fn admin_rotation_self_proposal_overwrite_and_cancel() {
    let h = Harness::new();
    let old_admin = h.admin.clone();
    let client = PolicyEngineClient::new(&h.env, &h.guard);

    // Proposing the current admin is a no-op handover: rejected, nothing stored.
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.propose_admin_rotation(&old_admin);
    }));
    assert!(res.is_err(), "self-proposal must be rejected");
    let (_, pending) = h.stored_admins();
    assert!(pending.is_none());

    // A second proposal overwrites the first: confirmation hands to the latest.
    let first = Address::generate(&h.env);
    let second = Address::generate(&h.env);
    client.propose_admin_rotation(&first);
    client.propose_admin_rotation(&second);
    let (by, proposed) = h.admin_rotation_event("event_admin_rotation_proposed", "by", "proposed");
    assert_eq!(by, addr_val(&old_admin));
    assert_eq!(proposed, addr_val(&second));
    client.confirm_admin_rotation();
    let (stored, pending) = h.stored_admins();
    assert_eq!(stored, Some(second.clone()));
    assert!(pending.is_none());

    // Cancel path: propose, cancel, then confirm has nothing to complete and a
    // second cancel fails too.
    let next = Address::generate(&h.env);
    client.propose_admin_rotation(&next);
    client.cancel_admin_rotation();
    let (cancelled_by, cancelled) =
        h.admin_rotation_event("event_admin_rotation_cancelled", "by", "cancelled");
    assert_eq!(cancelled_by, addr_val(&second));
    assert_eq!(cancelled, addr_val(&next));
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.confirm_admin_rotation();
    }));
    assert!(res.is_err(), "confirm after cancel must fail");
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.cancel_admin_rotation();
    }));
    assert!(res.is_err(), "double cancel must fail");
    let (stored, pending) = h.stored_admins();
    assert_eq!(stored, Some(second));
    assert!(pending.is_none());
}

#[test]
fn rotate_agent_key_next_heartbeat_validity_spec_5_7() {
    // Edge: the DMS clock keeps counting from heartbeats *signed by the old
    // key* while a rotation lands inside a nearly-expired grace (SPEC §5).
    // Post-rotate, the new key is the only accepted signer (SPEC §7), and the
    // DMS rule #3 still gates the new key's heartbeats: fine within grace,
    // `HeartbeatExpired` once the grace elapses. Unit-level counterpart of the
    // on-chain agent-key-rotation proof (issue #5, SPEC §11 scenario 6).
    let mut h = Harness::new();
    let old = h.agent.clone();
    let new = SigningKey::from_bytes(&[11u8; 32]);

    let mut p = h.base_policy();
    p.dms_grace_secs = 60;
    h.set_time(1_000_000);
    h.install_policy(&p); // `set_policy` starts the DMS clock: LastHeartbeat = 1_000_000

    // Baseline: the current (old) key heartbeats fine while in grace.
    h.set_time(1_000_010);
    h.heartbeat_with(&old);
    assert_eq!(h.status().last_heartbeat, 1_000_010);

    // Admin rotates mid-grace (50s of 60s used, 10s remain). The rotation
    // itself neither resets nor consumes the heartbeat clock (SPEC §7).
    let new_pk = new.verifying_key().to_bytes();
    h.env.mock_all_auths(); // admin call, not the guarded agent flow
    PolicyEngineClient::new(&h.env, &h.guard)
        .rotate_agent_key(&BytesN::from_array(&h.env, &new_pk));

    // 1. Old key is rejected immediately post-rotate. `rotate_agent_key`
    //    stores the new key *first*, so even a validly signed old-key
    //    heartbeat now fails signature verification in `__check_auth` —
    //    and the DMS clock is untouched (still the pre-rotate heartbeat).
    h.set_time(1_000_050);
    let blocked = h.heartbeat_with_expect_blocked(&old);
    assert!(blocked.contains("failed ED25519 verification"));
    assert_eq!(h.status().last_heartbeat, 1_000_010);

    // 2. New key is accepted while grace remains (signature verifies against
    //    the new stored key; 45 of 60s elapsed — rule #3 still passes).
    h.set_time(1_000_055);
    h.heartbeat_with(&new);
    assert_eq!(h.status().last_heartbeat, 1_000_055);

    // 3. Once the grace elapses, the (correctly signed) new-key heartbeat is
    //    blocked — DMS rule #3 fires with `HeartbeatExpired`. This pins that
    //    the DMS is not reset by a valid signature alone; only a heartbeat
    //    admitted by the engine restarts the clock. The host event log records
    //    the emitted `auth_checked` reason (`heartbeat_expired`) even though
    //    the failing frame rolls the event back from the ledger events API.
    h.set_time(1_000_120);
    let blocked = h.heartbeat_with_expect_blocked(&new);
    assert!(blocked.contains("heartbeat_expired"));
    assert_eq!(h.status().last_heartbeat, 1_000_055);
}

#[test]
fn redundant_same_second_heartbeat_is_a_measured_no_op() {
    // No policy/initialize needed: `heartbeat` itself only touches
    // `LastHeartbeat`; the policy gates live in `__check_auth`, which mock auth
    // bypasses. This isolates the storage-write path the optimization targets.
    let env = Env::default();
    env.mock_all_auths();
    let guard = env.register(PolicyEngine, ());
    let client = PolicyEngineClient::new(&env, &guard);
    env.ledger().set_timestamp(1_000);

    // First heartbeat of the second: a real write + one event.
    client.heartbeat();
    let fresh_cpu = env.cost_estimate().budget().cpu_instruction_cost();
    assert_eq!(
        heartbeat_event_count(&env),
        1,
        "fresh heartbeat writes + emits"
    );

    // Second heartbeat in the same ledger second: skipped entirely.
    client.heartbeat();
    let redundant_cpu = env.cost_estimate().budget().cpu_instruction_cost();
    assert_eq!(
        heartbeat_event_count(&env),
        0,
        "the no-op heartbeat must not emit"
    );

    std::println!(
        "heartbeat cpu instructions: fresh={fresh_cpu} redundant_same_second={redundant_cpu}\
         saved={}",
        fresh_cpu.saturating_sub(redundant_cpu)
    );
    assert!(
        redundant_cpu < fresh_cpu,
        "skipping the redundant write must cost less (fresh={fresh_cpu}, \
         redundant={redundant_cpu})"
    );

    // Behaviour matches a write: `LastHeartbeat` is still `now`.
    let st = client.status();
    assert_eq!(st.last_heartbeat, 1_000);
    assert_eq!(st.now, 1_000);
}

#[test]
fn revoke_policy_is_instant_default_deny() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    h.install_policy(&h.base_policy());
    h.set_time(1_000);
    h.transfer(&recv, 5);
    // The transfer above left the env in enforcing mode; revoke is an admin op
    // under blanket mocking, so re-enable it before the admin call.
    h.env.mock_all_auths();
    h.revoke_policy();
    h.transfer_expect_blocked(&recv, 5);
}

// ── revoke_policy mid-flight (issue #95) ────────────────────────────────
//
// SPEC §7 documents `revoke_policy` as "Removes Policy and Window ->
// default-deny immediately", and SPEC §3's storage table makes `Window` the
// account's only rolling spend ledger. The behaviour those two statements
// jointly promise is *not* pinned by any test, and the interesting part is
// precisely the interaction an admin could exploit: because the window is
// **cleared** (not merely paused), an admin cycling revoke -> set_policy starts
// the account on a fresh window, so spend history does not survive the cycle.
// That is admin-attested by design: `set_policy` preserves the window only on
// an *edit* of an installed policy (issue #289), so with no `Policy` stored
// the next call is a first install and seeds an empty window (SPEC §7). The
// tests below pin it as intentional rather than let it read as an accident.
//
// SPEC §4 rule 3 is the gate the cleared policy falls through to: with no\n// `Policy` stored, every context blocks with `Reason::NoPolicy`.

/// Issue #95 (a): after a mid-flight revoke, the next authorization is blocked
/// with `NoPolicy` — not merely blocked, and not blocked for some unrelated
/// reason such as a full window. Asserted on both the enforced auth path (the
/// agent's signature is valid, so only policy can reject it) and the
/// permissionless pre-flight, which returns the reason as a typed value and
/// therefore pins *which* gate fired rather than merely "it was denied".
#[test]
fn revoke_policy_blocks_subsequent_auth_with_no_policy() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let mut p = h.base_policy();
    // An *enabled* window with real spend, so a `WindowCapExceeded` block
    // would be the competing explanation and the assertion below is meaningful.
    p.window_secs = 60;
    p.window_cap = 100;
    h.install_policy(&p);
    h.set_time(1_000);
    h.transfer(&recv, 80);
    assert_eq!(h.stored_window().map(|w| w.total), Some(80));

    h.env.mock_all_auths();
    h.revoke_policy();
    assert!(
        PolicyEngineClient::new(&h.env, &h.guard).policy().is_none(),
        "revoke must remove the stored policy (SPEC §7)"
    );

    // Enforced path: a correctly-signed transfer cannot authorize.
    h.transfer_expect_blocked(&recv, 5);

    // Pre-flight: the structured reason is `no_policy` (SPEC §4 rule 3), not
    // `window_cap_exceeded` — the window was cleared along with the policy.
    let detail = PolicyEngineClient::new(&h.env, &h.guard).check_detailed(&h.asset, &recv, &5);
    assert_eq!(
        detail.result,
        CheckResult::Blocked(Symbol::new(&h.env, "no_policy"))
    );

    // SPEC §9: the pre-flight commits its `auth_checked` event with the full
    // topic layout — `blocked` at index 1, the reason at index 2.
    assert!(
        has_event_with_topics(
            &h.env,
            "event_auth_checked",
            &["event_auth_checked", "blocked", "no_policy"],
        ),
        "post-revoke pre-flight must emit auth_checked(blocked, no_policy)"
    );
}

/// Issue #95 (b): the rolling window does not survive a revoke, and a
/// subsequent `set_policy` therefore starts genuinely empty.
///
/// This is the assertion that would catch the uncleared-window defect the
/// issue asks about: if `revoke_policy` left `Window` behind (or `set_policy`
/// failed to reset it), the re-installed policy would inherit the 80 already
/// spent, and the full 80-unit transfer below would be blocked by a 100-unit
/// cap (80 + 80 > 100). It is admitted only when the ledger really is empty.
#[test]
fn revoke_policy_clears_the_window_even_after_spend() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let mut p = h.base_policy();
    p.window_secs = 60;
    p.window_cap = 100;
    h.install_policy(&p);
    h.set_time(1_000);
    h.transfer(&recv, 80);

    // Precondition: real spend is on the ledger, so "the window was cleared"
    // is a claim about something that existed.
    let spent = h
        .stored_window()
        .expect("an enabled window persists its ledger");
    assert_eq!(spent.total, 80);
    assert!(!spent.entries.is_empty());

    h.env.mock_all_auths();
    h.revoke_policy();
    assert!(
        h.stored_window().is_none(),
        "revoke must remove the Window entry, not merely stop reading it (SPEC §7)"
    );

    // Re-install the identical policy. `set_policy` writes a fresh empty
    // ledger (SPEC §7: "Resets Policy and Window"), so the account is live
    // again on a window that does not remember the 80.
    h.set_time(1_010);
    h.install_policy(&p);

    let fresh = h
        .stored_window()
        .expect("set_policy persists a fresh ledger");
    assert_eq!(
        fresh.total, 0,
        "the re-installed window must not inherit prior spend"
    );
    assert!(
        fresh.entries.is_empty(),
        "no spend entries may survive revoke"
    );
    assert!(
        fresh.recipients.is_empty(),
        "no per-recipient ledger may survive revoke"
    );

    // Behavioural proof, not just a storage assertion: the full 80 is
    // admissible again (a surviving 80 would make this 160 > 100 and block).
    h.transfer(&recv, 80);
    // …and the window is genuinely live again, not merely disabled: the next
    // 80 no longer fits.
    h.transfer_expect_blocked(&recv, 80);
}

/// Issue #95 (c): both lifecycle steps emit their event, carrying the
/// `PolicyRevision` each step produced (SPEC §9, issue #38), so the whole
/// cycle is auditable from the event log alone.
///
/// Each assertion runs immediately after the call that should have produced
/// it, because `env.events().all()` exposes one invocation's log rather than a
/// cumulative history.
#[test]
fn revoke_then_set_policy_emits_both_lifecycle_events() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let mut p = h.base_policy();
    p.window_secs = 60;
    p.window_cap = 100;

    // Step 1: the first set_policy emits `policy_set` at revision 1.
    h.install_policy(&p);
    assert_eq!(
        event_count(&h.env, "event_policy_set"),
        1,
        "set_policy emits exactly one policy_set event"
    );
    assert_eq!(
        last_event_revision(&h.env, "event_policy_set"),
        1,
        "the first set_policy is revision 1 (SPEC §3)"
    );

    h.set_time(1_000);
    h.transfer(&recv, 80);

    // Step 2: the revoke emits `policy_revoked` at revision 2, and nothing else
    // — a `policy_set` here would mean the two lifecycle events are conflated.
    h.env.mock_all_auths();
    h.revoke_policy();
    assert_eq!(
        event_count(&h.env, "event_policy_revoked"),
        1,
        "revoke_policy emits exactly one policy_revoked event"
    );
    assert_eq!(
        event_count(&h.env, "event_policy_set"),
        0,
        "revoke_policy must not also emit a policy_set event"
    );
    assert_eq!(
        last_event_revision(&h.env, "event_policy_revoked"),
        2,
        "revoke_policy increments the revision counter (SPEC §3, issue #38)"
    );
    // SPEC §9: neither lifecycle event carries topic fields — the name alone
    // is the topic, so `by`/`revision` are data. An extra topic here would mean
    // the layout drifted from the documented table.
    assert!(
        has_event_with_topics(&h.env, "event_policy_revoked", &["event_policy_revoked"]),
        "event_policy_revoked must carry exactly one topic (SPEC §9)"
    );

    // Step 3: the post-revoke set_policy emits `policy_set` at revision 3 — the
    // counter keeps marching across the revoke and is never reset.
    h.set_time(1_010);
    h.install_policy(&p);
    assert_eq!(
        event_count(&h.env, "event_policy_set"),
        1,
        "the post-revoke set_policy emits exactly one policy_set event"
    );
    assert_eq!(
        last_event_revision(&h.env, "event_policy_set"),
        3,
        "the post-revoke set_policy advances the counter again (issue #38)"
    );
    assert!(
        has_event_with_topics(&h.env, "event_policy_set", &["event_policy_set"]),
        "event_policy_set must carry exactly one topic (SPEC §9)"
    );

    // The cycle is over and the account is enforcing again.
    h.transfer(&recv, 10);
}

/// SPEC §8: the contract's own address is rejected in **all three** policy
/// lists. An `assets`/`protocols` self-entry is a nonsensical allowlist (the
/// account's self-calls are governed by the fixed §6.1 rule, not policy), and
/// a `recipients` self-entry is a pay-itself no-op loop that almost certainly
/// signals a mis-pasted address — rejected as `InvalidConfig` (fail-closed)
/// rather than admitted as a meaningless allowlist entry.
#[test]
fn self_address_rejected_in_every_list() {
    let h = Harness::new();
    let client = PolicyEngineClient::new(&h.env, &h.guard);

    // Every case must fail `set_policy` with `InvalidConfig` (fail-closed:
    // the previously installed policy, if any, stays unchanged).
    //
    // `set_policy` returns `()` and signals rejection by panicking through
    // `panic_with_error!`, so the SDK generates no `try_set_policy` client
    // method to assert on; `catch_unwind` + `AssertUnwindSafe` is this crate's
    // established way to assert a rejected call (same as
    // `transfer_expect_blocked` / `heartbeat_expect_blocked`). Asserting only
    // "it panicked" would also pass for an unrelated panic, so each case
    // additionally asserts the fail-closed invariant: the rejected policy was
    // never written to storage.
    let expect_invalid = |cfg: &PolicyConfig, list: &str| {
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            client.set_policy(cfg);
        }));
        assert!(
            res.is_err(),
            "self-address in `{list}` must fail set_policy with InvalidConfig"
        );
        assert!(
            client.policy().is_none(),
            "self-address in `{list}` must leave the policy uninstalled (fail-closed)"
        );
    };

    // assets: the guard itself listed as an SAC token.
    let mut p = h.base_policy();
    p.assets = soroban_sdk::vec![&h.env, h.guard.clone()];
    expect_invalid(&p, "assets");

    // protocols: the guard itself listed as an allowlisted protocol contract.
    let mut p = h.base_policy();
    let rule = ProtocolRule {
        contract: h.guard.clone(),
        fns: None,

        paused: false,
    };
    p.protocols = soroban_sdk::vec![&h.env, rule];
    expect_invalid(&p, "protocols");

    // recipients: the guard transferring to itself — a no-op loop.
    let mut p = h.base_policy();
    p.recipients = soroban_sdk::vec![&h.env, h.guard.clone()];
    expect_invalid(&p, "recipients");

    // Sanity: the same env still installs a self-free policy cleanly, proving
    // the rejections above came from the self-address rule and not from an
    // unrelated validation defect in the harness.
    client.set_policy(&h.base_policy());
    assert!(client.policy().is_some());
}

#[test]
fn expired_at_install_policy_results_in_outside_active_window() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let mut p = h.base_policy();
    p.active_from = 100;
    p.active_until = 500;
    h.install_policy(&p);
    // Ledger time is past active_until (600 > 500), parked in dormant/expired state.
    h.set_time(600);
    h.transfer_expect_blocked(&recv, 5);
}

#[test]
fn error_and_block_reason_round_trip() {
    let all_errors = [
        GuardError::Unauthorized,
        GuardError::AlreadyInitialized,
        GuardError::NotInitialized,
        GuardError::InvalidConfig,
        GuardError::InvalidAmount,
        GuardError::NoPendingAdmin,
        GuardError::AdminFrozen,
        GuardError::HeartbeatExpired,
        GuardError::NoPolicy,
        GuardError::Paused,
        GuardError::OutsideActiveWindow,
        GuardError::AssetNotAllowed,
        GuardError::RecipientNotAllowed,
        GuardError::RecipientBlocked,
        GuardError::PerTxCapExceeded,
        GuardError::WindowCapExceeded,
        GuardError::ProtocolNotAllowed,
        GuardError::FunctionNotAllowed,
        GuardError::AssetFnNotAllowed,
        GuardError::UnknownContract,
        GuardError::SelfFunctionNotAllowed,
        GuardError::CreateContractNotAllowed,
        GuardError::ProtocolCallRateExceeded,
        GuardError::DecisionInvariantViolation,
    ];

    for err in all_errors {
        let reason = err.to_block_reason();
        let round_tripped = GuardError::from_block_reason(&reason);
        assert_eq!(
            Some(err),
            round_tripped,
            "failed round trip for error {err:?} with symbol {reason:?}"
        );
    }
}

#[test]
fn agent_runtime_lifecycle_simulation_continuous_heartbeat_loop_and_spends() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let mut policy = h.base_policy();
    policy.window_secs = 100;
    policy.window_cap = 100;
    policy.dms_grace_secs = 50;

    let mut now = 1_000_000u64;
    h.set_time(now);
    h.install_policy(&policy);

    // Span ≥3 window periods and ≥5 heartbeats
    // Window is 100s, so 3 windows = 300s. Let's run for 350s with heartbeats every 40s (total 9 heartbeats).
    for _i in 0..9 {
        h.set_time(now);
        h.heartbeat();

        // Spend some budget within caps (e.g. 20 per heartbeat)
        h.set_time(now + 5);
        h.transfer(&recv, 20);

        now += 40;
    }

    // Verify budget recovery across rolled-out windows: windows have rolled, so we can spend again despite prior cumulative totals.
    h.set_time(now);
    h.heartbeat();
    h.set_time(now + 5);
    h.transfer(&recv, 30);

    // Stop heartbeats and assert freeze at grace expiry
    // Last heartbeat was at roughly now - 40. Grace is 50s. Advancing time by 60s should expire grace.
    now += 60;
    h.set_time(now);
    let st = h.status();
    assert!(
        st.heartbeat_expired,
        "heartbeat should have expired after grace"
    );

    // Assert transfers and heartbeats are frozen
    h.transfer_expect_blocked(&recv, 10);
    h.heartbeat_expect_blocked(GuardError::HeartbeatExpired);

    // Unfreeze
    h.unfreeze();
    let st_after = h.status();
    assert!(!st_after.heartbeat_expired, "guard should be unfreezed");

    // Resume normal ops
    h.set_time(now + 10);
    h.heartbeat();
    h.transfer(&recv, 10);
}

#[test]
fn authorization_reads_each_storage_key_exactly_once() {
    // ── The audited read set (issue #135) ─────────────────────────────────
    //
    // Before this change `__check_auth` read `DataKey::Window` twice on the
    // allowed path: once to build the ledger, then again for `had_window`.
    // The snapshot now carries that flag, so the read set of one authorization
    // is:
    //
    //   instance    DataKey::AgentPubkey          once, to verify the signature
    //   persistent  DataKey::Policy               ┐
    //               DataKey::AdminFrozen          │ each once, all four inside
    //               DataKey::LastHeartbeat        │ `AuthSnapshot::load`
    //               DataKey::Window                ┘
    //               DataKey::PolicyRevision       once per auth_checked event
    //
    // The real-frame footprint also includes PolicyRevision, read by event
    // emission after each decision. The isolated snapshot measurement below
    // counts only the four decision keys and compares them with an independent
    // four-read reference.

    // ── Calibration: the read quantum is constant and positive ───────────
    // A storage read charges a fixed number of `MemCmp` comparisons, so the
    // count is recoverable from a total. This is the assumption that makes
    // every measurement below meaningful, so it is asserted rather than
    // assumed.
    let env = Env::default();
    let guard = env.register(PolicyEngine, ());
    let marginal = env.as_contract(&guard, || {
        // First read of the key pays the footprint insert; every later read of
        // an already-resident key is the pure "one more read" cost.
        let _: Option<u64> = env.storage().persistent().get(&DataKey::PolicyRevision);
        let before = memcmp_charges(&env);
        let _: Option<u64> = env.storage().persistent().get(&DataKey::PolicyRevision);
        memcmp_charges(&env) - before
    });
    assert!(
        marginal > 0,
        "a storage read must cost something measurable"
    );

    // ── Multiplicity: the snapshot does exactly four reads, no more ──────
    // `AuthSnapshot::load` is pure storage access, so its total is attributable
    // to reads alone and the count is exact: equal to the reference means four
    // reads, anything higher means a key is read more than once. Measured in
    // the same env, so an SDK cost-model change moves both sides together.
    let mut h = Harness::new();
    h.install_policy(&h.base_policy());
    h.set_time(1_000);
    let recv = h.recv.clone();

    let reference = reference_snapshot_reads(&h.env, &h.guard);
    let snapshot = h.env.as_contract(&h.guard, || {
        let before = memcmp_charges(&h.env);
        let snap = AuthSnapshot::load(&h.env).expect("a policy is installed");
        let charges = memcmp_charges(&h.env) - before;
        // The snapshot carries the write-back decision without a second read:
        // `set_policy` seeds an *empty* `Window` entry, so "an entry exists"
        // and "the ledger has entries" are genuinely different facts — which
        // is exactly the distinction the pre-#135 second `Window` read
        // recomputed.
        assert!(snap.window_persisted, "set_policy seeds a Window entry");
        assert_eq!(snap.ledger.len(), 0, "nothing has been spent yet");
        assert!(!snap.admin_frozen);
        charges
    });
    std::println!(
        "AuthSnapshot::load: memcmp={snapshot} (four reads = {reference}, \
         one read = {marginal})"
    );
    assert_eq!(
        snapshot, reference,
        "AuthSnapshot::load must perform exactly one read per key \
         (a redundant read costs {marginal} MemCmp charges)"
    );

    // ── The read set of a real authorization ────────────────────────────
    // `memory_read_entries` is the host's own footprint accounting, so this
    // pins which storage keys a real `__check_auth` frame loads. The first
    // authorization on a fresh account is measured with an empty window.
    let allowed = h.measure_authorization(&recv, 5);

    // Every invocation of a registered contract contributes one fixed entry
    // (its contract code) on top of the storage entries it reads. Pin that
    // constant against an entry point that reads nothing.
    let constant = h.footprint_constant();
    assert_eq!(
        constant, 1,
        "expected exactly one fixed (contract code) entry per invocation"
    );
    assert_eq!(
        allowed.memory_read_entries,
        constant + 5,
        "__check_auth must read the four snapshot keys once and PolicyRevision \
         for auth_checked event metadata; measured {} storage keys",
        allowed.memory_read_entries - constant
    );

    // A second authorization is allowed to re-read the same four keys (a new
    // transaction is a new frame), and must not reach a fifth.
    let again = h.measure_authorization(&recv, 6);
    assert_eq!(
        again.memory_read_entries,
        constant + 5,
        "the read set must not depend on how many authorizations came before"
    );
    std::println!(
        "__check_auth: memory_read_entries={} memcmp={} (repeat: \
         memory_read_entries={} memcmp={})",
        allowed.memory_read_entries,
        allowed.memcmp,
        again.memory_read_entries,
        again.memcmp,
    );

    // ── The default-deny short circuit reads less ───────────────────────
    // With no policy installed the snapshot stops at the `?` after
    // `DataKey::Policy`, so it does not touch the other three decision keys.
    // The diagnostic auth_checked event still reads PolicyRevision.
    let mut bare = Harness::new();
    bare.set_time(1_000);
    let bare_recv = bare.recv.clone();
    let no_policy = bare.measure_blocking_authorization(&bare_recv, 5);
    assert_eq!(
        no_policy.memory_read_entries,
        constant + 2,
        "the no-policy short circuit reads Policy and PolicyRevision for its diagnostic event"
    );
    std::println!(
        "__check_auth (no policy): memory_read_entries={} memcmp={}",
        no_policy.memory_read_entries,
        no_policy.memcmp
    );
}

/// Body of `fn <name>` in `src/lib.rs`, brace-matched, as written (the file on
/// disk is pre-`#[contractimpl]` expansion, so this is the code a contributor
/// edits).
fn lib_fn_body(name: &str) -> std::string::String {
    let src = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/lib.rs"))
        .expect("src/lib.rs is readable");
    let start = src
        .find(&std::format!("fn {name}("))
        .unwrap_or_else(|| std::panic!("fn {name} not found in src/lib.rs"));
    let open = src[start..]
        .find('{')
        .map(|i| start + i)
        .expect("function body opens");
    let mut depth = 0_usize;
    for (i, ch) in src[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            // Closing brace of the body: the first time the nesting returns to
            // zero, excluding the opening brace itself.
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return std::string::ToString::to_string(&src[open..=(open + i)]);
                }
            }
            _ => {}
        }
    }
    std::panic!("fn {name} body is not brace-balanced");
}

#[test]
fn authorization_touches_storage_only_through_the_snapshot() {
    // The numeric side of #135 (`authorization_reads_each_storage_key_exactly_once`)
    // measures the read *set* exactly, but the host exposes no counter for how
    // many times an already-loaded key is read again, so a redundant read does
    // not move any observable number. Re-introducing the pre-#135 second
    // `DataKey::Window` read was verified to leave every assertion passing.
    //
    // So the invariant is also enforced at the source level: the authorization
    // path may reach storage only through `AuthSnapshot::load`. This is the
    // mechanical form of the comment on `AuthSnapshot`, and it is what keeps a
    // future edit from adding an inline read back.
    let check = lib_fn_body("check");
    assert!(
        check.contains("Self::check_detailed"),
        "fn check must delegate to check_detailed\n{check}"
    );

    for fn_name in ["__check_auth", "check_detailed"] {
        let body = lib_fn_body(fn_name);

        let snapshots = body.matches("AuthSnapshot::load").count();
        assert_eq!(
            snapshots, 1,
            "fn {fn_name} must take exactly one storage snapshot, found {snapshots}\n{body}"
        );

        for forbidden in ["persist_get", "persist_set", "load_window", "load_ledger"] {
            assert!(
                !body.contains(forbidden),
                "fn {fn_name} reads storage directly (`{forbidden}`); load new keys \
                 in `AuthSnapshot::load` so every key is read exactly once per \
                 authorization\n{body}"
            );
        }

        // The one key legitimately read outside the snapshot is the registered
        // agent pubkey: it is needed to verify the signature, which has to
        // happen before any policy state is touched. It must still be read
        // exactly once, and before the verification that consumes it.
        let inline = body.matches(".storage()").count();
        let agent_reads = body.matches("DataKey::AgentPubkey").count();
        let (agent_at, verify_at) = (
            body.find("DataKey::AgentPubkey"),
            body.find("ed25519_verify"),
        );
        match (verify_at, agent_at) {
            // `__check_auth`: exactly the one pre-verification agent-key read.
            (Some(v), Some(a)) => {
                assert_eq!(agent_reads, 1, "fn {fn_name} reads AgentPubkey once");
                assert_eq!(inline, 1, "fn {fn_name} has one inline storage read");
                assert!(
                    a < v,
                    "fn {fn_name} must read the agent key before verifying with it"
                );
            }
            // `check`: a pre-flight, so it has no signature to verify and no
            // reason to touch the agent key at all.
            (None, None) => assert_eq!(
                inline, 0,
                "fn {fn_name} must reach storage only through the snapshot\n{body}"
            ),
            _ => std::panic!("fn {fn_name} has a storage read unrelated to the snapshot"),
        }
    }

    // The snapshot is the single read site: it reads one key per gate —
    // policy, the admin freeze flag, the heartbeat stamp — and delegates the
    // rolling window to `load_window`, which reads that key once and reports
    // whether it was present so no caller has to ask again.
    let load = lib_fn_body("load");
    let load_window = lib_fn_body("load_window");
    assert_eq!(
        load.matches("persist_get").count() + load_window.matches("persist_get").count(),
        4,
        "the snapshot must read exactly the four audited keys\n{load}\n{load_window}"
    );
    for key in [
        "DataKey::Policy",
        "DataKey::AdminFrozen",
        "DataKey::LastHeartbeat",
    ] {
        assert!(
            load.contains(key),
            "AuthSnapshot::load must read {key}\n{load}"
        );
    }
    assert!(
        load.contains("load_window(env)"),
        "AuthSnapshot::load must take the window through load_window\n{load}"
    );
    assert_eq!(
        load_window.matches("DataKey::Window").count(),
        1,
        "load_window must reference DataKey::Window exactly once\n{load_window}"
    );
}

#[test]
fn policy_config_debug_snapshot() {
    let env = Env::default();
    env.mock_all_auths();

    let asset_a = Address::generate(&env);
    let asset_b = Address::generate(&env);
    let proto_a = Address::generate(&env);
    let proto_b = Address::generate(&env);
    let recip_a = Address::generate(&env);
    let recip_b = Address::generate(&env);

    let config = PolicyConfig {
        per_tx_cap: 1000,
        window_secs: 86_400,
        window_cap: 50_000,
        assets: vec![&env, asset_a.clone(), asset_b],
        protocols: vec![
            &env,
            ProtocolRule {
                contract: proto_a,
                fns: Some(vec![&env, Symbol::new(&env, "swap")]),

                paused: false,
            },
            ProtocolRule {
                contract: proto_b,
                fns: None,

                paused: false,
            },
        ],
        recipients: vec![&env, recip_a.clone(), recip_b],
        recipient_window_caps: vec![
            &env,
            crate::types::RecipientCap {
                recipient: recip_a,
                cap: 10_000,
            },
        ],
        asset_caps: vec![
            &env,
            AssetCap {
                asset: asset_a.clone(),
                per_tx_cap: 500,

                paused: false,
            },
        ],
        blocked_recipients: vec![&env],
        allow_any_recipient: false,
        active_from: 1_700_000_000,
        active_until: 1_800_000_000,
        paused: true,
        dms_grace_secs: 3600,
        protocol_calls_per_window: 0,
    };

    let debug_output = format!("{config:?}");

    let fields = [
        "per_tx_cap",
        "window_secs",
        "window_cap",
        "assets",
        "protocols",
        "recipients",
        "recipient_window_caps",
        "blocked_recipients",
        "asset_caps",
        "allow_any_recipient",
        "active_from",
        "active_until",
        "paused",
        "dms_grace_secs",
    ];

    let mut last_pos = 0;
    for field in fields {
        if field == "paused" {
            continue;
        }
        let needle = format!("{field}:");
        let pos = debug_output
            .find(&needle)
            .unwrap_or_else(|| panic!("field {field} not found in debug output"));
        assert!(
            pos >= last_pos,
            "field {field} appears before previous field (order: {fields:?})"
        );
        last_pos = pos;
    }

    let paused_pos = debug_output
        .rfind("paused:")
        .unwrap_or_else(|| panic!("field paused not found in debug output"));
    let active_until_pos = debug_output
        .find("active_until:")
        .unwrap_or_else(|| panic!("field active_until not found in debug output"));
    let dms_pos = debug_output
        .find("dms_grace_secs:")
        .unwrap_or_else(|| panic!("field dms_grace_secs not found in debug output"));
    assert!(
        paused_pos > active_until_pos && paused_pos < dms_pos,
        "top-level paused field must sit between active_until and dms_grace_secs"
    );
}

#[test]
fn batch_events_emit_in_order_with_context_index() {
    let h = Harness::new();
    let mut p = h.base_policy();
    p.per_tx_cap = 100;
    p.window_cap = 0;
    p.allow_any_recipient = true;
    h.install_policy(&p);

    let to = Address::generate(&h.env);

    let ctx1 = soroban_sdk::auth::Context::Contract(soroban_sdk::auth::ContractContext {
        contract: h.asset.clone(),
        fn_name: Symbol::new(&h.env, "transfer"),
        args: soroban_sdk::vec![
            &h.env,
            h.guard.into_val(&h.env),
            to.into_val(&h.env),
            50i128.into_val(&h.env),
        ],
    });

    let ctx2 = soroban_sdk::auth::Context::Contract(soroban_sdk::auth::ContractContext {
        contract: h.asset.clone(),
        fn_name: Symbol::new(&h.env, "transfer"),
        args: soroban_sdk::vec![
            &h.env,
            h.guard.into_val(&h.env),
            to.into_val(&h.env),
            200i128.into_val(&h.env),
        ],
    });

    let ctx3 = soroban_sdk::auth::Context::Contract(soroban_sdk::auth::ContractContext {
        contract: h.asset.clone(),
        fn_name: Symbol::new(&h.env, "transfer"),
        args: soroban_sdk::vec![
            &h.env,
            h.guard.into_val(&h.env),
            to.into_val(&h.env),
            10i128.into_val(&h.env),
        ],
    });

    let contexts = soroban_sdk::vec![&h.env, ctx1, ctx2, ctx3];

    let payload_bytes = [0u8; 32];
    let payload = soroban_sdk::BytesN::from_array(&h.env, &payload_bytes);
    let sig = h.agent.sign(&payload_bytes).to_bytes();
    let signatures = soroban_sdk::BytesN::from_array(&h.env, &sig);

    let res = h.env.as_contract(&h.guard, || {
        <PolicyEngine as soroban_sdk::auth::CustomAccountInterface>::__check_auth(
            h.env.clone(),
            unsafe {
                std::mem::transmute::<soroban_sdk::BytesN<32>, soroban_sdk::crypto::Hash<32>>(
                    payload.clone(),
                )
            },
            signatures.clone(),
            contexts.clone(),
        )
    });
    assert!(res.is_err());

    // Verify events
    let want_allowed = soroban_sdk::xdr::ScVal::Symbol(
        soroban_sdk::xdr::ScSymbol::try_from(std::vec::Vec::from("allowed")).unwrap(),
    );
    let want_blocked = soroban_sdk::xdr::ScVal::Symbol(
        soroban_sdk::xdr::ScSymbol::try_from(std::vec::Vec::from("blocked")).unwrap(),
    );

    let mut auth_events = std::vec::Vec::new();
    for e in h.env.events().all().events() {
        let soroban_sdk::xdr::ContractEventBody::V0(v0) = &e.body;
        if v0.topics.len() == 3 {
            let res = v0.topics.get(1).unwrap();
            if res == &want_allowed || res == &want_blocked {
                auth_events.push((v0.topics.clone(), v0.data.clone()));
            }
        }
    }

    assert_eq!(auth_events.len(), 3);

    let build_map = |idx: u32, revision: u64| {
        use soroban_sdk::xdr::{ScMap, ScMapEntry, ScSymbol, ScVal as XdrScVal, VecM};
        let entry = |key: &str, val: XdrScVal| ScMapEntry {
            key: XdrScVal::Symbol(ScSymbol::try_from(std::vec::Vec::from(key)).unwrap()),
            val,
        };
        let contract: Val = h.asset.clone().into_val(&h.env);
        // `auth_checked` data identifies the evaluated contract call as well
        // as its position and policy generation.
        XdrScVal::Map(Some(ScMap(
            VecM::try_from(std::vec::Vec::from([
                entry("context_index", XdrScVal::U32(idx)),
                entry("contract", XdrScVal::from_val(&h.env, &contract)),
                entry(
                    "fn_name",
                    XdrScVal::from_val(&h.env, &Symbol::new(&h.env, "transfer")),
                ),
                entry("revision", XdrScVal::U64(revision)),
            ]))
            .unwrap(),
        )))
    };

    // The policy was installed once, so every decision in this batch runs
    // under revision 1 (issue #38).
    let revision = 1;

    // ctx1: allowed
    assert_eq!(auth_events[0].0.get(1).unwrap(), &want_allowed);
    assert_eq!(auth_events[0].1, build_map(0, revision));

    // ctx2: blocked, PerTxCapExceeded
    assert_eq!(auth_events[1].0.get(1).unwrap(), &want_blocked);
    assert_eq!(auth_events[1].1, build_map(1, revision));

    // ctx3: allowed (even though the batch fails, decide evaluates all contexts and emits for all)
    assert_eq!(auth_events[2].0.get(1).unwrap(), &want_allowed);
    assert_eq!(auth_events[2].1, build_map(2, revision));
}

/// SPEC §3.1 / §6 Invariant: Staged window admissions commit only if every context passes (all-or-nothing).
///
/// **Invariant (window)** (SPEC §3.1):
/// > "for every authorization decision, the global `total` after any admission equals the sum
/// > of `entries[i].amount` over global entries with `ts + window_secs > now`, and a new asset
/// > transfer is admitted only if the running total (plus amounts already staged in the same request)
/// > ≤ the effective cap for that transfer."
///
/// **All-or-nothing commit** (SPEC §6, README §6):
/// > "Each `Context` in `auth_contexts` is classified independently; every context must pass or the
/// > whole authorization fails (`__check_auth` returns an error → transaction rejected)."
/// > "Window admissions are staged and only committed to storage if *every* context passes.
/// > A partially-validating batch can never spend."
///
/// This test constructs a two-context authorization batch `[valid transfer, blocked transfer]`
/// and asserts:
/// 1. `__check_auth` returns `Err(GuardError::PerTxCapExceeded)`.
/// 2. The window total in storage is unchanged afterward (staged admission was not committed).
/// 3. A subsequent in-window transfer still fits the pre-batch budget and succeeds on-chain.
#[test]
#[allow(clippy::too_many_lines)] // pins pre-batch and post-spend batch behavior in one sequential flow
fn failed_multi_context_batch_never_commits_staged_window_admissions() {
    let mut h = Harness::new();
    let mut p = h.base_policy();
    p.window_cap = 100;
    p.per_tx_cap = 80;
    p.allow_any_recipient = true;
    h.install_policy(&p);

    let to = Address::generate(&h.env);
    assert_eq!(h.status().window_remaining, Some(100));

    let env = h.env.clone();
    let guard = h.guard.clone();
    let asset = h.asset.clone();
    let agent = h.agent.clone();

    let transfer_ctx = |to: &Address, amount: i128| {
        soroban_sdk::auth::Context::Contract(soroban_sdk::auth::ContractContext {
            contract: asset.clone(),
            fn_name: Symbol::new(&env, "transfer"),
            args: soroban_sdk::vec![
                &env,
                guard.clone().into_val(&env),
                to.clone().into_val(&env),
                amount.into_val(&env),
            ],
        })
    };

    let check_batch = |contexts: soroban_sdk::Vec<soroban_sdk::auth::Context>, nonce: u8| {
        let payload_bytes = [nonce; 32];
        let payload = soroban_sdk::BytesN::from_array(&env, &payload_bytes);
        let sig = agent.sign(&payload_bytes).to_bytes();
        let signatures = soroban_sdk::BytesN::from_array(&env, &sig);
        env.as_contract(&guard, || {
            <PolicyEngine as soroban_sdk::auth::CustomAccountInterface>::__check_auth(
                env.clone(),
                unsafe {
                    std::mem::transmute::<soroban_sdk::BytesN<32>, soroban_sdk::crypto::Hash<32>>(
                        payload,
                    )
                },
                signatures,
                contexts,
            )
        })
    };

    let read_window_total = || {
        env.as_contract(&guard, || {
            env.storage()
                .persistent()
                .get::<DataKey, crate::types::WindowState>(&DataKey::Window)
                .as_ref()
                .map_or(0i128, |w| w.total)
        })
    };

    // All 65 transfers fit the configured 100-unit window, but the whole
    // authorization must be rejected before any of them can be persisted.
    let mut oversized = soroban_sdk::Vec::new(&h.env);
    for _ in 0..=crate::types::MAX_AUTH_CONTEXTS {
        oversized.push_back(transfer_ctx(&to, 1));
    }
    let oversized_result = check_batch(oversized, 2);
    assert_eq!(oversized_result, Err(GuardError::TooManyAuthContexts));
    assert_eq!(read_window_total(), 0i128);
    assert_eq!(h.status().window_remaining, Some(100));

    // Two-context auth batch: ctx1 (40, valid), ctx2 (90, exceeds per_tx_cap 80).
    let contexts = soroban_sdk::vec![&h.env, transfer_ctx(&to, 40), transfer_ctx(&to, 90)];
    let res = check_batch(contexts, 0);

    // 1. Assert __check_auth returns Err.
    assert_eq!(res, Err(GuardError::PerTxCapExceeded));

    // 2. Assert the window total is unchanged afterward in persistent storage.
    assert_eq!(
        read_window_total(),
        0i128,
        "window total must remain 0 after failed batch"
    );
    assert_eq!(h.status().window_remaining, Some(100));

    // 3. Subsequent transfer of 70 fits the uncommitted budget (70 <= 100).
    // If ctx1's staged 40 had committed, 40 + 70 = 110 > 100 would fail.
    h.transfer(&to, 70);
    assert_eq!(h.status().window_remaining, Some(30));
    assert_eq!(read_window_total(), 70i128);

    // 4. Invariant holds when the window already contains prior spend:
    // Batch with ctx3 (20, valid) and ctx4 (90, blocked).
    let contexts2 = soroban_sdk::vec![&h.env, transfer_ctx(&to, 20), transfer_ctx(&to, 90)];
    let res2 = check_batch(contexts2, 1);
    assert_eq!(res2, Err(GuardError::PerTxCapExceeded));

    // Staged 20 must not be added to the existing 70 total.
    assert_eq!(
        read_window_total(),
        70i128,
        "window total must remain 70 after second failed batch"
    );
    assert_eq!(h.status().window_remaining, Some(30));

    // Subsequent transfer of 25 fits the remaining 30 budget (70 + 25 = 95 <= 100).
    // If staged 20 had committed, 70 + 20 + 25 = 115 > 100 would have been blocked.
    h.transfer(&to, 25);
    assert_eq!(h.status().window_remaining, Some(5));
    assert_eq!(read_window_total(), 95i128);
}

#[test]
fn per_recipient_window_cap_enforced_on_chain() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let other = h.other.clone();
    let mut p = h.base_policy();
    p.recipients = soroban_sdk::vec![&h.env, recv.clone(), other.clone()];
    p.window_cap = 1_000; // loose global cap
    p.recipient_window_caps = soroban_sdk::vec![
        &h.env,
        crate::types::RecipientCap {
            recipient: recv.clone(),
            cap: 100,
        },
    ];
    h.install_policy(&p);
    h.set_time(1_000);

    // Within the per-recipient cap.
    h.transfer(&recv, 60);
    // Second transfer to the same recipient exceeds its per-recipient cap.
    h.transfer_expect_blocked(&recv, 50);
    // A different recipient uses the global cap and is still allowed.
    h.transfer(&other, 500);
}

#[test]
fn per_recipient_window_cap_falls_back_to_global() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let other = h.other.clone();
    let mut p = h.base_policy();
    p.recipients = soroban_sdk::vec![&h.env, recv.clone(), other.clone()];
    p.window_cap = 100;
    p.recipient_window_caps = soroban_sdk::vec![
        &h.env,
        crate::types::RecipientCap {
            recipient: recv.clone(),
            cap: 1_000,
        },
    ];
    h.install_policy(&p);
    h.set_time(1_000);

    // `recv` has a generous override but is still bound by the global cap.
    h.transfer(&recv, 60);
    h.transfer_expect_blocked(&recv, 50); // would exceed global 100
                                          // `other` has no override and uses the global cap.
    h.transfer_expect_blocked(&other, 101);
    h.transfer(&other, 30);
}

#[test]
fn per_recipient_window_cap_with_allow_any_recipient() {
    let mut h = Harness::new();
    let other = h.other.clone();
    let mut p = h.base_policy();
    p.allow_any_recipient = true;
    p.window_cap = 1_000;
    p.recipient_window_caps = soroban_sdk::vec![
        &h.env,
        crate::types::RecipientCap {
            recipient: other.clone(),
            cap: 50,
        },
    ];
    h.install_policy(&p);
    h.set_time(1_000);

    // Unlisted recipient with an override cap.
    h.transfer(&other, 30);
    h.transfer_expect_blocked(&other, 25); // exceeds per-recipient 50

    // Another unlisted recipient has no override, so it falls back to global.
    let third = Address::generate(&h.env);
    h.transfer(&third, 500);
}

#[test]
fn invalid_recipient_window_cap_rejected() {
    let h = Harness::new();
    let mut p = h.base_policy();
    p.recipient_window_caps = soroban_sdk::vec![
        &h.env,
        crate::types::RecipientCap {
            recipient: h.recv.clone(),
            cap: -1,
        },
    ];
    h.env.mock_all_auths();
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        PolicyEngineClient::new(&h.env, &h.guard).set_policy(&p);
    }));
    assert!(res.is_err(), "negative per-recipient cap must be rejected");
}

#[test]
fn invalid_duplicate_recipient_window_cap_rejected() {
    let h = Harness::new();
    let mut p = h.base_policy();
    p.recipient_window_caps = soroban_sdk::vec![
        &h.env,
        crate::types::RecipientCap {
            recipient: h.recv.clone(),
            cap: 100,
        },
        crate::types::RecipientCap {
            recipient: h.recv.clone(),
            cap: 200,
        },
    ];
    h.env.mock_all_auths();
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        PolicyEngineClient::new(&h.env, &h.guard).set_policy(&p);
    }));
    assert!(res.is_err(), "duplicate per-recipient cap must be rejected");
}

#[test]
fn detailed_check_reports_per_recipient_headroom() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let mut p = h.base_policy();
    p.window_cap = 1_000;
    p.recipient_window_caps = soroban_sdk::vec![
        &h.env,
        crate::types::RecipientCap {
            recipient: recv.clone(),
            cap: 100,
        },
    ];
    h.install_policy(&p);
    h.set_time(1_000);
    h.transfer(&recv, 40);

    let detail = h.env.as_contract(&h.guard, || {
        PolicyEngine::check_detailed(h.env.clone(), h.asset.clone(), recv.clone(), 10)
    });
    assert_eq!(detail.result, crate::types::CheckResult::Allowed);
    assert_eq!(detail.remaining_window, Some(60)); // 100 cap - 40 already admitted
    assert_eq!(detail.effective_window_cap, Some(100));
}
#[test]
fn per_asset_cap_override_wins_over_global() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let mut p = h.base_policy();
    p.per_tx_cap = 100;
    p.asset_caps = soroban_sdk::vec![
        &h.env,
        AssetCap {
            asset: h.asset.clone(),
            per_tx_cap: 10,

            paused: false,
        },
    ];
    h.install_policy(&p);
    h.set_time(1_000);

    // Under the asset override: allowed.
    h.transfer(&recv, 10);
    // Above the asset override but below the global cap: must be blocked by
    // the override (proves the override wins, not the global).
    h.transfer_expect_blocked(&recv, 50);
}

#[test]
fn per_asset_cap_falls_back_to_global_when_absent() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let mut p = h.base_policy();
    p.per_tx_cap = 100;
    // No asset_caps entry for h.asset: global per_tx_cap applies.
    h.install_policy(&p);
    h.set_time(1_000);

    h.transfer(&recv, 100);
    h.transfer_expect_blocked(&recv, 101);
}

#[test]
fn per_asset_cap_zero_override_disables_cap_for_that_asset() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let mut p = h.base_policy();
    p.per_tx_cap = 100;
    p.asset_caps = soroban_sdk::vec![
        &h.env,
        AssetCap {
            asset: h.asset.clone(),
            per_tx_cap: 0,

            paused: false,
        },
    ];
    h.install_policy(&p);
    h.set_time(1_000);

    // per_tx_cap = 0 means "no cap" for this asset, overriding the global 100.
    h.transfer(&recv, 1_000_000);
}

#[test]
fn per_asset_cap_window_still_uses_global_window() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let mut p = h.base_policy();
    // Global per-tx cap must not exceed the window cap (validate_policy rejects
    // that combination); the per-asset override is the binding per-tx limit here.
    p.per_tx_cap = 100;
    p.window_cap = 100;
    p.asset_caps = soroban_sdk::vec![
        &h.env,
        AssetCap {
            asset: h.asset.clone(),
            per_tx_cap: 50,

            paused: false,
        },
    ];
    h.install_policy(&p);
    h.set_time(1_000);

    // Per-tx override allows up to 50 per tx; window still caps total at 100.
    h.transfer(&recv, 50);
    h.transfer(&recv, 50);
    h.transfer_expect_blocked(&recv, 1); // window full
}

#[test]
fn invalid_negative_per_asset_cap_rejected() {
    let h = Harness::new();
    let mut p = h.base_policy();
    p.asset_caps = soroban_sdk::vec![
        &h.env,
        AssetCap {
            asset: h.asset.clone(),
            per_tx_cap: -1,

            paused: false,
        },
    ];
    h.env.mock_all_auths();
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        PolicyEngineClient::new(&h.env, &h.guard).set_policy(&p);
    }));
    assert!(res.is_err(), "negative per-asset cap must be rejected");
}

#[test]
fn invalid_unknown_asset_override_rejected() {
    let h = Harness::new();
    let mut p = h.base_policy();
    // `other` is not in `assets`; an override for it must be rejected rather
    // than silently ignored.
    p.asset_caps = soroban_sdk::vec![
        &h.env,
        AssetCap {
            asset: h.other.clone(),
            per_tx_cap: 10,

            paused: false,
        },
    ];
    h.env.mock_all_auths();
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        PolicyEngineClient::new(&h.env, &h.guard).set_policy(&p);
    }));
    assert!(
        res.is_err(),
        "override for an asset not in `assets` must be rejected"
    );
}

#[test]
fn invalid_duplicate_per_asset_cap_rejected() {
    let h = Harness::new();
    let mut p = h.base_policy();
    p.asset_caps = soroban_sdk::vec![
        &h.env,
        AssetCap {
            asset: h.asset.clone(),
            per_tx_cap: 10,

            paused: false,
        },
        AssetCap {
            asset: h.asset.clone(),
            per_tx_cap: 20,

            paused: false,
        },
    ];
    assert_eq!(
        PolicyEngineClient::new(&h.env, &h.guard).validate_policy(&p),
        ValidationOutcome::Invalid(PolicyRuleId::DuplicateAssetCap)
    );
    h.env.mock_all_auths();
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        PolicyEngineClient::new(&h.env, &h.guard).set_policy(&p);
    }));
    assert!(res.is_err(), "duplicate per-asset cap must be rejected");
}

#[test]
fn detailed_check_reports_effective_per_asset_cap() {
    let h = Harness::new();
    let recv = h.recv.clone();
    let mut p = h.base_policy();
    p.per_tx_cap = 100;
    p.asset_caps = soroban_sdk::vec![
        &h.env,
        AssetCap {
            asset: h.asset.clone(),
            per_tx_cap: 25,

            paused: false,
        },
    ];
    h.install_policy(&p);
    h.set_time(1_000);

    let detail = h.env.as_contract(&h.guard, || {
        PolicyEngine::check_detailed(h.env.clone(), h.asset.clone(), recv.clone(), 10)
    });
    assert_eq!(detail.result, CheckResult::Allowed);
    assert_eq!(detail.per_tx_cap, Some(100));
    assert_eq!(detail.effective_per_tx_cap, Some(25));
}

// ── status() operational fields (issue #29) ──────────────────────────────

#[test]
fn status_without_policy_reports_null_operational_fields() {
    let h = Harness::new();
    let st = h.status();
    assert!(!st.has_policy);
    assert_eq!(st.dms_grace_secs, 0);
    assert_eq!(st.heartbeat_expires_at, None);
    // Default-deny has nothing to pause, no cap to project headroom from, and
    // no active window to sit outside of — all three must be inert.
    assert!(!st.paused);
    assert_eq!(st.window_remaining, None);
    assert!(!st.outside_active_window);
}

#[test]
fn status_reports_paused_flag_from_policy() {
    let h = Harness::new();
    let mut p = h.base_policy();
    h.install_policy(&p);
    assert!(!h.status().paused);

    p.paused = true;
    h.env.mock_all_auths();
    PolicyEngineClient::new(&h.env, &h.guard).set_policy(&p);
    assert!(h.status().paused);
}

#[test]
fn status_at_projects_heartbeat_expiry_boundary_and_long_expiry() {
    let h = Harness::new();
    h.set_time(1_000);
    let mut p = h.base_policy();
    p.dms_grace_secs = 60;
    h.install_policy(&p);

    let boundary = h.status_at(1_060);
    assert_eq!(boundary.now, 1_060);
    assert_eq!(boundary.dms_grace_secs, 60);
    assert_eq!(boundary.heartbeat_expires_at, Some(1_060));
    assert!(!boundary.heartbeat_expired);

    let before_boundary = h.status_at(1_059);
    assert!(!before_boundary.heartbeat_expired);
    assert_eq!(before_boundary.heartbeat_expires_at, Some(1_060));

    let just_expired = h.status_at(1_061);
    assert!(just_expired.heartbeat_expired);
    assert_eq!(just_expired.heartbeat_expires_at, Some(1_060));

    let long_expired = h.status_at(10_000);
    assert!(long_expired.heartbeat_expired);
    assert_eq!(long_expired.heartbeat_expires_at, Some(1_060));
}

#[test]
fn status_at_reports_no_deadline_when_grace_is_disabled() {
    let h = Harness::new();
    h.set_time(1_000);
    let mut p = h.base_policy();
    p.dms_grace_secs = 0;
    h.install_policy(&p);

    let status = h.status_at(10_000);
    assert_eq!(status.dms_grace_secs, 0);
    assert_eq!(status.heartbeat_expires_at, None);
    assert!(!status.heartbeat_expired);
}

#[test]
fn paused_policy_blocks_host_routed_transfer_without_spending_window() {
    let mut h = Harness::new();
    h.set_time(1_000);
    let mut policy = h.base_policy();
    policy.paused = true;
    policy.window_cap = 10;
    h.install_policy(&policy);
    let window_before = h.stored_window();

    let recv = h.recv.clone();
    let blocked_log = h.transfer_blocked_reason(&recv, 5);
    assert!(blocked_log.contains(GuardError::Paused.reason()));
    assert_eq!(
        h.stored_window(),
        window_before,
        "a paused denial must not change rolling-window state"
    );
    assert_eq!(h.status().window_remaining, Some(10));

    policy.paused = false;
    h.set_policy_enforcing(&policy);
    h.transfer(&recv, 5);
    assert_eq!(h.stored_window().map(|window| window.total), Some(5));
    assert_eq!(h.status().window_remaining, Some(5));
}

#[test]
fn protocol_allowlist_is_enforced_through_real_host_authorization() {
    let mut h = Harness::new();
    h.set_time(1_000);
    let mut policy = h.base_policy();
    policy.protocols = soroban_sdk::vec![
        &h.env,
        ProtocolRule {
            contract: h.protocol.clone(),
            fns: Some(soroban_sdk::vec![&h.env, Symbol::new(&h.env, "swap")]),
            paused: false,
        },
    ];
    h.install_policy(&policy);

    h.protocol_call(&h.protocol.clone(), "swap");
    assert!(
        h.emitted_allowed_auth(),
        "the allowlisted protocol function must pass through host auth"
    );
    h.protocol_call_expect_blocked(
        &h.protocol.clone(),
        "deposit",
        GuardError::FunctionNotAllowed,
    );
    h.protocol_call_expect_blocked(
        &h.other_protocol.clone(),
        "swap",
        GuardError::UnknownContract,
    );

    h.env.mock_all_auths();
    policy.protocols = soroban_sdk::vec![
        &h.env,
        ProtocolRule {
            contract: h.protocol.clone(),
            fns: None,
            paused: false,
        },
    ];
    h.install_policy(&policy);
    h.protocol_call(&h.protocol.clone(), "deposit");
}

#[test]
fn blocked_preflight_emits_one_auth_checked_reason_event() {
    let h = Harness::new();
    let mut policy = h.base_policy();
    policy.per_tx_cap = 10;
    h.install_policy(&policy);

    let result = PolicyEngineClient::new(&h.env, &h.guard).check_detailed(&h.asset, &h.recv, &11);
    assert_eq!(
        result.result,
        CheckResult::Blocked(Symbol::new(&h.env, "per_tx_cap_exceeded"))
    );
    assert_eq!(
        h.emitted_blocked_auth(GuardError::PerTxCapExceeded.reason()),
        1,
        "a blocked decision must emit one auth_checked event with its reason topic"
    );
}

#[test]
fn status_window_remaining_full_partial_and_disabled() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let mut p = h.base_policy();
    p.window_cap = 100;
    h.install_policy(&p);
    h.set_time(1_000);

    // Full headroom before any spend.
    let st = h.status();
    assert_eq!(st.window_remaining, Some(100));

    // Partially spent window: 40 admitted, headroom drops to 60. This must
    // agree with the `remaining_window` `check_detailed` reports for a
    // recipient without a per-recipient override.
    h.transfer(&recv, 40);
    let st = h.status();
    assert_eq!(st.window_remaining, Some(60));
    let detail = h.env.as_contract(&h.guard, || {
        PolicyEngine::check_detailed(h.env.clone(), h.asset.clone(), recv.clone(), 1)
    });
    assert_eq!(detail.remaining_window, st.window_remaining);

    // Spent to exactly the cap: headroom floors at 0 (never negative).
    h.transfer(&recv, 60);
    let st = h.status();
    assert_eq!(st.window_remaining, Some(0));
    assert_eq!(st.now, h.env.ledger().timestamp());

    // Disabled global cap (window_cap = 0): None, even with a live policy.
    p.window_cap = 0;
    h.env.mock_all_auths();
    PolicyEngineClient::new(&h.env, &h.guard).set_policy(&p);
    assert_eq!(h.status().window_remaining, None);
}

#[test]
fn status_window_remaining_ignores_expired_entries() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let mut p = h.base_policy();
    p.window_secs = 100;
    p.window_cap = 100;
    h.install_policy(&p);
    h.set_time(1_000);
    h.transfer(&recv, 80);
    assert_eq!(h.status().window_remaining, Some(20));

    // 200s later the whole window has rolled over: headroom must be back to
    // full even though the ledger still *stores* the expired entry, because
    // `status` prunes on read exactly like the decision path.
    h.set_time(1_200);
    assert_eq!(h.status().window_remaining, Some(100));
}

#[test]
fn status_window_remaining_agrees_with_check_detailed_for_recipient_override_too() {
    // A recipient *with* a per-recipient override gets its own tighter ledger;
    // the global `window_remaining` must still track the global cap/total so
    // the two reads can never disagree about the global picture.
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let mut p = h.base_policy();
    p.window_cap = 1_000;
    p.recipient_window_caps = soroban_sdk::vec![
        &h.env,
        crate::types::RecipientCap {
            recipient: recv.clone(),
            cap: 100,
        },
    ];
    h.install_policy(&p);
    h.set_time(1_000);
    h.transfer(&recv, 40);

    assert_eq!(h.status().window_remaining, Some(960));
    let detail = h.env.as_contract(&h.guard, || {
        PolicyEngine::check_detailed(h.env.clone(), h.asset.clone(), recv.clone(), 1)
    });
    // The recipient-targeted read is tighter — that difference is the point.
    assert_eq!(detail.remaining_window, Some(60));
}

#[test]
fn status_outside_active_window_tracks_bounds() {
    let h = Harness::new();
    let mut p = h.base_policy();
    p.active_from = 1_500;
    p.active_until = 1_600;
    h.install_policy(&p);

    // Before the window opens.
    h.set_time(1_499);
    // Inclusive open boundary (now == active_from is inside).
    h.set_time(1_500);
    assert!(!h.status().outside_active_window);
    h.set_time(1_600);
    assert!(!h.status().outside_active_window);
    // Inclusive close boundary (now == active_until is inside), then after.
    h.set_time(1_601);
    assert!(h.status().outside_active_window);

    // Unrestricted windows never read as outside.
    p.active_from = 0;
    p.active_until = 0;
    h.env.mock_all_auths();
    PolicyEngineClient::new(&h.env, &h.guard).set_policy(&p);
    h.set_time(1_700);
    assert!(!h.status().outside_active_window);
}

#[test]
fn status_outside_active_window_matches_check_block_reason() {
    // The flag must agree with the §4 gate: when `check` blocks with
    // `outside_active_window`, `status` must say so — and vice versa.
    let h = Harness::new();
    let recv = h.recv.clone();
    let mut p = h.base_policy();
    p.active_from = 1_400;
    p.active_until = 1_500;
    h.install_policy(&p);
    h.set_time(1_000);
    assert!(h.status().outside_active_window);
    let detail = h.env.as_contract(&h.guard, || {
        PolicyEngine::check_detailed(h.env.clone(), h.asset.clone(), recv.clone(), 1)
    });
    assert_eq!(
        detail.result,
        CheckResult::Blocked(Symbol::new(&h.env, "outside_active_window"))
    );

    // Inside the window: flag clears and the same transfer is allowed.
    h.set_time(1_450);
    assert!(!h.status().outside_active_window);
    let detail = h.env.as_contract(&h.guard, || {
        PolicyEngine::check_detailed(h.env.clone(), h.asset.clone(), recv.clone(), 1)
    });
    assert_eq!(detail.result, CheckResult::Allowed);
}

// ── active-window boundary semantics (SPEC §4 row 5) ─────────────────────
// SPEC §4 row 5 blocks when `now < active_from` or `now > active_until`,
// which makes both boundaries *inclusive*: a transfer at exactly
// `active_from` or exactly `active_until` is inside the operator-defined
// execution window. `set_policy` validates `active_until > active_from`,
// so the window is never empty. These tests pin the exact boundary
// instants so an off-by-one introduced in a refactor cannot silently
// change financial timing behavior.

#[test]
fn active_window_boundaries_are_inclusive() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let mut p = h.base_policy();
    p.active_from = 1_500;
    p.active_until = 1_600;
    h.install_policy(&p);

    // One second before the window opens: blocked.
    h.set_time(1_499);
    h.transfer_expect_blocked(&recv, 5);

    // Exactly at `active_from`: allowed (inclusive lower boundary).
    h.set_time(1_500);
    h.transfer(&recv, 5);

    // Exactly at `active_until`: allowed (inclusive upper boundary).
    h.set_time(1_600);
    h.transfer(&recv, 5);

    // One second after the window closes: blocked.
    h.set_time(1_601);
    h.transfer_expect_blocked(&recv, 5);
}

#[test]
fn active_window_boundaries_match_check_block_reason() {
    // The on-chain gate and the `check` decision must agree at every
    // boundary instant: `outside_active_window` iff the timestamp is
    // strictly outside `[active_from, active_until]`.
    let h = Harness::new();
    let recv = h.recv.clone();
    let mut p = h.base_policy();
    p.active_from = 1_500;
    p.active_until = 1_600;
    h.install_policy(&p);

    let outside = Symbol::new(&h.env, "outside_active_window");
    let check = |now: u64| {
        h.env.ledger().set_timestamp(now);
        h.env.as_contract(&h.guard, || {
            PolicyEngine::check_detailed(h.env.clone(), h.asset.clone(), recv.clone(), 1)
        })
    };

    assert_eq!(check(1_499).result, CheckResult::Blocked(outside.clone()));
    assert_eq!(check(1_500).result, CheckResult::Allowed);
    assert_eq!(check(1_600).result, CheckResult::Allowed);
    assert_eq!(check(1_601).result, CheckResult::Blocked(outside));
}

#[test]
fn status_reads_never_write_window_or_emit_events() {
    // `status` is an event-free, write-free read. `env.events().all()` holds
    // only the most recent top-level invocation's events, so a status() call
    // followed by an empty event list proves that invocation emitted nothing.
    // Write-freedom is asserted directly on the persisted window ledger.
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let mut p = h.base_policy();
    p.window_cap = 100;
    h.install_policy(&p);
    h.set_time(1_000);
    h.transfer(&recv, 40);

    let ledger_before = h.env.as_contract(&h.guard, || {
        h.env
            .storage()
            .persistent()
            .get::<DataKey, crate::types::WindowState>(&DataKey::Window)
    });
    for _ in 0..3 {
        assert_eq!(h.status().window_remaining, Some(60));
        assert!(
            h.env.events().all().events().is_empty(),
            "status must not emit (an auth_checked event here is a bug)"
        );
    }
    let ledger_after = h.env.as_contract(&h.guard, || {
        h.env
            .storage()
            .persistent()
            .get::<DataKey, crate::types::WindowState>(&DataKey::Window)
    });
    assert_eq!(
        ledger_after, ledger_before,
        "status must not rewrite the window ledger"
    );

    // And spend accounting was untouched: a further 60 transfer must still fit.
    h.transfer(&recv, 60);
    assert_eq!(h.status().window_remaining, Some(0));
}

#[test]
fn protocol_only_authorization_persists_the_pruned_window() {
    // Issue #345: pruning in memory is correct for the current decision, but
    // without a write the expired entries stay in storage and are re-loaded and
    // re-summed on every later authorization. A non-spending (protocol-only)
    // authorization must commit the prune through `save_ledger`.
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let mut policy = h.base_policy();
    policy.window_cap = 100;
    policy.window_secs = 100;
    h.set_time(1_000);
    h.install_policy(&policy);
    h.set_asset_balance(&h.guard, 100);

    h.transfer(&recv, 40);
    h.set_time(1_001);
    h.transfer(&recv, 30);

    let before = h.stored_window().expect("admissions persist the window");
    assert_eq!(before.entries.len(), 2);
    assert_eq!(before.total, 70);

    // Both entries are expired at 1_101 (ts + window_secs <= now). `heartbeat`
    // routes through `__check_auth` but is a self-call, so it admits no spend.
    h.set_time(1_101);
    h.heartbeat();

    let after = h.stored_window().expect("the window key is still present");
    assert!(
        after.entries.is_empty(),
        "the protocol-only authorization must commit its prune"
    );
    assert_eq!(after.total, 0);
    assert!(
        after.protocol_call_entries.is_empty(),
        "a heartbeat must not be counted as a rate-limited protocol call"
    );
    assert_eq!(h.status().window_remaining, Some(policy.window_cap));
}

// ── heartbeat `expires_at` (SPEC §9) ───────────────────────────────────
// The event records the deadline the heartbeat was attested under, derived
// from the policy current at emission time, so a consumer never has to
// recompute it from `at` with a later policy's grace.

#[test]
fn heartbeat_event_reports_expiry_from_current_grace() {
    let mut h = Harness::new();
    let mut policy = h.base_policy();
    policy.dms_grace_secs = 60;
    h.install_policy(&policy);

    h.set_time(1_000);
    h.heartbeat();

    let (at, expires_at) = last_heartbeat_payload(&h.env).expect("heartbeat event");
    assert_eq!(at, 1_000, "at is the ledger timestamp at emission");
    assert_eq!(
        expires_at, 1_060,
        "with grace=60 the attested deadline is at + 60"
    );
}

#[test]
fn heartbeat_event_reports_zero_expiry_when_dms_disabled() {
    let mut h = Harness::new();
    // base_policy leaves dms_grace_secs == 0, which is how "DMS disabled" is
    // encoded (engine::dms_health returns Ok without consulting the clock).
    let policy = h.base_policy();
    assert_eq!(policy.dms_grace_secs, 0);
    h.install_policy(&policy);

    h.set_time(1_000);
    h.heartbeat();

    let (at, expires_at) = last_heartbeat_payload(&h.env).expect("heartbeat event");
    assert_eq!(at, 1_000);
    assert_eq!(
        expires_at, 0,
        "a disabled dead-man switch attests no deadline, so expires_at is 0 (not at + 0)"
    );
}

#[test]
fn heartbeat_event_uses_grace_current_at_emission_not_a_stale_one() {
    // This is the behaviour the issue exists for: a consumer that recomputed
    // expiry as `at + <current policy grace>` gets the wrong answer for every
    // heartbeat emitted before a `set_policy` that changes the grace.
    let mut h = Harness::new();
    let mut policy = h.base_policy();
    policy.dms_grace_secs = 60;
    h.install_policy(&policy);

    h.set_time(1_000);
    h.heartbeat();
    let (first_at, first_expiry) = last_heartbeat_payload(&h.env).expect("first heartbeat event");
    assert_eq!((first_at, first_expiry), (1_000, 1_060));

    // The admin shortens the grace. The already-emitted event must keep the
    // deadline it was attested under.
    let mut tightened = h.base_policy();
    tightened.dms_grace_secs = 30;
    h.set_policy_enforcing(&tightened);

    // A later heartbeat is stamped with the grace in force at *its* emission.
    // Stay inside the tightened 30s window, since a heartbeat past the grace
    // is (correctly) rejected by the DMS gate before any event is published.
    h.set_time(1_010);
    h.heartbeat();
    let (second_at, second_expiry) =
        last_heartbeat_payload(&h.env).expect("second heartbeat event");
    assert_eq!(
        (second_at, second_expiry),
        (1_010, 1_040),
        "a heartbeat must use the grace current at its own emission time"
    );

    // And the earlier event is untouched: a naive `at + current_grace`
    // recomputation would read 1_000 + 30 = 1_030, not the attested 1_060.
    assert_eq!(
        first_expiry, 1_060,
        "the earlier heartbeat keeps the deadline it was attested under"
    );

    // Disabling the switch entirely is the third state: 0 again, distinct from
    // any real timestamp.
    let mut disabled = h.base_policy();
    disabled.dms_grace_secs = 0;
    h.set_policy_enforcing(&disabled);
    h.set_time(1_020);
    h.heartbeat();
    let (third_at, third_expiry) = last_heartbeat_payload(&h.env).expect("third heartbeat event");
    assert_eq!((third_at, third_expiry), (1_020, 0));
}

// ── Issue #35: `validate_policy` per-rule identifiability ─────────────────
//
// SPEC §8 validation rules reject a candidate policy at `set_policy`, but the
// on-chain surface collapses every rejection into the single stable
// `InvalidConfig` code. The `validate_policy` read is the identifiable
// counterpart: it dry-runs the same rules over a *candidate* config and names
// the first failing rule in §8 order, so SDKs and dashboards can preflight a
// policy without paying a rejected on-chain call. Each test pins one rule via
// the dry-run read and re-asserts the on-chain path stays fail-closed for the
// same config (panic + policy never installed).

/// Dry-run names the exact rule, and `set_policy` still rejects fail-closed.
fn assert_rejects_with(h: &Harness, cfg: &PolicyConfig, want: &PolicyRuleId) {
    let client = PolicyEngineClient::new(&h.env, &h.guard);
    // The two preflight names are one read (issue #352): assert they agree on
    // every §8 rule before asserting the rule itself, so the dry run can never
    // drift from `validate_policy` — and both from `set_policy`'s gate, which
    // the rejection below exercises.
    let dry_run = client.dry_run_set_policy(cfg);
    assert_eq!(
        dry_run,
        client.validate_policy(cfg),
        "dry_run_set_policy must return exactly what validate_policy returns"
    );
    assert_eq!(
        dry_run,
        ValidationOutcome::Invalid(want.clone()),
        "the dry run must identify the failing rule"
    );
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.set_policy(cfg);
    }));
    assert!(res.is_err(), "set_policy must still reject this config");
    assert!(
        client.policy().is_none(),
        "a rejected config must never be installed (fail-closed)"
    );
}

#[test]
fn validate_policy_reports_amount_sign() {
    let h = Harness::new();

    let mut p = h.base_policy();
    p.per_tx_cap = -1;
    assert_rejects_with(&h, &p, &PolicyRuleId::AmountSign);

    let mut p = h.base_policy();
    p.window_cap = -1;
    assert_rejects_with(&h, &p, &PolicyRuleId::AmountSign);
}

/// Issue #352: `dry_run_set_policy` is a permissionless, event-free, write-free
/// read, and a config it calls `Valid` is exactly one `set_policy` installs.
#[test]
fn dry_run_set_policy_is_permissionless_and_writes_nothing() {
    // Enforcing harness: no blanket `mock_all_auths`, so a read that called
    // `require_auth` anywhere would fail here rather than pass by accident.
    let mut h = Harness::new_enforced_auth();
    let client = PolicyEngineClient::new(&h.env, &h.guard);
    let candidate = h.base_policy();

    assert_eq!(
        client.dry_run_set_policy(&candidate),
        ValidationOutcome::Valid
    );
    assert!(
        h.env.events().all().events().is_empty(),
        "the dry run must not emit events"
    );
    assert!(
        client.policy().is_none(),
        "the dry run must not install the candidate policy"
    );
    assert_eq!(
        client.status().policy_revision,
        0,
        "the dry run must not advance PolicyRevision"
    );

    // The write it preflights accepts exactly the config the dry run accepted:
    // the real admin-authorized `set_policy`, with the same candidate.
    let root = h.invocation(
        &h.guard,
        "set_policy",
        std::vec![candidate.clone().into_val(&h.env)],
    );
    let entry = h.admin_entry(&root);
    h.env.set_auths(&[entry]);
    PolicyEngineClient::new(&h.env, &h.guard).set_policy(&candidate);
    assert!(client.policy().is_some());
}

#[test]
fn validate_policy_reports_window_requires_width() {
    let h = Harness::new();

    // Global form: a spend cap with no window to spend within.
    let mut p = h.base_policy();
    p.window_secs = 0;
    p.window_cap = 100;
    assert_rejects_with(&h, &p, &PolicyRuleId::WindowRequiresWidth);

    // Per-recipient form: an override cap with no window is the same rule.
    let mut p = h.base_policy();
    p.window_secs = 0;
    p.recipient_window_caps = soroban_sdk::vec![
        &h.env,
        RecipientCap {
            recipient: h.recv.clone(),
            cap: 50,
        },
    ];
    assert_rejects_with(&h, &p, &PolicyRuleId::WindowRequiresWidth);
}

#[test]
fn validate_policy_reports_per_tx_cap_exceeds_window_cap() {
    let h = Harness::new();

    // When both caps are enabled (> 0) and per_tx_cap > window_cap:
    // rejected as PolicyRuleId::PerTxCapExceedsWindowCap in validate_policy
    // and as InvalidConfig in set_policy (fail-closed; issue #33).
    let mut p = h.base_policy();
    p.per_tx_cap = 200;
    p.window_cap = 100;
    assert_rejects_with(&h, &p, &PolicyRuleId::PerTxCapExceedsWindowCap);
}

#[test]
fn validate_policy_reports_asset_protocol_overlap() {
    // Issue #296: a contract in both `assets` and `protocols` would always be
    // classified by the asset branch, silently dead-lettering its
    // `ProtocolRule` (including any `fns` allowlist). Rejected at install.
    let h = Harness::new();
    let mut p = h.base_policy();
    p.protocols = soroban_sdk::vec![
        &h.env,
        ProtocolRule {
            contract: h.asset.clone(),
            fns: None,
            paused: false,
        },
    ];
    assert_rejects_with(&h, &p, &PolicyRuleId::AssetProtocolOverlap);
}

#[test]
fn validate_policy_accepts_equal_per_tx_and_window_caps() {
    let h = Harness::new();
    let client = PolicyEngineClient::new(&h.env, &h.guard);

    // When both caps are enabled and equal, the config is valid and installable.
    let mut p = h.base_policy();
    p.per_tx_cap = 100;
    p.window_cap = 100;
    assert_eq!(client.validate_policy(&p), ValidationOutcome::Valid);
    client.set_policy(&p);
    let installed = client.policy().expect("policy installed");
    assert_eq!(installed.per_tx_cap, 100);
    assert_eq!(installed.window_cap, 100);
}

#[test]
fn validate_policy_skips_cap_comparison_when_either_is_zero() {
    let h = Harness::new();
    let client = PolicyEngineClient::new(&h.env, &h.guard);

    // 1. per_tx_cap > 0, window_cap == 0: per-tx limit only (window cap disabled).
    let mut p = h.base_policy();
    p.per_tx_cap = 500;
    p.window_cap = 0;
    assert_eq!(client.validate_policy(&p), ValidationOutcome::Valid);
    client.set_policy(&p);
    assert_eq!(client.policy().expect("policy installed").per_tx_cap, 500);

    // 2. per_tx_cap == 0, window_cap > 0: window limit only (per-tx cap disabled).
    let mut p = h.base_policy();
    p.per_tx_cap = 0;
    p.window_cap = 500;
    assert_eq!(client.validate_policy(&p), ValidationOutcome::Valid);
    client.set_policy(&p);
    assert_eq!(client.policy().expect("policy installed").window_cap, 500);

    // 3. per_tx_cap == 0, window_cap == 0: both disabled.
    let mut p = h.base_policy();
    p.per_tx_cap = 0;
    p.window_cap = 0;
    assert_eq!(client.validate_policy(&p), ValidationOutcome::Valid);
    client.set_policy(&p);
    assert_eq!(client.policy().expect("policy installed").per_tx_cap, 0);
    assert_eq!(client.policy().expect("policy installed").window_cap, 0);
}

#[test]
fn validate_policy_accepts_per_tx_cap_less_than_window_cap() {
    let h = Harness::new();
    let client = PolicyEngineClient::new(&h.env, &h.guard);

    // Normal configuration: per_tx_cap < window_cap.
    let mut p = h.base_policy();
    p.per_tx_cap = 50;
    p.window_cap = 100;
    assert_eq!(client.validate_policy(&p), ValidationOutcome::Valid);
    client.set_policy(&p);
    let installed = client.policy().expect("policy installed");
    assert_eq!(installed.per_tx_cap, 50);
    assert_eq!(installed.window_cap, 100);
}

#[test]
fn validate_policy_reports_active_window_order() {
    let h = Harness::new();
    let mut p = h.base_policy();
    p.active_from = 100;
    p.active_until = 100; // end equal to start is not "after"
    assert_rejects_with(&h, &p, &PolicyRuleId::ActiveWindowOrder);
}

#[test]
fn validate_policy_reports_self_address_in_list() {
    let h = Harness::new();
    let client = PolicyEngineClient::new(&h.env, &h.guard);

    // assets
    let mut p = h.base_policy();
    p.assets = soroban_sdk::vec![&h.env, h.guard.clone()];
    assert_eq!(
        client.validate_policy(&p),
        ValidationOutcome::Invalid(PolicyRuleId::SelfAddressInList)
    );

    // protocols
    let mut p = h.base_policy();
    p.protocols = soroban_sdk::vec![
        &h.env,
        ProtocolRule {
            contract: h.guard.clone(),
            fns: None,

            paused: false,
        },
    ];
    assert_eq!(
        client.validate_policy(&p),
        ValidationOutcome::Invalid(PolicyRuleId::SelfAddressInList)
    );

    // recipients
    let mut p = h.base_policy();
    p.recipients = soroban_sdk::vec![&h.env, h.guard.clone()];
    assert_eq!(
        client.validate_policy(&p),
        ValidationOutcome::Invalid(PolicyRuleId::SelfAddressInList)
    );

    // recipient_window_caps
    let mut p = h.base_policy();
    p.recipient_window_caps = soroban_sdk::vec![
        &h.env,
        RecipientCap {
            recipient: h.guard.clone(),
            cap: 10,
        },
    ];
    assert_eq!(
        client.validate_policy(&p),
        ValidationOutcome::Invalid(PolicyRuleId::SelfAddressInList)
    );

    // blocked_recipients
    let mut p = h.base_policy();
    p.blocked_recipients = soroban_sdk::vec![&h.env, h.guard.clone()];
    assert_eq!(
        client.validate_policy(&p),
        ValidationOutcome::Invalid(PolicyRuleId::SelfAddressInList)
    );
}

#[test]
fn validate_policy_reports_duplicate_address_in_list() {
    let h = Harness::new();

    let mut p = h.base_policy();
    p.assets = soroban_sdk::vec![&h.env, h.asset.clone(), h.asset.clone()];
    assert_rejects_with(&h, &p, &PolicyRuleId::DuplicateAddressInList);

    let mut p = h.base_policy();
    p.recipients = soroban_sdk::vec![&h.env, h.recv.clone(), h.recv.clone()];
    assert_rejects_with(&h, &p, &PolicyRuleId::DuplicateAddressInList);

    let mut p = h.base_policy();
    p.blocked_recipients = soroban_sdk::vec![&h.env, h.other.clone(), h.other.clone()];
    assert_rejects_with(&h, &p, &PolicyRuleId::DuplicateAddressInList);
}

#[test]
fn validate_policy_reports_duplicate_recipient_cap() {
    let h = Harness::new();
    let mut p = h.base_policy();
    p.recipient_window_caps = soroban_sdk::vec![
        &h.env,
        RecipientCap {
            recipient: h.recv.clone(),
            cap: 10,
        },
        RecipientCap {
            recipient: h.recv.clone(),
            cap: 20,
        },
    ];
    assert_rejects_with(&h, &p, &PolicyRuleId::DuplicateRecipientCap);
}

#[test]
fn validate_policy_reports_recipient_list_too_long() {
    let h = Harness::new();
    let client = PolicyEngineClient::new(&h.env, &h.guard);

    // Bound is inclusive: exactly the limit is still valid.
    let mut at_limit = soroban_sdk::Vec::new(&h.env);
    for _ in 0..256u32 {
        at_limit.push_back(Address::generate(&h.env));
    }
    let mut p = h.base_policy();
    p.blocked_recipients = at_limit;
    assert_eq!(client.validate_policy(&p), ValidationOutcome::Valid);

    // One more exceeds it; the dry run names the list-length rule.
    let mut p = h.base_policy();
    p.blocked_recipients = soroban_sdk::vec![&h.env];
    for _ in 0..257u32 {
        p.blocked_recipients.push_back(Address::generate(&h.env));
    }
    assert_rejects_with(&h, &p, &PolicyRuleId::RecipientListTooLong);
}

#[test]
fn policy_asset_protocol_and_recipient_limits_are_inclusive_and_fail_closed() {
    let h = Harness::new();
    let client = PolicyEngineClient::new(&h.env, &h.guard);
    let baseline = h.base_policy();
    client.set_policy(&baseline);

    let mut assets = soroban_sdk::Vec::new(&h.env);
    for _ in 0..crate::types::MAX_POLICY_ASSETS {
        assets.push_back(Address::generate(&h.env));
    }
    let mut at_limit = baseline.clone();
    at_limit.assets = assets.clone();
    assert_eq!(client.validate_policy(&at_limit), ValidationOutcome::Valid);
    client.set_policy(&at_limit);
    assert_eq!(client.policy(), Some(at_limit.clone()));
    assets.push_back(Address::generate(&h.env));
    let mut over_limit = at_limit.clone();
    over_limit.assets = assets;
    assert_rejects_preserving_policy(
        &h.env,
        &h.guard,
        &over_limit,
        &at_limit,
        &PolicyRuleId::AssetListTooLong,
    );

    let mut protocols = soroban_sdk::Vec::new(&h.env);
    for _ in 0..crate::types::MAX_POLICY_PROTOCOLS {
        protocols.push_back(ProtocolRule {
            contract: Address::generate(&h.env),
            fns: None,

            paused: false,
        });
    }
    let mut at_limit = baseline.clone();
    at_limit.protocols = protocols.clone();
    assert_eq!(client.validate_policy(&at_limit), ValidationOutcome::Valid);
    client.set_policy(&at_limit);
    assert_eq!(client.policy(), Some(at_limit.clone()));
    protocols.push_back(ProtocolRule {
        contract: Address::generate(&h.env),
        fns: None,

        paused: false,
    });
    let mut over_limit = at_limit.clone();
    over_limit.protocols = protocols;
    assert_rejects_preserving_policy(
        &h.env,
        &h.guard,
        &over_limit,
        &at_limit,
        &PolicyRuleId::ProtocolListTooLong,
    );

    let mut recipients = soroban_sdk::Vec::new(&h.env);
    for _ in 0..crate::types::MAX_RECIPIENT_ENTRIES {
        recipients.push_back(Address::generate(&h.env));
    }
    let mut at_limit = baseline;
    at_limit.recipients = recipients.clone();
    assert_eq!(client.validate_policy(&at_limit), ValidationOutcome::Valid);
    client.set_policy(&at_limit);
    assert_eq!(client.policy(), Some(at_limit.clone()));
    recipients.push_back(Address::generate(&h.env));
    let mut over_limit = at_limit.clone();
    over_limit.recipients = recipients;
    assert_rejects_preserving_policy(
        &h.env,
        &h.guard,
        &over_limit,
        &at_limit,
        &PolicyRuleId::RecipientListTooLong,
    );
}

fn assert_rejects_preserving_policy(
    env: &Env,
    guard: &Address,
    candidate: &PolicyConfig,
    installed: &PolicyConfig,
    rule: &PolicyRuleId,
) {
    let client = PolicyEngineClient::new(env, guard);
    assert_eq!(
        client.validate_policy(candidate),
        ValidationOutcome::Invalid(rule.clone())
    );
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.set_policy(candidate);
    }));
    assert!(
        res.is_err(),
        "over-limit policy must fail with InvalidConfig"
    );
    assert_eq!(client.policy(), Some(installed.clone()));
}

#[test]
fn validate_policy_reports_recipient_cap_sign() {
    let h = Harness::new();
    let mut p = h.base_policy();
    p.recipient_window_caps = soroban_sdk::vec![
        &h.env,
        RecipientCap {
            recipient: h.recv.clone(),
            cap: -5,
        },
    ];
    assert_rejects_with(&h, &p, &PolicyRuleId::RecipientCapSign);
}

#[test]
fn validate_policy_reports_recipient_allow_and_blocked() {
    let h = Harness::new();
    let mut p = h.base_policy();
    p.blocked_recipients = soroban_sdk::vec![&h.env, h.recv.clone()];
    assert_rejects_with(&h, &p, &PolicyRuleId::RecipientAllowAndBlocked);
}

#[test]
fn validate_policy_reports_protocol_contract_duplicate() {
    let h = Harness::new();
    let mut p = h.base_policy();
    let first = ProtocolRule {
        contract: h.asset.clone(),
        fns: None,

        paused: false,
    };
    let second = ProtocolRule {
        contract: h.asset.clone(),
        fns: Some(soroban_sdk::vec![&h.env, Symbol::new(&h.env, "swap")]),

        paused: false,
    };
    p.protocols = soroban_sdk::vec![&h.env, first, second];
    assert_rejects_with(&h, &p, &PolicyRuleId::ProtocolContractDuplicate);
}

#[test]
fn validate_policy_reports_protocol_fn_list_invalid() {
    let h = Harness::new();

    // An explicit `Some` fn list may not be empty.
    let mut p = h.base_policy();
    p.protocols = soroban_sdk::vec![
        &h.env,
        ProtocolRule {
            contract: h.asset.clone(),
            fns: Some(soroban_sdk::Vec::new(&h.env)),

            paused: false,
        },
    ];
    assert_rejects_with(&h, &p, &PolicyRuleId::ProtocolFnListInvalid);

    // ...nor contain duplicate fn names.
    let mut p = h.base_policy();
    let fns = soroban_sdk::vec![
        &h.env,
        Symbol::new(&h.env, "transfer"),
        Symbol::new(&h.env, "transfer"),
    ];
    p.protocols = soroban_sdk::vec![
        &h.env,
        ProtocolRule {
            contract: h.asset.clone(),
            fns: Some(fns),

            paused: false,
        },
    ];
    assert_rejects_with(&h, &p, &PolicyRuleId::ProtocolFnListInvalid);
}

#[test]
fn validate_policy_accepts_valid_config_and_ignores_installed_policy() {
    let h = Harness::new();
    let client = PolicyEngineClient::new(&h.env, &h.guard);

    // No policy installed: the candidate is judged on its own merits.
    assert_eq!(
        client.validate_policy(&h.base_policy()),
        ValidationOutcome::Valid
    );

    // Install one, then dry-run the same candidate plus a broken one: the
    // verdict is about the *argument*, never the installed policy...
    h.install_policy(&h.base_policy());
    assert_eq!(
        client.validate_policy(&h.base_policy()),
        ValidationOutcome::Valid
    );
    let mut broken = h.base_policy();
    broken.window_cap = -1;
    assert_eq!(
        client.validate_policy(&broken),
        ValidationOutcome::Invalid(PolicyRuleId::AmountSign)
    );

    // ...and a rejected dry-run never disturbs the installed policy.
    assert_eq!(client.policy().unwrap().window_cap, 0);
}

// ── Issue #34: sane upper bounds on `window_secs` / `dms_grace_secs` ─────

/// SPEC §8 (issue #34): both duration fields are `u64`, so a seconds/millis
/// mix-up or `u64::MAX` would read as a valid config while silently disabling
/// pruning (or the dead-man switch) forever. Anything above
/// `MAX_WINDOW_SECS` / `MAX_DMS_GRACE_SECS` (`315_360_000` s ≈ 10 years) is
/// rejected as `InvalidConfig`, fail-closed: the previously installed policy
/// (if any) stays unchanged.
#[test]
fn window_and_dms_upper_bounds_rejected() {
    let h = Harness::new();
    let client = PolicyEngineClient::new(&h.env, &h.guard);

    // `set_policy` returns `()` and signals rejection by panicking through
    // `panic_with_error!` (same pattern as `self_address_rejected_in_every_list`):
    // assert the panic *and* the fail-closed invariant.
    let expect_invalid = |cfg: &PolicyConfig, what: &str| {
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            client.set_policy(cfg);
        }));
        assert!(
            res.is_err(),
            "`{what}` must fail set_policy with InvalidConfig"
        );
        assert!(
            client.policy().is_none(),
            "`{what}` must leave the policy uninstalled (fail-closed)"
        );
    };

    // The motivating case: `u64::MAX` — "effectively forever".
    let mut p = h.base_policy();
    p.window_secs = u64::MAX;
    expect_invalid(&p, "window_secs = u64::MAX");

    // One second past the bound is already rejected (inclusive bound).
    let mut p = h.base_policy();
    p.window_secs = crate::types::MAX_WINDOW_SECS + 1;
    expect_invalid(&p, "window_secs = MAX + 1");

    // Same rule for the dead-man switch grace: `u64::MAX` silently turns §5 off.
    let mut p = h.base_policy();
    p.dms_grace_secs = u64::MAX;
    expect_invalid(&p, "dms_grace_secs = u64::MAX");

    let mut p = h.base_policy();
    p.dms_grace_secs = crate::types::MAX_DMS_GRACE_SECS + 1;
    expect_invalid(&p, "dms_grace_secs = MAX + 1");

    // Sanity: the same env still installs an in-bounds policy cleanly, proving
    // the rejections above came from the bound and not from a broken harness.
    client.set_policy(&h.base_policy());
    assert!(client.policy().is_some());
}

/// SPEC §8 (issue #34): the bound is inclusive — exactly `MAX_WINDOW_SECS` /
/// `MAX_DMS_GRACE_SECS` installs cleanly — and `0` stays legal for both
/// fields (feature disabled), so no legitimate policy regresses.
#[test]
fn window_and_dms_upper_bounds_accept_boundary() {
    let h = Harness::new();
    let client = PolicyEngineClient::new(&h.env, &h.guard);

    // Exactly at the bound: accepted, stored verbatim.
    let mut p = h.base_policy();
    p.window_secs = crate::types::MAX_WINDOW_SECS;
    client.set_policy(&p);
    assert_eq!(
        client.policy().expect("policy installed").window_secs,
        crate::types::MAX_WINDOW_SECS
    );

    let mut p = h.base_policy();
    p.dms_grace_secs = crate::types::MAX_DMS_GRACE_SECS;
    client.set_policy(&p);
    assert_eq!(
        client.policy().expect("policy installed").dms_grace_secs,
        crate::types::MAX_DMS_GRACE_SECS
    );

    // 0 remains legal for both fields.
    let mut p = h.base_policy();
    p.window_secs = 0;
    p.dms_grace_secs = 0;
    client.set_policy(&p);
    let stored = client.policy().expect("policy installed");
    assert_eq!((stored.window_secs, stored.dms_grace_secs), (0, 0));
}

/// The dry-run read reports the same duration rule: the #34 bound is
/// implemented as a `PolicyRuleId`, so `validate_policy` identifies it too —
/// `set_policy` and the dry run can never disagree about this rule.
#[test]
fn validate_policy_reports_duration_exceeds_bound() {
    let h = Harness::new();
    let client = PolicyEngineClient::new(&h.env, &h.guard);

    let mut p = h.base_policy();
    p.window_secs = crate::types::MAX_WINDOW_SECS + 1;
    assert_eq!(
        client.validate_policy(&p),
        ValidationOutcome::Invalid(PolicyRuleId::DurationExceedsBound)
    );

    let mut p = h.base_policy();
    p.dms_grace_secs = crate::types::MAX_DMS_GRACE_SECS + 1;
    assert_eq!(
        client.validate_policy(&p),
        ValidationOutcome::Invalid(PolicyRuleId::DurationExceedsBound)
    );

    // Exactly at the bound (both fields at once): the dry run is `Valid` and
    // the real `set_policy` accepts — inclusive bound, on both surfaces.
    let mut p = h.base_policy();
    p.window_secs = crate::types::MAX_WINDOW_SECS;
    p.dms_grace_secs = crate::types::MAX_DMS_GRACE_SECS;
    assert_eq!(client.validate_policy(&p), ValidationOutcome::Valid);
    client.set_policy(&p);
    assert!(client.policy().is_some());
}

// ── Cap magnitude upper bound (issue #321, SPEC §8) ──────────────────────

/// The ceiling applies to every cap field, not only the globals: an override
/// is the *effective* per-tx / per-recipient cap, so leaving it unbounded would
/// let an absurd value back in through `asset_caps` or `recipient_window_caps`.
#[test]
fn cap_magnitude_upper_bounds_rejected() {
    let h = Harness::new();
    let client = PolicyEngineClient::new(&h.env, &h.guard);
    let over = crate::types::MAX_CAP_MAGNITUDE + 1;

    let expect_invalid = |cfg: &PolicyConfig, what: &str| {
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            client.set_policy(cfg);
        }));
        assert!(
            res.is_err(),
            "`{what}` must fail set_policy with InvalidConfig"
        );
        assert!(
            client.policy().is_none(),
            "`{what}` must leave the policy uninstalled (fail-closed)"
        );
    };

    let mut p = h.base_policy();
    p.per_tx_cap = over;
    expect_invalid(&p, "per_tx_cap = MAX + 1");

    let mut p = h.base_policy();
    p.window_cap = over;
    expect_invalid(&p, "window_cap = MAX + 1");

    let mut p = h.base_policy();
    p.asset_caps = soroban_sdk::vec![
        &h.env,
        AssetCap {
            asset: h.asset.clone(),
            per_tx_cap: over,
            paused: false,
        }
    ];
    expect_invalid(&p, "asset_caps[i].per_tx_cap = MAX + 1");

    let mut p = h.base_policy();
    p.recipient_window_caps = soroban_sdk::vec![
        &h.env,
        RecipientCap {
            recipient: h.recv.clone(),
            cap: over,
        }
    ];
    expect_invalid(&p, "recipient_window_caps[i].cap = MAX + 1");
}

/// Exactly at the ceiling remains legal on every cap field: the bound is
/// inclusive, matching the duration bounds in SPEC §8.
#[test]
fn cap_magnitude_upper_bound_accepts_boundary() {
    let h = Harness::new();
    let client = PolicyEngineClient::new(&h.env, &h.guard);
    let max = crate::types::MAX_CAP_MAGNITUDE;

    let mut p = h.base_policy();
    p.per_tx_cap = max;
    p.window_cap = max;
    p.asset_caps = soroban_sdk::vec![
        &h.env,
        AssetCap {
            asset: h.asset.clone(),
            per_tx_cap: max,
            paused: false,
        }
    ];
    p.recipient_window_caps = soroban_sdk::vec![
        &h.env,
        RecipientCap {
            recipient: h.recv.clone(),
            cap: max,
        }
    ];
    client.set_policy(&p);
    let stored = client.policy().expect("policy installed");
    assert_eq!(stored.per_tx_cap, max);
    assert_eq!(stored.window_cap, max);
}

/// The dry-run read reports the same ceiling rule, so `set_policy` and
/// `validate_policy` cannot disagree about it.
#[test]
fn validate_policy_reports_cap_magnitude_exceeds_bound() {
    let h = Harness::new();
    let client = PolicyEngineClient::new(&h.env, &h.guard);

    let mut p = h.base_policy();
    p.per_tx_cap = crate::types::MAX_CAP_MAGNITUDE + 1;
    assert_eq!(
        client.validate_policy(&p),
        ValidationOutcome::Invalid(PolicyRuleId::CapMagnitudeExceedsBound)
    );

    let mut p = h.base_policy();
    p.window_cap = crate::types::MAX_CAP_MAGNITUDE + 1;
    assert_eq!(
        client.validate_policy(&p),
        ValidationOutcome::Invalid(PolicyRuleId::CapMagnitudeExceedsBound)
    );

    let mut p = h.base_policy();
    p.per_tx_cap = crate::types::MAX_CAP_MAGNITUDE;
    p.window_cap = crate::types::MAX_CAP_MAGNITUDE;
    assert_eq!(client.validate_policy(&p), ValidationOutcome::Valid);
}

// ── Auth verification ordering (Issue #27, SPEC §4 & §7) ───────────────────
//
// __check_auth executes in a strict 3-step authentication sequence before any
// policy decision table gate is reached:
//   1. Check `DataKey::AgentPubkey` in instance storage:
//      - If uninitialized: returns contract error `GuardError::NotInitialized` (code #3).
//      - Crucially: this check precedes crypto verification, so an uninitialized
//        account returns `NotInitialized` even if provided arbitrary/invalid signature bytes.
//   2. Verify Ed25519 signature via `env.crypto().ed25519_verify`:
//      - If invalid (wrong signer key or corrupted signature bytes): host crypto
//        verification fails and traps the execution frame (`InvokeError::Abort`).
//      - Crucially: this host abort precedes policy snapshot lookup, so a wrong-key
//        signature aborts the frame even if NO policy is installed on the contract
//        (it never proceeds to return `GuardError::NoPolicy`).
//   3. Load policy snapshot via `AuthSnapshot::load`:
//      - If no policy is installed (never set or revoked): returns contract error
//        `GuardError::NoPolicy` (code #12).
//   4. If policy snapshot is loaded:
//      - Evaluates the policy decision table (§4) over all auth contexts.
//
// Exact observable difference for triage:
//   - Uninitialized contract: returns contract error `GuardError::NotInitialized`.
//   - Bad signature / wrong key: host crypto trap (`InvokeError::Abort`), NOT a contract error.
//   - Good signature + no policy: returns contract error `GuardError::NoPolicy`.
//   - Good signature + valid policy: returns `Ok(())`.

#[test]
fn auth_verification_order_uninitialized_account_rejects_with_not_initialized() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let uninit_guard = h.env.register(PolicyEngine, ());

    // Case 1: uninitialized account with completely arbitrary / zeroed signature bytes.
    let arbitrary_sig = [0u8; 64];
    let arbitrary_payload = [1u8; 32];
    let contexts = soroban_sdk::Vec::new(&h.env);
    let res = h.invoke_check_auth_raw(&uninit_guard, &arbitrary_payload, &arbitrary_sig, &contexts);
    assert_eq!(
        res,
        Err(Ok(GuardError::NotInitialized)),
        "uninitialized account with arbitrary sig must return NotInitialized, not trap"
    );

    // Case 2: uninitialized account with transfer context and signature from an arbitrary key.
    let any_key = SigningKey::from_bytes(&[99u8; 32]);
    let res_transfer = h.invoke_check_auth_transfer(&uninit_guard, &any_key, &recv, 100);
    assert_eq!(
        res_transfer,
        Err(Ok(GuardError::NotInitialized)),
        "uninitialized account with validly-signed payload from any key must still return NotInitialized"
    );

    // Case 3: even with the harness agent key, an uninitialized contract returns NotInitialized.
    let res_agent = h.invoke_check_auth_transfer(&uninit_guard, &h.agent.clone(), &recv, 100);
    assert_eq!(
        res_agent,
        Err(Ok(GuardError::NotInitialized)),
        "uninitialized account must return NotInitialized before attempting crypto verification"
    );
}

#[test]
fn auth_verification_order_initialized_account_wrong_signature_traps_as_host_abort() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let wrong_key = SigningKey::from_bytes(&[42u8; 32]);

    // Subcase A: Account is initialized, but NO policy is installed.
    // Presenting a signature from a wrong key MUST trap the frame via host crypto
    // (`InvokeError::Abort`), and MUST NOT reach policy loading to return `NoPolicy`.
    let res_no_policy_wrong_sig =
        h.invoke_check_auth_transfer(&h.guard.clone(), &wrong_key, &recv, 50);
    assert_eq!(
        res_no_policy_wrong_sig,
        Err(Err(InvokeError::Abort)),
        "wrong-key signature on account with no policy must trap with host abort, not return NoPolicy"
    );

    // Corrupted signature bytes also trap the host crypto frame.
    let root = h.transfer_invocation(&h.guard, &recv, 50);
    let payload = h.payload(h.guard_nonce, &root);
    let corrupted_sig = [0xffu8; 64];
    let contexts = soroban_sdk::vec![
        &h.env,
        Context::Contract(ContractContext {
            contract: h.asset.clone(),
            fn_name: Symbol::new(&h.env, "transfer"),
            args: soroban_sdk::vec![
                &h.env,
                h.guard.clone().into_val(&h.env),
                recv.clone().into_val(&h.env),
                50i128.into_val(&h.env),
            ],
        }),
    ];
    let res_corrupted =
        h.invoke_check_auth_raw(&h.guard.clone(), &payload, &corrupted_sig, &contexts);
    assert_eq!(
        res_corrupted,
        Err(Err(InvokeError::Abort)),
        "corrupted signature on account with no policy must trap with host abort"
    );

    // Subcase B: Account is initialized, AND policy IS installed.
    // Wrong signature must still trap with host abort (`InvokeError::Abort`).
    h.install_policy(&h.base_policy());
    let res_with_policy_wrong_sig =
        h.invoke_check_auth_transfer(&h.guard.clone(), &wrong_key, &recv, 50);
    assert_eq!(
        res_with_policy_wrong_sig,
        Err(Err(InvokeError::Abort)),
        "wrong-key signature on account with policy installed must trap with host abort"
    );
}

#[test]
fn auth_verification_order_initialized_account_valid_signature_no_policy_yields_no_policy() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let agent_key = h.agent.clone();

    // Subcase A: Freshly initialized account (no policy ever set).
    // Valid signature by the registered agent key verifies crypto successfully,
    // then proceeds to policy loading, returning contract error `GuardError::NoPolicy`.
    let res_fresh = h.invoke_check_auth_transfer(&h.guard.clone(), &agent_key, &recv, 10);
    assert_eq!(
        res_fresh,
        Err(Ok(GuardError::NoPolicy)),
        "registered agent signature with no policy installed must return NoPolicy"
    );

    // Subcase B: Account has policy installed, then admin revokes the policy.
    // Valid signature by the registered agent key must again return `GuardError::NoPolicy`.
    h.install_policy(&h.base_policy());
    // Control: with policy installed, the exact same transfer succeeds.
    let res_allowed = h.invoke_check_auth_transfer(&h.guard.clone(), &agent_key, &recv, 10);
    assert_eq!(
        res_allowed,
        Ok(()),
        "registered agent signature with installed policy must succeed"
    );

    // Now revoke policy.
    let client = PolicyEngineClient::new(&h.env, &h.guard);
    client.revoke_policy();
    assert!(client.policy().is_none());

    // Subsequent authorization with registered agent signature now yields NoPolicy again.
    let res_revoked = h.invoke_check_auth_transfer(&h.guard.clone(), &agent_key, &recv, 10);
    assert_eq!(
        res_revoked,
        Err(Ok(GuardError::NoPolicy)),
        "registered agent signature after policy revocation must return NoPolicy"
    );
}

#[test]
fn auth_verification_ordering_matrix_pins_exact_observables() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let agent_key = h.agent.clone();
    let wrong_key = SigningKey::from_bytes(&[88u8; 32]);
    let uninit_guard = h.env.register(PolicyEngine, ());

    // Matrix Row 1: Uninitialized guard + any signature -> Contract Error #3 (NotInitialized).
    // Does not reach host crypto verification.
    let r1 = h.invoke_check_auth_transfer(&uninit_guard, &wrong_key, &recv, 25);
    assert_eq!(
        r1,
        Err(Ok(GuardError::NotInitialized)),
        "Row 1: uninitialized guard must return NotInitialized regardless of signature"
    );

    // Matrix Row 2: Initialized guard (no policy) + wrong signature -> Host Error (InvokeError::Abort).
    // Traps in host crypto; does not reach policy loading.
    let r2 = h.invoke_check_auth_transfer(&h.guard.clone(), &wrong_key, &recv, 25);
    assert_eq!(
        r2,
        Err(Err(InvokeError::Abort)),
        "Row 2: wrong-key signature must trap in host crypto with InvokeError::Abort"
    );

    // Matrix Row 3: Initialized guard (no policy) + valid signature -> Contract Error #12 (NoPolicy).
    // Passes crypto verification, fails policy load.
    let r3 = h.invoke_check_auth_transfer(&h.guard.clone(), &agent_key, &recv, 25);
    assert_eq!(
        r3,
        Err(Ok(GuardError::NoPolicy)),
        "Row 3: registered signature without policy must return NoPolicy"
    );

    // Matrix Row 4: Initialized guard (policy installed) + valid signature -> Success (Ok(())).
    // Passes crypto verification and passes policy evaluation.
    h.install_policy(&h.base_policy());
    let r4 = h.invoke_check_auth_transfer(&h.guard.clone(), &agent_key, &recv, 25);
    assert_eq!(
        r4,
        Ok(()),
        "Row 4: registered signature with policy installed must approve"
    );
}

/// Issue #358: Exercise contract creation denial through the real host path.
///
/// Verifies end-to-end that when contract creation is deployed on behalf of the guarded
/// custom account address, the real Soroban host surfaces the creation context to
/// `__check_auth` (both `Context::CreateContractHostFn` for zero constructor args and
/// `Context::CreateContractWithCtorHostFn` for non-zero constructor args).
///
/// In both cases, the policy engine denies the authorization fail-closed with
/// `Error::CreateContractNotAllowed` (code 28), emits the `auth_checked` event with
/// `blocked` and `create_contract_not_allowed`, and causes the host transaction to fail
/// with `Error(Contract, #28)`.
#[test]
fn contract_creation_denied_through_real_host_path() {
    let mut h = Harness::new();
    let p = h.base_policy();
    h.install_policy(&p);

    let wasm_hash = h
        .env
        .deployer()
        .upload_contract_wasm(soroban_sdk::Bytes::new(&h.env));
    let deployer_contract = h.env.register(MockDeployer, ());
    let client = MockDeployerClient::new(&h.env, &deployer_contract);

    // Case 1: Deploy with no constructor arguments.
    // The host surfaces Context::CreateContractHostFn to __check_auth.
    let salt1 = BytesN::from_array(&h.env, &[1u8; 32]);
    let root1 = h.create_contract_invocation(&salt1, &wasm_hash);
    let entry1 = h.guard_entry(&root1);
    h.enforce(entry1);

    let res1 = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.deploy_v2(&h.guard, &salt1, &wasm_hash);
    }));
    assert!(
        res1.is_err(),
        "contract creation without constructor args must be blocked"
    );
    let panic_msg1 = res1
        .err()
        .and_then(|payload| payload.downcast_ref::<std::string::String>().cloned())
        .unwrap_or_default();
    assert!(
        panic_msg1.contains("Error(Contract, #28)"),
        "expected panic log to contain Error(Contract, #28), got: {panic_msg1}"
    );
    assert!(
        panic_msg1.contains("create_contract_not_allowed"),
        "expected panic log to contain create_contract_not_allowed, got: {panic_msg1}"
    );
    assert!(
        panic_msg1.contains("CreateContractHostFn"),
        "expected host diagnostic log to show Context::CreateContractHostFn, got: {panic_msg1}"
    );

    // Case 2: Deploy with constructor arguments.
    // The host surfaces Context::CreateContractWithCtorHostFn to __check_auth.
    let salt2 = BytesN::from_array(&h.env, &[2u8; 32]);
    let root2 = h.create_contract_with_ctor_invocation(&salt2, &wasm_hash, 99);
    let entry2 = h.guard_entry(&root2);
    h.enforce(entry2);

    let res2 = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.deploy_with_ctor(&h.guard, &salt2, &wasm_hash, &99);
    }));
    assert!(
        res2.is_err(),
        "contract creation with constructor args must be blocked"
    );
    let panic_msg2 = res2
        .err()
        .and_then(|payload| payload.downcast_ref::<std::string::String>().cloned())
        .unwrap_or_default();
    assert!(
        panic_msg2.contains("Error(Contract, #28)"),
        "expected panic log to contain Error(Contract, #28), got: {panic_msg2}"
    );
    assert!(
        panic_msg2.contains("create_contract_not_allowed"),
        "expected panic log to contain create_contract_not_allowed, got: {panic_msg2}"
    );
    assert!(
        panic_msg2.contains("CreateContractWithCtorHostFn"),
        "expected host diagnostic log to show Context::CreateContractWithCtorHostFn, got: {panic_msg2}"
    );
}

#[test]
fn unfreeze_does_not_clear_outside_active_window_until_set_policy() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let mut p = h.base_policy();
    p.active_from = 100;
    p.active_until = 500;
    h.install_policy(&p);

    // Ledger time moves past active_until (600 > 500).
    h.set_time(600);

    // outside_active_window is active.
    let client = PolicyEngineClient::new(&h.env, &h.guard);
    assert!(h.status().outside_active_window);
    assert_eq!(
        client.check(&h.asset, &recv, &10),
        CheckResult::Blocked(Symbol::new(&h.env, "outside_active_window"))
    );

    // Both spend and heartbeat are blocked at gate #5 (account_error).
    h.transfer_expect_blocked(&recv, 10);
    h.heartbeat_expect_blocked(GuardError::OutsideActiveWindow);

    // Admin unfreezes the account. This clears AdminFrozen and sets LastHeartbeat = now,
    // but does NOT touch policy configuration (cannot advance active_until).
    h.unfreeze();

    // The account remains outside the active window: unfreeze alone cannot revive it.
    assert!(h.status().outside_active_window);
    assert_eq!(
        client.check(&h.asset, &recv, &10),
        CheckResult::Blocked(Symbol::new(&h.env, "outside_active_window"))
    );
    h.transfer_expect_blocked(&recv, 10);
    h.heartbeat_expect_blocked(GuardError::OutsideActiveWindow);

    // Only set_policy with a renewed active window restores the account.
    let mut renewed = p;
    renewed.active_until = 1_000;
    h.set_policy_enforcing(&renewed);

    // The account is revived: outside_active_window is cleared, heartbeat and transfer succeed.
    assert!(!h.status().outside_active_window);
    assert_eq!(client.check(&h.asset, &recv, &10), CheckResult::Allowed);
    h.heartbeat();
    h.transfer(&recv, 10);
}

// ── Admin-gated functions (issue #365, SPEC §1 & §7) ─────────────────────
//
// SPEC §1 and §7 state that only the admin can change policy and manage admin
// controls ('Admin never gains fund-moving authority' and 'only the admin can
// change policy'). Admin calls must be rejected if authorized by a non-admin
// principal (whether the agent key or an arbitrary external address).
//
// Contract methods returning `()` (`set_policy`, `revoke_policy`, `freeze`,
// `unfreeze`, `rotate_agent_key`, `propose_admin_rotation`,
// `cancel_admin_rotation`) panic on authorization failure via the host's
// `require_auth` check; the Soroban SDK generates no `try_*` client method
// for unit-returning contract functions that signals host-level auth rejection.
// `std::panic::catch_unwind` + `std::panic::AssertUnwindSafe` is therefore the
// standard mechanism to assert that unauthorized calls fail closed.

#[test]
fn admin_gating_set_policy_rejects_non_admin() {
    let mut h = Harness::new();
    let base = h.base_policy();
    h.install_policy(&base);

    let mut rogue_policy = base.clone();
    rogue_policy.allow_any_recipient = true;

    let root = h.set_policy_invocation(&rogue_policy);

    // Case 1: Unauthorized random principal.
    let non_admin = h.env.register(MockAdmin, ());
    let entry = h.non_admin_entry(&non_admin, &root);
    h.enforce(entry);

    // `set_policy` returns `()` and the host aborts with an auth error; `try_set_policy`
    // is not generated by the SDK for unit returns, so `catch_unwind` asserts rejection.
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        PolicyEngineClient::new(&h.env, &h.guard).set_policy(&rogue_policy);
    }));
    assert!(
        res.is_err(),
        "set_policy authorized by a non-admin account must fail"
    );

    // Case 2: Agent key principal.
    let agent_entry = h.guard_entry(&root);
    h.enforce(agent_entry);

    let res_agent = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        PolicyEngineClient::new(&h.env, &h.guard).set_policy(&rogue_policy);
    }));
    assert!(
        res_agent.is_err(),
        "set_policy authorized by the agent key must fail"
    );

    // Fail-closed: policy and revision remain untouched.
    let client = PolicyEngineClient::new(&h.env, &h.guard);
    assert_eq!(client.policy(), Some(base));
    assert_eq!(h.status().policy_revision, 1);
}

#[test]
fn admin_gating_revoke_policy_rejects_non_admin() {
    let mut h = Harness::new();
    let base = h.base_policy();
    h.install_policy(&base);

    let root = h.revoke_policy_invocation();

    // Case 1: Unauthorized random principal.
    let non_admin = h.env.register(MockAdmin, ());
    let entry = h.non_admin_entry(&non_admin, &root);
    h.enforce(entry);

    // `revoke_policy` returns `()`; host auth failure traps without SDK `try_*` error,
    // so `catch_unwind` is used.
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        PolicyEngineClient::new(&h.env, &h.guard).revoke_policy();
    }));
    assert!(
        res.is_err(),
        "revoke_policy authorized by a non-admin account must fail"
    );

    // Case 2: Agent key principal.
    let agent_entry = h.guard_entry(&root);
    h.enforce(agent_entry);

    let res_agent = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        PolicyEngineClient::new(&h.env, &h.guard).revoke_policy();
    }));
    assert!(
        res_agent.is_err(),
        "revoke_policy authorized by the agent key must fail"
    );

    // Fail-closed: policy is still active and revision unchanged.
    let client = PolicyEngineClient::new(&h.env, &h.guard);
    assert_eq!(client.policy(), Some(base));
    assert_eq!(h.status().policy_revision, 1);
}

#[test]
fn admin_gating_freeze_rejects_non_admin() {
    let mut h = Harness::new();
    assert!(!h.status().admin_frozen);

    let root = h.freeze_invocation();

    // Case 1: Unauthorized random principal.
    let non_admin = h.env.register(MockAdmin, ());
    let entry = h.non_admin_entry(&non_admin, &root);
    h.enforce(entry);

    // `freeze` returns `()`; host auth failure traps without SDK `try_*` error,
    // so `catch_unwind` is used.
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        PolicyEngineClient::new(&h.env, &h.guard).freeze();
    }));
    assert!(
        res.is_err(),
        "freeze authorized by a non-admin account must fail"
    );

    // Case 2: Agent key principal.
    let agent_entry = h.guard_entry(&root);
    h.enforce(agent_entry);

    let res_agent = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        PolicyEngineClient::new(&h.env, &h.guard).freeze();
    }));
    assert!(
        res_agent.is_err(),
        "freeze authorized by the agent key must fail"
    );

    // Fail-closed: account is still not frozen.
    assert!(!h.status().admin_frozen);
}

#[test]
fn admin_gating_unfreeze_rejects_non_admin() {
    let mut h = Harness::new();

    // Legitimate admin freeze.
    h.env.mock_all_auths();
    PolicyEngineClient::new(&h.env, &h.guard).freeze();
    assert!(h.status().admin_frozen);

    let root = h.unfreeze_invocation();

    // Case 1: Unauthorized random principal.
    let non_admin = h.env.register(MockAdmin, ());
    let entry = h.non_admin_entry(&non_admin, &root);
    h.enforce(entry);

    // `unfreeze` returns `()`; host auth failure traps without SDK `try_*` error,
    // so `catch_unwind` is used.
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        PolicyEngineClient::new(&h.env, &h.guard).unfreeze();
    }));
    assert!(
        res.is_err(),
        "unfreeze authorized by a non-admin account must fail"
    );

    // Case 2: Agent key principal.
    let agent_entry = h.guard_entry(&root);
    h.enforce(agent_entry);

    let res_agent = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        PolicyEngineClient::new(&h.env, &h.guard).unfreeze();
    }));
    assert!(
        res_agent.is_err(),
        "unfreeze authorized by the agent key must fail"
    );

    // Fail-closed: account remains frozen.
    assert!(h.status().admin_frozen);

    // Legitimate admin unfreeze succeeds.
    h.unfreeze();
    assert!(!h.status().admin_frozen);
}

#[test]
fn admin_gating_rotate_agent_key_rejects_non_admin() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    h.install_policy(&h.base_policy());
    h.set_time(1_000);

    let attacker_key = SigningKey::from_bytes(&[99u8; 32]);
    let attacker_pk = attacker_key.verifying_key().to_bytes();
    let attacker_pk_val = BytesN::from_array(&h.env, &attacker_pk);

    let root = h.rotate_agent_key_invocation(&attacker_pk_val);

    // Case 1: Non-admin principal cannot rotate the agent key to its own key.
    let non_admin = h.env.register(MockAdmin, ());
    let entry = h.non_admin_entry(&non_admin, &root);
    h.enforce(entry);

    // `rotate_agent_key` returns `()`; host auth failure traps without SDK `try_*` error,
    // so `catch_unwind` is used.
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        PolicyEngineClient::new(&h.env, &h.guard).rotate_agent_key(&attacker_pk_val);
    }));
    assert!(
        res.is_err(),
        "rotate_agent_key authorized by a non-admin account must fail"
    );

    // Case 2: Current agent key cannot rotate the agent key either.
    let agent_entry = h.guard_entry(&root);
    h.enforce(agent_entry);

    let res_agent = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        PolicyEngineClient::new(&h.env, &h.guard).rotate_agent_key(&attacker_pk_val);
    }));
    assert!(
        res_agent.is_err(),
        "rotate_agent_key authorized by the agent key must fail"
    );

    // Assert that the attacker cannot authorize operations as the agent:
    // the rejected rotation leaves the bound agent key unchanged.
    let transfer_root = h.transfer_invocation(&h.guard, &recv, 10);
    let attacker_auth = h.guard_entry_with(&attacker_key, &transfer_root);
    h.enforce(attacker_auth);

    let res_transfer = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        MockAssetClient::new(&h.env, &h.asset).transfer(&h.guard, &recv, &10);
    }));
    assert!(
        res_transfer.is_err(),
        "attacker who failed to bind key must not authorize as agent"
    );

    // Legitimate agent key still authorizes transfers successfully.
    h.transfer(&recv, 10);
}

#[test]
fn admin_gating_propose_admin_rotation_rejects_non_admin() {
    let mut h = Harness::new();
    let rogue_admin = Address::generate(&h.env);

    let root = h.propose_admin_invocation(&rogue_admin);

    // Case 1: Unauthorized random principal.
    let non_admin = h.env.register(MockAdmin, ());
    let entry = h.non_admin_entry(&non_admin, &root);
    h.enforce(entry);

    // `propose_admin_rotation` returns `()`; host auth failure traps without SDK `try_*` error,
    // so `catch_unwind` is used.
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        PolicyEngineClient::new(&h.env, &h.guard).propose_admin_rotation(&rogue_admin);
    }));
    assert!(
        res.is_err(),
        "propose_admin_rotation authorized by a non-admin account must fail"
    );

    // Case 2: Agent key principal.
    let agent_entry = h.guard_entry(&root);
    h.enforce(agent_entry);

    let res_agent = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        PolicyEngineClient::new(&h.env, &h.guard).propose_admin_rotation(&rogue_admin);
    }));
    assert!(
        res_agent.is_err(),
        "propose_admin_rotation authorized by the agent key must fail"
    );

    // Fail-closed: pending admin slot remains empty.
    let (_, pending) = h.stored_admins();
    assert!(pending.is_none());
}

#[test]
fn admin_gating_cancel_admin_rotation_rejects_non_admin() {
    let mut h = Harness::new();
    let new_admin = Address::generate(&h.env);

    // Admin legitimately proposes rotation.
    h.env.mock_all_auths();
    PolicyEngineClient::new(&h.env, &h.guard).propose_admin_rotation(&new_admin);
    let (_, pending) = h.stored_admins();
    assert_eq!(pending, Some(new_admin.clone()));

    let root = h.cancel_admin_invocation();

    // Case 1: Unauthorized random principal.
    let non_admin = h.env.register(MockAdmin, ());
    let entry = h.non_admin_entry(&non_admin, &root);
    h.enforce(entry);

    // `cancel_admin_rotation` returns `()`; host auth failure traps without SDK `try_*` error,
    // so `catch_unwind` is used.
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        PolicyEngineClient::new(&h.env, &h.guard).cancel_admin_rotation();
    }));
    assert!(
        res.is_err(),
        "cancel_admin_rotation authorized by a non-admin account must fail"
    );

    // Case 2: Agent key principal.
    let agent_entry = h.guard_entry(&root);
    h.enforce(agent_entry);

    let res_agent = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        PolicyEngineClient::new(&h.env, &h.guard).cancel_admin_rotation();
    }));
    assert!(
        res_agent.is_err(),
        "cancel_admin_rotation authorized by the agent key must fail"
    );

    // Fail-closed: pending admin rotation is not cancelled.
    let (_, pending) = h.stored_admins();
    assert_eq!(pending, Some(new_admin));
}

// ── Admin functions before `initialize` (issue #364) ─────────────────────
//
// `admin_or_panic` (src/lib.rs) is the single gate in front of every admin
// write: with no admin stored it panics `NotInitialized`, so a guard that was
// registered but never initialized cannot accept a policy, rotate its key, or
// flip the freeze switch. Default-deny depends on every state path failing
// closed — the administrative ones included — but this `NotInitialized` arm
// had no coverage: `initialize`'s double-call rejection was tested, the
// pre-init rejection of every other admin function was not.
//
// These assertions use the generated `try_*` client methods rather than
// `catch_unwind`. `try_*` is generated for unit-returning contract functions
// too, and it distinguishes a contract error (`Err(Ok(..))`, the
// `panic_with_error!` path this test targets) from a host-level failure
// (`Err(Err(..))`), so the exact error code is asserted instead of just "it
// panicked".

/// The contract error carried by a generated `try_*` call, or a panic naming
/// how the call failed to be one.
fn try_contract_error<T, E>(
    res: Result<Result<T, E>, Result<soroban_sdk::Error, InvokeError>>,
) -> GuardError
where
    T: std::fmt::Debug,
    E: std::fmt::Debug,
{
    match res {
        Err(Ok(err)) => GuardError::try_from(err).expect("unknown contract error code"),
        Ok(ok) => panic!("expected a contract error, but the call succeeded: {ok:?}"),
        Err(Err(host)) => panic!("expected a contract error, but the host failed: {host:?}"),
    }
}

#[test]
fn admin_functions_reject_with_not_initialized_before_initialize() {
    let h = Harness::new();
    // A freshly registered guard: no `initialize` call was ever made, so no
    // admin address is stored and there is no key or policy state either.
    let guard = h.env.register(PolicyEngine, ());
    let client = PolicyEngineClient::new(&h.env, &guard);

    let status_before = client.status();
    assert!(!status_before.has_policy, "a fresh guard has no policy");
    assert_eq!(status_before.policy_revision, 0);
    assert!(!status_before.admin_frozen);
    assert_eq!(status_before.last_heartbeat, 0);

    // Raw state the `status` snapshot does not expose (the bound agent key and
    // the rolling ledger), read as the contract so it sees the stored bytes.
    let stored_agent_key = || {
        h.env.as_contract(&guard, || {
            h.env
                .storage()
                .instance()
                .get::<DataKey, BytesN<32>>(&DataKey::AgentPubkey)
        })
    };
    let stored_window = || {
        h.env.as_contract(&guard, || {
            h.env
                .storage()
                .persistent()
                .get::<DataKey, WindowState>(&DataKey::Window)
        })
    };
    assert!(stored_agent_key().is_none());
    assert!(stored_window().is_none());

    // After each rejection the whole observable state must be byte-identical
    // to the pre-call snapshot: no policy, no agent key, no window, no
    // revision/freeze/heartbeat movement, and no lifecycle event (a rejected
    // admin call emits nothing; the event log still holds its own invocation).
    let assert_unchanged = |label: &str| {
        assert!(
            h.env.events().all().events().is_empty(),
            "`{label}` before initialize must not emit an event"
        );
        assert_eq!(
            client.status(),
            status_before,
            "`{label}` before initialize must leave the status snapshot untouched"
        );
        assert!(
            client.policy().is_none(),
            "`{label}` before initialize must not install a policy"
        );
        assert!(
            stored_agent_key().is_none(),
            "`{label}` before initialize must not bind an agent key"
        );
        assert!(
            stored_window().is_none(),
            "`{label}` before initialize must not create a window"
        );
    };

    // Every admin entrypoint, driven against the uninitialized account. The
    // candidate policy and key are valid on their own, so the only thing that
    // can reject them here is the missing admin.
    assert_eq!(
        try_contract_error(client.try_set_policy(&h.base_policy())),
        GuardError::NotInitialized,
        "set_policy before initialize must fail closed with NotInitialized"
    );
    assert_unchanged("set_policy");

    assert_eq!(
        try_contract_error(client.try_revoke_policy()),
        GuardError::NotInitialized,
        "revoke_policy before initialize must fail closed with NotInitialized"
    );
    assert_unchanged("revoke_policy");

    let new_pubkey = BytesN::from_array(&h.env, &[9u8; 32]);
    assert_eq!(
        try_contract_error(client.try_rotate_agent_key(&new_pubkey)),
        GuardError::NotInitialized,
        "rotate_agent_key before initialize must fail closed with NotInitialized"
    );
    assert_unchanged("rotate_agent_key");

    assert_eq!(
        try_contract_error(client.try_freeze()),
        GuardError::NotInitialized,
        "freeze before initialize must fail closed with NotInitialized"
    );
    assert_unchanged("freeze");

    assert_eq!(
        try_contract_error(client.try_unfreeze()),
        GuardError::NotInitialized,
        "unfreeze before initialize must fail closed with NotInitialized"
    );
    assert_unchanged("unfreeze");

    // Sanity: once the same account is initialized the identical call is
    // accepted, so the rejections above came from the missing admin and not
    // from a broken harness or an invalid candidate policy.
    h.env.mock_all_auths();
    let pk = h.agent.verifying_key().to_bytes();
    client.initialize(&h.admin, &BytesN::from_array(&h.env, &pk));
    client.set_policy(&h.base_policy());
    assert!(client.policy().is_some());
    assert!(client.status().has_policy);
}

// ── Mid-window cap extension (issue #349) ────────────────────────────────

#[test]
fn increase_window_cap_preserves_total_and_blocks_at_new_cap() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let mut policy = h.base_policy();
    policy.window_cap = 100;
    policy.window_secs = 3_600;
    policy.dms_grace_secs = 600;
    h.set_time(1_000);
    h.install_policy(&policy);

    let hash_before = PolicyEngineClient::new(&h.env, &h.guard).policy_hash();
    let initial_heartbeat = h.status().last_heartbeat;

    h.set_time(1_010);
    h.transfer(&recv, 80);
    let log = h.transfer_blocked_reason(&recv, 30);
    assert!(log.contains(GuardError::WindowCapExceeded.reason()));

    // Extend cap mid-window from 100 -> 150: ledger entries stay intact.
    h.set_time(1_020);
    h.increase_window_cap(150);

    assert_eq!(event_count(&h.env, "event_window_cap_increased"), 1);
    let event_revision = last_event_revision(&h.env, "event_window_cap_increased");
    assert_eq!(event_revision, 2);
    let client = PolicyEngineClient::new(&h.env, &h.guard);
    assert_eq!(client.policy().unwrap().window_cap, 150);
    assert_ne!(client.policy_hash(), hash_before);
    assert_eq!(h.status().last_heartbeat, initial_heartbeat);
    assert_eq!(h.stored_window().unwrap().total, 80);
    assert_eq!(h.status().window_remaining, Some(70));

    // Remaining 70 is admitted; the next unit blocks at the new 150 ceiling.
    h.set_time(1_030);
    h.transfer(&recv, 70);
    assert_eq!(h.stored_window().unwrap().total, 150);
    assert_eq!(h.status().window_remaining, Some(0));

    let blocked = h.transfer_blocked_reason(&recv, 1);
    assert!(blocked.contains(GuardError::WindowCapExceeded.reason()));
}

#[test]
fn increase_window_cap_rejects_below_current_total_and_non_increasing_values() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let mut policy = h.base_policy();
    policy.window_cap = 200;
    policy.window_secs = 3_600;
    h.set_time(1_000);
    h.install_policy(&policy);

    h.set_time(1_010);
    h.transfer(&recv, 150);

    // Switch back to mock auth so rejections exercise cap validation, not auth.
    h.env.mock_all_auths();
    let client = PolicyEngineClient::new(&h.env, &h.guard);

    for bad_cap in [100i128, 200, 0, -10] {
        assert_eq!(
            try_contract_error(client.try_increase_window_cap(&bad_cap)),
            GuardError::InvalidConfig,
            "increase_window_cap({bad_cap}) must reject with InvalidConfig"
        );
    }
    assert_eq!(client.policy().unwrap().window_cap, 200);
    assert_eq!(h.status().policy_revision, 1);
    assert_eq!(h.stored_window().unwrap().total, 150);

    // Tighten window_cap below live total via set_policy (issue #289 preserves
    // the 150 spend). Raising to 120 (> old_cap 100) must still fail because
    // 120 < live total 150; raising to 150 (== live total) succeeds.
    let mut tightened = policy.clone();
    tightened.window_cap = 100;
    client.set_policy(&tightened);
    assert_eq!(
        try_contract_error(client.try_increase_window_cap(&120)),
        GuardError::InvalidConfig
    );
    client.increase_window_cap(&150);
    assert_eq!(client.policy().unwrap().window_cap, 150);

    // Once the 150 entry expires past window_secs, the live pruned total is 0,
    // so raising from 50 -> 80 is allowed even though stored total was 150.
    h.set_time(5_000);
    let mut smaller = policy.clone();
    smaller.window_cap = 50;
    client.set_policy(&smaller);
    client.increase_window_cap(&80);
    assert_eq!(client.policy().unwrap().window_cap, 80);

    // SPEC §8 invariants still hold when enabling a cap from 0.
    let mut no_width = policy.clone();
    no_width.window_cap = 0;
    no_width.window_secs = 0;
    client.set_policy(&no_width);
    assert_eq!(
        try_contract_error(client.try_increase_window_cap(&100)),
        GuardError::InvalidConfig
    );

    let mut high_per_tx = policy;
    high_per_tx.per_tx_cap = 200;
    high_per_tx.window_cap = 0;
    client.set_policy(&high_per_tx);
    assert_eq!(
        try_contract_error(client.try_increase_window_cap(&100)),
        GuardError::InvalidConfig
    );
}

#[test]
fn increase_window_cap_requires_admin_initialized_and_installed_policy() {
    let mut h = Harness::new();

    let uninit_guard = h.env.register(PolicyEngine, ());
    let uninit_client = PolicyEngineClient::new(&h.env, &uninit_guard);
    assert_eq!(
        try_contract_error(uninit_client.try_increase_window_cap(&200)),
        GuardError::NotInitialized
    );

    let no_policy_res = PolicyEngineClient::new(&h.env, &h.guard).try_increase_window_cap(&200);
    let err = try_contract_error(no_policy_res);
    assert_eq!(err, GuardError::NoPolicy);

    let mut policy = h.base_policy();
    policy.window_cap = 100;
    h.install_policy(&policy);

    let root = h.increase_window_cap_invocation(200);

    let non_admin = h.env.register(MockAdmin, ());
    let non_admin_entry = h.non_admin_entry(&non_admin, &root);
    h.enforce(non_admin_entry);
    let non_admin_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        PolicyEngineClient::new(&h.env, &h.guard).increase_window_cap(&200);
    }));
    assert!(
        non_admin_res.is_err(),
        "increase_window_cap authorized by a non-admin account must fail"
    );

    let agent_entry = h.guard_entry(&root);
    h.enforce(agent_entry);
    let agent_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        PolicyEngineClient::new(&h.env, &h.guard).increase_window_cap(&200);
    }));
    assert!(
        agent_res.is_err(),
        "increase_window_cap authorized by the agent key must fail"
    );

    let client = PolicyEngineClient::new(&h.env, &h.guard);
    assert_eq!(client.policy().unwrap().window_cap, 100);
    assert_eq!(h.status().policy_revision, 1);
}

// ── MockAsset balances & value conservation (issue #361) ─────────────────

#[test]
fn mock_asset_enforces_balance_and_fails_on_insufficient_funds() {
    let mut h = Harness::new();
    let guard = h.guard.clone();
    let recv = h.recv.clone();
    let mut policy = h.base_policy();
    policy.window_cap = 500;
    policy.window_secs = 3_600;
    h.set_time(1_000);
    h.install_policy(&policy);

    h.set_asset_balance(&guard, 100);
    assert_eq!(h.balance(&guard), 100);
    h.mint_asset(&guard, 25);
    assert_eq!(h.balance(&guard), 125);
    assert_eq!(h.balance(&recv), 0);

    h.transfer(&recv, 75);
    assert_eq!(h.balance(&guard), 50);
    assert_eq!(h.balance(&recv), 75);
    assert_eq!(h.stored_window().unwrap().total, 75);

    // Transfer of 60 passes policy (75 + 60 <= 500) but exceeds balance (50).
    let root = h.transfer_invocation(&guard, &recv, 60);
    let entry = h.guard_entry(&root);
    h.enforce(entry);
    let asset_client = MockAssetClient::new(&h.env, &h.asset);
    let res = asset_client.try_transfer(&guard, &recv, &60);
    assert!(
        res.is_err(),
        "MockAsset::transfer must reject a transfer exceeding sender balance"
    );
    assert_eq!(h.balance(&guard), 50);
    assert_eq!(h.balance(&recv), 75);
    assert_eq!(h.stored_window().unwrap().total, 75);
}

#[test]
fn value_conservation_sum_of_transfers_equals_window_total() {
    let mut h = Harness::new();
    let guard = h.guard.clone();
    let recv = h.recv.clone();
    let other = h.other.clone();

    let initial_balance = 1_000i128;
    h.set_asset_balance(&guard, initial_balance);

    let mut policy = h.base_policy();
    policy.per_tx_cap = 150;
    policy.window_cap = 300;
    policy.window_secs = 3_600;
    policy.allow_any_recipient = true;
    h.set_time(1_000);
    h.install_policy(&policy);

    // Mix of allowed transfers and policy-blocked transfers within one window.
    h.transfer(&recv, 80);
    h.transfer_expect_blocked(&recv, 160);
    h.transfer(&other, 90);
    h.transfer(&recv, 70);
    h.transfer_expect_blocked(&other, 70);
    h.transfer(&recv, 60);

    let guard_balance = h.balance(&guard);
    let recv_balance = h.balance(&recv);
    let other_balance = h.balance(&other);
    let total_outflow = initial_balance - guard_balance;

    assert_eq!(total_outflow, 300);
    assert_eq!(recv_balance, 210);
    assert_eq!(other_balance, 90);
    let conserved = guard_balance + recv_balance + other_balance;
    assert_eq!(conserved, initial_balance);
    // Close the end-to-end accounting loop: real funds moved == window total.
    assert_eq!(h.stored_window().unwrap().total, total_outflow);
    assert_eq!(h.status().window_remaining, Some(0));

    // After the window rolls over, another transfer moves 50 more units while
    // the rolling window tracks only the live-window spend (50).
    h.set_time(5_000);
    h.transfer(&other, 50);
    assert_eq!(initial_balance - h.balance(&guard), 350);
    assert_eq!(h.balance(&other), 140);
    assert_eq!(h.stored_window().unwrap().total, 50);
}

// ── Empty auth_contexts semantics (issue #368) ───────────────────────────

#[test]
fn empty_auth_contexts_approves_without_emitting_auth_checked() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let uninit_guard = h.env.register(PolicyEngine, ());

    let payload = [0x42u8; 32];
    let sig = h.agent.sign(&payload).to_bytes();
    let empty_contexts: soroban_sdk::Vec<Context> = soroban_sdk::Vec::new(&h.env);

    // Pre-decision gates still fail closed even when auth_contexts is empty.
    let uninit_res = h.invoke_check_auth_raw(&uninit_guard, &payload, &sig, &empty_contexts);
    assert_eq!(uninit_res, Err(Ok(GuardError::NotInitialized)));
    assert_eq!(event_count(&h.env, "event_auth_checked"), 0);

    let no_policy_res = h.invoke_check_auth_raw(&h.guard, &payload, &sig, &empty_contexts);
    assert_eq!(no_policy_res, Err(Ok(GuardError::NoPolicy)));
    assert_eq!(event_count(&h.env, "event_auth_checked"), 0);

    let mut policy = h.base_policy();
    policy.window_cap = 100;
    h.set_time(1_000);
    h.install_policy(&policy);
    h.transfer(&recv, 40);

    // With a valid signature and installed policy, zero contexts authorize
    // zero calls: __check_auth approves vacuously, emits zero per-context
    // auth_checked events, and leaves the rolling window unchanged.
    let allowed_res = h.invoke_check_auth_raw(&h.guard, &payload, &sig, &empty_contexts);
    assert_eq!(allowed_res, Ok(()));
    assert_eq!(event_count(&h.env, "event_auth_checked"), 0);
    assert_eq!(h.stored_window().unwrap().total, 40);
}

// --- Targeted policy patch entrypoints (issue #303) ---

#[test]
fn add_recipient_duplicate_is_rejected() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let mut policy = h.base_policy();
    policy.window_cap = 100;
    h.set_time(1_000);
    h.install_policy(&policy);

    // Adding an already-listed recipient is rejected without changing state.
    let root = h.add_recipient_invocation(&recv);
    let entry = h.admin_entry(&root);
    h.enforce(entry);
    let client = PolicyEngineClient::new(&h.env, &h.guard);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.add_recipient(&recv);
    }));
    assert!(
        result.is_err(),
        "adding a duplicate recipient must fail closed"
    );
    assert_eq!(event_count(&h.env, "event_policy_set"), 0);
    assert_eq!(client.policy().unwrap().recipients.len(), 1);
    assert_eq!(h.status().policy_revision, 1);
}

#[test]
fn remove_recipient_absent_is_noop() {
    let mut h = Harness::new();
    let other = h.other.clone();
    let mut policy = h.base_policy();
    policy.window_cap = 100;
    h.set_time(1_000);
    h.install_policy(&policy);

    // Remove a recipient that is not in the list -> true no-op
    let root = h.remove_recipient_invocation(&other);
    let entry = h.admin_entry(&root);
    h.enforce(entry);
    PolicyEngineClient::new(&h.env, &h.guard).remove_recipient(&other);
    // Storage, revision, and events must be unchanged
    assert_eq!(event_count(&h.env, "event_policy_set"), 0);
    assert_eq!(
        PolicyEngineClient::new(&h.env, &h.guard)
            .policy()
            .unwrap()
            .recipients
            .len(),
        1
    );
    assert_eq!(h.status().policy_revision, 1);
}

#[test]
fn remove_recipient_present_removes() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let mut policy = h.base_policy();
    policy.window_cap = 100;
    h.set_time(1_000);
    h.install_policy(&policy);

    // Remove the present recipient
    let root = h.remove_recipient_invocation(&recv);
    let entry = h.admin_entry(&root);
    h.enforce(entry);
    PolicyEngineClient::new(&h.env, &h.guard).remove_recipient(&recv);
    // Recipient removed, revision bumped, event emitted
    assert_eq!(event_count(&h.env, "event_policy_set"), 1);
    let event_revision = last_event_revision(&h.env, "event_policy_set");
    assert_eq!(
        PolicyEngineClient::new(&h.env, &h.guard)
            .policy()
            .unwrap()
            .recipients
            .len(),
        0
    );
    assert_eq!(h.status().policy_revision, 2);
    assert_eq!(event_revision, 2);
}

// ── Issue #10: the guarded account must be the transfer's `from` ───────────
//
// These are host-routed through `try_invoke_contract_check_auth`, so the
// contexts cross the real custom-account verification path. `MockAsset` can
// only route `transfer(from, to, amount)` where `from` is the caller; raw
// contexts cover the crafted/unusual routings that motivated the issue. The
// host discards events emitted by a failed `__check_auth` frame, so blocked
// cases assert the exact error and the absence of state changes.

#[test]
fn transfer_from_the_guard_is_parsed_and_scored() {
    let mut h = Harness::new();
    let mut policy = h.base_policy();
    policy.window_cap = 100;
    h.install_policy(&policy);

    // The normal host-routed path: MockAsset calls `guard.require_auth()` with
    // the guard in args[0], so it must remain an AssetTransfer and debit the
    // rolling window.
    let recv = h.recv.clone();
    h.transfer(&recv, 5);

    assert_eq!(h.stored_window().unwrap().total, 5);
    assert_eq!(h.balance(&h.recv), 5);
}

#[test]
fn transfer_naming_the_guard_as_to_is_unknown_and_not_scored() {
    let mut h = Harness::new();
    let mut policy = h.base_policy();
    policy.window_cap = 100;
    policy.allow_any_recipient = true;
    h.install_policy(&policy);

    let root = h.transfer_invocation(&h.other, &h.guard, 5);
    let context = h.transfer_context(&h.other, &h.guard, 5);
    let result = h.invoke_check_auth_context(&root, context);

    assert_eq!(result, Err(Ok(GuardError::UnknownContract)));
    let window = h
        .stored_window()
        .expect("set_policy persists an empty window");
    assert_eq!(window.total, 0);
    assert!(window.entries.is_empty());
    assert_eq!(h.balance(&h.guard), 1_000_000_000);
}

#[test]
fn transfer_with_an_unrelated_from_is_unknown_and_not_scored() {
    let mut h = Harness::new();
    let mut policy = h.base_policy();
    policy.window_cap = 100;
    h.install_policy(&policy);

    let root = h.transfer_invocation(&h.other, &h.recv, 5);
    let context = h.transfer_context(&h.other, &h.recv, 5);
    let result = h.invoke_check_auth_context(&root, context);

    assert_eq!(result, Err(Ok(GuardError::UnknownContract)));
    let window = h
        .stored_window()
        .expect("set_policy persists an empty window");
    assert_eq!(window.total, 0);
    assert!(window.entries.is_empty());
    assert_eq!(h.balance(&h.recv), 0);
}

#[test]
fn transfer_from_with_a_non_self_spender_is_unknown_and_not_scored() {
    let mut h = Harness::new();
    let mut policy = h.base_policy();
    policy.window_cap = 100;
    h.install_policy(&policy);

    // SEP-41 order: args[0] is the spender. Another party as spender is not
    // this account's transfer, even when the guard is the holder `from`.
    let root = h.transfer_from_invocation(&h.other, &h.guard, &h.recv, 5);
    let context = h.transfer_from_context(&h.other, &h.guard, &h.recv, 5);
    let result = h.invoke_check_auth_context(&root, context);

    assert_eq!(result, Err(Ok(GuardError::UnknownContract)));
    let window = h
        .stored_window()
        .expect("set_policy persists an empty window");
    assert_eq!(window.total, 0);
    assert!(window.entries.is_empty());
}

#[test]
fn transfer_from_with_the_guard_as_spender_and_a_third_party_from_is_parsed_and_scored() {
    let mut h = Harness::new();
    let mut policy = h.base_policy();
    policy.window_cap = 100;
    h.install_policy(&policy);

    let root = h.transfer_from_invocation(&h.guard, &h.other, &h.recv, 5);
    let context = h.transfer_from_context(&h.guard, &h.other, &h.recv, 5);
    let result = h.invoke_check_auth_context(&root, context);

    assert_eq!(result, Ok(()));
    assert_eq!(h.emitted_allowed_auth_count(), 1);
    assert_eq!(h.stored_window().unwrap().total, 5);
}

#[test]
fn authorization_allocation_stays_within_budget_on_allow_and_deny() {
    // ── Why this test exists (issue #585) ─────────────────────────────────
    // An allocation regression in the authorization path can make a correct
    // policy unusable under Soroban's per-transaction resource limits without
    // changing any verdict. Verdict tests cannot see that, so this pins the
    // host-metered `mem_bytes` and `instructions` of a real, signed
    // `__check_auth` frame for one representative allow and one deny.
    //
    // ── Budget and threshold rationale ────────────────────────────────────
    // * Measured on the host-routed path (`try_invoke_contract_check_auth`), so
    //   the numbers describe exactly the `__check_auth` frame, not the asset
    //   call that triggers it.
    // * The metering is deterministic for a fixed soroban-sdk version and a
    //   fixed harness policy: repeated runs return identical values, which the
    //   test asserts. The ceilings therefore need headroom only for legitimate
    //   growth, not for noise.
    // * Each ceiling is the measured value rounded up with about 25% headroom.
    //   That is tight enough that an accidental extra allocation of a few
    //   hundred bytes per entry or a doubled storage read trips it, and loose
    //   enough that a soroban-sdk bump that shifts costs by a few percent does
    //   not. If a deliberate change raises the cost, update the constant in
    //   the same PR and say why in the PR body.
    // * The Soroban network limits are far higher (tens of MB of memory and
    //   100M instructions per transaction), so these ceilings are a regression
    //   tripwire well inside the real limit, not the limit itself.
    const ALLOW_MEM_BYTES_CEILING: i64 = 25_000;
    const ALLOW_INSTRUCTIONS_CEILING: i64 = 780_000;
    const DENY_MEM_BYTES_CEILING: i64 = 20_000;
    const DENY_INSTRUCTIONS_CEILING: i64 = 745_000;

    let mut h = Harness::new();
    let policy = h.base_policy();
    h.install_policy(&policy);
    let recv = h.recv.clone();
    let stranger = Address::generate(&h.env);

    // Allow: allowlisted asset and recipient.
    let (outcome, allow) = h.measure_allocation(&recv, 5);
    assert_eq!(outcome, Ok(()), "the harness policy allows this transfer");

    // Deny: same shape, recipient outside the allowlist.
    let (outcome, deny) = h.measure_allocation(&stranger, 5);
    assert_eq!(
        outcome,
        Err(Ok(GuardError::RecipientNotAllowed)),
        "an unlisted recipient must be denied"
    );

    std::println!("allocation allow={allow:?} deny={deny:?}");

    // Determinism: the same call, measured again, costs exactly the same.
    let (_, allow_again) = h.measure_allocation(&recv, 5);
    assert_eq!(
        allow.mem_bytes, allow_again.mem_bytes,
        "mem_bytes is deterministic"
    );
    assert_eq!(
        allow.instructions, allow_again.instructions,
        "instructions are deterministic"
    );

    assert!(
        allow.mem_bytes > 0 && deny.mem_bytes > 0,
        "the probe must observe real allocations, got allow={allow:?} deny={deny:?}"
    );
    assert!(
        allow.mem_bytes <= ALLOW_MEM_BYTES_CEILING,
        "allow path allocates {} bytes, ceiling {ALLOW_MEM_BYTES_CEILING}",
        allow.mem_bytes
    );
    assert!(
        allow.instructions <= ALLOW_INSTRUCTIONS_CEILING,
        "allow path costs {} instructions, ceiling {ALLOW_INSTRUCTIONS_CEILING}",
        allow.instructions
    );
    assert!(
        deny.mem_bytes <= DENY_MEM_BYTES_CEILING,
        "deny path allocates {} bytes, ceiling {DENY_MEM_BYTES_CEILING}",
        deny.mem_bytes
    );
    assert!(
        deny.instructions <= DENY_INSTRUCTIONS_CEILING,
        "deny path costs {} instructions, ceiling {DENY_INSTRUCTIONS_CEILING}",
        deny.instructions
    );
}

/// Issue #594: the topics the contract actually publishes for `auth_checked`
/// must equal the topics pinned in `tests/fixtures/auth-checked-vocabulary.json`.
/// `tests/auth_checked_vocabulary.rs` already checks the fixture against the
/// `Error` enum; this closes the other half by driving real decisions and
/// comparing the emitted event, so a misspelled event name, outcome
/// (`allowed` / `blocked`) or reason symbol fails here even though the calls
/// themselves still succeed.
#[test]
fn emitted_auth_checked_topics_match_vocabulary_fixture() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../tests/fixtures/auth-checked-vocabulary.json"
    ))
    .expect("vocabulary fixture is valid JSON");
    let fixture_topics = |symbol: &str| -> std::vec::Vec<std::string::String> {
        fixture["outcomes"]
            .as_array()
            .expect("outcomes array")
            .iter()
            .find(|outcome| outcome["symbol"] == symbol)
            .unwrap_or_else(|| panic!("fixture has no outcome for `{symbol}`"))["topics"]
            .as_array()
            .expect("topics array")
            .iter()
            .map(|topic| topic.as_str().expect("topic string").into())
            .collect()
    };
    let emitted_topics = |env: &Env| -> std::vec::Vec<ScVal> {
        let all = env.events().all();
        let events: std::vec::Vec<_> = all
            .events()
            .iter()
            .filter_map(|event| {
                let xdr::ContractEventBody::V0(v0) = &event.body;
                (v0.topics.first() == Some(&symbol_val("event_auth_checked")))
                    .then(|| v0.topics.to_vec())
            })
            .collect();
        assert_eq!(
            events.len(),
            1,
            "exactly one auth_checked event per decision"
        );
        events.into_iter().next().unwrap()
    };
    let assert_matches = |env: &Env, symbol: &str| {
        let expected: std::vec::Vec<ScVal> = fixture_topics(symbol)
            .iter()
            .map(|topic| symbol_val(topic))
            .collect();
        assert_eq!(
            emitted_topics(env),
            expected,
            "emitted auth_checked topics for `{symbol}` drifted from the fixture"
        );
    };

    let h = Harness::new();
    let client = PolicyEngineClient::new(&h.env, &h.guard);
    let recv = h.recv.clone();
    let stranger = Address::generate(&h.env);
    let other_asset = Address::generate(&h.env);

    // No policy installed: default deny.
    client.check_detailed(&h.asset, &recv, &5);
    assert_matches(&h.env, "no_policy");

    let mut policy = h.base_policy();
    policy.per_tx_cap = 10;
    h.install_policy(&policy);

    client.check_detailed(&h.asset, &recv, &5);
    assert_matches(&h.env, "allowed");

    client.check_detailed(&h.asset, &recv, &11);
    assert_matches(&h.env, "per_tx_cap_exceeded");

    client.check_detailed(&h.asset, &stranger, &5);
    assert_matches(&h.env, "recipient_not_allowed");

    // A transfer on an asset outside the allowlist is an unknown contract;
    // `asset_not_allowed` is the outcome for a listed asset that is paused.
    client.check_detailed(&other_asset, &recv, &5);
    assert_matches(&h.env, "unknown_contract");

    policy.asset_caps = soroban_sdk::vec![
        &h.env,
        AssetCap {
            asset: h.asset.clone(),
            per_tx_cap: 0,
            paused: true,
        },
    ];
    h.install_policy(&policy);
    client.check_detailed(&h.asset, &recv, &5);
    assert_matches(&h.env, "asset_not_allowed");

    policy.asset_caps = soroban_sdk::Vec::new(&h.env);
    policy.paused = true;
    h.install_policy(&policy);
    client.check_detailed(&h.asset, &recv, &5);
    assert_matches(&h.env, "paused");
}

#[test]
fn heartbeat_freshness_boundaries_before_at_and_after_grace() {
    let mut h = Harness::new();
    h.set_time(1_000);
    let mut p = h.base_policy();
    p.dms_grace_secs = 60;
    h.install_policy(&p);

    // Before threshold: now - last_heartbeat = 59 <= 60 (fresh, allowed).
    h.set_time(1_059);
    h.heartbeat();
    assert_eq!(last_heartbeat_payload(&h.env), Some((1_059, 1_119)));

    // Exactly at threshold: now - last_heartbeat = 60 <= 60 (inclusive, allowed).
    h.set_time(1_119);
    h.heartbeat();
    assert_eq!(last_heartbeat_payload(&h.env), Some((1_119, 1_179)));

    // After threshold: now - last_heartbeat = 61 > 60 (stale, blocked).
    h.set_time(1_180);
    h.heartbeat_expect_blocked(GuardError::HeartbeatExpired);
}

#[test]
fn admin_rotation_through_guarded_self_call_is_blocked() {
    let mut h = Harness::new();
    let policy = h.base_policy();
    h.install_policy(&policy);
    let rogue_admin = Address::generate(&h.env);
    let root = h.propose_admin_invocation(&rogue_admin);
    let context = soroban_sdk::auth::Context::Contract(soroban_sdk::auth::ContractContext {
        contract: h.guard.clone(),
        fn_name: Symbol::new(&h.env, "propose_admin_rotation"),
        args: (rogue_admin.clone(),).into_val(&h.env),
    });

    let result = h.invoke_check_auth_context(&root, context);
    assert_eq!(result, Err(Ok(GuardError::SelfFunctionNotAllowed)));

    let (_, pending) = h.stored_admins();
    assert!(pending.is_none());
}

#[test]
fn wrong_signer_address_aborts_before_policy_and_emits_no_events() {
    let mut h = Harness::new();
    let unrelated_key = SigningKey::from_bytes(&[99u8; 32]);
    let recv = h.recv.clone();

    let res = h.invoke_check_auth_transfer(&h.guard.clone(), &unrelated_key, &recv, 50);
    assert_eq!(
        res,
        Err(Err(InvokeError::Abort)),
        "authorization signed by an unrelated key must abort in ed25519_verify"
    );
    assert_eq!(
        h.emitted_allowed_auth_count(),
        0,
        "wrong-signer abort must not emit auth_checked or leak key material"
    );
}

// ── Issue #564: smallest supported rolling window ────────────────────────

/// SPEC §8: an enabled global or per-recipient cap needs `window_secs >= 1`;
/// zero is legal only while both are disabled.
#[test]
fn minimum_window_duration_is_one_second_when_a_cap_is_enabled() {
    let h = Harness::new();
    let client = PolicyEngineClient::new(&h.env, &h.guard);

    for (window_cap, recipient_cap, window_secs, valid) in [
        (0, 0, 0, true),
        (50, 0, 0, false),
        (50, 0, 1, true),
        (0, 50, 0, false),
        (0, 50, 1, true),
    ] {
        let mut p = h.base_policy();
        p.window_cap = window_cap;
        p.window_secs = window_secs;
        p.recipient_window_caps = vec![
            &h.env,
            RecipientCap {
                recipient: h.recv.clone(),
                cap: recipient_cap,
            },
        ];
        let expected = if valid {
            ValidationOutcome::Valid
        } else {
            ValidationOutcome::Invalid(PolicyRuleId::WindowRequiresWidth)
        };
        assert_eq!(client.validate_policy(&p), expected);
        assert_eq!(client.try_set_policy(&p).is_ok(), valid);
    }
}

/// A one-second window still enforces its cap within a timestamp, and frees
/// the whole budget at the next one — including at ledger timestamp 0.
#[test]
fn one_second_window_caps_same_timestamp_and_resets_at_next() {
    for start in [0, 1_000] {
        let mut h = Harness::new();
        let recv = h.recv.clone();
        let mut p = h.base_policy();
        p.window_secs = 1;
        p.window_cap = 50;
        h.install_policy(&p);

        h.set_time(start);
        h.transfer(&recv, 30);
        h.transfer(&recv, 20); // same timestamp: exactly at the cap
        let reason = h.transfer_blocked_reason(&recv, 1);
        assert!(
            reason.contains("Error(Contract, #23)"),
            "expected WindowCapExceeded, got: {reason}"
        );
        assert_eq!(h.stored_window().unwrap().total, 50);

        h.set_time(start + 1);
        h.transfer(&recv, 50);
        let window = h.stored_window().unwrap();
        assert_eq!((window.total, window.entries.len()), (50, 1));
        assert_eq!(window.entries.get(0).unwrap().ts, start + 1);
        h.transfer_expect_blocked(&recv, 1);
    }
}

// ── Issue #565: recipient override after its entries expire ──────────────

/// Record, expire, and repeat a transfer to a recipient with a cap override.
/// The recipient ledger must free its budget on expiry without disturbing the
/// global ledger, which still holds a later spend to someone else.
#[test]
fn recipient_override_budget_returns_after_expiry_independently_of_global() {
    fn assert_totals(h: &Harness, recipient: &Address, global: i128, recipient_total: i128) {
        let window = h.stored_window().expect("window persisted");
        assert_eq!(window.total, global, "global total");
        assert_eq!(window.recipients.len(), 1, "only the override is tracked");
        let tracked = window.recipients.get(0).unwrap();
        assert_eq!(&tracked.recipient, recipient);
        assert_eq!(tracked.total, recipient_total, "recipient total");
    }

    let mut h = Harness::new();
    let recv = h.recv.clone();
    let other = h.other.clone();
    let mut p = h.base_policy();
    p.recipients = vec![&h.env, recv.clone(), other.clone()];
    p.window_secs = 100;
    p.window_cap = 120;
    p.recipient_window_caps = vec![
        &h.env,
        RecipientCap {
            recipient: recv.clone(),
            cap: 50,
        },
    ];
    h.install_policy(&p);

    // Record: the override is exhausted while global headroom remains.
    h.set_time(1_000);
    h.transfer(&recv, 50);
    assert_totals(&h, &recv, 50, 50);
    h.transfer_expect_blocked(&recv, 1);

    // A recipient without an override only moves the global total.
    h.set_time(1_050);
    h.transfer(&other, 60);
    assert_totals(&h, &recv, 110, 50);

    // Last live second: still suppressed, and the denial changes nothing.
    h.set_time(1_099);
    h.transfer_expect_blocked(&recv, 1);
    assert_totals(&h, &recv, 110, 50);

    // Expire and repeat: the stale entry leaves both ledgers, so the full
    // override is available again; the t=1_050 spend stays in the global one.
    h.set_time(1_100);
    h.transfer(&recv, 50);
    assert_totals(&h, &recv, 110, 50);
    h.transfer_expect_blocked(&recv, 1); // recipient cap; global has 10 left
    h.transfer(&other, 10);
    assert_totals(&h, &recv, 120, 50);

    // The other recipient's first spend expires from the global ledger only.
    h.set_time(1_150);
    h.transfer_expect_blocked(&recv, 1);
    h.transfer(&other, 60);
    assert_totals(&h, &recv, 120, 50);
}

// ── Issue #566: one rolling window shared by every asset ─────────────────

/// The worked example in SPEC §3.1 and `docs/concepts/spend-limits.md`:
/// spending asset A consumes the rolling budget of asset B.
#[test]
fn multiple_assets_consume_one_shared_rolling_window() {
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let asset_a = h.asset.clone();
    let asset_b = h.env.register(MockAsset, ());
    MockAssetClient::new(&h.env, &asset_b).initialize(&h.guard, &1_000_000_000);
    let mut p = h.base_policy();
    p.assets = vec![&h.env, asset_a.clone(), asset_b.clone()];
    p.per_tx_cap = 100;
    p.window_cap = 100;
    p.window_secs = 3_600;
    // A per-asset override changes B's per-tx cap, not its window.
    p.asset_caps = vec![
        &h.env,
        AssetCap {
            asset: asset_b.clone(),
            per_tx_cap: 80,
            paused: false,
        },
    ];
    h.install_policy(&p);
    h.set_time(1_000);

    h.transfer(&recv, 60); // asset A
    assert_eq!(h.stored_window().unwrap().total, 60);

    h.asset = asset_b; // signed transfers now target asset B
    let reason = h.transfer_blocked_reason(&recv, 81);
    assert!(
        reason.contains("Error(Contract, #22)"),
        "expected PerTxCapExceeded, got: {reason}"
    );
    let reason = h.transfer_blocked_reason(&recv, 60);
    assert!(
        reason.contains("Error(Contract, #23)"),
        "expected WindowCapExceeded, got: {reason}"
    );
    h.transfer(&recv, 40); // exactly the shared remainder
    assert_eq!(h.stored_window().unwrap().total, 100);

    h.asset = asset_a; // exhausted for A too, not just for B
    h.transfer_expect_blocked(&recv, 1);

    h.set_time(4_600); // both spends expired: either asset may use the budget
    h.transfer(&recv, 100);
    assert_eq!(h.stored_window().unwrap().total, 100);
}

#[test]
fn pause_and_resume_preserve_rolling_spend_history() {
    // Issue #571: pause/resume does not clear accumulated spend. A `set_policy`
    // edit preserves the rolling window and the dead-man clock (issue #289),
    // and the dedicated pause()/resume() entry points flip the flag in place.
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let mut p = h.base_policy();
    p.window_secs = 10_000;
    p.window_cap = 50;
    h.install_policy(&p);
    h.set_time(1_000);
    h.transfer(&recv, 30); // window total 30

    // Pause via admin set_policy (paused = true). The edit preserves the
    // rolling window, so the 30 already spent remains counted.
    let mut paused = p.clone();
    paused.paused = true;
    h.set_time(1_010);
    h.env.mock_all_auths();
    h.install_policy(&paused);

    // While paused, even a small valid transfer is blocked.
    h.set_time(1_500);
    h.transfer_expect_blocked(&recv, 5);

    // Resume via set_policy (paused = false). The window is still preserved:
    // 30 + 20 == 50 is admitted, and the next transfer exceeds the cap.
    let mut resumed = p.clone();
    resumed.paused = false;
    h.set_time(1_600);
    h.env.mock_all_auths();
    h.install_policy(&resumed);
    h.transfer(&recv, 20);
    assert!(h.emitted_allowed_auth());
    h.transfer_expect_blocked(&recv, 10);
}

#[test]
fn negative_and_zero_transfers_blocked_without_reducing_window() {
    // Issue #573: zero/negative amounts are InvalidAmount at the host-routed
    // auth path and cannot consume or reduce the rolling total.
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let mut p = h.base_policy();
    p.window_secs = 100;
    p.window_cap = 100;
    h.install_policy(&p);
    h.set_time(1_000);
    h.transfer(&recv, 40);

    h.transfer_expect_blocked(&recv, 0);
    h.transfer_expect_blocked(&recv, -1);
    h.transfer_expect_blocked(&recv, i128::MIN);

    // Full remaining headroom is still available: 40 + 60 == 100.
    h.transfer(&recv, 60);
    h.transfer_expect_blocked(&recv, 1);
}

#[test]
fn long_inactive_interval_prunes_stale_entries_on_replay() {
    // Issue #574: a long idle gap prunes the stale entry on the first transfer
    // and the replay is admitted against a cheap, fresh ledger.
    let mut h = Harness::new();
    let recv = h.recv.clone();
    let mut p = h.base_policy();
    p.window_secs = 86_400;
    p.window_cap = 100;
    h.install_policy(&p);
    h.set_time(1_000);
    h.transfer(&recv, 60);

    // 30 days later: the t=1000 entry is long expired.
    h.set_time(1_000 + 30 * 86_400);
    h.transfer(&recv, 60); // admitted only if the stale 60 was pruned
    h.transfer_expect_blocked(&recv, 50); // 60 + 50 > 100
}

fn route_two_invocation(
    h: &Harness,
    router: &Address,
    first_to: &Address,
    first_amount: i128,
    second_to: &Address,
    second_amount: i128,
) -> SorobanAuthorizedInvocation {
    let first_sub = h.transfer_invocation(&h.guard, first_to, first_amount);
    let second_sub = h.transfer_invocation(&h.guard, second_to, second_amount);
    h.invocation_with_subs(
        router,
        "route_two",
        std::vec![
            h.guard.clone().into_val(&h.env),
            h.asset.clone().into_val(&h.env),
            first_to.clone().into_val(&h.env),
            first_amount.into_val(&h.env),
            second_to.clone().into_val(&h.env),
            second_amount.into_val(&h.env),
        ],
        std::vec![first_sub, second_sub],
    )
}

fn policy_allowing_route_two(h: &Harness, router: &Address) -> PolicyConfig {
    let mut policy = h.base_policy();
    policy.per_tx_cap = 80;
    policy.window_cap = 100;
    policy.protocols = vec![
        &h.env,
        ProtocolRule {
            contract: router.clone(),
            fns: Some(vec![&h.env, Symbol::new(&h.env, "route_two")]),
            paused: false,
        },
    ];
    policy
}

/// Issue #577: an authorization tree with an allowlisted outer protocol call
/// and two permitted nested SAC transfer sub-invocations evaluates all three
/// contexts independently, commits both transfers, and records the combined
/// rolling-window spend.
#[test]
fn multi_sub_invocation_all_permitted_commits_all_transfers_and_window() {
    let mut h = Harness::new();
    let router = h.env.register(MockNestedRouter, ());
    let mut policy = policy_allowing_route_two(&h, &router);
    let recv = h.recv.clone();
    let other = h.other.clone();
    policy.recipients = vec![&h.env, recv.clone(), other.clone()];
    h.install_policy(&policy);
    h.set_time(1_000);

    let root = route_two_invocation(&h, &router, &recv, 40, &other, 30);
    let entry = h.guard_entry(&root);
    h.enforce(entry);
    MockNestedRouterClient::new(&h.env, &router)
        .route_two(&h.guard, &h.asset, &recv, &40, &other, &30);

    assert_eq!(
        h.emitted_allowed_auth_count(),
        3,
        "outer protocol call plus both nested SAC transfers must be evaluated"
    );
    assert_eq!(h.balance(&recv), 40);
    assert_eq!(h.balance(&other), 30);
    assert_eq!(h.status().window_remaining, Some(30));
    assert_eq!(h.stored_window().map_or(0, |w| w.total), 70);
}

/// Issue #577: when an authorization tree mixes permitted and denied
/// sub-invocations (first transfer permitted, second denied by allowlist or
/// cumulative window cap), host-routed `__check_auth` rejects the batch and
/// leaves zero partial guard state or token movement.
#[test]
fn multi_sub_invocation_mixed_permitted_and_denied_leaves_no_partial_state() {
    let mut h = Harness::new();
    let router = h.env.register(MockNestedRouter, ());
    h.install_policy(&policy_allowing_route_two(&h, &router));
    h.set_time(1_000);

    let recv = h.recv.clone();
    let other = h.other.clone();
    h.transfer(&recv, 20);
    assert_eq!(h.balance(&recv), 20);
    assert_eq!(h.status().window_remaining, Some(80));

    // Case 1: first sub-invocation is permitted (recv, 40), second targets a
    // non-allowlisted recipient (`other`, 10).
    let allowlist_root = route_two_invocation(&h, &router, &recv, 40, &other, 10);
    let allowlist_entry = h.guard_entry(&allowlist_root);
    h.enforce(allowlist_entry);
    let allowlist_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        MockNestedRouterClient::new(&h.env, &router)
            .route_two(&h.guard, &h.asset, &recv, &40, &other, &10);
    }));
    let allowlist_log = panic_message(
        allowlist_res
            .expect_err("mixed allowlist sub-invocations must reject")
            .as_ref(),
    );
    assert!(
        allowlist_log.contains("recipient_not_allowed"),
        "expected recipient_not_allowed in host log: {allowlist_log}"
    );
    assert_eq!(h.balance(&recv), 20);
    assert_eq!(h.balance(&other), 0);
    assert_eq!(h.stored_window().map_or(0, |w| w.total), 20);
    assert_eq!(h.status().window_remaining, Some(80));

    // Case 2: first sub-invocation fits (recv, 40), second pushes the staged
    // rolling total past the remaining 80 budget (20 + 40 + 50 = 110 > 100).
    let cap_root = route_two_invocation(&h, &router, &recv, 40, &recv, 50);
    let cap_entry = h.guard_entry(&cap_root);
    h.enforce(cap_entry);
    let cap_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        MockNestedRouterClient::new(&h.env, &router)
            .route_two(&h.guard, &h.asset, &recv, &40, &recv, &50);
    }));
    let cap_log = panic_message(
        cap_res
            .expect_err("mixed window-cap sub-invocations must reject")
            .as_ref(),
    );
    assert!(
        cap_log.contains("window_cap_exceeded"),
        "expected window_cap_exceeded in host log: {cap_log}"
    );
    assert_eq!(h.balance(&recv), 20);
    assert_eq!(h.stored_window().map_or(0, |w| w.total), 20);
    assert_eq!(h.status().window_remaining, Some(80));

    // Follow-up transfer of 70 fits the uncommitted 80 headroom (20 + 70 = 90),
    // proving neither rejected batch leaked its staged 40 into storage.
    h.transfer(&recv, 70);
    assert_eq!(h.balance(&recv), 90);
    assert_eq!(h.status().window_remaining, Some(10));
}

/// Issue #580: full custom-account signer rotation scenario under strict
/// enforcing auth (`Harness::new_enforced_auth`, no `mock_all_auths`). Verifies
/// pre-rotation transfer, admin-signed rotation + fingerprint event, old signer
/// rejection on both transfer and heartbeat without mutating window/DMS state,
/// and immediate new-signer admission carrying over the existing budget and clock.
#[test]
fn signer_rotation_custom_account_enforced_boundary_scenario() {
    let mut h = Harness::new_enforced_auth();
    let recv = h.recv.clone();
    let old_key = h.agent.clone();
    let old_pk = old_key.verifying_key().to_bytes();

    h.set_time(1_000);
    let mut policy = h.base_policy();
    policy.per_tx_cap = 80;
    policy.window_cap = 100;
    policy.dms_grace_secs = 60;
    h.set_policy_enforcing(&policy);

    let initial_heartbeat = h.status().last_heartbeat;
    assert_eq!(initial_heartbeat, 1_000);

    // Pre-rotation: old signer authorizes normally and consumes 30 of 100.
    h.transfer(&recv, 30);
    assert_eq!(h.balance(&recv), 30);
    assert_eq!(h.status().window_remaining, Some(70));

    // Admin rotates to a fresh Ed25519 key under enforcing admin auth.
    let new_key = SigningKey::from_bytes(&[19u8; 32]);
    let new_pk = new_key.verifying_key().to_bytes();
    let new_pk_val = BytesN::from_array(&h.env, &new_pk);
    let rotate_root = h.rotate_agent_key_invocation(&new_pk_val);
    let rotate_entry = h.admin_entry(&rotate_root);
    h.enforce(rotate_entry);
    PolicyEngineClient::new(&h.env, &h.guard).rotate_agent_key(&new_pk_val);

    let (old_fp, new_fp) = h.agent_rotated_fingerprints();
    assert_eq!(old_fp, fingerprint(&old_pk));
    assert_eq!(new_fp, fingerprint(&new_pk));

    // Rotation leaves policy revision, rolling spend, and DMS clock untouched.
    assert_eq!(h.status().policy_revision, 1);
    assert_eq!(h.status().window_remaining, Some(70));
    assert_eq!(h.status().last_heartbeat, initial_heartbeat);

    // Rotation boundary: old signer is rejected on both transfer and heartbeat.
    h.set_time(1_020);
    let old_transfer_root = h.transfer_invocation(&h.guard, &recv, 10);
    let old_transfer_entry = h.guard_entry_with(&old_key, &old_transfer_root);
    h.enforce(old_transfer_entry);
    let old_transfer_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        MockAssetClient::new(&h.env, &h.asset).transfer(&h.guard, &recv, &10);
    }));
    assert!(
        old_transfer_res.is_err(),
        "old signer must fail host auth on transfer immediately after rotation"
    );

    let old_hb_log = h.heartbeat_with_expect_blocked(&old_key);
    assert_ne!(old_hb_log, "");
    assert_eq!(h.balance(&recv), 30);
    assert_eq!(h.status().window_remaining, Some(70));
    assert_eq!(h.status().last_heartbeat, initial_heartbeat);

    // New signer immediately passes both heartbeat and transfer within preserved budget.
    h.agent = new_key;
    h.heartbeat();
    assert_eq!(last_heartbeat_payload(&h.env), Some((1_020, 1_080)));
    assert_eq!(h.status().last_heartbeat, 1_020);

    h.transfer(&recv, 25);
    assert_eq!(h.balance(&recv), 55);
    assert_eq!(h.status().window_remaining, Some(45));
}

fn build_combined_footprint_policy(env: &Env, per_list: usize) -> PolicyConfig {
    let mut assets = soroban_sdk::Vec::new(env);
    let mut asset_caps = soroban_sdk::Vec::new(env);
    for _ in 0..per_list {
        let asset = Address::generate(env);
        assets.push_back(asset.clone());
        asset_caps.push_back(AssetCap {
            asset,
            per_tx_cap: 1_000,
            paused: false,
        });
    }

    let mut protocols = soroban_sdk::Vec::new(env);
    for _ in 0..per_list {
        protocols.push_back(ProtocolRule {
            contract: Address::generate(env),
            fns: None,
            paused: false,
        });
    }

    let mut recipients = soroban_sdk::Vec::new(env);
    let mut blocked_recipients = soroban_sdk::Vec::new(env);
    let mut recipient_window_caps = soroban_sdk::Vec::new(env);
    for _ in 0..per_list {
        let recip = Address::generate(env);
        recipients.push_back(recip.clone());
        blocked_recipients.push_back(Address::generate(env));
        recipient_window_caps.push_back(RecipientCap {
            recipient: recip,
            cap: 10_000,
        });
    }

    PolicyConfig {
        per_tx_cap: 1_000,
        window_secs: 86_400,
        window_cap: 10_000,
        assets,
        protocols,
        recipients,
        recipient_window_caps,
        blocked_recipients,
        asset_caps,
        allow_any_recipient: false,
        active_from: 0,
        active_until: 0,
        paused: false,
        dms_grace_secs: 3_600,
        protocol_calls_per_window: 100,
    }
}

#[derive(Debug)]
struct FootprintMeters {
    instructions: i64,
    mem_bytes: i64,
    write_bytes: i32,
    memory_read_entries: i32,
    disk_read_entries: i32,
    write_entries: i32,
}

fn invoke_transfer_auth_resources(
    h: &mut Harness,
    asset: &Address,
    recipient: &Address,
    amount: i128,
) -> (Result<(), Result<GuardError, InvokeError>>, FootprintMeters) {
    let guard = h.guard.clone();
    let args_std = std::vec![
        guard.clone().into_val(&h.env),
        recipient.clone().into_val(&h.env),
        amount.into_val(&h.env),
    ];
    let root = h.invocation(asset, "transfer", args_std);
    let ctx = Context::Contract(ContractContext {
        contract: asset.clone(),
        fn_name: Symbol::new(&h.env, "transfer"),
        args: vec![
            &h.env,
            guard.into_val(&h.env),
            recipient.clone().into_val(&h.env),
            amount.into_val(&h.env),
        ],
    });
    let outcome = h.invoke_check_auth_context(&root, ctx);
    let res = h
        .env
        .host()
        .get_detailed_last_invocation_resources()
        .expect("__check_auth invocation is metered")
        .resources;
    (
        outcome,
        FootprintMeters {
            instructions: res.instructions,
            mem_bytes: res.mem_bytes,
            write_bytes: res.write_bytes,
            memory_read_entries: res.memory_read_entries,
            disk_read_entries: res.disk_read_entries,
            write_entries: res.write_entries,
        },
    )
}

#[test]
fn worst_case_policy_footprint_stays_within_soroban_limits() {
    // Issue #556: measure and assert the maximum supported combined policy
    // footprint in a host-routed `__check_auth` test.
    //
    // Each individual list is capped at 256 (`MAX_POLICY_ASSETS`,
    // `MAX_POLICY_PROTOCOLS`, `MAX_RECIPIENT_ENTRIES`, `MAX_ASSET_CAP_ENTRIES`),
    // which fits Soroban limits when 1-2 lists are full. However, filling all
    // six lists simultaneously to 256 (1,536 entries) serializes to a
    // 119,404-byte `ContractData` entry, exceeding Soroban's 65,536-byte
    // persistent entry limit and the 100M CPU `set_policy` budget.
    //
    // At 128 entries per list across all 6 lists simultaneously (768 total
    // entries), both `set_policy` (87.57M CPU, 60,528 write bytes) and
    // host-routed `__check_auth` (~2.15M CPU) stay within Soroban limits.
    const SOROBAN_CPU_LIMIT: i64 = 100_000_000;
    const SOROBAN_MEM_LIMIT: i64 = 41_943_040; // 40 MiB
    const SOROBAN_ENTRY_BYTES_LIMIT: i32 = 65_536; // 64 KiB
    const MAX_COMBINED_ENTRIES_PER_LIST: usize = 128;

    let mut h = Harness::new();
    h.set_time(1_000);
    let max_policy = build_combined_footprint_policy(&h.env, MAX_COMBINED_ENTRIES_PER_LIST);
    let last_asset = max_policy.assets.last().expect("128 assets present");
    let last_recip = max_policy
        .recipients
        .last()
        .expect("128 recipients present");

    h.install_policy(&max_policy);
    let install_res = h
        .env
        .host()
        .get_detailed_last_invocation_resources()
        .expect("set_policy invocation is metered")
        .resources;
    std::println!(
        "max_policy_footprint set_policy (N={MAX_COMBINED_ENTRIES_PER_LIST}): instructions={} mem_bytes={} write_bytes={} mem_read_entries={} disk_read_entries={} write_entries={}",
        install_res.instructions,
        install_res.mem_bytes,
        install_res.write_bytes,
        install_res.memory_read_entries,
        install_res.disk_read_entries,
        install_res.write_entries,
    );
    assert_eq!(
        PolicyEngineClient::new(&h.env, &h.guard).policy(),
        Some(max_policy)
    );

    // Target the last asset and last recipient so every list scan reaches the end.
    let (allow_outcome, allow_res) =
        invoke_transfer_auth_resources(&mut h, &last_asset, &last_recip, 100);
    assert_eq!(
        allow_outcome,
        Ok(()),
        "maximum policy must admit valid transfer"
    );

    // Denied path: unlisted recipient sweeps full blocked_recipients and recipients.
    let stranger = Address::generate(&h.env);
    let (deny_outcome, deny_res) =
        invoke_transfer_auth_resources(&mut h, &last_asset, &stranger, 100);
    assert_eq!(
        deny_outcome,
        Err(Ok(GuardError::RecipientNotAllowed)),
        "unlisted recipient must be denied under maximum policy"
    );

    std::println!(
        "max_policy_footprint set_policy: instructions={} mem_bytes={} write_bytes={} mem_read_entries={} disk_read_entries={} write_entries={}",
        install_res.instructions,
        install_res.mem_bytes,
        install_res.write_bytes,
        install_res.memory_read_entries,
        install_res.disk_read_entries,
        install_res.write_entries,
    );
    std::println!(
        "max_policy_footprint check_auth_allow: instructions={} mem_bytes={} write_bytes={} mem_read_entries={} disk_read_entries={} write_entries={}",
        allow_res.instructions,
        allow_res.mem_bytes,
        allow_res.write_bytes,
        allow_res.memory_read_entries,
        allow_res.disk_read_entries,
        allow_res.write_entries,
    );
    std::println!(
        "max_policy_footprint check_auth_deny: instructions={} mem_bytes={} write_bytes={} mem_read_entries={} disk_read_entries={} write_entries={}",
        deny_res.instructions,
        deny_res.mem_bytes,
        deny_res.write_bytes,
        deny_res.memory_read_entries,
        deny_res.disk_read_entries,
        deny_res.write_entries,
    );

    assert!(
        install_res.instructions <= SOROBAN_CPU_LIMIT
            && install_res.mem_bytes <= SOROBAN_MEM_LIMIT
            && install_res.write_bytes <= SOROBAN_ENTRY_BYTES_LIMIT,
        "set_policy at maximum supported combined footprint exceeded Soroban limits: {install_res:?}"
    );
    assert!(
        allow_res.instructions <= SOROBAN_CPU_LIMIT && allow_res.mem_bytes <= SOROBAN_MEM_LIMIT,
        "__check_auth allow at maximum supported combined footprint exceeded Soroban limits: {allow_res:?}"
    );
    assert!(
        deny_res.instructions <= SOROBAN_CPU_LIMIT && deny_res.mem_bytes <= SOROBAN_MEM_LIMIT,
        "__check_auth deny at maximum supported combined footprint exceeded Soroban limits: {deny_res:?}"
    );
}
