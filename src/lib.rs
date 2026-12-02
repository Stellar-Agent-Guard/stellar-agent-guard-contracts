#![no_std]
#![deny(missing_docs)]

//! stellar-agent-guard-contracts — a Soroban **custom account** that enforces
//! agent spend policy inside `__check_auth`. See SPEC.md.
//!
//! The registered agent is an **Ed25519 keypair** whose public key is stored
//! on the account. Every transaction that requires this account's
//! authorization is routed by the host through `__check_auth`, which first
//! verifies the Ed25519 signature presented over the transaction auth payload
//! and then evaluates the policy (SPEC §4/§6/§7). No CAP-71 delegation in v1.

extern crate alloc;

#[cfg(test)]
extern crate std;

mod engine;
mod types;
mod window;

#[cfg(test)]
mod event_audit_tests;

#[cfg(test)]
mod integration_tests;

#[cfg(test)]
mod engine_property_tests;

#[cfg(test)]
mod policy_preset_tests;

use engine::{cap_metrics, contains_addr, decide, effective_per_tx_cap, AccountState, Decision};
use soroban_sdk::auth::{Context, ContractContext, CustomAccountInterface};
use soroban_sdk::{
    contract, contractevent, contractimpl, panic_with_error, vec, Address, Bytes, BytesN, Env,
    IntoVal, Symbol, TryFromVal, Val, Vec,
};
pub use types::MAX_AUTH_CONTEXTS;
pub use types::NO_POLICY_DIGEST;
pub use types::POLICY_FORMAT_VERSION;
pub use types::{
    AssetCap, BatchCheckResult, BatchTransfer, CheckDetail, Error, PolicyConfig, ProtocolRule,
    RecipientCap, RecipientWindowState, ValidationOutcome, WindowConsumption,
};
use types::{
    CheckResult, DataKey, PolicyRuleId, Status, WindowState, MAX_ASSET_CAP_ENTRIES,
    MAX_CAP_MAGNITUDE, MAX_DMS_GRACE_SECS, MAX_POLICY_ASSETS, MAX_POLICY_PROTOCOLS,
    MAX_RECIPIENT_ENTRIES, MAX_WINDOW_SECS,
};
use window::{Ledger, WindowMerge, WindowMergeKind};

// ── Contract events (SPEC §9). Each event is its own type; topic layout
//    follows the SPEC table exactly so the Phase-2 listener can filter on one
//    vocabulary without decoding payloads it does not need.

mod event_types {
    #![allow(missing_docs)] // Soroban contractevent emits undocumented static metadata.
    #[allow(clippy::wildcard_imports)] // event structs share the crate-root imports
    use super::*;

    /// Every decision: topic[0]=result (`allowed`/`blocked`), topic[1]=reason.
    /// Data carries `context_index` plus `revision` — the `PolicyRevision`
    /// counter at decision time, so telemetry can join each admission/rejection
    /// to the exact policy generation in force (issue #38).
    #[contractevent]
    #[derive(Clone)]
    pub(super) struct EventAuthChecked {
        #[topic]
        pub(super) result: Symbol,
        #[topic]
        pub(super) reason: Symbol,
        /// The contract involved in the authorization context, when present.
        pub(super) contract: Option<Address>,
        /// The function involved in the authorization context, when present.
        pub(super) fn_name: Option<Symbol>,
        pub(super) context_index: u32,
        pub(super) revision: u64,
    }

    /// Agent heartbeat: data `at` (unix seconds) and `expires_at` — the
    /// attested dead-man-switch deadline as it stood at emission time, derived
    /// from the *current* policy's `dms_grace_secs` (`at + dms_grace_secs`).
    /// `0` when the dead-man switch is disabled (`dms_grace_secs == 0`, which is
    /// also how a missing policy reads). Recording the deadline on the event means
    /// a consumer no longer recomputes it from whatever the policy happens to be
    /// after a later `set_policy`; the event states the deadline it was attested
    /// under (SPEC §9).
    #[contractevent]
    #[derive(Clone)]
    pub(super) struct EventHeartbeat {
        pub(super) at: u64,
        pub(super) expires_at: u64,
    }

    /// Dead-man switch auto-freeze explicitly recorded: data `at` (unix seconds).
    #[contractevent]
    #[derive(Clone)]
    pub(super) struct EventDmsAutoFrozen {
        pub(super) at: u64,
    }

    /// Contract initialization: data `by` (the admin address that acted) plus
    /// `agent_fingerprint` — the first 4 bytes of the registered Ed25519 public
    /// key (SPEC §9). A correlation prefix, not the full key: the key is
    /// already public in instance storage, so this leaks nothing new.
    #[contractevent]
    #[derive(Clone)]
    pub(super) struct EventInitialized {
        pub(super) by: Address,
        pub(super) agent_fingerprint: BytesN<4>,
    }

    #[contractevent]
    #[derive(Clone)]
    pub(super) struct EventFrozen {
        pub(super) by: Address,
    }

    /// Agent-initiated self-lock: data `at` — the ledger time the lock was
    /// taken — and `revision` — the `PolicyRevision` in force when it was
    /// taken, so telemetry can attribute the halt to the exact policy
    /// generation (issue #306, SPEC §9).
    #[contractevent]
    #[derive(Clone)]
    pub(super) struct EventSelfLocked {
        pub(super) at: u64,
        pub(super) revision: u64,
    }

    /// Admin unfreeze: data `by` (the admin address that acted) plus
    /// `rearmed_dms: bool` — whether the call also re-armed the dead-man-switch
    /// clock by changing `LastHeartbeat` (SPEC §5: the admin's signature is the
    /// liveness attestation, so an unfreeze of a DMS-expired account silently
    /// restarts the grace window; the flag makes that side effect auditable).
    #[contractevent]
    #[derive(Clone)]
    pub(super) struct EventUnfrozen {
        pub(super) by: Address,
        pub(super) rearmed_dms: bool,
    }

    /// Admin policy install: data `by` (the admin address that acted) plus
    /// `revision` — the `PolicyRevision` value this `set_policy` produced (the
    /// counter is incremented before the event is emitted), so telemetry can
    /// correlate every subsequent `auth_checked` event to the policy generation
    /// this call installed (issue #38).
    #[contractevent]
    #[derive(Clone)]
    pub(super) struct EventPolicySet {
        pub(super) by: Address,
        pub(super) revision: u64,
    }

    /// Admin policy revoke: data `by` (the admin address that acted) plus
    /// `revision` — the `PolicyRevision` value this `revoke_policy` produced.
    /// `auth_checked` events after this one carry this revision while the account
    /// sits in default-deny, making the post-revoke rejections attributable
    /// (issue #38).
    #[contractevent]
    #[derive(Clone)]
    pub(super) struct EventPolicyRevoked {
        pub(super) by: Address,
        pub(super) revision: u64,
    }

    /// The installed policy permits no recipient at all (issue #351): the
    /// `recipients` allowlist is empty and `allow_any_recipient` is false, so
    /// every SAC transfer the policy would otherwise admit is denied with
    /// `recipient_not_allowed`. Installing it is legal — a paused watch-only
    /// baseline is a legitimate posture — but it is inert for transfers, so
    /// `set_policy` records that fact instead of leaving the operator to
    /// discover it from denials. Data carries `by` and `revision`, so the
    /// warning joins to the exact policy generation it describes (SPEC §9).
    #[contractevent]
    #[derive(Clone)]
    pub(super) struct EventPolicyNoRecipient {
        pub(super) by: Address,
        pub(super) revision: u64,
    }

    /// Admin policy pause: data `by` (the admin address that acted) plus
    /// `revision` — the `PolicyRevision` this call produced. The counter is
    /// incremented only when the call actually flips `paused`, so `revision`
    /// changes exactly when the effective policy changes (issues #290, #38).
    #[contractevent]
    #[derive(Clone)]
    pub(super) struct EventPaused {
        pub(super) by: Address,
        pub(super) revision: u64,
    }

    /// Admin policy resume: data `by` (the admin address that acted) plus
    /// `revision` — same counter semantics as [`EventPaused`] (issue #290).
    #[contractevent]
    #[derive(Clone)]
    pub(super) struct EventResumed {
        pub(super) by: Address,
        pub(super) revision: u64,
    }

    /// Admin rolling-window reset: data `by` (the admin address that acted).
    /// `set_policy` preserves the window across edits (issue #289); this event
    /// is the audit trail of the *explicit* reset that zeroes it.
    #[contractevent]
    #[derive(Clone)]
    pub(super) struct EventWindowReset {
        pub(super) by: Address,
    }

    /// Admin rolling-window cap top-up: data `by` (the admin address that
    /// acted), `old_cap`, `new_cap`, and `revision` — the `PolicyRevision` this
    /// call produced, preserving the §9 join-key invariant (same revision ⟺
    /// same effective policy; issue #349).
    #[contractevent]
    #[derive(Clone)]
    pub(super) struct EventWindowCapIncreased {
        pub(super) by: Address,
        pub(super) old_cap: i128,
        pub(super) new_cap: i128,
        pub(super) revision: u64,
    }

    /// Agent key rotation: data `by` (the admin that acted) plus truncated
    /// fingerprints of the outgoing and incoming agent keys, so an auditor can
    /// reconstruct the old→new linkage without carrying full pubkeys (SPEC §9).
    #[contractevent]
    #[derive(Clone)]
    pub(super) struct EventAgentRotated {
        pub(super) by: Address,
        pub(super) old_fingerprint: BytesN<8>,
        pub(super) new_fingerprint: BytesN<8>,
    }

    /// A conservative ledger coalescence at the 8192-entry backstop.
    /// Topic 1 identifies the ledger kind; data carries retained timestamp/value.
    #[contractevent]
    #[derive(Clone)]
    pub(super) struct EventWindowMerged {
        #[topic]
        pub(super) ledger_kind: Symbol,
        pub(super) merged_ts: u64,
        pub(super) merged_value: i128,
    }

    /// Admin rotation proposal event.
    #[contractevent]
    #[derive(Clone)]
    pub(super) struct EventAdminRotationProposed {
        pub(super) by: Address,
        pub(super) proposed: Address,
    }

    /// Admin rotation completion event.
    #[contractevent]
    #[derive(Clone)]
    pub(super) struct EventAdminRotated {
        pub(super) old: Address,
        pub(super) new: Address,
    }

    /// Admin rotation cancellation event.
    #[contractevent]
    #[derive(Clone)]
    pub(super) struct EventAdminRotationCancelled {
        pub(super) by: Address,
        pub(super) cancelled: Address,
    }
}

#[allow(clippy::wildcard_imports)] // every event type is used by the emit helpers below
use event_types::*;

fn emit_window_merge(env: &Env, merge: WindowMerge) {
    let ledger_kind = match merge.kind {
        WindowMergeKind::GlobalSpend => "global_spend",
        WindowMergeKind::RecipientSpend => "recipient_spend",
        WindowMergeKind::ProtocolCalls => "protocol_calls",
    };
    EventWindowMerged {
        ledger_kind: Symbol::new(env, ledger_kind),
        merged_ts: merge.merged_ts,
        merged_value: merge.merged_value,
    }
    .publish(env);
}

// ── Persistent-storage helpers (SPEC §3) ────────────────────────────────
// Admin / AgentPubkey / Initialized live in instance storage (auto-TTL on
// every invocation); persistent values are extended on writes and refreshed
// on reads when their remaining TTL falls below the safety threshold.

fn extend_persistent_ttl(env: &Env, key: &DataKey, threshold: u32) {
    // `extend_ttl` takes a TTL duration relative to the current ledger, not an
    // absolute ledger sequence. Passing max_ttl directly also keeps the target
    // valid at nonzero ledger sequences.
    let max_ttl = env.storage().max_ttl();
    env.storage()
        .persistent()
        .extend_ttl(key, threshold, max_ttl);
}

fn persist_set(env: &Env, key: &DataKey, val: &impl soroban_sdk::IntoVal<Env, Val>) {
    env.storage().persistent().set(key, val);
    let max_ttl = env.storage().max_ttl();
    extend_persistent_ttl(env, key, max_ttl);
}

fn persist_get<T: soroban_sdk::TryFromVal<Env, Val>>(env: &Env, key: &DataKey) -> Option<T> {
    let value = env.storage().persistent().get(key)?;
    // Refresh active and automatically restored entries before returning
    // them. The half-life threshold avoids paying for a rent extension on
    // every read while retaining at least half of max_ttl between accesses.
    extend_persistent_ttl(env, key, env.storage().max_ttl() / 2);
    Some(value)
}

/// Read `DataKey::Window` exactly once, yielding the in-memory ledger and
/// whether the key was present in storage at all. Callers that need both (the
/// authorization snapshot) must not re-read the key to find out.
fn load_window(env: &Env) -> (Ledger, bool) {
    match persist_get::<WindowState>(env, &DataKey::Window) {
        Some(state) => (Ledger::from_state(env, state), true),
        None => (Ledger::empty(env), false),
    }
}

/// Everything the *policy* half of an authorization reads from storage, loaded
/// in one shot.
///
/// # Invariant: one load per key per authorization
///
/// Every persistent key consulted while deciding is read here, exactly once,
/// before any decision is made. Do not add a `persist_get` or a
/// `storage().persistent().get` anywhere else in the authorization path:
///
/// - a repeated read of a key already in the snapshot is redundant host work —
///   a meterable cost the agent pays on every single authorization, for
///   information the snapshot already holds; and
/// - a read added *after* a mutation would let the decision evaluate a mix of
///   pre- and post-mutation state (split brain), which is a correctness bug,
///   not just a wasted read.
///
/// If a new gate needs a new key, add the field here and load it here — never
/// inline at the use site.
///
/// The one key read outside this snapshot is the instance-stored
/// `DataKey::AgentPubkey`: the signature has to be verified before any policy
/// state is consulted, and it is read once for that. Two tests keep this
/// honest: `authorization_reads_each_storage_key_exactly_once` measures the
/// read count, and `authorization_touches_storage_only_through_the_snapshot`
/// fails if an inline read is added back.
struct AuthSnapshot {
    /// Installed policy. `None` is the default-deny state.
    policy: PolicyConfig,
    /// Admin kill switch.
    admin_frozen: bool,
    /// Unix seconds of the last agent heartbeat (0 = never).
    last_heartbeat: u64,
    /// `DataKey::Window` was present in storage, as opposed to the account
    /// never having spent. Captured by the same single load that builds the
    /// ledger, so the caller deciding whether to write the window back does not
    /// have to ask storage a second time.
    window_persisted: bool,
    /// Rolling spend ledger.
    ledger: Ledger,
}

impl AuthSnapshot {
    /// Load the whole authorization snapshot. `None` when no policy is
    /// installed — the default-deny state, reported without loading anything
    /// else (the `?` short-circuits before the remaining keys are touched).
    fn load(env: &Env) -> Option<Self> {
        let policy = persist_get::<PolicyConfig>(env, &DataKey::Policy)?;
        let admin_frozen = persist_get::<bool>(env, &DataKey::AdminFrozen).unwrap_or(false);
        let last_heartbeat = persist_get::<u64>(env, &DataKey::LastHeartbeat).unwrap_or(0);
        let (ledger, window_persisted) = load_window(env);
        Some(Self {
            policy,
            admin_frozen,
            last_heartbeat,
            window_persisted,
            ledger,
        })
    }
}

fn save_ledger(env: &Env, ledger: &Ledger) {
    persist_set(env, &DataKey::Window, &ledger.to_state(env));
}

fn increment_revision(env: &Env) -> u64 {
    let rev = persist_get::<u64>(env, &DataKey::PolicyRevision).unwrap_or(0);
    let next = rev.saturating_add(1);
    persist_set(env, &DataKey::PolicyRevision, &next);
    next
}

#[allow(clippy::must_use_candidate)]
fn ledger_has_recipient_entries(ledger: &Ledger) -> bool {
    for i in 0..ledger.recipients.len() {
        if let Some(r) = ledger.recipients.get(i) {
            if !r.entries.is_empty() {
                return true;
            }
        }
    }
    false
}

// ── Policy config validation (SPEC §8) ───────────────────────────────────

fn has_dup<T: PartialEq + TryFromVal<Env, Val> + IntoVal<Env, Val>>(
    env: &Env,
    items: &soroban_sdk::Vec<T>,
) -> bool {
    let n = items.len();
    for i in 0..n {
        for j in (i + 1)..n {
            if let (Some(a), Some(b)) = (items.get(i), items.get(j)) {
                if a == b {
                    return true;
                }
            }
        }
    }
    let _ = env;
    false
}

/// Evaluates every SPEC §8 validation rule against `cfg` and returns the
/// **first** rule that fails (rules are checked in the documented §8 order),
/// or `Ok(())` when every rule passes. Pure logic over the candidate config —
/// no storage access beyond `env.current_contract_address()` — so the
/// `validate_policy` read can call it without touching state (issue #35).
/// Recipient cap validation (SPEC §8): duplicate recipients, negative caps, a
/// per-recipient cap with no window width, and self-address entries.
fn first_failing_recipient_cap_rule(
    cfg: &PolicyConfig,
    self_addr: &Address,
) -> Option<PolicyRuleId> {
    for i in 0..cfg.recipient_window_caps.len() {
        for j in (i + 1)..cfg.recipient_window_caps.len() {
            if let (Some(a), Some(b)) = (
                cfg.recipient_window_caps.get(i),
                cfg.recipient_window_caps.get(j),
            ) {
                if a.recipient == b.recipient {
                    return Some(PolicyRuleId::DuplicateRecipientCap);
                }
            }
        }
    }
    for i in 0..cfg.recipient_window_caps.len() {
        if let Some(rc) = cfg.recipient_window_caps.get(i) {
            if rc.cap < 0 {
                return Some(PolicyRuleId::RecipientCapSign);
            }
            if rc.cap > 0 && cfg.window_secs == 0 {
                return Some(PolicyRuleId::WindowRequiresWidth);
            }
            // Same rule as `recipients`: a self-addressed cap entry is a
            // meaningless no-op loop.
            if rc.recipient == *self_addr {
                return Some(PolicyRuleId::SelfAddressInList);
            }
        }
    }
    None
}

/// Per-asset cap validation (SPEC §8): negative caps, self-address entries,
/// overrides for an asset not in `assets`, and duplicate asset entries.
///
/// An override for an asset absent from `assets` is rejected rather than
/// silently ignored, so a mistyped asset address cannot look like it applies.
fn first_failing_asset_cap_rule(cfg: &PolicyConfig, self_addr: &Address) -> Option<PolicyRuleId> {
    for i in 0..cfg.asset_caps.len() {
        if let Some(ac) = cfg.asset_caps.get(i) {
            if ac.per_tx_cap < 0 {
                return Some(PolicyRuleId::AmountSign);
            }
            if ac.asset == *self_addr {
                return Some(PolicyRuleId::SelfAddressInList);
            }
            if !contains_addr(&cfg.assets, &ac.asset) {
                return Some(PolicyRuleId::AssetCapUnknownAsset);
            }
        }
    }
    for i in 0..cfg.asset_caps.len() {
        for j in (i + 1)..cfg.asset_caps.len() {
            if let (Some(a), Some(b)) = (cfg.asset_caps.get(i), cfg.asset_caps.get(j)) {
                if a.asset == b.asset {
                    return Some(PolicyRuleId::DuplicateAssetCap);
                }
            }
        }
    }
    None
}

/// Returns `true` when any cap field exceeds the documented ceiling
/// `MAX_CAP_MAGNITUDE` (issue #321): the global `per_tx_cap`/`window_cap`
/// and every override cap in `asset_caps` / `recipient_window_caps`.
fn any_cap_exceeds_magnitude(cfg: &PolicyConfig) -> bool {
    if cfg.per_tx_cap > MAX_CAP_MAGNITUDE || cfg.window_cap > MAX_CAP_MAGNITUDE {
        return true;
    }
    for i in 0..cfg.asset_caps.len() {
        if let Some(cap) = cfg.asset_caps.get(i) {
            if cap.per_tx_cap > MAX_CAP_MAGNITUDE {
                return true;
            }
        }
    }
    for i in 0..cfg.recipient_window_caps.len() {
        if let Some(cap) = cfg.recipient_window_caps.get(i) {
            if cap.cap > MAX_CAP_MAGNITUDE {
                return true;
            }
        }
    }
    false
}

fn first_failing_rule(env: &Env, cfg: &PolicyConfig) -> Result<(), PolicyRuleId> {
    // Reject excessive vectors before content checks and duplicate scans, so
    // both validation cost and the later authorization scans stay bounded.
    if (cfg.assets.len() as usize) > MAX_POLICY_ASSETS {
        return Err(PolicyRuleId::AssetListTooLong);
    }
    if (cfg.protocols.len() as usize) > MAX_POLICY_PROTOCOLS {
        return Err(PolicyRuleId::ProtocolListTooLong);
    }
    if (cfg.recipients.len() as usize) > MAX_RECIPIENT_ENTRIES
        || (cfg.recipient_window_caps.len() as usize) > MAX_RECIPIENT_ENTRIES
        || (cfg.blocked_recipients.len() as usize) > MAX_RECIPIENT_ENTRIES
    {
        return Err(PolicyRuleId::RecipientListTooLong);
    }
    if (cfg.asset_caps.len() as usize) > MAX_ASSET_CAP_ENTRIES {
        return Err(PolicyRuleId::AssetCapListTooLong);
    }
    if cfg.per_tx_cap < 0 || cfg.window_cap < 0 {
        return Err(PolicyRuleId::AmountSign);
    }
    // No cap may exceed the documented ceiling (issue #321). An absurd cap is
    // indistinguishable from "unlimited" to the decision path while still
    // reading as policy, and it makes the saturating window arithmetic
    // load-bearing. Override caps are bounded too: they are the effective
    // per-tx / per-recipient ceiling for the assets and recipients they name.
    if any_cap_exceeds_magnitude(cfg) {
        return Err(PolicyRuleId::CapMagnitudeExceedsBound);
    }
    if cfg.window_cap_enabled() && cfg.window_secs == 0 {
        return Err(PolicyRuleId::WindowRequiresWidth);
    }
    // Per-tx cap cannot exceed rolling window cap when both are enabled
    // (issue #33): any transfer above `window_cap` would be double-rejected,
    // and amounts between the two would pass per-tx only to fail on window.
    // That advertised range is never admitted, so we reject as InvalidConfig.
    // Skipped when either cap is disabled (0). Equal values are allowed.
    if cfg.per_tx_cap_enabled() && cfg.window_cap_enabled() && cfg.per_tx_cap > cfg.window_cap {
        return Err(PolicyRuleId::PerTxCapExceedsWindowCap);
    }
    if cfg.active_until != 0 && cfg.active_until <= cfg.active_from {
        return Err(PolicyRuleId::ActiveWindowOrder);
    }
    let self_addr = env.current_contract_address();
    // The deployed address is rejected in all three lists: an asset/protocol
    // self-entry is a nonsensical allowlist (self-calls are governed by the
    // fixed §6.1 rule, not policy), and a self-recipient is a no-op loop that
    // almost certainly signals a mis-pasted address. `self_addr` is fixed at
    // deployment (known before `initialize`), and `set_policy` can only run
    // post-initialize, so this always compares against the real contract ID.
    if contains_addr(&cfg.assets, &self_addr) {
        return Err(PolicyRuleId::SelfAddressInList);
    }
    for i in 0..cfg.protocols.len() {
        if let Some(pr) = cfg.protocols.get(i) {
            if pr.contract == self_addr {
                return Err(PolicyRuleId::SelfAddressInList);
            }
        }
    }
    if contains_addr(&cfg.recipients, &self_addr)
        || contains_addr(&cfg.blocked_recipients, &self_addr)
    {
        return Err(PolicyRuleId::SelfAddressInList);
    }
    if has_dup(env, &cfg.assets)
        || has_dup(env, &cfg.recipients)
        || has_dup(env, &cfg.blocked_recipients)
    {
        return Err(PolicyRuleId::DuplicateAddressInList);
    }
    if let Some(rule) = first_failing_recipient_cap_rule(cfg, &self_addr) {
        return Err(rule);
    }
    if let Some(rule) = first_failing_asset_cap_rule(cfg, &self_addr) {
        return Err(rule);
    }
    // A recipient cannot be both explicitly allowed and explicitly denied.
    for i in 0..cfg.recipients.len() {
        if let Some(recipient) = cfg.recipients.get(i) {
            if contains_addr(&cfg.blocked_recipients, &recipient) {
                return Err(PolicyRuleId::RecipientAllowAndBlocked);
            }
        }
    }
    // SPEC §8: the same contract must not appear in two protocol rules
    // (`ProtocolContractDuplicate`). Comparing each rule against the rules
    // already validated ahead of it is the rule itself, so no temporary
    // collection is needed to remember what has been seen.
    for i in 0..cfg.protocols.len() {
        let Some(pr) = cfg.protocols.get(i) else {
            continue;
        };
        for earlier in 0..i {
            if let Some(existing) = cfg.protocols.get(earlier) {
                if existing.contract == pr.contract {
                    return Err(PolicyRuleId::ProtocolContractDuplicate);
                }
            }
        }
        if let Some(fns) = &pr.fns {
            if fns.is_empty() || has_dup(env, fns) {
                return Err(PolicyRuleId::ProtocolFnListInvalid);
            }
        }
    }
    // A contract cannot be both a SAC asset and an allowlisted protocol
    // (issue #296): `parse_call` classifies such a contract as an asset every
    // time, which would silently dead-letter its `ProtocolRule` (including any
    // `fns` allowlist) while reporting a successful install. Rejecting the
    // overlap keeps the classification unambiguous and fail-closed.
    for i in 0..cfg.protocols.len() {
        if let Some(pr) = cfg.protocols.get(i) {
            if contains_addr(&cfg.assets, &pr.contract) {
                return Err(PolicyRuleId::AssetProtocolOverlap);
            }
        }
    }
    // Sane upper bounds on every duration knob (issue #34): `window_secs` and
    // `dms_grace_secs` are `u64`, so a seconds/millis mix-up or a fat-fingered
    // `u64::MAX` silently disables pruning (or the dead-man switch) forever
    // while still reading as a "valid" config. Values beyond ~10 years are
    // rejected outright — fail-closed, policy unchanged. Evaluated last so
    // the `PolicyRuleId` variant ordinals of the previously documented rules
    // stay wire-stable.
    if cfg.window_secs > MAX_WINDOW_SECS || cfg.dms_grace_secs > MAX_DMS_GRACE_SECS {
        return Err(PolicyRuleId::DurationExceedsBound);
    }
    Ok(())
}

/// SPEC §8 gate used by `set_policy`. Translates the failing §8 rule into the
/// single stable `InvalidConfig` error code — deliberately unchanged by
/// issue #35 so the on-chain error surface (and every consumer matching on
/// it) stays byte-compatible.
///
/// # Errors
///
/// Returns `Error::InvalidConfig` if any SPEC §8 validation rule fails.
pub fn validate_config(env: &Env, cfg: &PolicyConfig) -> Result<(), Error> {
    first_failing_rule(env, cfg).map_err(|_| Error::InvalidConfig)
}

/// The `ValidationOutcome` view of [`first_failing_rule`], shared by the two
/// preflight reads (`validate_policy`, issue #35, and `dry_run_set_policy`,
/// issue #352). One implementation on purpose: the dry run must never be able
/// to disagree with `set_policy`'s `validate_config` gate, and a second copy
/// of the rule walk is exactly how such a drift starts.
fn validation_outcome(env: &Env, cfg: &PolicyConfig) -> ValidationOutcome {
    match first_failing_rule(env, cfg) {
        Ok(()) => ValidationOutcome::Valid,
        Err(rule) => ValidationOutcome::Invalid(rule),
    }
}

// ── Event emission ───────────────────────────────────────────────────────

/// Reads the current `PolicyRevision` counter (0 before the first policy
/// action). Event emission never mutates state, so this is a bare read with
/// no TTL-side write beyond the standard §9.5 thresholded refresh.
fn current_revision(env: &Env) -> u64 {
    persist_get::<u64>(env, &DataKey::PolicyRevision).unwrap_or(0)
}

fn emit_auth(
    env: &Env,
    allowed: bool,
    reason: Option<Error>,
    context: Option<&Context>,
    context_index: u32,
) {
    let res = if allowed { "allowed" } else { "blocked" };
    // An allowed decision has no `Error`, but topic[1] still carries a real
    // symbol: `ok` keeps the event shape uniform so listeners can filter on a
    // reason without special-casing a zero-length symbol (issue #300).
    let reason = reason.map_or("ok", |e| e.reason());
    let (contract, fn_name) = match context {
        Some(Context::Contract(ContractContext {
            contract, fn_name, ..
        })) => (Some(contract.clone()), Some(fn_name.clone())),
        Some(Context::CreateContractHostFn(_) | Context::CreateContractWithCtorHostFn(_))
        | None => (None, None),
    };
    EventAuthChecked {
        result: Symbol::new(env, res),
        reason: Symbol::new(env, reason),
        contract,
        fn_name,
        context_index,
        revision: current_revision(env),
    }
    .publish(env);
}

fn emit_heartbeat(env: &Env, at: u64, expires_at: u64) {
    EventHeartbeat { at, expires_at }.publish(env);
}

fn emit_dms_auto_frozen(env: &Env, at: u64) {
    EventDmsAutoFrozen { at }.publish(env);
}

fn emit_initialized(env: &Env, by: &Address, agent_pubkey: &BytesN<32>) {
    EventInitialized {
        by: by.clone(),
        agent_fingerprint: pubkey_prefix(env, agent_pubkey),
    }
    .publish(env);
}
fn emit_frozen(env: &Env, by: &Address) {
    EventFrozen { by: by.clone() }.publish(env);
}
fn emit_self_locked(env: &Env, at: u64) {
    EventSelfLocked {
        at,
        revision: current_revision(env),
    }
    .publish(env);
}
fn emit_unfrozen(env: &Env, by: &Address, rearmed_dms: bool) {
    EventUnfrozen {
        by: by.clone(),
        rearmed_dms,
    }
    .publish(env);
}
fn emit_policy_set(env: &Env, by: &Address) {
    EventPolicySet {
        by: by.clone(),
        revision: current_revision(env),
    }
    .publish(env);
}
fn emit_policy_revoked(env: &Env, by: &Address) {
    EventPolicyRevoked {
        by: by.clone(),
        revision: current_revision(env),
    }
    .publish(env);
}
fn emit_policy_no_recipient(env: &Env, by: &Address) {
    EventPolicyNoRecipient {
        by: by.clone(),
        revision: current_revision(env),
    }
    .publish(env);
}

/// Whether a 32-byte agent public key is the all-zero key.
///
/// No Ed25519 signature can ever verify against the zero public key, so
/// accepting it in `initialize` or `rotate_agent_key` would permanently brick
/// the account's authentication (issue #310). The value is opaque to every
/// other part of the engine, making the write boundary the cheap place to
/// reject it.
fn is_zero_pubkey(pubkey: &BytesN<32>) -> bool {
    pubkey.to_array().iter().all(|byte| *byte == 0)
}

/// First 4 bytes of the agent public key, published by `initialized` so setup
/// is correlatable from telemetry alone (SPEC §9). This is a short prefix, not
/// a security fingerprint: 32 bits collide by birthday around 77k keys, and the
/// full key is already public in instance storage.
fn pubkey_prefix(env: &Env, pubkey: &BytesN<32>) -> BytesN<4> {
    let bytes = pubkey.to_array();
    let mut prefix = [0u8; 4];
    // `bytes` is fixed at 32 bytes, so this constant 0..4 range is in bounds.
    prefix.copy_from_slice(&bytes[..4]);
    BytesN::from_array(env, &prefix)
}

/// Compact key fingerprint: the first 8 bytes of `SHA-256(pubkey)`. Rendered
/// as 16 lowercase hex characters off-chain (greppable, small event payload);
/// deliberately truncating so events never carry a full pubkey.
fn key_fingerprint(env: &Env, pubkey: &BytesN<32>) -> BytesN<8> {
    let digest: [u8; 32] = env
        .crypto()
        .sha256(&Bytes::from_array(env, &pubkey.to_array()))
        .into();
    let mut fingerprint = [0u8; 8];
    // `digest` is fixed at 32 bytes, so this constant 0..8 range is in bounds.
    fingerprint.copy_from_slice(&digest[..8]);
    BytesN::from_array(env, &fingerprint)
}

fn emit_paused(env: &Env, by: &Address) {
    EventPaused {
        by: by.clone(),
        revision: current_revision(env),
    }
    .publish(env);
}

fn emit_resumed(env: &Env, by: &Address) {
    EventResumed {
        by: by.clone(),
        revision: current_revision(env),
    }
    .publish(env);
}

fn emit_window_reset(env: &Env, by: &Address) {
    EventWindowReset { by: by.clone() }.publish(env);
}

fn emit_window_cap_increased(env: &Env, by: &Address, old_cap: i128, new_cap: i128) {
    EventWindowCapIncreased {
        by: by.clone(),
        old_cap,
        new_cap,
        revision: current_revision(env),
    }
    .publish(env);
}

fn emit_agent_rotated(env: &Env, by: &Address, old: &BytesN<32>, new: &BytesN<32>) {
    EventAgentRotated {
        by: by.clone(),
        old_fingerprint: key_fingerprint(env, old),
        new_fingerprint: key_fingerprint(env, new),
    }
    .publish(env);
}

fn emit_admin_rotation_proposed(env: &Env, by: &Address, proposed: &Address) {
    EventAdminRotationProposed {
        by: by.clone(),
        proposed: proposed.clone(),
    }
    .publish(env);
}

fn emit_admin_rotated(env: &Env, old: &Address, new: &Address) {
    EventAdminRotated {
        old: old.clone(),
        new: new.clone(),
    }
    .publish(env);
}

fn emit_admin_rotation_cancelled(env: &Env, by: &Address, cancelled: &Address) {
    EventAdminRotationCancelled {
        by: by.clone(),
        cancelled: cancelled.clone(),
    }
    .publish(env);
}

// ── Contract ──────────────────────────────────────────────────────────

// Soroban macros emit undocumented ABI metadata. Keep their lint exception
// scoped to this module, with contract types and implementations co-located.
mod policy_engine_type {
    #![allow(missing_docs)]
    #[allow(clippy::wildcard_imports)]
    // contract impl shares the crate-root imports and helpers
    use super::*;

    /// Soroban custom account that enforces an agent's configured spending policy.
    #[contract]
    pub struct PolicyEngine;

    fn status_snapshot(env: &Env, as_of: u64) -> Status {
        let policy = persist_get::<PolicyConfig>(env, &DataKey::Policy);
        let policy_revision = persist_get::<u64>(env, &DataKey::PolicyRevision).unwrap_or(0);
        let admin_frozen = persist_get::<bool>(env, &DataKey::AdminFrozen).unwrap_or(false);
        let last_heartbeat = persist_get::<u64>(env, &DataKey::LastHeartbeat).unwrap_or(0);
        let dms_enabled = policy.as_ref().is_some_and(PolicyConfig::dms_enabled);
        let (paused, window_remaining, outside_active_window, dms_grace_secs) = match &policy {
            None => (false, None, false, 0),
            Some(cfg) => {
                let (mut ledger, _) = load_window(env);
                if cfg.window_cap_enabled() || !cfg.recipient_window_caps.is_empty() {
                    ledger.prune(as_of, cfg.window_secs);
                }
                (
                    cfg.paused,
                    engine::global_window_remaining(cfg, &ledger),
                    (cfg.active_from != 0 && as_of < cfg.active_from)
                        || (cfg.active_until != 0 && as_of > cfg.active_until),
                    cfg.dms_grace_secs,
                )
            }
        };
        let heartbeat_expires_at = (dms_enabled && last_heartbeat != 0)
            .then(|| last_heartbeat.saturating_add(dms_grace_secs));

        Status {
            has_policy: policy.is_some(),
            policy_revision,
            admin_frozen,
            heartbeat_expired: dms_enabled
                && last_heartbeat != 0
                && as_of.saturating_sub(last_heartbeat) > dms_grace_secs,
            dms_grace_secs,
            heartbeat_expires_at,
            last_heartbeat,
            now: as_of,
            paused,
            window_remaining,
            outside_active_window,
        }
    }

    #[contractimpl]
    #[allow(clippy::needless_pass_by_value)] // contract ABI requires owned args
    impl PolicyEngine {
        // ── Lifecycle ────────────────────────────────────────────────────────

        /// Registers the policy `admin` and the agent's Ed25519 public key.
        /// One-time; the account is default-deny until a policy is installed.
        ///
        /// Rejects an all-zero `agent_pubkey` with `InvalidConfig`: no Ed25519
        /// signature can verify against the zero key, so accepting it would
        /// permanently brick the account's authentication (issue #310).
        ///
        /// Also records [`POLICY_FORMAT_VERSION`] in instance storage, so the
        /// deployed policy-model version is readable (`policy_version`) without
        /// consulting the policy, and a migration can assert the starting state.
        pub fn initialize(env: Env, admin: Address, agent_pubkey: BytesN<32>) {
            let already: Option<bool> = env.storage().instance().get(&DataKey::Initialized);
            if already.unwrap_or(false) {
                panic_with_error!(&env, Error::AlreadyInitialized);
            }
            if is_zero_pubkey(&agent_pubkey) {
                panic_with_error!(&env, Error::InvalidConfig);
            }
            admin.require_auth();
            env.storage().instance().set(&DataKey::Admin, &admin);
            env.storage()
                .instance()
                .set(&DataKey::AgentPubkey, &agent_pubkey);
            env.storage()
                .instance()
                .set(&DataKey::PolicyVersion, &POLICY_FORMAT_VERSION);
            env.storage().instance().set(&DataKey::Initialized, &true);
            persist_set(&env, &DataKey::AdminFrozen, &false);
            persist_set(&env, &DataKey::LastHeartbeat, &0u64);
            emit_initialized(&env, &admin, &agent_pubkey);
        }

        // ── Policy management (admin only) ───────────────────────────────────

        fn admin_or_panic(env: &Env) -> Address {
            let admin: Option<Address> = env.storage().instance().get(&DataKey::Admin);
            match admin {
                Some(a) => {
                    a.require_auth();
                    a
                }
                None => panic_with_error!(env, Error::NotInitialized),
            }
        }

        /// Installs a new policy. A policy *edit* — any `set_policy` while a
        /// policy is already installed — **preserves** the rolling window and
        /// the dead-man-switch clock (issue #289): pausing, tightening, or
        /// widening a policy no longer hands the agent a fresh budget or a
        /// fresh grace period. Only a *first* install (no policy stored,
        /// including an install after `revoke_policy`) seeds an empty window
        /// and arms the DMS clock at install time (a fresh policy gets full
        /// grace). Use [`PolicyEngine::reset_window`] to zero the window
        /// explicitly.
        pub fn set_policy(env: Env, config: PolicyConfig) {
            let admin = Self::admin_or_panic(&env);
            validate_config(&env, &config).unwrap_or_else(|e| panic_with_error!(&env, e));
            // Window/DMS semantics (issue #289): only a first install gets a
            // fresh window and a fresh grace clock. An edit of an installed
            // policy leaves both untouched — the accumulated spend stays
            // counted and a DMS-expired account stays expired (the documented
            // reversal path for expiry is `unfreeze`, not a policy edit).
            let first_install = !env.storage().persistent().has(&DataKey::Policy);
            persist_set(&env, &DataKey::Policy, &config);
            increment_revision(&env);
            if first_install {
                save_ledger(&env, &Ledger::empty(&env));
                let now = env.ledger().timestamp();
                persist_set(&env, &DataKey::LastHeartbeat, &now);
            }
            emit_policy_set(&env, &admin);
            // Inert-recipient policy (issue #351): an empty allowlist with the
            // `allow_any_recipient` escape hatch off can never admit a transfer,
            // so record it on the audit trail (SPEC §8/§9). Accepted rather
            // than rejected — the paused watch-only baseline in
            // docs/policy-templates.md is built on exactly this combination —
            // but never left silent.
            if config.recipients.is_empty() && !config.allow_any_recipient {
                emit_policy_no_recipient(&env, &admin);
            }
        }

        /// Explicitly zeroes the rolling spend window (issue #289). Admin-only.
        ///
        /// `set_policy` preserves the window across edits, so this is the one
        /// entry point that hands the agent a fresh budget — reach for it only
        /// when a reset is actually intended (e.g. after raising `window_cap`
        /// mid-incident). Idempotent: resetting an already-empty (or absent)
        /// window is a no-op that still records the admin action. Emits
        /// `window_reset` carrying `by`. Does not touch the policy, the
        /// revision counter, or the dead-man-switch clock.
        pub fn reset_window(env: Env) {
            let admin = Self::admin_or_panic(&env);
            env.storage().persistent().remove(&DataKey::Window);
            emit_window_reset(&env, &admin);
        }

        /// Raises the installed policy's global `window_cap` in place without
        /// resetting the rolling spend ledger (issue #349). Admin-only.
        ///
        /// Companion to [`PolicyEngine::set_policy`] and
        /// [`PolicyEngine::reset_window`] (issue #289): an operator can top up
        /// a throttled agent's budget mid-window while keeping every
        /// non-expired spend entry counted. Leaves `DataKey::Window` and
        /// `LastHeartbeat` untouched, bumps `PolicyRevision`, and emits
        /// `window_cap_increased` carrying `by`, `old_cap`, `new_cap`, and
        /// `revision`.
        ///
        /// Rejects with `NoPolicy` when no policy is installed, and with
        /// `InvalidConfig` when `new_cap <= cfg.window_cap` (not an increase;
        /// also rejects `<= 0`), when `new_cap` is below the live pruned
        /// rolling total (silently setting a cap below the current total would
        /// block the account with no recourse), or when the resulting policy
        /// violates SPEC §8 (e.g. `window_secs == 0` or
        /// `per_tx_cap > new_cap`).
        pub fn increase_window_cap(env: Env, new_cap: i128) {
            let admin = Self::admin_or_panic(&env);
            let Some(mut cfg) = persist_get::<PolicyConfig>(&env, &DataKey::Policy) else {
                panic_with_error!(&env, Error::NoPolicy);
            };
            let (mut ledger, _) = load_window(&env);
            if cfg.window_secs > 0 {
                ledger.prune(env.ledger().timestamp(), cfg.window_secs);
            }
            if new_cap <= cfg.window_cap || new_cap < ledger.total {
                panic_with_error!(&env, Error::InvalidConfig);
            }
            let old_cap = cfg.window_cap;
            cfg.window_cap = new_cap;
            validate_config(&env, &cfg).unwrap_or_else(|e| panic_with_error!(&env, e));
            persist_set(&env, &DataKey::Policy, &cfg);
            increment_revision(&env);
            emit_window_cap_increased(&env, &admin, old_cap, new_cap);
        }

        /// Policy-level kill switch (issue #290): flips the stored policy's
        /// `paused` flag **in place** — the rolling window, the dead-man-switch
        /// clock, and every other field are untouched. Admin-only, idempotent
        /// (pausing an already-paused account is not an error; the event is
        /// still emitted so the audit trail records the admin action), and
        /// requires an installed policy (`NoPolicy` otherwise — with no policy
        /// the account is default-deny and there is nothing to pause).
        ///
        /// Reach for `pause`/`resume` for routine halts and restarts; `freeze`
        /// is the emergency lever that binds even a policyless account.
        pub fn pause(env: Env) {
            Self::set_paused(&env, true);
        }

        /// Lifts a [`PolicyEngine::pause`]: flips the stored policy's `paused`
        /// flag back to `false` in place, again without touching the rolling
        /// window — resuming does not restore a spent budget, it only restores
        /// admissibility. Same admin/idempotency/`NoPolicy` rules as `pause`.
        pub fn resume(env: Env) {
            Self::set_paused(&env, false);
        }

        /// Shared implementation of [`PolicyEngine::pause`] /
        /// [`PolicyEngine::resume`] (issues #289/#290): flip `paused` on the
        /// stored config, nothing else. The revision counter advances only when
        /// the flag actually changes, keeping the §9 join-key invariant —
        /// same revision ⟺ same effective policy — while a redundant
        /// double-pause still emits its event (idempotent-safe).
        fn set_paused(env: &Env, paused: bool) {
            let admin = Self::admin_or_panic(env);
            let Some(mut cfg) = persist_get::<PolicyConfig>(env, &DataKey::Policy) else {
                panic_with_error!(env, Error::NoPolicy);
            };
            if cfg.paused != paused {
                cfg.paused = paused;
                persist_set(env, &DataKey::Policy, &cfg);
                increment_revision(env);
            }
            if paused {
                emit_paused(env, &admin);
            } else {
                emit_resumed(env, &admin);
            }
        }

        /// Removes the policy and window → immediate default-deny.
        /// Targeted recipient allowlist patch (issue #303): adds `recipient`
        /// to the stored policy's `recipients` without resending the full
        /// `PolicyConfig`. The resulting full config is run through
        /// `validate_config` before anything is written, so a duplicate,
        /// self-addressed, or otherwise invalid result leaves the stored
        /// policy (and the rolling window / DMS clock) untouched.
        /// Admin-only; requires an installed policy (`NoPolicy` otherwise).
        /// Preserves the rolling window and the dead-man-switch clock (like
        /// any `set_policy` edit); bumps `PolicyRevision` and emits
        /// `policy_set` on success.
        pub fn add_recipient(env: Env, recipient: Address) {
            let admin = Self::admin_or_panic(&env);
            let Some(mut cfg) = persist_get::<PolicyConfig>(&env, &DataKey::Policy) else {
                panic_with_error!(&env, Error::NoPolicy);
            };
            // Push first so the full resulting config is validated; a
            // duplicate / self-addressed entry is caught by validation below
            // before any write happens.
            cfg.recipients.push_back(recipient);
            validate_config(&env, &cfg).unwrap_or_else(|e| panic_with_error!(&env, e));
            persist_set(&env, &DataKey::Policy, &cfg);
            increment_revision(&env);
            emit_policy_set(&env, &admin);
        }

        /// Targeted recipient allowlist patch (issue #303): removes
        /// `recipient` from the stored policy's `recipients`. The resulting
        /// full config is validated before writing; an invalid result leaves
        /// stored state untouched. Admin-only; requires an installed policy.
        /// Preserves the rolling window and the dead-man-switch clock; bumps
        /// `PolicyRevision` and emits `policy_set` only when the list actually
        /// changes. A redundant removal (recipient not present) is a true
        /// no-op: no write, no revision bump, no event.
        pub fn remove_recipient(env: Env, recipient: Address) {
            let admin = Self::admin_or_panic(&env);
            let Some(mut cfg) = persist_get::<PolicyConfig>(&env, &DataKey::Policy) else {
                panic_with_error!(&env, Error::NoPolicy);
            };
            let mut next: soroban_sdk::Vec<Address> = soroban_sdk::Vec::new(&env);
            let mut changed = false;
            for i in 0..cfg.recipients.len() {
                if let Some(r) = cfg.recipients.get(i) {
                    if r == recipient {
                        changed = true;
                    } else {
                        next.push_back(r);
                    }
                }
            }
            if !changed {
                return;
            }
            cfg.recipients = next;
            validate_config(&env, &cfg).unwrap_or_else(|e| panic_with_error!(&env, e));
            persist_set(&env, &DataKey::Policy, &cfg);
            increment_revision(&env);
            emit_policy_set(&env, &admin);
        }

        pub fn revoke_policy(env: Env) {
            let admin = Self::admin_or_panic(&env);
            env.storage().persistent().remove(&DataKey::Policy);
            env.storage().persistent().remove(&DataKey::Window);
            increment_revision(&env);
            emit_policy_revoked(&env, &admin);
        }

        /// Re-binds the agent's Ed25519 public key. Admin never gains fund-moving
        /// power; it can only replace the key the account will authenticate.
        ///
        /// Rejects all-zero `new_pubkey` with `InvalidConfig` for the same reason
        /// `initialize` does (issue #310): the stored key would be unusable for
        /// every future authorization.
        pub fn rotate_agent_key(env: Env, new_pubkey: BytesN<32>) {
            let admin = Self::admin_or_panic(&env);
            if is_zero_pubkey(&new_pubkey) {
                panic_with_error!(&env, Error::InvalidConfig);
            }
            // Post-initialize the key always exists; the fingerprint needs the old
            // key before the storage slot is overwritten.
            let old_pubkey: Option<BytesN<32>> =
                env.storage().instance().get(&DataKey::AgentPubkey);
            let Some(old_pubkey) = old_pubkey else {
                panic_with_error!(&env, Error::NotInitialized);
            };
            env.storage()
                .instance()
                .set(&DataKey::AgentPubkey, &new_pubkey);
            emit_agent_rotated(&env, &admin, &old_pubkey, &new_pubkey);
        }

        // ── Admin rotation (two-step handover, SPEC §7.2) ───────────────────────────

        /// Proposes a new policy admin. The current admin stays fully authoritative
        /// until the proposal is confirmed, so a typo'd proposal locks out nothing:
        /// it just sits in `PendingAdmin` until cancelled or overwritten.
        /// Proposing the current admin is rejected (`InvalidConfig`) — a no-op
        /// rotation that would emit a misleading handover trail.
        pub fn propose_admin_rotation(env: Env, new_admin: Address) {
            let admin = Self::admin_or_panic(&env);
            if new_admin == admin {
                panic_with_error!(&env, Error::InvalidConfig);
            }
            env.storage()
                .instance()
                .set(&DataKey::PendingAdmin, &new_admin);
            emit_admin_rotation_proposed(&env, &admin, &new_admin);
        }

        /// Completes a pending admin rotation. Only the *proposed* admin can call
        /// this (`require_auth` on the pending address) — the confirmation doubles
        /// as proof the new key is live and correctly recorded, which is what makes
        /// typos un-harmful: a proposal to an uncontrolled address can never be
        /// confirmed. On success the old admin loses all authority immediately;
        /// policy, window, heartbeat, and freeze state are untouched (no revision
        /// bump — the policy did not change).
        pub fn confirm_admin_rotation(env: Env) {
            let old: Option<Address> = env.storage().instance().get(&DataKey::Admin);
            let Some(old) = old else {
                panic_with_error!(&env, Error::NotInitialized);
            };
            let pending: Option<Address> = env.storage().instance().get(&DataKey::PendingAdmin);
            let Some(pending) = pending else {
                panic_with_error!(&env, Error::NoPendingAdmin);
            };
            pending.require_auth();
            env.storage().instance().set(&DataKey::Admin, &pending);
            env.storage().instance().remove(&DataKey::PendingAdmin);
            emit_admin_rotated(&env, &old, &pending);
        }

        /// Cancels a pending admin rotation. Only the current admin can cancel;
        /// the pending address has no power until it confirms.
        pub fn cancel_admin_rotation(env: Env) {
            let admin = Self::admin_or_panic(&env);
            let pending: Option<Address> = env.storage().instance().get(&DataKey::PendingAdmin);
            let Some(pending) = pending else {
                panic_with_error!(&env, Error::NoPendingAdmin);
            };
            env.storage().instance().remove(&DataKey::PendingAdmin);
            emit_admin_rotation_cancelled(&env, &admin, &pending);
        }

        // ── Dead-man switch / freeze (SPEC §5) ───────────────────────────────

        /// Records a heartbeat. Routes through `__check_auth` (self-call): the
        /// host verifies the registered agent's signature and the engine applies
        /// the account gates, so a heartbeat after the grace window expired — or
        /// while admin-frozen — is rejected.
        ///
        /// Reads and writes: `Policy` (read, for the DMS grace at emission time)
        /// and `LastHeartbeat` (read + write).
        pub fn heartbeat(env: Env) {
            env.current_contract_address().require_auth();
            let now = env.ledger().timestamp();
            // Redundant same-second heartbeat: `LastHeartbeat` is already `now`, so
            // the write (with its TTL extension) and the event carry no new
            // information — the first heartbeat of this second already extended the
            // entry's TTL. Skip both rather than pay for a no-op write (SPEC §5).
            let last = persist_get::<u64>(&env, &DataKey::LastHeartbeat).unwrap_or(0);
            if now == last {
                return;
            }
            persist_set(&env, &DataKey::LastHeartbeat, &now);
            // Read the policy fresh here, at emission time, so the recorded
            // deadline reflects the grace actually in force for this heartbeat and
            // not a value cached from an earlier call. A missing policy or a zero
            // `dms_grace_secs` means the dead-man switch is disabled, which the
            // event records as `expires_at == 0` (SPEC §9).
            let grace = persist_get::<PolicyConfig>(&env, &DataKey::Policy)
                .map_or(0, |cfg| cfg.dms_grace_secs);
            let expires_at = if grace == 0 {
                0
            } else {
                now.saturating_add(grace)
            };
            emit_heartbeat(&env, now, expires_at);
        }

        pub fn freeze(env: Env) {
            let admin = Self::admin_or_panic(&env);
            persist_set(&env, &DataKey::AdminFrozen, &true);
            emit_frozen(&env, &admin);
        }

        /// Agent-initiated self-lock (issue #306): the registered agent stops
        /// its own spending without the admin's key. Routes through
        /// `__check_auth` (`require_auth` on the account itself), so the engine
        /// first verifies the agent signature and evaluates the account gates,
        /// then admits `self_lock` as a fixed §6.1 self-call.
        ///
        /// Sets `AdminFrozen = true` and emits a dedicated `self_locked` event.
        /// It is strictly a capability *reduction*: no funds move, and the
        /// agent cannot clear the flag — revival is the admin's `unfreeze`
        /// (SPEC §5). Useful when the admin key is unavailable and a runaway
        /// agent must be stopped from inside its own authorization path.
        pub fn self_lock(env: Env) {
            env.current_contract_address().require_auth();
            persist_set(&env, &DataKey::AdminFrozen, &true);
            emit_self_locked(&env, env.ledger().timestamp());
        }

        /// Explicitly records and emits an event if the dead-man switch has expired.
        /// This is permissionless (no auth required) because it only records an
        /// already-true fact (the account is already lazily frozen by rule #3).
        /// If the account is not expired, or already recorded, this is a no-op.
        pub fn refresh_deadman(env: Env) {
            let now = env.ledger().timestamp();
            let grace =
                persist_get::<PolicyConfig>(&env, &DataKey::Policy).map_or(0, |c| c.dms_grace_secs);
            let last_heartbeat = persist_get::<u64>(&env, &DataKey::LastHeartbeat).unwrap_or(0);

            if grace > 0 && last_heartbeat != 0 && now.saturating_sub(last_heartbeat) > grace {
                let recorded = persist_get::<u64>(&env, &DataKey::AutoFrozenAt).unwrap_or(0);
                if recorded == 0 {
                    persist_set(&env, &DataKey::AutoFrozenAt, &now);
                    emit_dms_auto_frozen(&env, now);
                }
            }
        }

        /// Admin liveness attestation: clears the admin freeze and restarts the
        /// heartbeat clock. One call, two jobs (SPEC §5 recorded decision): the
        /// brake release and the liveness attestation are combined on purpose —
        /// when the DMS grace was already elapsed, this re-arms the liveness clock
        /// on the admin's authority, and the emitted event carries
        /// `rearmed_dms: bool` so telemetry can surface exactly that side effect
        /// (`true` = `LastHeartbeat` changed, `false` = it was already `now`).
        pub fn unfreeze(env: Env) {
            let admin = Self::admin_or_panic(&env);
            persist_set(&env, &DataKey::AdminFrozen, &false);
            let now = env.ledger().timestamp();
            let last = persist_get::<u64>(&env, &DataKey::LastHeartbeat).unwrap_or(0);
            let rearmed_dms = last != now;
            persist_set(&env, &DataKey::LastHeartbeat, &now);
            emit_unfrozen(&env, &admin, rearmed_dms);
        }

        // ── Read / advisory (no auth; non-confidential state; TTL effects in §9.5) ─

        #[allow(clippy::must_use_candidate)] // public read surface
        pub fn policy(env: Env) -> Option<PolicyConfig> {
            persist_get(&env, &DataKey::Policy)
        }

        /// The policy-model format version this contract implements (issue
        /// #339): the [`POLICY_FORMAT_VERSION`] value recorded in instance
        /// storage at `initialize`. Returns `0` before initialization (never a
        /// valid format version) and never traps, so indexers and SDKs can read
        /// it permissionlessly and refuse to construct a policy a deployed
        /// contract would reject. Changes only with a contract upgrade; see
        /// SPEC §3 (storage table) and §7 (version policy).
        #[must_use]
        pub fn policy_version(env: Env) -> u32 {
            env.storage()
                .instance()
                .get(&DataKey::PolicyVersion)
                .unwrap_or(0)
        }

        /// Canonical encoding fingerprint for cheap policy drift detection
        /// (`policy_hash`): SHA-256 over the deterministic canonical encoding of
        /// the installed policy (SPEC §7.3), or `NO_POLICY_DIGEST` (the SHA-256 of
        /// the empty marker, documented and never trapping) when no policy is
        /// installed. No auth, event-free, and write-free. A returned hash only
        /// changes when the *policy* changes — not on any other storage or ledger
        /// activity — so SDKs/dashboards can detect drift by comparing one 32-byte
        /// value instead of shipping and diffing the full `PolicyConfig`, and can
        /// record the value alongside `auth_checked` events as a tamper-evident
        /// log anchor.
        ///
        /// Off-chain reproduction is pinned by SPEC §7.3 (field order, per-field
        /// encoding, sentinel value) and locked by `tests/policy_hash_encoding.rs`.
        #[allow(clippy::must_use_candidate)] // public read surface
        pub fn policy_hash(env: Env) -> BytesN<32> {
            match persist_get::<PolicyConfig>(&env, &DataKey::Policy) {
                None => BytesN::from_array(&env, &crate::types::NO_POLICY_DIGEST),
                Some(cfg) => {
                    let encoding = crate::types::policy_canonical_encoding(&env, &cfg);
                    env.crypto().sha256(&encoding).into()
                }
            }
        }

        /// Dry-runs `set_policy` validation against a candidate policy and reports
        /// **which** SPEC §8 rule would reject it (issue #35): `Valid` when every
        /// rule passes, otherwise `Invalid(rule)` naming the first failing rule,
        /// in the documented §8 evaluation order. Read-only: no auth, no events,
        /// no writes (beyond the standard §9.5 TTL refresh of read entries). The
        /// on-chain rejection path is unchanged — `set_policy` still panics with
        /// the single stable `InvalidConfig` code; this read is the identifiable
        /// off-chain counterpart so SDKs and dashboards can preflight a policy
        /// and pinpoint the offending field instead of guessing from one opaque
        /// error code (see SPEC §8 for the rule → `PolicyRuleId` mapping).
        ///
        /// Evaluates the *candidate* argument — never the installed policy — and,
        /// like `set_policy`, is only meaningful post-`initialize` (the self-list
        /// rules compare against the contract's own address).
        ///
        /// This is the same read as [`PolicyEngine::dry_run_set_policy`] (issue
        /// #352), which names the operator-facing framing; `validate_policy` is
        /// the name the ABI shipped with and stays for existing consumers.
        #[allow(clippy::must_use_candidate)] // public read surface
        pub fn validate_policy(env: Env, config: PolicyConfig) -> ValidationOutcome {
            validation_outcome(&env, &config)
        }

        /// Dry-runs `set_policy` against a candidate policy without writing it
        /// (issue #352): `Valid` when `set_policy` would install it, otherwise
        /// `Invalid(rule)` naming the first failing SPEC §8 rule in evaluation
        /// order.
        ///
        /// Byte-for-byte the same read as [`PolicyEngine::validate_policy`]
        /// (issue #35) — both call the shared `validation_outcome`, which walks
        /// `first_failing_rule`, the function `set_policy`'s `validate_config`
        /// gate is built on. There is one rule set, not two: the dry run cannot
        /// disagree with the write it preflights, and it reports the rule where
        /// `set_policy` reports only the stable `InvalidConfig` code.
        ///
        /// Read-only and permissionless: no auth, no events, no writes beyond
        /// the §9.5 TTL refresh a read may perform; the installed policy and
        /// `PolicyRevision` are untouched. Like `set_policy` it is only
        /// meaningful post-`initialize`, because the self-address rules compare
        /// against the contract's own address. The cost trade-off (validation is
        /// pure, so this discloses nothing, but the entry point's cost is public)
        /// is recorded in SPEC §7/§8.
        #[allow(clippy::must_use_candidate)] // public read surface
        pub fn dry_run_set_policy(env: Env, config: PolicyConfig) -> ValidationOutcome {
            validation_outcome(&env, &config)
        }

        /// Evaluates dead-man switch health (`Ok`, `Warn` at ≥80% elapsed, or `Expired`).
        #[allow(clippy::must_use_candidate)] // public read surface
        pub fn dms_health(env: Env) -> crate::types::DmsHealthStatus {
            let Some(cfg) = persist_get::<PolicyConfig>(&env, &DataKey::Policy) else {
                return crate::types::DmsHealthStatus::Ok;
            };
            let last = persist_get::<u64>(&env, &DataKey::LastHeartbeat).unwrap_or(0);
            let now = env.ledger().timestamp();
            engine::dms_health(now, last, &cfg)
        }

        /// Operational snapshot: policy presence/revision, admin freeze, DMS state,
        /// plus the operational fields (`paused`, `window_remaining`,
        /// `outside_active_window`) a dashboard or SDK needs to explain *why* the
        /// next transaction would be admitted or rejected. Event-free read with no
        /// auth and no spend-accounting writes; like every persistent read it may
        /// refresh entry TTLs (SPEC §9.5).
        ///
        /// Semantics of the operational fields mirror the §4 account gates and
        /// `check_detailed` headroom exactly:
        /// - `paused` is the policy's kill switch (`false` with no policy —
        ///   default-deny has nothing to pause).
        /// - `window_remaining` is global `window_cap - spent` on the *pruned*
        ///   ledger (expired entries never count), or `None` when the global cap
        ///   is disabled — including the no-policy case. Per-recipient override
        ///   headroom is recipient-targeted; use `check_detailed` for that.
        /// - `outside_active_window` evaluates the same bounds the §4 gate uses
        ///   (`false` with no policy or an unrestricted window).
        /// - `dms_grace_secs` reports the configured grace (zero when disabled),
        ///   and `heartbeat_expires_at` is the recorded heartbeat plus that grace
        ///   when both are nonzero.
        #[allow(clippy::must_use_candidate)] // public read surface
        pub fn status(env: Env) -> Status {
            status_snapshot(&env, env.ledger().timestamp())
        }

        /// Evaluates the operational snapshot at a caller-supplied unix timestamp.
        /// This additive read preserves the existing `status()` signature while
        /// allowing clients to project the heartbeat and active-window gates.
        ///
        /// `heartbeat_expired` follows the enforcement boundary: it becomes true
        /// strictly after `last_heartbeat + dms_grace_secs`. The expiry timestamp
        /// is `None` when grace is disabled or no heartbeat has been recorded.
        #[allow(clippy::must_use_candidate)] // public read surface
        pub fn status_at(env: Env, as_of: u64) -> Status {
            status_snapshot(&env, as_of)
        }

        /// Rolling-window consumption (`window_consumption`): live global
        /// window total and entry count, without a `check` simulation
        /// (issue #348).
        ///
        /// No auth, event-free. The ledger is loaded and pruned at the current
        /// ledger timestamp, so expired entries never count. With no policy
        /// installed it returns `{ total: 0, entries: 0 }` and never traps.
        ///
        /// Like every persistent read, a submitted call may refresh TTLs and
        /// incur rent (SPEC §9.5); simulation does not persist them.
        #[allow(clippy::must_use_candidate)] // public read surface
        pub fn window_consumption(env: Env) -> WindowConsumption {
            let Some(policy) = persist_get::<PolicyConfig>(&env, &DataKey::Policy) else {
                return WindowConsumption {
                    total: 0,
                    entries: 0,
                };
            };
            let now = env.ledger().timestamp();
            let (mut ledger, _) = load_window(&env);
            ledger.prune(now, policy.window_secs);
            WindowConsumption {
                total: ledger.total,
                entries: ledger.len(),
            }
        }

        /// Preflight / simulate a transfer (`check`): permissionless pre-flight
        /// of the asset-transfer decision path.
        ///
        /// Search aliases for SDK discoverability: "preflight", "simulate",
        /// `simulate_transfer`, `simulate-transfer`. These are documentation
        /// aliases only — the on-chain ABI is frozen as `check` (and
        /// `check_detailed`); there is no `simulate_transfer` entrypoint.
        ///
        /// Lets agents/SDKs simulate a transfer before signing. A submitted call
        /// may refresh persistent TTLs; simulation does not persist those rent
        /// bumps. Emits the same `auth_checked` event as an in-path decision.
        ///
        /// Permissionless by design: the verdict is derived from the same public
        /// policy and operational state exposed by `policy()`/`status()`, and it
        /// cannot influence contract state — this path only reads a snapshot,
        /// evaluates a local ledger copy, and emits an event. SPEC §7.5 records
        /// the disclosure analysis and the alternatives considered (issue #343).
        ///
        /// # Example
        ///
        /// Mirrors the live Phase-1 testnet invocation (permissionless read,
        /// simulation only; this account is DMS-frozen, so the honest answer
        /// today is blocked):
        ///
        /// ```text
        /// stellar contract invoke --id CAYJZT4XH5SWDXNR7MZJCCUBIDAT2KZDDUTZ7OZQEMKCPJGD4P3X4CU7 \
        ///   --network testnet --source-account guard_admin --send=no -- \
        ///   check --asset CBLQLJAG72M4XQRJMQHSKYIFVHQD7LNTNOQH2GRMCMBWMSLBSLTGTJC7 \
        ///   --to GDUYLFVFLVISVOM5FK5KTBA446VQQ7NBRRFMLNLKLISKL26LJGKUVRRX --amount 50
        /// # → {"Blocked":"heartbeat_expired"}
        /// ```
        #[allow(clippy::must_use_candidate)] // public read surface
        pub fn check(env: Env, asset: Address, to: Address, amount: i128) -> CheckResult {
            Self::check_detailed(env, asset, to, amount).result
        }

        /// Preflight / simulate a transfer with headroom (`check_detailed`):
        /// pre-flight decision plus current cap headroom for the targeted asset.
        /// Part of the `check` preflight / simulate alias family (documentation
        /// aliases only; the ABI is frozen — there is no `simulate_transfer`
        /// entrypoint).
        ///
        /// This path does not change spend accounting: it mutates a local ledger
        /// copy and emits exactly the same `auth_checked` event as `check`. A
        /// submitted call may refresh persistent TTLs; simulation does not persist
        /// those rent bumps. Like `check`, it is a permissionless, write-free read
        /// (SPEC §7.5).
        ///
        /// # Panics
        ///
        /// This function surfaces `DecisionInvariantViolation` if the policy
        /// engine returns no verdict for the single submitted preflight context.
        #[allow(clippy::must_use_candidate)] // public read surface
        pub fn check_detailed(env: Env, asset: Address, to: Address, amount: i128) -> CheckDetail {
            let call = transfer_context(&env, &asset, &to, amount);
            let Some(snapshot) = AuthSnapshot::load(&env) else {
                emit_auth(&env, false, Some(Error::NoPolicy), Some(&call), 0);
                return CheckDetail {
                    result: CheckResult::Blocked(Symbol::new(&env, Error::NoPolicy.reason())),
                    remaining_window: None,
                    per_tx_cap: None,
                    effective_per_tx_cap: None,
                    effective_window_cap: None,
                };
            };

            let AuthSnapshot {
                policy,
                admin_frozen,
                last_heartbeat,
                mut ledger,
                ..
            } = snapshot;
            let now = env.ledger().timestamp();
            let self_addr = env.current_contract_address();

            if policy.window_cap_enabled() || !policy.recipient_window_caps.is_empty() {
                ledger.prune(now, policy.window_secs);
            }

            let (remaining_window, per_tx_cap, effective_window_cap) =
                cap_metrics(&policy, &ledger, &to);
            let effective_per_tx_cap = effective_per_tx_cap(&policy, &asset);
            let verdicts = decide(
                &env,
                &self_addr,
                Some(&policy),
                &AccountState {
                    admin_frozen,
                    last_heartbeat,
                },
                &mut ledger,
                now,
                vec![&env, call.clone()],
            );
            let Some(verdict) = verdicts.first() else {
                panic_with_error!(&env, Error::DecisionInvariantViolation);
            };
            let result = match verdict {
                Decision::Allowed => {
                    emit_auth(&env, true, None, Some(&call), 0);
                    CheckResult::Allowed
                }
                Decision::Blocked(e) => {
                    emit_auth(&env, false, Some(*e), Some(&call), 0);
                    CheckResult::Blocked(Symbol::new(&env, e.reason()))
                }
            };
            CheckDetail {
                result,
                remaining_window,
                per_tx_cap,
                effective_per_tx_cap,
                effective_window_cap,
            }
        }

        /// Pre-flight a payment run without writing storage.
        ///
        /// Transfers are evaluated in order against a local copy of the rolling
        /// window ledger. An allowed transfer is staged before the next item is
        /// evaluated, so the returned verdicts match the all-or-nothing admission
        /// rules used by `__check_auth`. The local ledger is discarded afterwards.
        #[allow(clippy::must_use_candidate)]
        pub fn check_batch(
            env: Env,
            asset: Address,
            transfers: Vec<BatchTransfer>,
        ) -> BatchCheckResult {
            let mut contexts = Vec::new(&env);
            for transfer in transfers.iter() {
                contexts.push_back(transfer_context(
                    &env,
                    &asset,
                    &transfer.to,
                    transfer.amount,
                ));
            }
            let Some(snapshot) = AuthSnapshot::load(&env) else {
                let mut verdicts = Vec::new(&env);
                let mut index: u32 = 0;
                for context in contexts.iter() {
                    emit_auth(&env, false, Some(Error::NoPolicy), Some(&context), index);
                    index = index.saturating_add(1);
                    verdicts.push_back(CheckResult::Blocked(Symbol::new(
                        &env,
                        Error::NoPolicy.reason(),
                    )));
                }
                return BatchCheckResult {
                    verdicts,
                    admissible: false,
                };
            };

            let AuthSnapshot {
                policy,
                admin_frozen,
                last_heartbeat,
                mut ledger,
                ..
            } = snapshot;
            let now = env.ledger().timestamp();
            let self_addr = env.current_contract_address();
            let decisions = decide(
                &env,
                &self_addr,
                Some(&policy),
                &AccountState {
                    admin_frozen,
                    last_heartbeat,
                },
                &mut ledger,
                now,
                contexts.clone(),
            );
            let mut verdicts = Vec::new(&env);
            let mut admissible = true;
            let mut index: u32 = 0;
            for decision in &decisions {
                let context = contexts.get(index);
                let result = match decision {
                    Decision::Allowed => {
                        emit_auth(&env, true, None, context.as_ref(), index);
                        CheckResult::Allowed
                    }
                    Decision::Blocked(error) => {
                        admissible = false;
                        emit_auth(&env, false, Some(*error), context.as_ref(), index);
                        CheckResult::Blocked(Symbol::new(&env, error.reason()))
                    }
                };
                verdicts.push_back(result);
                index = index.saturating_add(1);
            }

            BatchCheckResult {
                verdicts,
                admissible,
            }
        }
    }

    /// Build the auth `Context` of a SAC `transfer` call for pre-flight checks.
    ///
    /// The synthetic context is a replica of the one the host hands
    /// `__check_auth` for the real transfer, so it must have the SAC's exact
    /// `transfer(from, to, amount)` shape with `from` = this guarded account
    /// (`env.current_contract_address()`), never the token address (issue
    /// #317). The decision table reads only `args[1]`/`args[2]` today; `args[0]`
    /// is pinned so the `from`-is-the-guarded-account validation (issue #10)
    /// can land without `check()` and `__check_auth` disagreeing.
    pub(crate) fn transfer_context(
        env: &Env,
        asset: &Address,
        to: &Address,
        amount: i128,
    ) -> Context {
        let mut args: soroban_sdk::Vec<Val> = soroban_sdk::Vec::new(env);
        // SAC `from`: the guarded account that would authorize this transfer.
        args.push_back(env.current_contract_address().into_val(env));
        args.push_back(to.clone().into_val(env));
        args.push_back(amount.into_val(env));
        Context::Contract(ContractContext {
            contract: asset.clone(),
            fn_name: Symbol::new(env, "transfer"),
            args,
        })
    }

    // ── Custom account enforcement (SPEC §7) ─────────────────────────────────
    //
    // The host calls `__check_auth` for every authorization this account must
    // approve. The account verifies the agent's Ed25519 signature over the
    // transaction auth payload, then evaluates the policy decision table over
    // every auth context. `Ok(())` approves; `Err` rejects the whole transaction.

    #[contractimpl]
    #[allow(clippy::needless_pass_by_value)] // trait + contract ABI require owned args
    impl CustomAccountInterface for PolicyEngine {
        type Signature = BytesN<64>;
        type Error = Error;

        fn __check_auth(
            env: Env,
            signature_payload: soroban_sdk::crypto::Hash<32>,
            signatures: Self::Signature,
            auth_contexts: soroban_sdk::Vec<Context>,
        ) -> Result<(), Error> {
            // 1. Agent key registered (initialize done).
            let agent: Option<BytesN<32>> = env.storage().instance().get(&DataKey::AgentPubkey);
            let Some(agent) = agent else {
                for i in 0..auth_contexts.len() {
                    emit_auth(
                        &env,
                        false,
                        Some(Error::NotInitialized),
                        auth_contexts.get(i).as_ref(),
                        i,
                    );
                }
                return Err(Error::NotInitialized);
            };

            // 2. Verify the agent's Ed25519 signature over the auth payload. The
            //    host crypto function traps the frame on a bad signature, so a
            //    wrong key can never reach policy evaluation. This ordering is a
            //    stated guarantee with named enforcing tests and a refactor
            //    warning in SPEC §10.2 — do not move a read above this call.
            let message: Bytes = signature_payload.into();
            env.crypto().ed25519_verify(&agent, &message, &signatures);

            // 3. Policy snapshot + gate evaluation over every context. The whole
            //    storage read set of an authorization happens here, in one place,
            //    exactly once per key — see the `AuthSnapshot` invariant.
            let Some(snapshot) = AuthSnapshot::load(&env) else {
                for i in 0..auth_contexts.len() {
                    emit_auth(
                        &env,
                        false,
                        Some(Error::NoPolicy),
                        auth_contexts.get(i).as_ref(),
                        i,
                    );
                }
                return Err(Error::NoPolicy);
            };

            let AuthSnapshot {
                policy,
                admin_frozen,
                last_heartbeat,
                window_persisted,
                mut ledger,
            } = snapshot;
            let now = env.ledger().timestamp();
            let self_addr = env.current_contract_address();

            // Lazy pruning must be committed, not just computed in memory
            // (issue #345). Prune once here so a protocol-only or otherwise
            // non-spending authorization still reports whether expired entries
            // were dropped. `decide` prunes again for its own decision path; the
            // second pass is a no-op at the same `now`.
            let pruned = ledger.prune(now, policy.window_secs);

            let verdicts = decide(
                &env,
                &self_addr,
                Some(&policy),
                &AccountState {
                    admin_frozen,
                    last_heartbeat,
                },
                &mut ledger,
                now,
                auth_contexts.clone(),
            );

            let mut all_passed = true;
            let mut first_error = None;
            for (i, v) in verdicts.iter().enumerate() {
                let Ok(context_index) = u32::try_from(i) else {
                    panic_with_error!(&env, Error::DecisionInvariantViolation);
                };
                match v {
                    Decision::Allowed => emit_auth(
                        &env,
                        true,
                        None,
                        auth_contexts.get(context_index).as_ref(),
                        context_index,
                    ),
                    Decision::Blocked(e) => {
                        all_passed = false;
                        if first_error.is_none() {
                            first_error = Some(*e);
                        }
                        emit_auth(
                            &env,
                            false,
                            Some(*e),
                            auth_contexts.get(context_index).as_ref(),
                            context_index,
                        );
                    }
                }
            }

            if all_passed {
                // 4. Persist window changes made by the decision.
                for &merge in &ledger.merges {
                    emit_window_merge(&env, merge);
                }
                let has_entries = ledger.len() > 0 || ledger_has_recipient_entries(&ledger);
                // Persist a pruning-only decision too: leaving expired entries in
                // storage makes every later authorization re-load and re-sum them
                // before pruning them again (issue #345). `save_ledger` is the
                // single write path for the window and also owns its TTL bump.
                if window_persisted || has_entries || pruned {
                    save_ledger(&env, &ledger);
                }
                Ok(())
            } else {
                match first_error {
                    Some(error) => Err(error),
                    None => panic_with_error!(&env, Error::DecisionInvariantViolation),
                }
            }
        }
    }
}

/// The Soroban custom-account contract type.
pub use policy_engine_type::PolicyEngine;
/// Generated typed client for invoking [`PolicyEngine`].
pub use policy_engine_type::PolicyEngineClient;

// ── Test utilities (exposed via `testutils` feature) ──────────────────────
/// Test-only access to the decision engine and Soroban helpers.
#[cfg(feature = "testutils")]
#[allow(clippy::must_use_candidate, clippy::len_without_is_empty)]
#[allow(missing_docs)] // Test-only helper re-exports are not contract API.
pub mod testutils {
    pub use crate::engine::{
        contains_addr, decide, parse_call, worst_case_transfer_policy, worst_case_transfer_target,
        AccountState, Decision,
    };
    pub use crate::types::policy_canonical_encoding;
    pub use crate::types::{
        CheckResult, DataKey, Error, PolicyConfig, PolicyRuleId, ProtocolRule, RecipientCap,
        RecipientWindowState, Status, ValidationOutcome, WindowState, MAX_ASSET_CAP_ENTRIES,
        MAX_AUTH_CONTEXTS, MAX_DMS_GRACE_SECS, MAX_POLICY_ASSETS, MAX_POLICY_PROTOCOLS,
        MAX_RECIPIENT_ENTRIES, MAX_WINDOW_SECS,
    };
    pub use crate::validate_config;
    pub use crate::window::Ledger;
    pub use soroban_sdk::auth::{Context, ContractContext};
    pub use soroban_sdk::{vec, Address, BytesN, Env, IntoVal, Symbol, TryFromVal, Val, Vec};
    fn has_exact_scval_fields(value: &soroban_sdk::xdr::ScVal, expected: &[&str]) -> bool {
        use soroban_sdk::xdr::ScVal;

        let ScVal::Map(Some(entries)) = value else {
            return false;
        };
        if entries.len() != expected.len() {
            return false;
        }
        let mut previous_key: Option<alloc::string::String> = None;
        for entry in entries.iter() {
            let ScVal::Symbol(symbol) = &entry.key else {
                return false;
            };
            let Ok(key) = symbol.to_utf8_string() else {
                return false;
            };
            if previous_key
                .as_deref()
                .is_some_and(|previous| previous >= key.as_str())
                || !expected.contains(&key.as_str())
            {
                return false;
            }
            previous_key = Some(key);
        }
        expected.iter().all(|field| {
            entries.iter().any(|entry| {
                matches!(
                    &entry.key,
                    ScVal::Symbol(symbol)
                        if symbol.to_utf8_string().is_ok_and(|key| key == *field)
                )
            })
        })
    }

    fn scval_field<'a>(
        value: &'a soroban_sdk::xdr::ScVal,
        field: &str,
    ) -> Option<&'a soroban_sdk::xdr::ScVal> {
        use soroban_sdk::xdr::ScVal;

        let ScVal::Map(Some(entries)) = value else {
            return None;
        };
        entries.iter().find_map(|entry| match &entry.key {
            ScVal::Symbol(symbol) if symbol.to_utf8_string().is_ok_and(|key| key == field) => {
                Some(&entry.val)
            }
            _ => None,
        })
    }

    fn scval_is_address(value: &soroban_sdk::xdr::ScVal) -> bool {
        use soroban_sdk::xdr::{ScAddress, ScVal};

        // `Address` only represents account and contract addresses. Other
        // `ScAddress` variants still convert to host objects, but not to
        // `AddressObject`, so a lazy `Vec::get` would abort on them.
        matches!(
            value,
            ScVal::Address(ScAddress::Account(_) | ScAddress::Contract(_))
        )
    }

    fn scval_is_bool(value: &soroban_sdk::xdr::ScVal) -> bool {
        use soroban_sdk::xdr::ScVal;

        matches!(value, ScVal::Bool(_))
    }

    fn scval_is_i128(value: &soroban_sdk::xdr::ScVal) -> bool {
        use soroban_sdk::xdr::ScVal;

        matches!(value, ScVal::I128(_))
    }

    /// `ProtocolRule::fns`'s two wire forms: `ScVal::Void` for `None`, a
    /// symbol vector for `Some`.
    fn scval_is_symbol_list_or_void(value: &soroban_sdk::xdr::ScVal) -> bool {
        use soroban_sdk::xdr::ScVal;

        match value {
            ScVal::Void => true,
            ScVal::Vec(Some(items)) => items.iter().all(|item| matches!(item, ScVal::Symbol(_))),
            _ => false,
        }
    }

    /// A `Vec<Address>` wire form whose every element is an address.
    ///
    /// The SDK converts vector elements *lazily*: `PolicyConfig::try_from_val`
    /// only checks that the field is a host vector, and each element is
    /// converted on `Vec::get` — where a mismatch aborts the process via
    /// `unwrap_optimized` on `ConversionError` rather than returning an error.
    /// Pinning element types here is therefore what keeps
    /// `validate_policy_config_scval`'s "without panicking" promise (a fuzz
    /// input with e.g. a bool in `assets` reached `contains_addr` and killed
    /// the libFuzzer process, whose abort-on-panic hook also defeats any
    /// `catch_unwind` in the target).
    fn scval_vec_is_addresses(value: &soroban_sdk::xdr::ScVal) -> bool {
        use soroban_sdk::xdr::ScVal;

        let ScVal::Vec(Some(items)) = value else {
            return false;
        };
        items.iter().all(scval_is_address)
    }

    fn policy_config_scval_has_safe_struct_shape(value: &soroban_sdk::xdr::ScVal) -> bool {
        use soroban_sdk::xdr::ScVal;

        const POLICY_FIELDS: &[&str] = &[
            "per_tx_cap",
            "window_secs",
            "window_cap",
            "assets",
            "asset_caps",
            "protocols",
            "recipients",
            "recipient_window_caps",
            "blocked_recipients",
            "allow_any_recipient",
            "active_from",
            "active_until",
            "paused",
            "dms_grace_secs",
            "protocol_calls_per_window",
        ];
        // `Vec<Address>` fields carry no per-element check at conversion time,
        // so their element types are pinned here (see `scval_vec_is_addresses`).
        const ADDRESS_LIST_FIELDS: &[&str] = &["assets", "recipients", "blocked_recipients"];
        if !has_exact_scval_fields(value, POLICY_FIELDS) {
            return false;
        }
        if !ADDRESS_LIST_FIELDS
            .iter()
            .all(|field| scval_field(value, field).is_some_and(scval_vec_is_addresses))
        {
            return false;
        }
        // The nested entry structs are also converted lazily on `Vec::get`, so
        // their exact field sets *and* field types are pinned here. The field
        // sets must match `AssetCap`/`ProtocolRule`/`RecipientCap` exactly: a
        // set that omits a real field (this check previously omitted `paused`)
        // admits maps the struct conversion then fails to build, aborting on
        // the same lazy `unwrap_optimized` path.
        let Some(ScVal::Vec(Some(asset_caps))) = scval_field(value, "asset_caps") else {
            return false;
        };
        if !asset_caps.iter().all(|cap| {
            has_exact_scval_fields(cap, &["asset", "paused", "per_tx_cap"])
                && scval_field(cap, "asset").is_some_and(scval_is_address)
                && scval_field(cap, "paused").is_some_and(scval_is_bool)
                && scval_field(cap, "per_tx_cap").is_some_and(scval_is_i128)
        }) {
            return false;
        }
        let Some(ScVal::Vec(Some(protocols))) = scval_field(value, "protocols") else {
            return false;
        };
        if !protocols.iter().all(|rule| {
            has_exact_scval_fields(rule, &["contract", "fns", "paused"])
                && scval_field(rule, "contract").is_some_and(scval_is_address)
                && scval_field(rule, "fns").is_some_and(scval_is_symbol_list_or_void)
                && scval_field(rule, "paused").is_some_and(scval_is_bool)
        }) {
            return false;
        }
        let Some(ScVal::Vec(Some(recipient_caps))) = scval_field(value, "recipient_window_caps")
        else {
            return false;
        };
        recipient_caps.iter().all(|cap| {
            has_exact_scval_fields(cap, &["recipient", "cap"])
                && scval_field(cap, "recipient").is_some_and(scval_is_address)
                && scval_field(cap, "cap").is_some_and(scval_is_i128)
        })
    }
    /// Decode and validate a host-provided policy `ScVal` without panicking.
    ///
    /// Conversion failures use the same stable error as policy validation.
    /// Call from a contract context so address self-entry checks match production.
    ///
    /// # Errors
    /// Returns `Error::InvalidConfig` when `ScVal` conversion or policy validation fails.
    pub fn validate_policy_config_scval(
        env: &Env,
        scval: &soroban_sdk::xdr::ScVal,
    ) -> Result<(), Error> {
        if !policy_config_scval_has_safe_struct_shape(scval) {
            return Err(Error::InvalidConfig);
        }
        let value = Val::try_from_val(env, scval).map_err(|_| Error::InvalidConfig)?;
        let config = PolicyConfig::try_from_val(env, &value).map_err(|_| Error::InvalidConfig)?;
        super::validate_config(env, &config)
    }
}
