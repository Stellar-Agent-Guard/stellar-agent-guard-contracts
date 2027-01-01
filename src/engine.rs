//! Decision engine (SPEC §4/§6). Pure policy evaluation over the auth
//! `Context`s the host hands to `__check_auth` — no storage access — so the
//! whole decision table is unit-testable. `decide` reads no storage, ledger
//! clock, invocation metadata, or other ambient host state: its verdicts are
//! determined by its explicit policy/state/window/time/context inputs and the
//! stable `Env` value conversions used to interpret auth arguments. It mutates
//! only the supplied in-memory rolling-window ledger.

use crate::types::{AssetCap, Error, ParsedCall, PolicyConfig};
use crate::window::Ledger;
use soroban_sdk::auth::{Context, ContractContext};
use soroban_sdk::{Address, Env, Symbol, TryFromVal, Val, Vec};

/// Account-level state the account gates (SPEC §4 rows 1–2) are evaluated against.
pub struct AccountState {
    /// Admin-initiated freeze flag (`AdminFrozen`).
    pub admin_frozen: bool,
    /// Unix seconds of the last agent heartbeat; `0` = never.
    pub last_heartbeat: u64,
}

/// Verdict for one authorization context.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Context admitted.
    Allowed,
    /// Failing reason.
    Blocked(Error),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// The ordered denial gates for a SAC transfer.
pub(crate) enum AssetTransferGate {
    /// Asset-level pause.
    AssetPaused,
    /// Positive amount validation.
    PositiveAmount,
    /// Recipient denylist.
    RecipientNotBlocked,
    /// Recipient allowlist and escape hatch.
    RecipientAllowed,
    /// Effective per-transaction cap.
    PerTxCap,
    /// Global and per-recipient rolling caps.
    WindowCap,
}

const ASSET_TRANSFER_DENIAL_PRECEDENCE: [AssetTransferGate; 6] = [
    AssetTransferGate::AssetPaused,
    AssetTransferGate::PositiveAmount,
    AssetTransferGate::RecipientNotBlocked,
    AssetTransferGate::RecipientAllowed,
    AssetTransferGate::PerTxCap,
    AssetTransferGate::WindowCap,
];

#[cfg(test)]
/// Gate identities recorded by the test-only decision trace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DecisionGate {
    TooManyAuthContexts,
    AdminFrozen,
    PolicyPresent,
    DeadManSwitch,
    Paused,
    ActiveWindow,
    Classified,
    SelfFunction,
    CreateContract,
    UnknownContract,
    AssetFunction,
    Transfer(AssetTransferGate),
    ProtocolAllowed,
    ProtocolFunctionAllowed,
    ProtocolRateLimit,
    Allowed,
}

#[cfg(test)]
/// Per-context gates observed while running the production decision evaluator.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct DecisionTrace {
    /// Ordered gate sequence for each evaluated context.
    pub(crate) contexts: alloc::vec::Vec<alloc::vec::Vec<DecisionGate>>,
}

#[cfg(test)]
impl DecisionTrace {
    fn start_context(&mut self) {
        self.contexts.push(alloc::vec::Vec::new());
    }

    fn push(&mut self, gate: DecisionGate) {
        if let Some(context) = self.contexts.last_mut() {
            context.push(gate);
        }
    }
}

macro_rules! trace_context {
    ($trace:ident) => {
        #[cfg(test)]
        if let Some(trace) = $trace.as_deref_mut() {
            trace.start_context();
        }
    };
}

macro_rules! trace_gate {
    ($trace:ident, $gate:expr) => {
        #[cfg(test)]
        if let Some(trace) = $trace.as_deref_mut() {
            trace.push($gate);
        }
    };
}

/// Return advisory cap metrics from an already-loaded ledger for a specific
/// recipient. If the recipient has a per-recipient window override, the
/// effective cap and remaining headroom use that recipient's ledger;
/// otherwise the global ledger and cap are used.
pub fn cap_metrics(
    policy: &PolicyConfig,
    ledger: &Ledger,
    recipient: &Address,
) -> (Option<i128>, Option<i128>, Option<i128>) {
    let window_cap = effective_window_cap(policy, recipient);
    let per_tx_cap = policy.per_tx_cap_enabled().then_some(policy.per_tx_cap);
    let tracked_total = if has_recipient_window_cap(policy, recipient) {
        ledger.recipient_total(recipient)
    } else {
        ledger.total
    };
    let remaining = window_cap.map(|cap| cap.saturating_sub(tracked_total).max(0));
    (remaining, per_tx_cap, window_cap)
}

/// Global remaining window headroom for a policy: the rolling `window_cap`
/// minus the (already pruned) global ledger total, or `None` when the global
/// cap is disabled. This is the no-recipient branch of [`cap_metrics`], so
/// `status().window_remaining` always agrees with the `remaining_window` a
/// `check_detailed` call reports for a recipient without a per-recipient
/// override. Per-recipient headroom stays recipient-targeted and is not
/// reflected here (a global status has no recipient to project for).
#[allow(clippy::must_use_candidate)]
pub fn global_window_remaining(policy: &PolicyConfig, ledger: &Ledger) -> Option<i128> {
    let remaining = policy.window_cap.saturating_sub(ledger.total).max(0);
    policy.window_cap_enabled().then_some(remaining)
}

/// Overflow-checked three-term running sum for a rolling-window projection:
/// `base + staged + amount`.
///
/// Window totals are `i128`, caps are validated `>= 0`, and individual amounts
/// are validated `> 0`, but nothing stops a crafted amount (or an accumulated
/// total) from pushing the running sum past `i128::MAX`. The release profile
/// sets `overflow-checks = true` under `panic = "abort"`, so a raw `+` there
/// would be an accidental trap — which CONTRIBUTING rule 1 forbids on the
/// authorization path. `checked_add` turns that case into an explicit `None`;
/// the caller maps `None` to the stable `WindowCapExceeded` error (a sum that
/// exceeds `i128` necessarily exceeds any `i128` cap).
fn checked_window_projection(base: i128, staged: i128, amount: i128) -> Option<i128> {
    base.checked_add(staged)?.checked_add(amount)
}

/// Evaluate dead-man switch health given current timestamp, last heartbeat, and policy config.
pub fn dms_health(
    now: u64,
    last_heartbeat: u64,
    policy: &PolicyConfig,
) -> crate::types::DmsHealthStatus {
    if policy.dms_grace_secs == 0 {
        return crate::types::DmsHealthStatus::Ok;
    }
    if last_heartbeat == 0 {
        return crate::types::DmsHealthStatus::Expired;
    }
    let elapsed = now.saturating_sub(last_heartbeat);
    if elapsed > policy.dms_grace_secs {
        return crate::types::DmsHealthStatus::Expired;
    }
    let warn_threshold = policy
        .dms_grace_secs
        .saturating_mul(crate::types::DMS_WARN_THRESHOLD_PERCENT)
        / 100;
    if elapsed >= warn_threshold {
        crate::types::DmsHealthStatus::Warn
    } else {
        crate::types::DmsHealthStatus::Ok
    }
}

// ── Small contains helpers (soroban Vec has no `contains`) ───────────────

/// Whether `a` is in `list` (soroban `Vec` has no `contains`).
#[allow(clippy::must_use_candidate)]
pub fn contains_addr(list: &Vec<Address>, a: &Address) -> bool {
    for i in 0..list.len() {
        if let Some(x) = list.get(i) {
            if &x == a {
                return true;
            }
        }
    }
    false
}

fn contains_sym(list: &Vec<Symbol>, s: &Symbol) -> bool {
    for i in 0..list.len() {
        if let Some(x) = list.get(i) {
            if &x == s {
                return true;
            }
        }
    }
    false
}

fn protocol_function_allowed(fns: Option<&Vec<Symbol>>, fname: &Symbol) -> bool {
    fns.is_none_or(|fns| contains_sym(fns, fname))
}

// ── Worst-case decision-path fixtures (issue #118) ───────────────────────
//
// The recipient checks in `decide` are the only place the engine does work
// proportional to a policy list length, and SPEC §8 caps every one of those
// lists at `MAX_RECIPIENT_ENTRIES`. That makes the cost boundable: build the
// lists at exactly the documented maximum, and the decision path can be
// measured at its true worst case rather than at some arbitrary list size.
//
// Gated out of the shipped wasm: they exist only so `benches/` and the unit
// test can drive the *identical* scenario behind the number SPEC §6.2 quotes
// (issue #118 asks for one harness, not two that can drift).

/// Namespace tag for a synthetic address family (see [`worst_case_transfer_policy`]).
#[cfg(any(test, feature = "testutils"))]
const WC_RECIPIENTS: u8 = 1;
/// Namespace tag for the `blocked_recipients` family.
#[cfg(any(test, feature = "testutils"))]
const WC_BLOCKED: u8 = 2;
/// Namespace tag for the transfer destination, absent from both lists.
#[cfg(any(test, feature = "testutils"))]
const WC_TARGET: u8 = 3;

/// A contract address in the `tag` family, `index` of the way through it.
/// Distinct tags yield disjoint addresses, so the recipient allowlist and the
/// recipient denylist stay disjoint as SPEC §8 requires.
#[cfg(any(test, feature = "testutils"))]
pub fn worst_case_addr(env: &Env, tag: u8, index: u8) -> Address {
    use soroban_sdk::xdr::{ContractId, Hash, ScAddress};
    let mut hash = [0u8; 32];
    hash[0] = tag;
    hash[1..].fill(index);
    let sc = ScAddress::Contract(ContractId(Hash(hash)));
    let Ok(addr) = Address::try_from_val(env, &sc) else {
        panic!("worst-case fixture address must decode");
    };
    addr
}

/// The policy whose decision path is the documented worst case (SPEC §6.2).
///
/// Every recipient list `set_policy` will accept is filled to exactly
/// [`crate::types::MAX_RECIPIENT_ENTRIES`], and the returned transfer
/// destination is deliberately in **none** of them:
///
/// - `allow_any_recipient == false` — the expensive case. `decide` scans
///   `blocked_recipients` (§6.2 rule 2), then `recipients` (rule 3), and
///   misses on the *last* element of each: a full sweep of both lists, with no
///   early exit. This is what the escape hatch buys you.
/// - `allow_any_recipient == true` — the cheap case. Rule 3 is skipped, so
///   only the denylist is swept before the caps and window are applied. This
///   is the case the escape hatch actually costs.
///
/// The two recipient lists use disjoint address families because SPEC §8
/// rejects a destination that is both explicitly allowed and explicitly denied.
///
/// # Panics
///
/// If `MAX_RECIPIENT_ENTRIES` ever exceeded 256 entries the per-list index
/// would no longer fit the synthetic address family. That is a test-fixture
/// invariant, not a policy error: aliasing indices would silently shorten the
/// measured sweep and understate the worst case, so it fails loudly instead.
#[cfg(any(test, feature = "testutils"))]
#[must_use]
pub fn worst_case_transfer_policy(env: &Env, allow_any_recipient: bool) -> PolicyConfig {
    let n = crate::types::MAX_RECIPIENT_ENTRIES;
    let mut recipients = Vec::new(env);
    let mut blocked_recipients = Vec::new(env);
    for i in 0..n {
        // Two indices that alias would silently shorten the measured sweep and
        // understate the worst case, so a bound that no longer fits fails
        // loudly instead.
        let Ok(index) = u8::try_from(i) else {
            panic!("MAX_RECIPIENT_ENTRIES must fit in a u8 index");
        };
        recipients.push_back(worst_case_addr(env, WC_RECIPIENTS, index));
        blocked_recipients.push_back(worst_case_addr(env, WC_BLOCKED, index));
    }
    PolicyConfig {
        per_tx_cap: 0,
        window_secs: 86_400,
        // A cap and a window are on, so the measured path also pays for the
        // §6.2 rule-5 window evaluation the escape-on case must still run.
        window_cap: 1_000,
        assets: {
            let mut assets = Vec::new(env);
            assets.push_back(worst_case_addr(env, WC_RECIPIENTS, 0));
            assets
        },
        protocols: Vec::new(env),
        recipients,
        recipient_window_caps: Vec::new(env),
        blocked_recipients,
        asset_caps: Vec::new(env),
        allow_any_recipient,
        active_from: 0,
        active_until: 0,
        paused: false,
        dms_grace_secs: 0,
        protocol_calls_per_window: 0,
    }
}

/// The transfer destination the worst-case policy admits only under the escape
/// hatch — absent from `recipients` and from `blocked_recipients`.
#[cfg(any(test, feature = "testutils"))]
#[must_use]
pub fn worst_case_transfer_target(env: &Env) -> Address {
    worst_case_addr(env, WC_TARGET, 0)
}

#[allow(clippy::must_use_candidate)]
fn recipient_override_cap(cfg: &PolicyConfig, recipient: &Address) -> Option<i128> {
    for i in 0..cfg.recipient_window_caps.len() {
        if let Some(rc) = cfg.recipient_window_caps.get(i) {
            if &rc.recipient == recipient && rc.cap > 0 {
                return Some(rc.cap);
            }
        }
    }
    None
}

#[allow(clippy::must_use_candidate)]
fn has_recipient_window_cap(cfg: &PolicyConfig, recipient: &Address) -> bool {
    recipient_override_cap(cfg, recipient).is_some()
}

#[allow(clippy::must_use_candidate)]
fn effective_window_cap(cfg: &PolicyConfig, recipient: &Address) -> Option<i128> {
    recipient_override_cap(cfg, recipient)
        .or_else(|| cfg.window_cap_enabled().then_some(cfg.window_cap))
}

/// Effective per-transaction cap for `asset`: a per-asset override when
/// present, otherwise the global `per_tx_cap`. Returns `None` when no cap
/// applies.
#[allow(clippy::must_use_candidate)]
pub fn effective_per_tx_cap(cfg: &PolicyConfig, asset: &Address) -> Option<i128> {
    per_tx_cap_with_override(cfg, find_asset_cap(cfg, asset).as_ref())
}

fn find_asset_cap(cfg: &PolicyConfig, asset: &Address) -> Option<AssetCap> {
    cfg.asset_caps.iter().find(|cap| &cap.asset == asset)
}

fn per_tx_cap_with_override(cfg: &PolicyConfig, asset_cap: Option<&AssetCap>) -> Option<i128> {
    match asset_cap {
        Some(cap) => (cap.per_tx_cap > 0).then_some(cap.per_tx_cap),
        None => cfg.per_tx_cap_enabled().then_some(cfg.per_tx_cap),
    }
}

// ── Context parsing (SPEC §6) ────────────────────────────────────────────

/// Classifies one auth context into a [`ParsedCall`] (SPEC §6); test-only entry point.
///
/// Symbols are host-allocated objects, so this test entry point builds the two
/// constant asset function names per call; the production `decide` path builds
/// them once per authorization check and reuses them across contexts (issue #298).
#[cfg(any(test, feature = "testutils"))]
#[allow(clippy::must_use_candidate)]
pub fn parse_call(env: &Env, self_addr: &Address, ctx: &Context, cfg: &PolicyConfig) -> ParsedCall {
    let fn_transfer = Symbol::new(env, "transfer");
    let fn_transfer_from = Symbol::new(env, "transfer_from");
    parse_call_with_symbols(env, self_addr, ctx, cfg, &fn_transfer, &fn_transfer_from)
}

/// True when a raw SAC party field decodes to the guarded account itself.
#[allow(clippy::must_use_candidate)]
fn is_self_party(env: &Env, self_addr: &Address, val: Val) -> bool {
    Address::try_from_val(env, &val).is_ok_and(|party| &party == self_addr)
}

#[allow(clippy::must_use_candidate)]
fn parse_call_with_symbols(
    env: &Env,
    self_addr: &Address,
    ctx: &Context,
    cfg: &PolicyConfig,
    fn_transfer: &Symbol,
    fn_transfer_from: &Symbol,
) -> ParsedCall {
    match ctx {
        Context::Contract(ContractContext {
            contract,
            fn_name,
            args,
        }) => {
            if contract == self_addr {
                return ParsedCall::SelfCall {
                    fname: fn_name.clone(),
                };
            }
            let is_asset = contains_addr(&cfg.assets, contract);
            let is_protocol = cfg.protocols.iter().any(|r| r.contract == *contract);

            if is_asset && (fn_name == fn_transfer || fn_name == fn_transfer_from) {
                let (to_idx, amt_idx) = if fn_name == fn_transfer {
                    (1u32, 2u32)
                } else {
                    (2u32, 3u32)
                };
                // Exact arity required: transfer = 3 args, transfer_from = 4 args.
                // Extra trailing args or short arg lists are rejected -- we do not
                // partially parse a call whose effective meaning we do not fully
                // understand (SPEC section 6.2). Falling through to Unknown = default deny.
                let expected_arity: u32 = if fn_name == fn_transfer { 3 } else { 4 };
                if args.len() != expected_arity {
                    return ParsedCall::Unknown {
                        contract: contract.clone(),
                        fname: fn_name.clone(),
                    };
                }
                // Party binding (issue #10, SEP-41 ordering):
                //   - `transfer(from, to, amount)`: the guarded account must be
                //     the `from` party (args[0]).
                //   - `transfer_from(spender, from, to, amount)`: the guarded
                //     account must be the `spender` (args[0]); `from` (args[1])
                //     is the holder whose allowance the guard spends and must
                //     decode to an `Address`.
                // A mismatch is not a partially-understood SAC transfer, so it
                // falls through to Unknown/default-deny.
                let parties_ok = if fn_name == fn_transfer_from {
                    args.get(0u32)
                        .is_some_and(|spender| is_self_party(env, self_addr, spender))
                        && args
                            .get(1u32)
                            .is_some_and(|from| Address::try_from_val(env, &from).is_ok())
                } else {
                    args.get(0u32)
                        .is_some_and(|from| is_self_party(env, self_addr, from))
                };
                if !parties_ok {
                    return ParsedCall::Unknown {
                        contract: contract.clone(),
                        fname: fn_name.clone(),
                    };
                }
                let to_val = args.get(to_idx);
                let amt_val = args.get(amt_idx);
                if let (Some(to_val), Some(amt_val)) = (to_val, amt_val) {
                    let to = Address::try_from_val(env, &to_val);
                    let amount = i128::try_from_val(env, &amt_val);
                    if let (Ok(to), Ok(amount)) = (to, amount) {
                        return ParsedCall::AssetTransfer {
                            asset: contract.clone(),
                            to,
                            amount,
                        };
                    }
                }
                // Malformed SAC args: default deny.
                return ParsedCall::Unknown {
                    contract: contract.clone(),
                    fname: fn_name.clone(),
                };
            }
            if is_asset {
                return ParsedCall::AssetOther {
                    asset: contract.clone(),
                    fname: fn_name.clone(),
                };
            }
            if is_protocol {
                return ParsedCall::Protocol {
                    contract: contract.clone(),
                    fname: fn_name.clone(),
                };
            }
            ParsedCall::Unknown {
                contract: contract.clone(),
                fname: fn_name.clone(),
            }
        }
        Context::CreateContractHostFn(_) | Context::CreateContractWithCtorHostFn(_) => {
            ParsedCall::CreateContract
        }
    }
}

// ── Decision ─────────────────────────────────────────────────────────────

struct AccountGates<'a> {
    policy: Option<&'a PolicyConfig>,
    state: &'a AccountState,
    now: u64,
}

/// Evaluates the SPEC §4 decision table over every auth context, returning one
/// [`Decision`] per context. The result is deterministic for the same `Env`
/// value semantics, guarded address, policy snapshot, account-state snapshot,
/// initial window ledger, explicit `now`, and ordered auth contexts. This
/// function performs no storage, ledger-clock, or invocation-metadata reads;
/// callers supply those snapshots. It may prune the supplied in-memory ledger
/// and commits staged admissions only when every context is allowed.
/// Oversized batches return one aggregate blocking decision before any context
/// is evaluated.
#[allow(clippy::needless_pass_by_value, clippy::too_many_lines)] // by-value host Vec avoids slice/coercion limits
pub fn decide(
    env: &Env,
    self_addr: &Address,
    policy: Option<&PolicyConfig>,
    state: &AccountState,
    ledger: &mut Ledger,
    now: u64,
    contexts: soroban_sdk::Vec<Context>,
) -> alloc::vec::Vec<Decision> {
    decide_inner(
        env,
        self_addr,
        AccountGates { policy, state, now },
        ledger,
        contexts,
        #[cfg(test)]
        None,
    )
}

#[cfg(test)]
/// Runs the production evaluator while collecting a test-only gate trace.
pub(crate) fn decide_traced(
    env: &Env,
    self_addr: &Address,
    policy: Option<&PolicyConfig>,
    state: &AccountState,
    ledger: &mut Ledger,
    now: u64,
    contexts: soroban_sdk::Vec<Context>,
) -> (alloc::vec::Vec<Decision>, DecisionTrace) {
    let mut trace = DecisionTrace::default();
    let decisions = decide_inner(
        env,
        self_addr,
        AccountGates { policy, state, now },
        ledger,
        contexts,
        Some(&mut trace),
    );
    (decisions, trace)
}

#[allow(clippy::needless_pass_by_value, clippy::too_many_lines)] // by-value host Vec avoids slice/coercion limits
fn decide_inner(
    env: &Env,
    self_addr: &Address,
    gates: AccountGates<'_>,
    ledger: &mut Ledger,
    contexts: soroban_sdk::Vec<Context>,
    #[cfg(test)] mut trace: Option<&mut DecisionTrace>,
) -> alloc::vec::Vec<Decision> {
    let AccountGates { policy, state, now } = gates;
    let mut verdicts = alloc::vec::Vec::new();

    if contexts.len() as usize > crate::types::MAX_AUTH_CONTEXTS {
        trace_context!(trace);
        trace_gate!(trace, DecisionGate::TooManyAuthContexts);
        verdicts.push(Decision::Blocked(Error::TooManyAuthContexts));
        return verdicts;
    }

    if state.admin_frozen {
        for _ in 0..contexts.len() {
            trace_context!(trace);
            trace_gate!(trace, DecisionGate::AdminFrozen);
            verdicts.push(Decision::Blocked(Error::AdminFrozen));
        }
        return verdicts;
    }

    let Some(cfg) = policy else {
        for _ in 0..contexts.len() {
            trace_context!(trace);
            trace_gate!(trace, DecisionGate::AdminFrozen);
            trace_gate!(trace, DecisionGate::PolicyPresent);
            verdicts.push(Decision::Blocked(Error::NoPolicy));
        }
        return verdicts;
    };

    let account_error = if cfg.dms_enabled()
        && state.last_heartbeat != 0
        && now.saturating_sub(state.last_heartbeat) > cfg.dms_grace_secs
    {
        Some(Error::HeartbeatExpired)
    } else if cfg.paused {
        Some(Error::Paused)
    } else if (cfg.active_from != 0 && now < cfg.active_from)
        || (cfg.active_until != 0 && now > cfg.active_until)
    {
        Some(Error::OutsideActiveWindow)
    } else {
        None
    };

    if let Some(e) = account_error {
        for _ in 0..contexts.len() {
            trace_context!(trace);
            trace_gate!(trace, DecisionGate::AdminFrozen);
            trace_gate!(trace, DecisionGate::PolicyPresent);
            if e == Error::HeartbeatExpired {
                trace_gate!(trace, DecisionGate::DeadManSwitch);
            } else {
                trace_gate!(trace, DecisionGate::DeadManSwitch);
                if e == Error::Paused {
                    trace_gate!(trace, DecisionGate::Paused);
                } else {
                    trace_gate!(trace, DecisionGate::Paused);
                    trace_gate!(trace, DecisionGate::ActiveWindow);
                }
            }
            verdicts.push(Decision::Blocked(e));
        }
        return verdicts;
    }

    // ── Per-context rules (SPEC §6) ──────────────────────────────────────
    // Window: prune expired entries once up front, then check every transfer
    // against the running total (current total + amounts already admitted in
    // this request). Admission is staged and committed only after every
    // context passes. Per-recipient overrides run alongside the global window.
    // Protocol call rate limiting uses the same lazy pruning semantics.
    if cfg.window_cap_enabled()
        || !cfg.recipient_window_caps.is_empty()
        || cfg.protocol_calls_enabled()
    {
        ledger.prune(now, cfg.window_secs);
    }
    let mut pending: i128 = 0;
    let mut admission: Vec<crate::types::SpendEntry> = Vec::new(env);
    // Running per-recipient totals staged in this request. Parallel Vecs keep
    // iteration deterministic and avoid pulling `Map` into the pure engine.
    let mut pending_recipients: Vec<Address> = Vec::new(env);
    let mut pending_recipient_amounts: Vec<i128> = Vec::new(env);
    let mut pending_protocol_calls: u32 = 0;
    let mut all_passed = true;
    // Constant function names are host-allocated symbols: build them once for
    // the whole authorization check rather than once per context (#298).
    let fn_transfer = Symbol::new(env, "transfer");
    let fn_transfer_from = Symbol::new(env, "transfer_from");

    for ctx in contexts.iter() {
        trace_context!(trace);
        trace_gate!(trace, DecisionGate::AdminFrozen);
        trace_gate!(trace, DecisionGate::PolicyPresent);
        trace_gate!(trace, DecisionGate::DeadManSwitch);
        trace_gate!(trace, DecisionGate::Paused);
        trace_gate!(trace, DecisionGate::ActiveWindow);
        trace_gate!(trace, DecisionGate::Classified);
        let call =
            parse_call_with_symbols(env, self_addr, &ctx, cfg, &fn_transfer, &fn_transfer_from);
        let ctx_decision = match call {
            ParsedCall::SelfCall { fname } => {
                // SPEC §6.1: the fixed self-call allowlist. `self_lock` is a
                // capability *reduction* (it only sets `AdminFrozen`), so it is
                // safe to admit inside the policy engine: a runaway agent can
                // stop itself, but the lock is reversible only by the admin.
                if fname == Symbol::new(env, "heartbeat") || fname == Symbol::new(env, "self_lock")
                {
                    trace_gate!(trace, DecisionGate::Allowed);
                    Decision::Allowed
                } else {
                    trace_gate!(trace, DecisionGate::SelfFunction);
                    Decision::Blocked(Error::SelfFunctionNotAllowed)
                }
            }
            ParsedCall::CreateContract => {
                trace_gate!(trace, DecisionGate::CreateContract);
                Decision::Blocked(Error::CreateContractNotAllowed)
            }
            ParsedCall::Unknown { .. } => {
                trace_gate!(trace, DecisionGate::UnknownContract);
                Decision::Blocked(Error::UnknownContract)
            }
            ParsedCall::AssetOther { asset, .. } => {
                trace_gate!(trace, DecisionGate::AssetFunction);
                if find_asset_cap(cfg, &asset).is_some_and(|cap| cap.paused) {
                    Decision::Blocked(Error::AssetNotAllowed)
                } else {
                    Decision::Blocked(Error::AssetFnNotAllowed)
                }
            }
            ParsedCall::AssetTransfer { asset, to, amount } => {
                // Reuse the override for both asset gates.
                let asset_cap = find_asset_cap(cfg, &asset);
                let mut recip_cap = None;
                let mut staged_recip: i128 = 0;
                let mut staged_idx: Option<u32> = None;
                let denial = ASSET_TRANSFER_DENIAL_PRECEDENCE.iter().find_map(|gate| {
                    trace_gate!(trace, DecisionGate::Transfer(*gate));
                    match gate {
                        AssetTransferGate::AssetPaused => asset_cap
                            .as_ref()
                            .is_some_and(|cap| cap.paused)
                            .then_some(Error::AssetNotAllowed),
                        AssetTransferGate::PositiveAmount => {
                            (amount <= 0).then_some(Error::InvalidAmount)
                        }
                        AssetTransferGate::RecipientNotBlocked => {
                            contains_addr(&cfg.blocked_recipients, &to)
                                .then_some(Error::RecipientBlocked)
                        }
                        AssetTransferGate::RecipientAllowed => (!cfg.allow_any_recipient
                            && !contains_addr(&cfg.recipients, &to))
                        .then_some(Error::RecipientNotAllowed),
                        AssetTransferGate::PerTxCap => {
                            per_tx_cap_with_override(cfg, asset_cap.as_ref())
                                .is_some_and(|cap| amount > cap)
                                .then_some(Error::PerTxCapExceeded)
                        }
                        AssetTransferGate::WindowCap => {
                            // Window projections are read-only until the transfer
                            // passes all gates. Cumulative sums are overflow-checked.
                            recip_cap = recipient_override_cap(cfg, &to);
                            if recip_cap.is_some() {
                                for i in 0..pending_recipients.len() {
                                    if let Some(r) = pending_recipients.get(i) {
                                        if r == to {
                                            staged_idx = Some(i);
                                            staged_recip =
                                                pending_recipient_amounts.get(i).unwrap_or(0);
                                            break;
                                        }
                                    }
                                }
                            }
                            // Cumulative against the current windows: existing totals +
                            // amounts staged earlier in this same request. The sums are
                            // overflow-checked (`None` = would exceed `i128`).
                            let global_projected =
                                checked_window_projection(ledger.total, pending, amount);
                            let recip_projected = checked_window_projection(
                                ledger.recipient_total(&to),
                                staged_recip,
                                amount,
                            );
                            let global_over = cfg.window_cap_enabled()
                                && match global_projected {
                                    Some(projected) => projected > cfg.window_cap,
                                    None => true,
                                };
                            let recip_over = match recip_cap {
                                Some(cap) => match recip_projected {
                                    Some(projected) => projected > cap,
                                    None => true,
                                },
                                None => false,
                            };
                            (global_over || recip_over).then_some(Error::WindowCapExceeded)
                        }
                    }
                });
                if let Some(error) = denial {
                    Decision::Blocked(error)
                } else {
                    // Staging happens only after the ordered checks pass.
                    if cfg.window_cap_enabled() {
                        pending = pending.saturating_add(amount);
                        admission.push_back(crate::types::SpendEntry { ts: now, amount });
                    }
                    if recip_cap.is_some() {
                        let next = staged_recip.saturating_add(amount);
                        if let Some(idx) = staged_idx {
                            pending_recipient_amounts.set(idx, next);
                        } else {
                            pending_recipients.push_back(to.clone());
                            pending_recipient_amounts.push_back(next);
                        }
                    }
                    trace_gate!(trace, DecisionGate::Allowed);
                    Decision::Allowed
                }
            }
            ParsedCall::Protocol { contract, fname } => {
                let mut found = false;
                let mut paused = false;
                let mut fn_ok = true;
                for i in 0..cfg.protocols.len() {
                    if let Some(rule) = cfg.protocols.get(i) {
                        if rule.contract == contract {
                            found = true;
                            paused = rule.paused;
                            fn_ok = protocol_function_allowed(rule.fns.as_ref(), &fname);
                            break;
                        }
                    }
                }
                trace_gate!(trace, DecisionGate::ProtocolAllowed);
                if !found || paused {
                    Decision::Blocked(Error::ProtocolNotAllowed)
                } else if !fn_ok {
                    trace_gate!(trace, DecisionGate::ProtocolFunctionAllowed);
                    Decision::Blocked(Error::FunctionNotAllowed)
                } else if cfg.protocol_calls_enabled() {
                    trace_gate!(trace, DecisionGate::ProtocolFunctionAllowed);
                    trace_gate!(trace, DecisionGate::ProtocolRateLimit);
                    // Protocol call rate limiting: check if admitting this call
                    // would exceed the per-window cap.
                    let projected_calls = ledger
                        .protocol_call_total
                        .saturating_add(pending_protocol_calls)
                        .saturating_add(1);
                    if projected_calls > cfg.protocol_calls_per_window {
                        Decision::Blocked(Error::ProtocolCallRateExceeded)
                    } else {
                        pending_protocol_calls = pending_protocol_calls.saturating_add(1);
                        trace_gate!(trace, DecisionGate::Allowed);
                        Decision::Allowed
                    }
                } else {
                    trace_gate!(trace, DecisionGate::ProtocolFunctionAllowed);
                    trace_gate!(trace, DecisionGate::Allowed);
                    Decision::Allowed
                }
            }
        };

        if let Decision::Blocked(_) = &ctx_decision {
            all_passed = false;
        }
        verdicts.push(ctx_decision);
    }

    // ── Commit staged window admissions (all contexts admissible) ────────
    if all_passed {
        for e in admission.iter() {
            ledger.admit(e.ts, e.amount);
        }
        for i in 0..pending_recipients.len() {
            if let (Some(recipient), Some(amount)) =
                (pending_recipients.get(i), pending_recipient_amounts.get(i))
            {
                ledger.admit_for_recipient(env, now, recipient, amount);
            }
        }
        for _ in 0..pending_protocol_calls {
            ledger.admit_protocol_call(now);
        }
    }

    verdicts
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{
        AssetCap, ProtocolRule, RecipientCap, MAX_AUTH_CONTEXTS, MAX_WINDOW_ENTRIES,
    };
    use soroban_sdk::{auth::ContractContext, vec, Address, Env, IntoVal, Symbol, Val, Vec};

    fn addr(env: &Env, n: u8) -> Address {
        use soroban_sdk::xdr::{ContractId, Hash, ScAddress};
        let sc = ScAddress::Contract(ContractId(Hash([n; 32])));
        Address::try_from_val(env, &sc).unwrap()
    }

    fn base_policy(env: &Env) -> PolicyConfig {
        PolicyConfig {
            per_tx_cap: 0,
            window_secs: 86_400,
            window_cap: 0,
            assets: vec![env, addr(env, 1)],
            protocols: Vec::new(env),
            recipients: vec![env, addr(env, 2)],
            recipient_window_caps: Vec::new(env),
            blocked_recipients: Vec::new(env),
            asset_caps: Vec::new(env),
            allow_any_recipient: false,
            active_from: 0,
            active_until: 0,
            paused: false,
            dms_grace_secs: 0,
            protocol_calls_per_window: 0,
        }
    }

    fn alive() -> AccountState {
        AccountState {
            admin_frozen: false,
            last_heartbeat: 0,
        }
    }

    #[test]
    fn auth_context_batch_at_limit_is_evaluated_and_policy_still_applies() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut contexts = Vec::new(&env);
        for _ in 0..MAX_AUTH_CONTEXTS {
            contexts.push_back(transfer_ctx(&env, 1, 2, 1));
        }

        let mut p = base_policy(&env);
        p.window_cap = MAX_AUTH_CONTEXTS as i128;
        let mut ledger = Ledger::empty(&env);
        let verdicts = decide(
            &env,
            &sa,
            Some(&p),
            &alive(),
            &mut ledger,
            1_000,
            contexts.clone(),
        );
        assert_eq!(verdicts.len(), MAX_AUTH_CONTEXTS);
        assert!(verdicts
            .iter()
            .all(|decision| matches!(decision, Decision::Allowed)));
        assert_eq!(ledger.total, MAX_AUTH_CONTEXTS as i128);

        p.window_cap = MAX_AUTH_CONTEXTS as i128 - 1;
        let mut limited_ledger = Ledger::empty(&env);
        let limited = decide(
            &env,
            &sa,
            Some(&p),
            &alive(),
            &mut limited_ledger,
            1_000,
            contexts,
        );
        assert_eq!(limited.len(), MAX_AUTH_CONTEXTS);
        assert!(matches!(
            limited.last().unwrap(),
            Decision::Blocked(Error::WindowCapExceeded)
        ));
        assert_eq!(limited_ledger.total, 0);

        let mut deny_policy = base_policy(&env);
        deny_policy.allow_any_recipient = true;
        deny_policy.blocked_recipients = vec![&env, addr(&env, 3)];
        let mut deny_contexts = Vec::new(&env);
        for _ in 1..MAX_AUTH_CONTEXTS {
            deny_contexts.push_back(transfer_ctx(&env, 1, 2, 1));
        }
        deny_contexts.push_back(transfer_ctx(&env, 1, 3, 1));
        let mut deny_ledger = Ledger::empty(&env);
        let denied = decide(
            &env,
            &sa,
            Some(&deny_policy),
            &alive(),
            &mut deny_ledger,
            1_000,
            deny_contexts,
        );
        assert_eq!(denied.len(), MAX_AUTH_CONTEXTS);
        assert!(matches!(
            denied.last().unwrap(),
            Decision::Blocked(Error::RecipientBlocked)
        ));
    }

    #[test]
    fn auth_context_batch_over_limit_fails_before_staging_admissions() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.allow_any_recipient = true;
        p.window_cap = 1_000;
        let mut ledger = Ledger::empty(&env);
        ledger.admit(1_000, 7);
        let before_total = ledger.total;
        let before_len = ledger.len();
        let mut contexts = Vec::new(&env);
        for _ in 0..=MAX_AUTH_CONTEXTS {
            contexts.push_back(transfer_ctx(&env, 1, 2, 1));
        }

        let verdicts = decide(&env, &sa, Some(&p), &alive(), &mut ledger, 1_000, contexts);

        assert_eq!(verdicts.len(), 1);
        assert!(matches!(
            verdicts.first().unwrap(),
            Decision::Blocked(Error::TooManyAuthContexts)
        ));
        assert_eq!(ledger.total, before_total);
        assert_eq!(ledger.len(), before_len);
    }

    fn transfer_ctx(env: &Env, asset: u8, to: u8, amount: i128) -> Context {
        let mut args: Vec<Val> = Vec::new(env);
        args.push_back(self_addr(env).into_val(env)); // from: the guard
        args.push_back(addr(env, to).into_val(env));
        args.push_back(amount.into_val(env));
        Context::Contract(ContractContext {
            contract: addr(env, asset),
            fn_name: Symbol::new(env, "transfer"),
            args,
        })
    }

    fn transfer_ctx_with_from(env: &Env, asset: u8, from: u8, to: u8, amount: i128) -> Context {
        let mut args: Vec<Val> = Vec::new(env);
        args.push_back(addr(env, from).into_val(env));
        args.push_back(addr(env, to).into_val(env));
        args.push_back(amount.into_val(env));
        Context::Contract(ContractContext {
            contract: addr(env, asset),
            fn_name: Symbol::new(env, "transfer"),
            args,
        })
    }

    /// `transfer_from` context per SEP-41 / SPEC §6.2: `(spender, from, to, amount)`.
    /// The `spender` occupies args[0] and must be the guarded account; the holder
    /// `from` is args[1], the recipient is args[2], and the amount is args[3].
    fn transfer_from_ctx(
        env: &Env,
        asset: u8,
        spender: u8,
        from: u8,
        to: u8,
        amount: i128,
    ) -> Context {
        let mut args: Vec<Val> = Vec::new(env);
        args.push_back(addr(env, spender).into_val(env)); // args[0] spender
        args.push_back(addr(env, from).into_val(env)); // args[1] from (holder)
        args.push_back(addr(env, to).into_val(env)); // args[2] recipient
        args.push_back(amount.into_val(env)); // args[3] amount
        Context::Contract(ContractContext {
            contract: addr(env, asset),
            fn_name: Symbol::new(env, "transfer_from"),
            args,
        })
    }

    fn heartbeat_ctx(env: &Env, self_addr: &Address) -> Context {
        Context::Contract(ContractContext {
            contract: self_addr.clone(),
            fn_name: Symbol::new(env, "heartbeat"),
            args: Vec::new(env),
        })
    }

    fn proto_ctx(env: &Env, c: u8, f: &str) -> Context {
        Context::Contract(ContractContext {
            contract: addr(env, c),
            fn_name: Symbol::new(env, f),
            args: Vec::new(env),
        })
    }

    fn self_addr(env: &Env) -> Address {
        addr(env, 200)
    }

    #[test]
    fn identical_decide_inputs_produce_identical_decisions_and_window_state() {
        let env = Env::default();
        let guarded_address = self_addr(&env);
        let policy = base_policy(&env);
        let account_state = alive();
        let initial_ledger = Ledger::empty(&env);
        let contexts = vec![&env, transfer_ctx(&env, 1, 2, 5)];

        let mut first_ledger = initial_ledger.clone();
        let first = decide(
            &env,
            &guarded_address,
            Some(&policy),
            &account_state,
            &mut first_ledger,
            1_000,
            contexts.clone(),
        );

        let mut replay_ledger = initial_ledger;
        let replay = decide(
            &env,
            &guarded_address,
            Some(&policy),
            &account_state,
            &mut replay_ledger,
            1_000,
            contexts,
        );

        assert_eq!(replay, first);
        assert_eq!(replay_ledger, first_ledger);
    }

    #[test]
    fn no_policy_is_default_deny() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut l = Ledger::empty(&env);
        let ctx = vec![&env, transfer_ctx(&env, 1, 2, 5)];
        let d = decide(&env, &sa, None, &alive(), &mut l, 1000, ctx.clone());
        assert!(matches!(
            d.first().unwrap(),
            Decision::Blocked(Error::NoPolicy)
        ));
    }

    /// Issue #306: `self_lock` is admitted through the fixed §6.1 self-call
    /// allowlist; every other non-heartbeat self-function stays denied.
    #[test]
    fn self_lock_is_an_admitted_self_call() {
        let env = Env::default();
        let sa = self_addr(&env);
        let p = base_policy(&env);
        let mut l = Ledger::empty(&env);
        let ctx = vec![
            &env,
            Context::Contract(ContractContext {
                contract: sa.clone(),
                fn_name: Symbol::new(&env, "self_lock"),
                args: Vec::new(&env),
            }),
        ];
        let d = decide(&env, &sa, Some(&p), &alive(), &mut l, 1000, ctx);
        assert!(matches!(d.first().unwrap(), Decision::Allowed));
        assert_eq!(l.total, 0, "self_lock moves no funds");
    }

    /// Issue #294: the classified asset identity is load-bearing — the
    /// per-tx cap is resolved from the transfer's own asset, so two listed
    /// assets with different overrides decide differently for the same amount.
    #[test]
    fn asset_identity_selects_the_per_asset_cap() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.per_tx_cap = 100;
        p.allow_any_recipient = true;
        p.assets = vec![&env, addr(&env, 1), addr(&env, 2)];
        p.asset_caps = vec![
            &env,
            AssetCap {
                asset: addr(&env, 1),
                per_tx_cap: 10,
                paused: false,
            },
        ];
        let mut l = Ledger::empty(&env);

        // Asset 1 carries a 10-unit override: 20 exceeds it even though the
        // global cap is 100.
        let capped = decide(
            &env,
            &sa,
            Some(&p),
            &alive(),
            &mut l,
            1000,
            vec![&env, transfer_ctx(&env, 1, 2, 20)],
        );
        assert!(matches!(
            capped.first().unwrap(),
            Decision::Blocked(Error::PerTxCapExceeded)
        ));

        // Asset 2 falls back to the global 100-unit cap: the same amount is
        // admitted. A decision that ignored `asset` could not tell these apart.
        let uncapped = decide(
            &env,
            &sa,
            Some(&p),
            &alive(),
            &mut l,
            1000,
            vec![&env, transfer_ctx(&env, 2, 2, 20)],
        );
        assert!(matches!(uncapped.first().unwrap(), Decision::Allowed));
    }

    #[test]
    fn allowed_transfer_admits_to_window() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.window_cap = 100;
        let mut l = Ledger::empty(&env);
        let ctx = vec![&env, transfer_ctx(&env, 1, 2, 5)];
        let d = decide(&env, &sa, Some(&p), &alive(), &mut l, 1000, ctx.clone());
        assert!(matches!(d.first().unwrap(), Decision::Allowed));
        assert_eq!(l.total, 5);
    }

    // ── SPEC §6.2: `transfer_from` argument positions ─────────────────────
    //
    // `transfer_from(spender, from, to, amount)`: the guard is the spender at
    // args[0], the holder is args[1], the recipient is args[2], and the amount
    // is args[3] — the spender is *not* the recipient. Reading the wrong offset
    // would check the allowlist against the spender (letting funds reach an
    // unlisted destination) and debit the window with an address. These tests
    // pin the offsets with cases where swapping them would change the verdict.

    #[test]
    fn transfer_from_extracts_recipient_from_args_2_and_amount_from_args_3() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.allow_any_recipient = true;
        // spender=self guard, holder=self, recipient=2, amount=5.
        let ctx = transfer_from_ctx(&env, 1, 200, 200, 2, 5);

        let parsed = parse_call(&env, &sa, &ctx, &p);
        assert!(
            matches!(parsed, ParsedCall::AssetTransfer { .. }),
            "transfer_from must parse as a fully-enforceable AssetTransfer"
        );
        if let ParsedCall::AssetTransfer { to, amount, .. } = parsed {
            assert_eq!(
                to,
                addr(&env, 2),
                "recipient must come from args[2], not the guard spender at args[0]"
            );
            assert_eq!(amount, 5, "amount must come from args[3]");
        }
    }

    #[test]
    fn transfer_from_checks_the_recipient_not_the_spender() {
        let env = Env::default();
        let sa = self_addr(&env);
        // Allowlist is [addr(2)]; recipient must still be read from args[2]
        // even when args[0] is the guard spender itself.
        let mut p = base_policy(&env);
        p.window_cap = 100;
        let mut l = Ledger::empty(&env);
        // Recipient args[2]=addr(2) is allowlisted; an off-by-one that read
        // args[0] would compare the guard address instead.
        let ctx = vec![&env, transfer_from_ctx(&env, 1, 200, 200, 2, 5)];

        let d = decide(&env, &sa, Some(&p), &alive(), &mut l, 1000, ctx.clone());
        assert!(matches!(d.first().unwrap(), Decision::Allowed));
        assert_eq!(l.total, 5, "the window is debited with the args[3] amount");
    }

    #[test]
    fn transfer_from_swapped_offsets_would_block_the_wrong_address() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.allow_any_recipient = true;
        p.blocked_recipients = vec![&env, addr(&env, 7)];
        let mut l = Ledger::empty(&env);
        // The spender is the guard at args[0] and the blocked addr(7) is the
        // recipient at args[2]. An off-by-one that read the recipient from
        // args[0] would miss the denylist and wrongly admit the transfer.
        let ctx = vec![&env, transfer_from_ctx(&env, 1, 200, 200, 7, 5)];

        let d = decide(&env, &sa, Some(&p), &alive(), &mut l, 1000, ctx.clone());
        assert!(matches!(
            d.first().unwrap(),
            Decision::Blocked(Error::RecipientBlocked)
        ));
    }

    #[test]
    fn transfer_from_reads_amount_from_args_3_for_the_cap() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.allow_any_recipient = true;
        p.per_tx_cap = 10;
        let mut l = Ledger::empty(&env);
        // The amount lives at args[3]=50 and exceeds the cap; args[2] is an
        // address, not a number, so an off-by-one would not see 50 here.
        let ctx = vec![&env, transfer_from_ctx(&env, 1, 200, 200, 2, 50)];

        let d = decide(&env, &sa, Some(&p), &alive(), &mut l, 1000, ctx.clone());
        assert!(matches!(
            d.first().unwrap(),
            Decision::Blocked(Error::PerTxCapExceeded)
        ));
    }

    #[test]
    fn transfer_requires_the_guard_to_be_from() {
        let env = Env::default();
        let sa = self_addr(&env);
        let p = base_policy(&env);
        let mut l = Ledger::empty(&env);
        let ctx = transfer_ctx_with_from(&env, 1, 9, 2, 5);

        assert!(
            matches!(parse_call(&env, &sa, &ctx, &p), ParsedCall::Unknown { .. }),
            "a transfer whose from is not the guard must not be an AssetTransfer"
        );
        let d = decide(&env, &sa, Some(&p), &alive(), &mut l, 1000, vec![&env, ctx]);
        assert!(matches!(
            d.first().unwrap(),
            Decision::Blocked(Error::UnknownContract)
        ));
        assert_eq!(l.total, 0, "an unrelated transfer must not be scored");
    }

    #[test]
    fn transfer_with_the_guard_as_recipient_is_unknown() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.allow_any_recipient = true;
        let mut l = Ledger::empty(&env);
        // Account-as-`to`: even a permissive recipient policy must not turn a
        // third party's transfer into a scored AssetTransfer.
        let ctx = transfer_ctx_with_from(&env, 1, 9, 200, 5);

        assert!(matches!(
            parse_call(&env, &sa, &ctx, &p),
            ParsedCall::Unknown { .. }
        ));
        let d = decide(&env, &sa, Some(&p), &alive(), &mut l, 1000, vec![&env, ctx]);
        assert!(matches!(
            d.first().unwrap(),
            Decision::Blocked(Error::UnknownContract)
        ));
        assert_eq!(l.total, 0);
    }

    #[test]
    fn transfer_from_with_a_third_party_from_and_the_guard_as_spender_is_allowed() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.window_cap = 100;
        let mut l = Ledger::empty(&env);
        // SEP-41 order: spender (guard) is args[0]; the holder `from`
        // (addr 9) is args[1]. A third-party holder is a legitimate allowance
        // spend by the guard as spender.
        let ctx = transfer_from_ctx(&env, 1, 200, 9, 2, 5);

        assert!(
            matches!(
                parse_call(&env, &sa, &ctx, &p),
                ParsedCall::AssetTransfer { .. }
            ),
            "transfer_from with the guard as spender must parse as AssetTransfer"
        );
        let d = decide(&env, &sa, Some(&p), &alive(), &mut l, 1000, vec![&env, ctx]);
        assert!(matches!(d.first().unwrap(), Decision::Allowed));
        assert_eq!(l.total, 5, "the window is debited with the args[3] amount");
    }

    #[test]
    fn transfer_from_requires_the_guard_to_be_spender() {
        let env = Env::default();
        let sa = self_addr(&env);
        let p = base_policy(&env);
        let mut l = Ledger::empty(&env);
        // A third party is the spender at args[0] even though the holder `from`
        // is the guard.
        let ctx = transfer_from_ctx(&env, 1, 9, 200, 2, 5);

        assert!(matches!(
            parse_call(&env, &sa, &ctx, &p),
            ParsedCall::Unknown { .. }
        ));
        let d = decide(&env, &sa, Some(&p), &alive(), &mut l, 1000, vec![&env, ctx]);
        assert!(matches!(
            d.first().unwrap(),
            Decision::Blocked(Error::UnknownContract)
        ));
    }

    #[test]
    fn invalid_amount_rejections_do_not_mutate_window() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.window_cap = 100;
        let mut l = Ledger::empty(&env);
        l.admit(1000, 7);

        for amount in [0, -1] {
            let before = l.clone();
            let d = decide(
                &env,
                &sa,
                Some(&p),
                &alive(),
                &mut l,
                1000,
                vec![&env, transfer_ctx(&env, 1, 2, amount)],
            );
            assert!(matches!(
                d.first().unwrap(),
                Decision::Blocked(Error::InvalidAmount)
            ));
            assert_eq!(l, before, "rejected amount {amount} mutated the window");
        }
    }

    #[test]
    fn per_tx_cap_enforced() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.per_tx_cap = 10;
        let mut l = Ledger::empty(&env);
        l.admit(1000, 7);
        let before = l.clone();
        let ctx = vec![&env, transfer_ctx(&env, 1, 2, 11)];
        let d = decide(&env, &sa, Some(&p), &alive(), &mut l, 1000, ctx.clone());
        assert!(matches!(
            d.first().unwrap(),
            Decision::Blocked(Error::PerTxCapExceeded)
        ));
        assert_eq!(l, before);
    }

    #[test]
    fn per_tx_cap_boundary_admitted_at_cap_and_blocked_at_cap_plus_one() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.per_tx_cap = 50;
        let mut l = Ledger::empty(&env);

        // amount == per_tx_cap (50): admitted (SPEC §6.2 rule 4: cap is inclusive).
        let ctx_admit = vec![&env, transfer_ctx(&env, 1, 2, 50)];
        let d1 = decide(&env, &sa, Some(&p), &alive(), &mut l, 1000, ctx_admit);
        assert_eq!(d1.first(), Some(&Decision::Allowed));

        // amount == per_tx_cap + 1 (51): blocked with PerTxCapExceeded.
        let ctx_block = vec![&env, transfer_ctx(&env, 1, 2, 51)];
        let d2 = decide(&env, &sa, Some(&p), &alive(), &mut l, 1000, ctx_block);
        assert!(matches!(
            d2.first(),
            Some(Decision::Blocked(Error::PerTxCapExceeded))
        ));
    }

    #[test]
    fn recipient_allowlist_enforced_and_escaped() {
        let env = Env::default();
        let sa = self_addr(&env);
        let p = Some(base_policy(&env));
        let mut l = Ledger::empty(&env);
        l.admit(1000, 7);
        let before = l.clone();
        let ctx = vec![&env, transfer_ctx(&env, 1, 99, 5)];
        let d = decide(&env, &sa, p.as_ref(), &alive(), &mut l, 1000, ctx.clone());
        assert!(matches!(
            d.first().unwrap(),
            Decision::Blocked(Error::RecipientNotAllowed)
        ));
        assert_eq!(l, before);
        let mut p2 = base_policy(&env);
        p2.allow_any_recipient = true;
        let ctx2 = vec![&env, transfer_ctx(&env, 1, 99, 5)];
        let d2 = decide(&env, &sa, Some(&p2), &alive(), &mut l, 1000, ctx2.clone());
        assert!(matches!(d2.first().unwrap(), Decision::Allowed));
    }

    /// SPEC §6.2: the asset-transfer rules run in a fixed order and only the
    /// **first** failure is reported. A transfer that violates the recipient
    /// allowlist *and* the per-tx cap must report the allowlist, because the
    /// cap is never reached for a disallowed destination. Reordering the checks
    /// for readability would silently change every incident report for this
    /// case, so the order is pinned here.
    #[test]
    fn transfer_violating_recipient_and_per_tx_cap_reports_recipient_first() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.per_tx_cap = 10;
        p.window_cap = 100;
        let mut l = Ledger::empty(&env);

        // addr(99) is not in `recipients` (the base policy lists addr(2)) and
        // 50 also exceeds the per-tx cap of 10: both rules fail at once.
        let ctx = vec![&env, transfer_ctx(&env, 1, 99, 50)];
        let d = decide(&env, &sa, Some(&p), &alive(), &mut l, 1_000, ctx);
        assert_eq!(
            d.first(),
            Some(&Decision::Blocked(Error::RecipientNotAllowed)),
            "the recipient allowlist is evaluated before the per-tx cap (SPEC §6.2)"
        );
    }

    /// Amount validity is the first numbered rule, so a zero amount sent to a
    /// disallowed destination reports `InvalidAmount`, not `RecipientNotAllowed`.
    #[test]
    fn transfer_violating_amount_and_recipient_reports_invalid_amount_first() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.per_tx_cap = 10;
        p.window_cap = 100;
        let mut l = Ledger::empty(&env);

        let ctx = vec![&env, transfer_ctx(&env, 1, 99, 0)];
        let d = decide(&env, &sa, Some(&p), &alive(), &mut l, 1_000, ctx);
        assert_eq!(
            d.first(),
            Some(&Decision::Blocked(Error::InvalidAmount)),
            "amount validity is evaluated before the recipient allowlist (SPEC §6.2)"
        );
    }

    #[test]
    fn blocked_recipient_wins_over_allowlist_and_escape_hatch() {
        let env = Env::default();
        let sa = self_addr(&env);
        let blocked_addr = addr(&env, 3);

        // Listed in both allowlist and denylist -> blocked wins.
        let mut p = base_policy(&env);
        p.recipients = vec![&env, addr(&env, 2), blocked_addr.clone()];
        p.blocked_recipients = vec![&env, blocked_addr.clone()];
        let mut l = Ledger::empty(&env);
        l.admit(1000, 7);
        let before = l.clone();
        let ctx = vec![&env, transfer_ctx(&env, 1, 3, 5)];
        let d = decide(&env, &sa, Some(&p), &alive(), &mut l, 1000, ctx.clone());
        assert!(matches!(
            d.first().unwrap(),
            Decision::Blocked(Error::RecipientBlocked)
        ));
        assert_eq!(l, before);

        // allow_any_recipient true but address is blocked -> still blocked.
        let mut p2 = base_policy(&env);
        p2.allow_any_recipient = true;
        p2.blocked_recipients = vec![&env, blocked_addr.clone()];
        let d2 = decide(&env, &sa, Some(&p2), &alive(), &mut l, 1000, ctx.clone());
        assert!(matches!(
            d2.first().unwrap(),
            Decision::Blocked(Error::RecipientBlocked)
        ));
        assert_eq!(l, before);

        // A different non-blocked recipient passes under the escape hatch.
        let ctx3 = vec![&env, transfer_ctx(&env, 1, 4, 5)];
        let d3 = decide(&env, &sa, Some(&p2), &alive(), &mut l, 1000, ctx3);
        assert!(matches!(d3.first().unwrap(), Decision::Allowed));
    }

    #[test]
    fn asset_transfer_denial_precedence_matches_decision_table() {
        let decision_table: serde_json::Value =
            serde_json::from_str(include_str!("../decision-table.json"))
                .expect("decision-table.json is valid JSON");
        let documented_order = decision_table["asset_transfer_denial_precedence"]
            .as_array()
            .expect("decision table declares transfer precedence")
            .iter()
            .map(|gate| gate.as_str().expect("gate name is a string"))
            .collect::<alloc::vec::Vec<_>>();
        let engine_order = ASSET_TRANSFER_DENIAL_PRECEDENCE
            .iter()
            .map(|gate| match gate {
                AssetTransferGate::AssetPaused => "asset_paused",
                AssetTransferGate::PositiveAmount => "positive_amount",
                AssetTransferGate::RecipientNotBlocked => "recipient_not_blocked",
                AssetTransferGate::RecipientAllowed => "recipient_allowed",
                AssetTransferGate::PerTxCap => "per_tx_cap",
                AssetTransferGate::WindowCap => "window_cap",
            })
            .collect::<alloc::vec::Vec<_>>();
        assert_eq!(documented_order, engine_order);
        assert_eq!(
            ASSET_TRANSFER_DENIAL_PRECEDENCE,
            [
                AssetTransferGate::AssetPaused,
                AssetTransferGate::PositiveAmount,
                AssetTransferGate::RecipientNotBlocked,
                AssetTransferGate::RecipientAllowed,
                AssetTransferGate::PerTxCap,
                AssetTransferGate::WindowCap,
            ]
        );
    }

    #[test]
    fn asset_transfer_denial_precedence_covers_every_adjacent_boundary() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.asset_caps = vec![
            &env,
            AssetCap {
                asset: addr(&env, 1),
                per_tx_cap: 0,
                paused: true,
            },
        ];
        let mut ledger = Ledger::empty(&env);
        assert_eq!(
            decide(
                &env,
                &sa,
                Some(&p),
                &alive(),
                &mut ledger,
                1_000,
                vec![&env, transfer_ctx(&env, 1, 99, 0)],
            )
            .first(),
            Some(&Decision::Blocked(Error::AssetNotAllowed)),
            "asset pause precedes amount validation"
        );

        let mut p = base_policy(&env);
        p.blocked_recipients = vec![&env, addr(&env, 3)];
        assert_eq!(
            decide(
                &env,
                &sa,
                Some(&p),
                &alive(),
                &mut ledger,
                1_000,
                vec![&env, transfer_ctx(&env, 1, 3, 0)],
            )
            .first(),
            Some(&Decision::Blocked(Error::InvalidAmount)),
            "amount validation precedes the blocked-recipient check"
        );

        let mut p = base_policy(&env);
        p.blocked_recipients = vec![&env, addr(&env, 3)];
        assert_eq!(
            decide(
                &env,
                &sa,
                Some(&p),
                &alive(),
                &mut ledger,
                1_000,
                vec![&env, transfer_ctx(&env, 1, 3, 5)],
            )
            .first(),
            Some(&Decision::Blocked(Error::RecipientBlocked)),
            "blocked-recipient denial precedes the allowlist check"
        );

        let mut p = base_policy(&env);
        p.per_tx_cap = 1;
        assert_eq!(
            decide(
                &env,
                &sa,
                Some(&p),
                &alive(),
                &mut ledger,
                1_000,
                vec![&env, transfer_ctx(&env, 1, 99, 2)],
            )
            .first(),
            Some(&Decision::Blocked(Error::RecipientNotAllowed)),
            "recipient allowlist denial precedes the per-transaction cap"
        );

        let mut p = base_policy(&env);
        p.per_tx_cap = 1;
        p.window_cap = 1;
        ledger.admit(1_000, 1);
        assert_eq!(
            decide(
                &env,
                &sa,
                Some(&p),
                &alive(),
                &mut ledger,
                1_000,
                vec![&env, transfer_ctx(&env, 1, 2, 2)],
            )
            .first(),
            Some(&Decision::Blocked(Error::PerTxCapExceeded)),
            "per-transaction cap denial precedes the window cap"
        );
    }

    #[test]
    fn empty_blocked_recipients_list_is_no_op() {
        let env = Env::default();
        let sa = self_addr(&env);
        let p = base_policy(&env);
        let mut l = Ledger::empty(&env);
        let ctx = vec![&env, transfer_ctx(&env, 1, 2, 5)];
        let d = decide(&env, &sa, Some(&p), &alive(), &mut l, 1000, ctx.clone());
        assert!(matches!(d.first().unwrap(), Decision::Allowed));
    }

    #[test]
    fn unlisted_asset_is_unknown_contract() {
        let env = Env::default();
        let sa = self_addr(&env);
        let p = Some(base_policy(&env));
        let mut l = Ledger::empty(&env);
        let ctx = vec![&env, transfer_ctx(&env, 7, 2, 5)];
        let d = decide(&env, &sa, p.as_ref(), &alive(), &mut l, 1000, ctx.clone());
        assert!(matches!(
            d.first().unwrap(),
            Decision::Blocked(Error::UnknownContract)
        ));
    }

    /// SPEC §6.2: a listed asset invoked with anything other than
    /// `transfer`/`transfer_from` (e.g. `mint`, `burn`) is classified as
    /// `AssetOther` and denied. The account is an authorizer, never a minter.
    #[test]
    fn asset_other_function_is_asset_fn_not_allowed() {
        let env = Env::default();
        let sa = self_addr(&env);
        let p = Some(base_policy(&env));
        let mut l = Ledger::empty(&env);
        // Contract 1 is in `assets`; `mint` is not a SAC transfer function.
        let ctx = vec![&env, proto_ctx(&env, 1, "mint")];
        let d = decide(&env, &sa, p.as_ref(), &alive(), &mut l, 1000, ctx.clone());
        assert!(matches!(
            d.first().unwrap(),
            Decision::Blocked(Error::AssetFnNotAllowed)
        ));
    }

    /// SPEC §6.2 / issue #101: every administrative or custody-altering SAC
    /// function on a listed asset is denied with the one dedicated reason,
    /// `AssetFnNotAllowed`, rather than being bucketed with protocol function
    /// denials. One code covers the whole class so telemetry can alert on it.
    #[test]
    fn listed_sac_abuse_functions_are_asset_fn_not_allowed() {
        for function in ["mint", "burn", "clawback", "set_admin", "pause", "unpause"] {
            let env = Env::default();
            let sa = self_addr(&env);
            let p = Some(base_policy(&env));
            let mut l = Ledger::empty(&env);
            let ctx = vec![&env, proto_ctx(&env, 1, function)];
            let d = decide(&env, &sa, p.as_ref(), &alive(), &mut l, 1000, ctx);
            assert!(
                matches!(
                    d.first().unwrap(),
                    Decision::Blocked(Error::AssetFnNotAllowed)
                ),
                "{function} on a listed SAC must be AssetFnNotAllowed"
            );
        }
    }

    /// The same functions on an asset that is not listed are never parsed as
    /// asset calls: they stay `UnknownContract`.
    #[test]
    fn unlisted_sac_abuse_functions_stay_unknown_contract() {
        for function in ["mint", "burn", "clawback", "set_admin", "pause", "unpause"] {
            let env = Env::default();
            let sa = self_addr(&env);
            let p = Some(base_policy(&env));
            let mut l = Ledger::empty(&env);
            // Contract 7 is not in `assets` or `protocols`.
            let ctx = vec![&env, proto_ctx(&env, 7, function)];
            let d = decide(&env, &sa, p.as_ref(), &alive(), &mut l, 1000, ctx);
            assert!(
                matches!(
                    d.first().unwrap(),
                    Decision::Blocked(Error::UnknownContract)
                ),
                "{function} on an unlisted contract must stay UnknownContract"
            );
        }
    }

    #[test]
    fn window_cap_blocks_across_transactions_and_rolls_over() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.window_cap = 100;
        let mut l = Ledger::empty(&env);
        let d1 = decide(
            &env,
            &sa,
            Some(&p.clone()),
            &alive(),
            &mut l,
            1000,
            vec![&env, transfer_ctx(&env, 1, 2, 60)],
        );
        assert!(matches!(d1.first().unwrap(), Decision::Allowed));
        let before_rejection = l.clone();
        let d2 = decide(
            &env,
            &sa,
            Some(&p.clone()),
            &alive(),
            &mut l,
            2000,
            vec![&env, transfer_ctx(&env, 1, 2, 60)],
        );
        assert!(matches!(
            d2.first().unwrap(),
            Decision::Blocked(Error::WindowCapExceeded)
        ));
        assert_eq!(l, before_rejection);
        let d3 = decide(
            &env,
            &sa,
            Some(&p),
            &alive(),
            &mut l,
            200_000,
            vec![&env, transfer_ctx(&env, 1, 2, 60)],
        );
        assert!(matches!(d3.first().unwrap(), Decision::Allowed));
    }

    #[test]
    fn window_checks_all_contexts_before_commit() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.window_cap = 100;
        let mut l = Ledger::empty(&env);
        let ctx = vec![
            &env,
            transfer_ctx(&env, 1, 2, 60),
            transfer_ctx(&env, 1, 2, 60),
        ];
        let before = l.clone();
        let d = decide(&env, &sa, Some(&p), &alive(), &mut l, 1000, ctx.clone());
        assert!(matches!(
            d.get(1).unwrap(),
            Decision::Blocked(Error::WindowCapExceeded)
        ));
        assert_eq!(l, before);
    }

    #[test]
    fn caps_disabled_huge_amount_is_allowed_and_leaves_window_empty() {
        // Issue #17/#20: with both caps off the window is disabled, so an
        // amount at the i128 ceiling is a plain allowed transfer — it must
        // neither trap nor leave any spend accounting behind.
        let env = Env::default();
        let sa = self_addr(&env);
        let p = base_policy(&env); // per_tx_cap 0, window_cap 0
        let mut l = Ledger::empty(&env);
        let ctx = vec![&env, transfer_ctx(&env, 1, 2, i128::MAX)];
        let d = decide(&env, &sa, Some(&p), &alive(), &mut l, 1000, ctx);
        assert!(matches!(d.first().unwrap(), Decision::Allowed));
        assert_eq!(l.total, 0);
        assert_eq!(l.entries.len(), 0);
    }

    #[test]
    fn accumulated_total_at_i128_ceiling_blocks_overflow_stably() {
        // Issue #17: once the rolled total is within reach of i128::MAX, an
        // amount that would overflow the running sum must block with the
        // stable `WindowCapExceeded` reason. Saturating arithmetic would
        // instead clamp to i128::MAX and (at a cap of i128::MAX) admit spend
        // past the cap; a raw `+` would trap under `overflow-checks`.
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.window_cap = i128::MAX;
        p.window_secs = 1_000;
        let mut l = Ledger::empty(&env);

        let d1 = decide(
            &env,
            &sa,
            Some(&p),
            &alive(),
            &mut l,
            1000,
            vec![&env, transfer_ctx(&env, 1, 2, i128::MAX - 5)],
        );
        assert!(matches!(d1.first().unwrap(), Decision::Allowed));
        assert_eq!(l.total, i128::MAX - 5);

        // 6 more would overflow i128 -> deliberate stable block, no mutation.
        let before = l.clone();
        let d2 = decide(
            &env,
            &sa,
            Some(&p),
            &alive(),
            &mut l,
            1000,
            vec![&env, transfer_ctx(&env, 1, 2, 6)],
        );
        assert!(matches!(
            d2.first().unwrap(),
            Decision::Blocked(Error::WindowCapExceeded)
        ));
        assert_eq!(l, before);

        // 5 more lands exactly on the ceiling and is still admitted.
        let d3 = decide(
            &env,
            &sa,
            Some(&p),
            &alive(),
            &mut l,
            1000,
            vec![&env, transfer_ctx(&env, 1, 2, 5)],
        );
        assert!(matches!(d3.first().unwrap(), Decision::Allowed));
        assert_eq!(l.total, i128::MAX);

        // Any further unit at the ceiling overflows -> blocked, not trapped.
        let before = l.clone();
        let d4 = decide(
            &env,
            &sa,
            Some(&p),
            &alive(),
            &mut l,
            1000,
            vec![&env, transfer_ctx(&env, 1, 2, 1)],
        );
        assert!(matches!(
            d4.first().unwrap(),
            Decision::Blocked(Error::WindowCapExceeded)
        ));
        assert_eq!(l, before);
    }

    #[test]
    fn recipient_accumulated_total_at_i128_ceiling_blocks_overflow_stably() {
        // Issue #17: the per-recipient window projection is checked too, even
        // when the global window is disabled.
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.window_cap = 0; // global window off
        p.window_secs = 1_000;
        p.recipient_window_caps = vec![
            &env,
            RecipientCap {
                recipient: addr(&env, 2),
                cap: i128::MAX,
            },
        ];
        let mut l = Ledger::empty(&env);

        let d1 = decide(
            &env,
            &sa,
            Some(&p),
            &alive(),
            &mut l,
            1000,
            vec![&env, transfer_ctx(&env, 1, 2, i128::MAX - 5)],
        );
        assert!(matches!(d1.first().unwrap(), Decision::Allowed));
        assert_eq!(l.recipient_total(&addr(&env, 2)), i128::MAX - 5);

        let before = l.clone();
        let d2 = decide(
            &env,
            &sa,
            Some(&p),
            &alive(),
            &mut l,
            1000,
            vec![&env, transfer_ctx(&env, 1, 2, 6)],
        );
        assert!(matches!(
            d2.first().unwrap(),
            Decision::Blocked(Error::WindowCapExceeded)
        ));
        assert_eq!(l, before, "an overflowing recipient spend must not mutate");
    }

    #[test]
    /// SPEC §6.3: `fns: None` allows any fn on that contract.
    fn protocol_and_function_allowlists() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.protocols = vec![
            &env,
            ProtocolRule {
                contract: addr(&env, 3),
                fns: Some(vec![&env, Symbol::new(&env, "swap")]),

                paused: false,
            },
        ];
        let mut l = Ledger::empty(&env);
        assert!(matches!(
            decide(
                &env,
                &sa,
                Some(&p),
                &alive(),
                &mut l,
                1000,
                vec![&env, proto_ctx(&env, 3, "swap")]
            )
            .first()
            .unwrap(),
            Decision::Allowed
        ));
        assert!(matches!(
            decide(
                &env,
                &sa,
                Some(&p),
                &alive(),
                &mut l,
                1000,
                vec![&env, proto_ctx(&env, 3, "drain")]
            )
            .first()
            .unwrap(),
            Decision::Blocked(Error::FunctionNotAllowed)
        ));
        assert!(matches!(
            decide(
                &env,
                &sa,
                Some(&p),
                &alive(),
                &mut l,
                1000,
                vec![&env, proto_ctx(&env, 4, "swap")]
            )
            .first()
            .unwrap(),
            Decision::Blocked(Error::UnknownContract)
        ));
    }

    #[test]
    /// SPEC §6.3: `fns: None` wildcard — any fn on the listed contract is allowed.
    fn protocol_fns_none_allows_any_fn() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.protocols = vec![
            &env,
            ProtocolRule {
                contract: addr(&env, 3),
                fns: None,

                paused: false,
            },
        ];
        let mut l = Ledger::empty(&env);
        assert!(matches!(
            decide(
                &env,
                &sa,
                Some(&p),
                &alive(),
                &mut l,
                1000,
                vec![&env, proto_ctx(&env, 3, "swap")]
            )
            .first()
            .unwrap(),
            Decision::Allowed
        ));
        assert!(matches!(
            decide(
                &env,
                &sa,
                Some(&p),
                &alive(),
                &mut l,
                1000,
                vec![&env, proto_ctx(&env, 3, "anything_else")]
            )
            .first()
            .unwrap(),
            Decision::Allowed
        ));
    }

    #[test]
    fn protocol_function_matching_handles_exact_wildcard_empty_and_near_match() {
        let env = Env::default();
        let symbol = Symbol::new(&env, "transfer");
        let exact = vec![&env, Symbol::new(&env, "transfer")];
        let near_match = vec![&env, Symbol::new(&env, "transfer_from")];
        let empty = Vec::new(&env);

        assert!(protocol_function_allowed(None, &symbol));
        assert!(protocol_function_allowed(Some(&exact), &symbol));
        assert!(!protocol_function_allowed(Some(&near_match), &symbol));
        assert!(!protocol_function_allowed(Some(&empty), &symbol));
    }

    #[test]
    /// SPEC §6.3: listed fn allowed.
    fn protocol_listed_fn_allowed() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.protocols = vec![
            &env,
            ProtocolRule {
                contract: addr(&env, 3),
                fns: Some(vec![&env, Symbol::new(&env, "swap")]),

                paused: false,
            },
        ];
        let mut l = Ledger::empty(&env);
        assert!(matches!(
            decide(
                &env,
                &sa,
                Some(&p),
                &alive(),
                &mut l,
                1000,
                vec![&env, proto_ctx(&env, 3, "swap")]
            )
            .first()
            .unwrap(),
            Decision::Allowed
        ));
    }

    #[test]
    /// SPEC §6.3: unlisted fn on a listed contract → `FunctionNotAllowed`.
    fn protocol_unlisted_fn_denied() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.protocols = vec![
            &env,
            ProtocolRule {
                contract: addr(&env, 3),
                fns: Some(vec![&env, Symbol::new(&env, "swap")]),

                paused: false,
            },
        ];
        let mut l = Ledger::empty(&env);
        assert!(matches!(
            decide(
                &env,
                &sa,
                Some(&p),
                &alive(),
                &mut l,
                1000,
                vec![&env, proto_ctx(&env, 3, "drain")]
            )
            .first()
            .unwrap(),
            Decision::Blocked(Error::FunctionNotAllowed)
        ));
    }

    #[test]
    /// SPEC §6.3: contract not in protocols → `UnknownContract`.
    fn protocol_unknown_contract_denied() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.protocols = vec![
            &env,
            ProtocolRule {
                contract: addr(&env, 3),
                fns: None,

                paused: false,
            },
        ];
        let mut l = Ledger::empty(&env);
        assert!(matches!(
            decide(
                &env,
                &sa,
                Some(&p),
                &alive(),
                &mut l,
                1000,
                vec![&env, proto_ctx(&env, 4, "swap")]
            )
            .first()
            .unwrap(),
            Decision::Blocked(Error::UnknownContract)
        ));
    }

    #[test]
    /// SPEC §6.3: allowlist classification happens before arg inspection —
    /// a protocol contract named like an SAC is not parsed as a transfer.
    fn protocol_classification_precedes_arg_inspection() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        // Protocol contract 3 is NOT in cfg.assets, but is in cfg.protocols.
        p.protocols = vec![
            &env,
            ProtocolRule {
                contract: addr(&env, 3),
                fns: None,

                paused: false,
            },
        ];
        let mut l = Ledger::empty(&env);
        // Call named "transfer" on protocol contract 3 with SAC-shaped args.
        // Must be classified as Protocol (allowed), not AssetTransfer.
        let ctx = vec![&env, transfer_ctx(&env, 3, 2, 5)];
        let d = decide(&env, &sa, Some(&p), &alive(), &mut l, 1000, ctx.clone());
        assert!(matches!(d.first().unwrap(), Decision::Allowed));
        assert_eq!(l.total, 0);
    }

    #[test]
    fn account_gates_order_beats_calls() {
        let env = Env::default();
        let sa = self_addr(&env);
        let p = Some(base_policy(&env));
        let mut l = Ledger::empty(&env);
        let ctx = vec![&env, transfer_ctx(&env, 1, 2, 1)];

        let frozen = AccountState {
            admin_frozen: true,
            last_heartbeat: 0,
        };
        assert!(matches!(
            decide(&env, &sa, p.as_ref(), &frozen, &mut l, 1000, ctx.clone())
                .first()
                .unwrap(),
            Decision::Blocked(Error::AdminFrozen)
        ));

        let mut paused = base_policy(&env);
        paused.paused = true;
        assert!(matches!(
            decide(
                &env,
                &sa,
                Some(&paused),
                &alive(),
                &mut l,
                1000,
                ctx.clone()
            )
            .first()
            .unwrap(),
            Decision::Blocked(Error::Paused)
        ));

        let mut dms = base_policy(&env);
        dms.dms_grace_secs = 100;
        let st = AccountState {
            admin_frozen: false,
            last_heartbeat: 500,
        };
        assert!(matches!(
            decide(&env, &sa, Some(&dms), &st, &mut l, 700, ctx.clone())
                .first()
                .unwrap(),
            Decision::Blocked(Error::HeartbeatExpired)
        ));
        let st2 = AccountState {
            admin_frozen: false,
            last_heartbeat: 650,
        };
        assert!(matches!(
            decide(&env, &sa, Some(&dms), &st2, &mut l, 700, ctx.clone())
                .first()
                .unwrap(),
            Decision::Allowed
        ));
    }

    /// SPEC §4 rule 5: outside `active_from`/`active_until` every context is
    /// blocked before classification, and nothing is admitted to the window.
    #[test]
    fn outside_active_window_blocks_before_classification() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.active_from = 2_000;
        p.active_until = 3_000;
        let mut l = Ledger::empty(&env);
        // A transfer every other gate would admit, plus the self-call the
        // dead-man path allows: neither may slip past the account-level gate.
        let ctx = vec![&env, transfer_ctx(&env, 1, 2, 5), heartbeat_ctx(&env, &sa)];
        let d = decide(&env, &sa, Some(&p), &alive(), &mut l, 1_000, ctx.clone());
        assert_eq!(d.len(), 2);
        for verdict in &d {
            assert!(matches!(
                verdict,
                Decision::Blocked(Error::OutsideActiveWindow)
            ));
        }
        assert_eq!(l.total, 0, "a blocked window must not admit spend");
    }

    /// SPEC §5.2: the dead-man gate (row 2) and the active-window gate (row 5)
    /// can bind the same account at the same instant, and only one reason
    /// surfaces. The reported reason is the dead-man one because `decide()`
    /// tests the account-state gates in a single `if / else if` chain; applying
    /// only the `unfreeze` half (`LastHeartbeat = now`, never `PolicyConfig`)
    /// then reveals `outside_active_window` on the very next attempt.
    #[test]
    fn heartbeat_expiry_and_active_window_both_firing_reports_heartbeat_expired() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.dms_grace_secs = 100;
        p.active_from = 5_000;
        p.active_until = 6_000;
        p.window_cap = 100;
        let mut l = Ledger::empty(&env);

        // A spend the classification rules would admit, plus the heartbeat that
        // would be the agent's own escape route. Neither may slip past the gates.
        let ctx = vec![&env, transfer_ctx(&env, 1, 2, 5), heartbeat_ctx(&env, &sa)];

        // Both gates true at `now = 1_000`: silent for 500s (> grace 100) and
        // before `active_from`. The dead-man leg is the only reason reported.
        let stale = AccountState {
            admin_frozen: false,
            last_heartbeat: 500,
        };
        let both = decide(&env, &sa, Some(&p), &stale, &mut l, 1_000, ctx.clone());
        assert_eq!(both.len(), 2, "one verdict per context");
        for verdict in &both {
            assert!(
                matches!(verdict, Decision::Blocked(Error::HeartbeatExpired)),
                "dead-man must outrank the active window, got {verdict:?}"
            );
        }
        assert_eq!(l.total, 0, "a denied batch must not admit spend");

        // The `unfreeze` half only. Same policy, same ledger time: the account is
        // still blocked, and now the operator sees the other gate for the first
        // time. This is the reversal trap §5.2 exists to name.
        let re_armed = AccountState {
            admin_frozen: false,
            last_heartbeat: 1_000,
        };
        let after_unfreeze = decide(&env, &sa, Some(&p), &re_armed, &mut l, 1_000, ctx.clone());
        for verdict in &after_unfreeze {
            assert!(
                matches!(verdict, Decision::Blocked(Error::OutsideActiveWindow)),
                "unfreeze must not clear the window leg, got {verdict:?}"
            );
        }
        assert_eq!(l.total, 0, "still denied, so still no spend");

        // The `set_policy` half: a policy whose bounds admit `now`, installed at
        // `now` (which is what stamps `LastHeartbeat = now`). Both legs clear.
        let mut renewed = p.clone();
        renewed.active_from = 0;
        renewed.active_until = 0;
        let revived = decide(&env, &sa, Some(&renewed), &re_armed, &mut l, 1_000, ctx);
        for verdict in &revived {
            assert!(
                matches!(verdict, Decision::Allowed),
                "renewed window plus a re-armed clock must admit, got {verdict:?}"
            );
        }
        assert_eq!(l.total, 5, "the admitted transfer is the first spend");
    }

    #[test]
    fn active_window_boundaries_are_inclusive() {
        // SPEC §4 row 5: block when `now < active_from` or `now > active_until`,
        // so `now == active_from` and `now == active_until` are allowed. Pin
        // the exact boundary instants so an off-by-one in a refactor cannot
        // silently shift operator-defined execution windows.
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.active_from = 1_000;
        p.active_until = 2_000;
        let mut l = Ledger::empty(&env);

        // One second before the window opens: blocked.
        let d_before = decide(
            &env,
            &sa,
            Some(&p),
            &alive(),
            &mut l,
            p.active_from - 1,
            vec![&env, transfer_ctx(&env, 1, 2, 5)],
        );
        assert!(matches!(
            d_before.first().unwrap(),
            Decision::Blocked(Error::OutsideActiveWindow)
        ));

        // Exactly at `active_from`: allowed (inclusive lower bound).
        let d_from = decide(
            &env,
            &sa,
            Some(&p),
            &alive(),
            &mut l,
            p.active_from,
            vec![&env, transfer_ctx(&env, 1, 2, 5)],
        );
        assert!(matches!(d_from.first().unwrap(), Decision::Allowed));

        // Exactly at `active_until`: allowed (inclusive upper bound).
        let d_until = decide(
            &env,
            &sa,
            Some(&p),
            &alive(),
            &mut l,
            p.active_until,
            vec![&env, transfer_ctx(&env, 1, 2, 5)],
        );
        assert!(matches!(d_until.first().unwrap(), Decision::Allowed));

        // One second after the window closes: blocked.
        let d_after = decide(
            &env,
            &sa,
            Some(&p),
            &alive(),
            &mut l,
            p.active_until + 1,
            vec![&env, transfer_ctx(&env, 1, 2, 5)],
        );
        assert!(matches!(
            d_after.first().unwrap(),
            Decision::Blocked(Error::OutsideActiveWindow)
        ));
    }

    #[test]
    fn active_window_open_bounds_are_ignored() {
        // `active_from == 0` and `active_until == 0` disable the respective
        // bound entirely, so the boundary semantics above only apply to
        // configured (non-zero) bounds.
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.active_from = 0;
        p.active_until = 0;
        let mut l = Ledger::empty(&env);

        // Far before any configured window and far after: still allowed.
        for now in [0u64, 1, u64::MAX] {
            let d = decide(
                &env,
                &sa,
                Some(&p),
                &alive(),
                &mut l,
                now,
                vec![&env, transfer_ctx(&env, 1, 2, 5)],
            );
            assert!(
                matches!(d.first().unwrap(), Decision::Allowed),
                "now={now} should be allowed when both bounds are disabled"
            );
        }
    }

    #[test]
    fn heartbeat_allowed_but_expired_blocked_even_for_heartbeat() {
        let env = Env::default();
        let sa = self_addr(&env);
        let hb = vec![&env, heartbeat_ctx(&env, &sa)];
        let mut p = base_policy(&env);
        p.dms_grace_secs = 100;
        let expired = AccountState {
            admin_frozen: false,
            last_heartbeat: 500,
        };
        let mut l = Ledger::empty(&env);
        assert!(matches!(
            decide(&env, &sa, Some(&p), &expired, &mut l, 700, hb.clone())
                .first()
                .unwrap(),
            Decision::Blocked(Error::HeartbeatExpired)
        ));
        let fresh = AccountState {
            admin_frozen: false,
            last_heartbeat: 650,
        };
        assert!(matches!(
            decide(&env, &sa, Some(&p), &fresh, &mut l, 700, hb.clone())
                .first()
                .unwrap(),
            Decision::Allowed
        ));
    }

    #[test]
    fn bundled_heartbeat_with_spend_evaluated_against_pre_transaction_heartbeat() {
        // Issue #318: A bundle of [heartbeat, transfer] is evaluated against
        // the pre-transaction heartbeat. If the account is expired, both contexts
        // are blocked by rule #3 with HeartbeatExpired.
        let env = Env::default();
        let sa = self_addr(&env);
        let bundle = vec![&env, heartbeat_ctx(&env, &sa), transfer_ctx(&env, 1, 2, 5)];
        let mut p = base_policy(&env);
        p.dms_grace_secs = 100;
        let expired = AccountState {
            admin_frozen: false,
            last_heartbeat: 500,
        };
        let mut l = Ledger::empty(&env);
        let verdicts = decide(&env, &sa, Some(&p), &expired, &mut l, 700, bundle);
        assert_eq!(verdicts.len(), 2);
        for v in verdicts {
            assert!(matches!(v, Decision::Blocked(Error::HeartbeatExpired)));
        }
    }

    #[test]
    fn zero_and_negative_amounts_block_and_preserve_window_total() {
        // Issue #573: stable InvalidAmount outcomes; no malformed amount can
        // reduce or consume an existing rolling total.
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.window_cap = 100;
        p.window_secs = 60;
        let mut l = Ledger::empty(&env);

        let v0 = decide(
            &env,
            &sa,
            Some(&p),
            &alive(),
            &mut l,
            1_000,
            vec![&env, transfer_ctx(&env, 1, 2, 40)],
        );
        let d0 = v0.first().unwrap();
        assert!(matches!(d0, Decision::Allowed));
        assert_eq!(l.total, 40);

        for bad in [0i128, -1, i128::MIN] {
            let v = decide(
                &env,
                &sa,
                Some(&p),
                &alive(),
                &mut l,
                1_000,
                vec![&env, transfer_ctx(&env, 1, 2, bad)],
            );
            let d = v.first().unwrap();
            assert!(matches!(d, Decision::Blocked(Error::InvalidAmount)));
            assert_eq!(l.total, 40);
            assert_eq!(l.len(), 1);
        }

        // The full remaining pre-tx headroom is still usable: 40 + 60 == 100.
        let v_ok = decide(
            &env,
            &sa,
            Some(&p),
            &alive(),
            &mut l,
            1_000,
            vec![&env, transfer_ctx(&env, 1, 2, 60)],
        );
        let d_ok = v_ok.first().unwrap();
        assert!(matches!(d_ok, Decision::Allowed));
        assert_eq!(l.total, 100);
    }

    #[test]
    fn malformed_amount_encoding_is_default_deny() {
        // Issue #573: an amount that is not decodable as i128 falls through to
        // UnknownContract and cannot touch the rolling total.
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.window_cap = 100;
        let mut l = Ledger::empty(&env);
        l.admit(1_000, 30);

        let mut args: Vec<Val> = Vec::new(&env);
        args.push_back(addr(&env, 9).into_val(&env));
        args.push_back(addr(&env, 2).into_val(&env));
        args.push_back(Symbol::new(&env, "not_an_i128").into_val(&env));
        let malformed = vec![
            &env,
            Context::Contract(ContractContext {
                contract: addr(&env, 1),
                fn_name: Symbol::new(&env, "transfer"),
                args,
            }),
        ];
        let v = decide(&env, &sa, Some(&p), &alive(), &mut l, 1_000, malformed);
        let d = v.first().unwrap();
        assert!(matches!(d, Decision::Blocked(Error::UnknownContract)));
        assert_eq!(l.total, 30);
    }

    #[test]
    fn other_self_function_rejected() {
        let env = Env::default();
        let sa = self_addr(&env);
        let p = Some(base_policy(&env));
        let mut l = Ledger::empty(&env);
        let ctx = vec![
            &env,
            Context::Contract(ContractContext {
                contract: sa.clone(),
                fn_name: Symbol::new(&env, "set_policy"),
                args: Vec::new(&env),
            }),
        ];
        let d = decide(&env, &sa, p.as_ref(), &alive(), &mut l, 1000, ctx.clone());
        assert!(matches!(
            d.first().unwrap(),
            Decision::Blocked(Error::SelfFunctionNotAllowed)
        ));
    }

    fn transfer_ctx_with_extra_args(
        env: &Env,
        asset: u8,
        to: u8,
        amount: i128,
        extra: u32,
    ) -> Context {
        let mut args: Vec<Val> = Vec::new(env);
        args.push_back(self_addr(env).into_val(env));
        args.push_back(addr(env, to).into_val(env));
        args.push_back(amount.into_val(env));
        for i in 0..extra {
            args.push_back(i128::from(i).into_val(env));
        }
        Context::Contract(ContractContext {
            contract: addr(env, asset),
            fn_name: Symbol::new(env, "transfer"),
            args,
        })
    }

    fn transfer_from_ctx_with_arg_count(
        env: &Env,
        asset: u8,
        to: u8,
        amount: i128,
        count: u32,
    ) -> Context {
        let mut args: Vec<Val> = Vec::new(env);
        args.push_back(self_addr(env).into_val(env));
        args.push_back(self_addr(env).into_val(env));
        args.push_back(addr(env, to).into_val(env));
        args.push_back(amount.into_val(env));
        if count < 4 {
            let mut short: Vec<Val> = Vec::new(env);
            for i in 0..count {
                if let Some(v) = args.get(i) {
                    short.push_back(v);
                }
            }
            args = short;
        } else {
            for i in 4..count {
                args.push_back(i128::from(i).into_val(env));
            }
        }
        Context::Contract(ContractContext {
            contract: addr(env, asset),
            fn_name: Symbol::new(env, "transfer_from"),
            args,
        })
    }

    #[test]
    fn arity_guard_transfer_4_args_is_denied() {
        let env = Env::default();
        let sa = self_addr(&env);
        let p = base_policy(&env);
        let mut l = Ledger::empty(&env);
        let ctx = vec![&env, transfer_ctx_with_extra_args(&env, 1, 2, 5, 1)];
        let d = decide(&env, &sa, Some(&p), &alive(), &mut l, 1000, ctx.clone());
        assert!(matches!(
            d.first().unwrap(),
            Decision::Blocked(Error::UnknownContract)
        ));
    }

    #[test]
    fn arity_guard_transfer_2_args_is_denied() {
        let env = Env::default();
        let sa = self_addr(&env);
        let p = base_policy(&env);
        let mut l = Ledger::empty(&env);
        let mut args: Vec<Val> = Vec::new(&env);
        args.push_back(self_addr(&env).into_val(&env));
        args.push_back(addr(&env, 2).into_val(&env));
        let ctx = vec![
            &env,
            Context::Contract(ContractContext {
                contract: addr(&env, 1),
                fn_name: Symbol::new(&env, "transfer"),
                args,
            }),
        ];
        let d = decide(&env, &sa, Some(&p), &alive(), &mut l, 1000, ctx.clone());
        assert!(matches!(
            d.first().unwrap(),
            Decision::Blocked(Error::UnknownContract)
        ));
    }

    #[test]
    fn arity_guard_transfer_from_5_args_is_denied() {
        let env = Env::default();
        let sa = self_addr(&env);
        let p = base_policy(&env);
        let mut l = Ledger::empty(&env);
        let ctx = vec![&env, transfer_from_ctx_with_arg_count(&env, 1, 2, 5, 5)];
        let d = decide(&env, &sa, Some(&p), &alive(), &mut l, 1000, ctx.clone());
        assert!(matches!(
            d.first().unwrap(),
            Decision::Blocked(Error::UnknownContract)
        ));
    }

    #[test]
    fn arity_guard_transfer_from_3_args_is_denied() {
        let env = Env::default();
        let sa = self_addr(&env);
        let p = base_policy(&env);
        let mut l = Ledger::empty(&env);
        let ctx = vec![&env, transfer_from_ctx_with_arg_count(&env, 1, 2, 5, 3)];
        let d = decide(&env, &sa, Some(&p), &alive(), &mut l, 1000, ctx.clone());
        assert!(matches!(
            d.first().unwrap(),
            Decision::Blocked(Error::UnknownContract)
        ));
    }

    #[test]
    fn arity_guard_transfer_from_4_args_is_allowed() {
        let env = Env::default();
        let sa = self_addr(&env);
        let p = base_policy(&env);
        let mut l = Ledger::empty(&env);
        let ctx = vec![&env, transfer_from_ctx_with_arg_count(&env, 1, 2, 5, 4)];
        let d = decide(&env, &sa, Some(&p), &alive(), &mut l, 1000, ctx.clone());
        assert!(matches!(d.first().unwrap(), Decision::Allowed));
    }

    #[test]
    fn per_recipient_cap_enforced_independently() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        let r2 = addr(&env, 2);
        let r3 = addr(&env, 3);
        p.recipients = vec![&env, r2.clone(), r3.clone()];
        p.window_cap = 1_000; // generous global cap
        p.recipient_window_caps = vec![
            &env,
            RecipientCap {
                recipient: r2.clone(),
                cap: 100,
            },
        ];
        let mut l = Ledger::empty(&env);

        // r2 is bound by its per-recipient cap.
        let d1 = decide(
            &env,
            &sa,
            Some(&p),
            &alive(),
            &mut l,
            1000,
            vec![&env, transfer_ctx(&env, 1, 2, 101)],
        );
        assert!(matches!(
            d1.first().unwrap(),
            Decision::Blocked(Error::WindowCapExceeded)
        ));

        // r3 is not in the override map, so it falls back to the global cap.
        let d2 = decide(
            &env,
            &sa,
            Some(&p),
            &alive(),
            &mut l,
            1000,
            vec![&env, transfer_ctx(&env, 1, 3, 500)],
        );
        assert!(matches!(d2.first().unwrap(), Decision::Allowed));

        // Allowed spends to r2 are tracked only in its own ledger.
        let d3 = decide(
            &env,
            &sa,
            Some(&p),
            &alive(),
            &mut l,
            1000,
            vec![&env, transfer_ctx(&env, 1, 2, 80)],
        );
        assert!(matches!(d3.first().unwrap(), Decision::Allowed));
        let d4 = decide(
            &env,
            &sa,
            Some(&p),
            &alive(),
            &mut l,
            1000,
            vec![&env, transfer_ctx(&env, 1, 2, 21)],
        );
        assert!(matches!(
            d4.first().unwrap(),
            Decision::Blocked(Error::WindowCapExceeded)
        ));
    }

    #[test]
    fn per_recipient_cap_stages_cumulatively_within_request() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.window_cap = 1_000;
        p.recipient_window_caps = vec![
            &env,
            RecipientCap {
                recipient: addr(&env, 2),
                cap: 100,
            },
        ];
        let mut l = Ledger::empty(&env);

        let ctx = vec![
            &env,
            transfer_ctx(&env, 1, 2, 60),
            transfer_ctx(&env, 1, 2, 50), // cumulative 110 > 100
        ];
        let d = decide(&env, &sa, Some(&p), &alive(), &mut l, 1000, ctx);
        assert!(matches!(
            d.get(1).unwrap(),
            Decision::Blocked(Error::WindowCapExceeded)
        ));
        assert_eq!(l.recipient_total(&addr(&env, 2)), 0);
    }

    #[test]
    fn per_recipient_and_global_caps_both_bind() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        let r2 = addr(&env, 2);
        p.window_cap = 50; // tighter global cap
        p.recipient_window_caps = vec![
            &env,
            RecipientCap {
                recipient: r2.clone(),
                cap: 100,
            },
        ];
        let mut l = Ledger::empty(&env);

        // The per-recipient cap (100) is higher, but the global cap (50) blocks first.
        let d = decide(
            &env,
            &sa,
            Some(&p),
            &alive(),
            &mut l,
            1000,
            vec![&env, transfer_ctx(&env, 1, 2, 60)],
        );
        assert!(matches!(
            d.first().unwrap(),
            Decision::Blocked(Error::WindowCapExceeded)
        ));
    }

    #[test]
    fn per_recipient_cap_with_allow_any_recipient() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.allow_any_recipient = true;
        p.window_cap = 1_000;
        p.recipient_window_caps = vec![
            &env,
            RecipientCap {
                recipient: addr(&env, 2),
                cap: 50,
            },
        ];
        let mut l = Ledger::empty(&env);

        // Listed recipient is bound by its per-recipient cap.
        let d1 = decide(
            &env,
            &sa,
            Some(&p),
            &alive(),
            &mut l,
            1000,
            vec![&env, transfer_ctx(&env, 1, 2, 51)],
        );
        assert!(matches!(
            d1.first().unwrap(),
            Decision::Blocked(Error::WindowCapExceeded)
        ));

        // Unlisted recipient falls back to the global cap and is allowed.
        let d2 = decide(
            &env,
            &sa,
            Some(&p),
            &alive(),
            &mut l,
            1000,
            vec![&env, transfer_ctx(&env, 1, 99, 500)],
        );
        assert!(matches!(d2.first().unwrap(), Decision::Allowed));
    }

    #[test]
    fn protocol_call_rate_limit_disabled_by_default() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.protocols = vec![
            &env,
            ProtocolRule {
                contract: addr(&env, 3),
                fns: None,

                paused: false,
            },
        ];
        p.protocol_calls_per_window = 0; // disabled
        let mut l = Ledger::empty(&env);

        // Should allow unlimited protocol calls when disabled
        for _ in 0..10 {
            let d = decide(
                &env,
                &sa,
                Some(&p),
                &alive(),
                &mut l,
                1000,
                vec![&env, proto_ctx(&env, 3, "swap")],
            );
            assert!(matches!(d.first().unwrap(), Decision::Allowed));
        }
    }

    #[test]
    fn protocol_call_rate_limit_blocks_at_threshold() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.protocols = vec![
            &env,
            ProtocolRule {
                contract: addr(&env, 3),
                fns: None,

                paused: false,
            },
        ];
        p.protocol_calls_per_window = 3;
        let mut l = Ledger::empty(&env);

        // First 3 calls allowed
        for i in 0..3 {
            let d = decide(
                &env,
                &sa,
                Some(&p),
                &alive(),
                &mut l,
                1000,
                vec![&env, proto_ctx(&env, 3, "swap")],
            );
            assert!(
                matches!(d.first().unwrap(), Decision::Allowed),
                "Call {} should be allowed",
                i + 1
            );
        }
        assert_eq!(l.protocol_call_total, 3);

        // 4th call blocked
        let d4 = decide(
            &env,
            &sa,
            Some(&p),
            &alive(),
            &mut l,
            1000,
            vec![&env, proto_ctx(&env, 3, "swap")],
        );
        assert!(matches!(
            d4.first().unwrap(),
            Decision::Blocked(Error::ProtocolCallRateExceeded)
        ));
        // Ledger should not be updated
        assert_eq!(l.protocol_call_total, 3);
    }

    #[test]
    fn protocol_call_rate_limit_resets_with_window() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.window_secs = 100;
        p.protocols = vec![
            &env,
            ProtocolRule {
                contract: addr(&env, 3),
                fns: None,

                paused: false,
            },
        ];
        p.protocol_calls_per_window = 2;
        let mut l = Ledger::empty(&env);

        // Use up the limit at time 1000
        let d1 = decide(
            &env,
            &sa,
            Some(&p),
            &alive(),
            &mut l,
            1000,
            vec![&env, proto_ctx(&env, 3, "swap")],
        );
        assert!(matches!(d1.first().unwrap(), Decision::Allowed));
        let d2 = decide(
            &env,
            &sa,
            Some(&p),
            &alive(),
            &mut l,
            1000,
            vec![&env, proto_ctx(&env, 3, "swap")],
        );
        assert!(matches!(d2.first().unwrap(), Decision::Allowed));
        assert_eq!(l.protocol_call_total, 2);

        // Third call within window blocked
        let d3 = decide(
            &env,
            &sa,
            Some(&p),
            &alive(),
            &mut l,
            1050,
            vec![&env, proto_ctx(&env, 3, "swap")],
        );
        assert!(matches!(
            d3.first().unwrap(),
            Decision::Blocked(Error::ProtocolCallRateExceeded)
        ));

        // After window expires (1000 + 100 = 1100), new calls allowed
        let d4 = decide(
            &env,
            &sa,
            Some(&p),
            &alive(),
            &mut l,
            1200,
            vec![&env, proto_ctx(&env, 3, "swap")],
        );
        assert!(matches!(d4.first().unwrap(), Decision::Allowed));
        assert_eq!(l.protocol_call_total, 1);
    }

    #[test]
    fn protocol_call_rate_limit_stages_within_request() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.protocols = vec![
            &env,
            ProtocolRule {
                contract: addr(&env, 3),
                fns: None,

                paused: false,
            },
        ];
        p.protocol_calls_per_window = 2;
        let mut l = Ledger::empty(&env);

        // Batch request: 1 call allowed, 2nd allowed, 3rd blocked (cumulative)
        let ctx = vec![
            &env,
            proto_ctx(&env, 3, "swap"),
            proto_ctx(&env, 3, "swap"),
            proto_ctx(&env, 3, "swap"), // cumulative 3 > limit of 2
        ];
        let d = decide(&env, &sa, Some(&p), &alive(), &mut l, 1000, ctx);
        assert!(matches!(d.first().unwrap(), Decision::Allowed));
        assert!(matches!(d.get(1).unwrap(), Decision::Allowed));
        assert!(matches!(
            d.get(2).unwrap(),
            Decision::Blocked(Error::ProtocolCallRateExceeded)
        ));
        // Ledger should not be updated (all-or-nothing commit)
        assert_eq!(l.protocol_call_total, 0);
    }

    #[test]
    fn self_call_and_asset_transfer_do_not_consume_protocol_rate_limit() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.window_cap = 1_000;
        p.protocols = vec![
            &env,
            ProtocolRule {
                contract: addr(&env, 3),
                fns: None,

                paused: false,
            },
        ];
        p.protocol_calls_per_window = 2;
        let mut l = Ledger::empty(&env);

        // Mix of self-call, asset transfer, and protocol calls
        let ctx = vec![
            &env,
            heartbeat_ctx(&env, &sa),      // SelfCall - should not count
            transfer_ctx(&env, 1, 2, 100), // AssetTransfer - should not count
            proto_ctx(&env, 3, "swap"),    // Protocol - counts
            proto_ctx(&env, 3, "swap"),    // Protocol - counts
        ];
        let d = decide(&env, &sa, Some(&p), &alive(), &mut l, 1000, ctx);
        assert!(matches!(d.first().unwrap(), Decision::Allowed));
        assert!(matches!(d.get(1).unwrap(), Decision::Allowed));
        assert!(matches!(d.get(2).unwrap(), Decision::Allowed));
        assert!(matches!(d.get(3).unwrap(), Decision::Allowed));
        // Only 2 protocol calls should be counted
        assert_eq!(l.protocol_call_total, 2);
        assert_eq!(l.total, 100); // asset transfer counted separately
    }

    #[test]
    fn backstop_merge_never_admits_what_true_rolling_sum_would_reject() {
        // Issue #19: drive the ledger to exactly MAX_WINDOW_ENTRIES and one
        // past it, then assert the merge-forward backstop never *loosens*
        // enforcement: any admission the merged (over-counted) ledger allows
        // is an admission the true, un-merged rolling sum would also allow.
        let env = Env::default();
        env.cost_estimate().budget().reset_unlimited();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.window_secs = 5_000;
        let mut l = Ledger::empty(&env);

        // Exactly MAX_WINDOW_ENTRIES distinct seconds (amount 1 each): the
        // bound is not exceeded, so no merge has happened yet.
        for ts in 0..u64::from(MAX_WINDOW_ENTRIES) {
            l.admit(ts, 1);
        }
        assert_eq!(l.entries.len(), MAX_WINDOW_ENTRIES);

        // One more distinct second crosses the bound: the two oldest entries
        // merge forward into a single entry at the NEWER timestamp.
        l.admit(u64::from(MAX_WINDOW_ENTRIES), 1);
        assert_eq!(l.entries.len(), MAX_WINDOW_ENTRIES);
        let head = l.entries.first().unwrap();
        assert_eq!(head.ts, 1, "merged ts must be the newer of the two");
        assert_eq!(head.amount, 2);

        // Prune at the exact point where the true (un-merged) ts-0 spend has
        // expired; the merged entry keeps ts 1, so that amount is retained.
        p.window_cap = i128::from(MAX_WINDOW_ENTRIES) + 1;
        l.prune(p.window_secs, p.window_secs);
        let true_rolling_sum = i128::from(MAX_WINDOW_ENTRIES); // ts 1..=MAX alive
        assert!(
            l.total >= true_rolling_sum,
            "merge must over-count, never under-count"
        );

        // Property: merged_allows(amount) => true_allows(amount).
        let mut observed_strictness = false;
        for amount in [1i128, 2, 3, 5, 8] {
            let mut trial = l.clone();
            let verdict = decide(
                &env,
                &sa,
                Some(&p),
                &alive(),
                &mut trial,
                p.window_secs,
                vec![&env, transfer_ctx(&env, 1, 2, amount)],
            );
            let merged_allows = matches!(verdict.first().unwrap(), Decision::Allowed);
            let true_allows = true_rolling_sum + amount <= p.window_cap;
            assert!(
                !merged_allows || true_allows,
                "post-merge admitted {amount} that the true rolling sum rejects"
            );
            if !merged_allows && true_allows {
                observed_strictness = true;
            }
        }
        assert!(
            observed_strictness,
            "expected the over-count to make at least one admission stricter"
        );
    }

    #[test]
    fn multi_asset_batch_unit_mixing_summation() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.assets = vec![&env, addr(&env, 1), addr(&env, 2)];
        p.window_cap = 150;
        p.per_tx_cap = 100;
        let mut l = Ledger::empty(&env);
        let ctx = vec![
            &env,
            transfer_ctx(&env, 1, 2, 40),
            transfer_ctx(&env, 2, 2, 60),
        ];
        let d = decide(&env, &sa, Some(&p), &alive(), &mut l, 1000, ctx);
        assert!(matches!(d.first().unwrap(), Decision::Allowed));
        assert_eq!(l.total, 100);
    }

    /// SPEC §3.1 / §6 Invariant: Staged window admissions commit only if every context passes.
    ///
    /// When evaluating a multi-context batch where one context passes and another is blocked,
    /// the staged spend of the passing context must never be committed to the ledger.
    /// A subsequent transfer within the window must still fit the pre-batch budget.
    #[test]
    fn failed_multi_context_batch_never_commits_staged_window_admissions() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.window_cap = 100;
        p.per_tx_cap = 80;
        let mut l = Ledger::empty(&env);

        // Batch: context 1 is valid (40 <= 80 per-tx, 40 <= 100 window),
        // context 2 is blocked (90 > 80 per-tx).
        let batch = vec![
            &env,
            transfer_ctx(&env, 1, 2, 40),
            transfer_ctx(&env, 1, 2, 90),
        ];
        let d = decide(&env, &sa, Some(&p), &alive(), &mut l, 1000, batch);
        assert_eq!(d.len(), 2);
        assert!(matches!(d.first().unwrap(), Decision::Allowed));
        assert!(matches!(
            d.get(1).unwrap(),
            Decision::Blocked(Error::PerTxCapExceeded)
        ));

        // Ledger total and entries must be unchanged (all-or-nothing).
        assert_eq!(l.total, 0);
        assert_eq!(l.len(), 0);

        // Subsequent in-window transfer of 70 must succeed against the unconsumed budget of 100.
        // (If the staged 40 had committed, 40 + 70 = 110 would have exceeded window_cap 100).
        let subsequent = vec![&env, transfer_ctx(&env, 1, 2, 70)];
        let d2 = decide(&env, &sa, Some(&p), &alive(), &mut l, 1000, subsequent);
        assert!(matches!(d2.first().unwrap(), Decision::Allowed));
        assert_eq!(l.total, 70);
        assert_eq!(l.len(), 1);
    }

    /// The reason `__check_auth` reports for a set of verdicts: the **first**
    /// blocked context in iteration order, mirroring the `first_error` fold in
    /// `src/lib.rs`. `decide()` itself returns one verdict per context and never
    /// short-circuits, so which code surfaces is a property of this fold, not of
    /// the engine loop — hence a documented claim needs its own helper.
    fn reported_reason(verdicts: &[Decision]) -> Option<Error> {
        verdicts.iter().find_map(|v| match v {
            Decision::Blocked(e) => Some(*e),
            Decision::Allowed => None,
        })
    }

    /// SPEC §6.0 worked example: a mixed batch authorizes nothing, commits no
    /// window admission, and reports the first failing context — which is
    /// order-dependent, so the order is pinned in both directions.
    #[test]
    fn mixed_multi_context_batch_reports_the_first_failing_context() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.per_tx_cap = 80;
        p.window_cap = 100;
        p.protocols = vec![
            &env,
            ProtocolRule {
                contract: addr(&env, 3),
                fns: None,
                paused: false,
            },
        ];
        let mut l = Ledger::empty(&env);

        // [allowlisted protocol call, admissible transfer, over-cap transfer].
        let batch = vec![
            &env,
            proto_ctx(&env, 3, "deposit"),
            transfer_ctx(&env, 1, 2, 40),
            transfer_ctx(&env, 1, 2, 90),
        ];
        let d = decide(&env, &sa, Some(&p), &alive(), &mut l, 1_000, batch);
        assert_eq!(d.len(), 3, "one verdict per context");
        assert!(matches!(d.first().unwrap(), Decision::Allowed));
        assert!(matches!(d.get(1).unwrap(), Decision::Allowed));
        assert!(matches!(
            d.get(2).unwrap(),
            Decision::Blocked(Error::PerTxCapExceeded)
        ));
        assert_eq!(
            reported_reason(&d),
            Some(Error::PerTxCapExceeded),
            "the one failing context is the reported reason"
        );
        // The admissible 40 was staged and dropped with the batch: no global
        // entry, no total. `Window` is never written for a denied batch.
        assert_eq!(l.total, 0);
        assert_eq!(l.len(), 0);

        // The drop was real: 70 fits the untouched 100-unit budget. Had the
        // staged 40 committed, 40 + 70 = 110 would have been `window_cap_exceeded`.
        let after = decide(
            &env,
            &sa,
            Some(&p),
            &alive(),
            &mut l,
            1_000,
            vec![&env, transfer_ctx(&env, 1, 2, 70)],
        );
        assert!(matches!(after.first().unwrap(), Decision::Allowed));
        assert_eq!(l.total, 70);

        // Two failing contexts at once: the reported reason is whichever comes
        // first in iteration order, and that order is the caller's transaction.
        let mut l2 = Ledger::empty(&env);
        let recipient_first = vec![
            &env,
            // addr(4) is in no allowlist, so this is a recipient denial.
            transfer_ctx(&env, 1, 4, 5),
            transfer_ctx(&env, 1, 2, 90),
        ];
        let d_recipient = decide(
            &env,
            &sa,
            Some(&p),
            &alive(),
            &mut l2,
            1_000,
            recipient_first,
        );
        assert_eq!(
            reported_reason(&d_recipient),
            Some(Error::RecipientNotAllowed),
            "the first blocked context wins, and the second is still evaluated"
        );
        assert!(matches!(
            d_recipient.get(1).unwrap(),
            Decision::Blocked(Error::PerTxCapExceeded)
        ));

        // Same two denials, opposite order: same verdicts, different report.
        let cap_first = vec![
            &env,
            transfer_ctx(&env, 1, 2, 90),
            transfer_ctx(&env, 1, 4, 5),
        ];
        let d_cap = decide(&env, &sa, Some(&p), &alive(), &mut l2, 1_000, cap_first);
        assert_eq!(
            reported_reason(&d_cap),
            Some(Error::PerTxCapExceeded),
            "reordering the contexts reorders the reported reason"
        );
        assert!(matches!(
            d_cap.get(1).unwrap(),
            Decision::Blocked(Error::RecipientNotAllowed)
        ));
        assert_eq!(l2.total, 0, "neither denied batch admitted any spend");
    }

    /// Per-instruction CPU budget the decision path is asserted against
    /// (issue #118). Stellar meters a Soroban invocation against a
    /// per-transaction instruction limit; this is the value quoted for the
    /// current network setting. The assertion is "the whole decision path, at
    /// the documented maximum list cardinalities, fits in one invocation's
    /// budget" — the claim SPEC §6.2 makes about a bounded worst case.
    const DECISION_PATH_CPU_BUDGET: u64 = 100_000_000;

    /// CPU instructions for one `decide` call, measured in isolation.
    ///
    /// The budget is reset *after* the scenario is built so only the decision
    /// path is charged, and the call is warmed first so one-time host setup
    /// (allocating the returned verdict vector, interning symbols) is not
    /// attributed to the path being measured.
    fn measure_decision_path(env: &Env, policy: &PolicyConfig, target: &Address) -> u64 {
        let asset = policy.assets.first().unwrap();
        let self_addr = addr(env, 200);
        let mut args: Vec<Val> = Vec::new(env);
        args.push_back(self_addr.clone().into_val(env));
        args.push_back(target.clone().into_val(env));
        args.push_back(5i128.into_val(env));
        let context = Context::Contract(ContractContext {
            contract: asset,
            fn_name: Symbol::new(env, "transfer"),
            args,
        });

        let run = |ledger: &mut Ledger| {
            decide(
                env,
                &self_addr,
                Some(policy),
                &alive(),
                ledger,
                1_000,
                vec![env, context.clone()],
            )
        };

        // Warm up, then charge only the measured call.
        let mut warmup = Ledger::empty(env);
        for _ in 0..10 {
            std::hint::black_box(run(&mut warmup));
        }
        warmup = Ledger::empty(env);
        env.cost_estimate().budget().reset_unlimited();
        let verdicts = run(&mut warmup);
        std::hint::black_box(&verdicts);
        env.cost_estimate().budget().cpu_instruction_cost()
    }

    /// Issue #118: measure the §6.2 decision path at the **documented maximum**
    /// list cardinalities, and assert the bound the SPEC now cites.
    ///
    /// Both shapes the issue calls for are measured:
    ///
    /// - **escape off**, the expensive case: the destination is in neither
    ///   list, so rule 1 sweeps the full 256-entry denylist and rule 2 sweeps
    ///   the full 256-entry allowlist before either misses. No early exit.
    /// - **escape on**, the cheap case: rule 2 is skipped, so only the denylist
    ///   is swept before the caps and window run.
    ///
    /// The escape-on cost is the *price of the escape hatch*, so it is
    /// asserted to be strictly cheaper — otherwise `allow_any_recipient` would
    /// be buying nothing. Both must fit one invocation's CPU budget; the
    /// numbers are printed so SPEC §6.2 can quote them, and
    /// `benches/worst_case_decision_path.rs` reports the same figures through
    /// the identical fixtures.
    #[test]
    fn worst_case_decision_path_measured_cost() {
        let env = Env::default();
        env.cost_estimate().budget().reset_unlimited();

        let target = worst_case_transfer_target(&env);

        let off = worst_case_transfer_policy(&env, false);
        let on = worst_case_transfer_policy(&env, true);

        let escape_off = measure_decision_path(&env, &off, &target);
        let escape_on = measure_decision_path(&env, &on, &target);

        std::println!(
            "worst-case decision path cpu instructions: \
             escape_off_full_scan={escape_off} escape_on={escape_on} \
             lists=2x{} budget={DECISION_PATH_CPU_BUDGET}",
            crate::types::MAX_RECIPIENT_ENTRIES,
        );

        assert!(
            escape_off > escape_on,
            "the full two-list scan must cost more than the escape-hatch path \
             (escape_off={escape_off}, escape_on={escape_on})"
        );
        assert!(
            escape_off <= DECISION_PATH_CPU_BUDGET,
            "worst-case §6.2 decision path exceeds the per-invocation CPU \
             budget: {escape_off} > {DECISION_PATH_CPU_BUDGET}"
        );
        assert!(
            escape_on <= DECISION_PATH_CPU_BUDGET,
            "escape-hatch §6.2 decision path exceeds the per-invocation CPU \
             budget: {escape_on} > {DECISION_PATH_CPU_BUDGET}"
        );
    }

    /// Issue #368: an empty `contexts` vec yields an empty verdict list
    /// (vacuously allowed — no `Decision::Blocked` entries) and commits zero
    /// window admissions. Approving an authorization that authorizes zero
    /// calls grants no capability and moves no funds; see SPEC §4.
    #[test]
    fn empty_auth_contexts_yields_vacuously_allowed() {
        let env = Env::default();
        let sa = self_addr(&env);
        let mut p = base_policy(&env);
        p.window_cap = 100;
        let mut ledger = Ledger::empty(&env);
        ledger.admit(1_000, 25);
        let before = ledger.clone();
        let contexts = Vec::new(&env);

        // Zero contexts authorize zero contract calls or host functions, so
        // vacuous approval grants no authority and leaves the ledger untouched.
        let verdicts = decide(&env, &sa, Some(&p), &alive(), &mut ledger, 1_000, contexts);

        assert!(
            verdicts.is_empty(),
            "zero auth contexts must produce zero per-context verdicts in the decision engine"
        );
        assert!(
            verdicts.iter().all(|d| matches!(d, Decision::Allowed)),
            "empty verdict list is vacuously allowed with no blocking decision"
        );
        assert_eq!(
            ledger, before,
            "zero-context authorization must not admit any spend or protocol calls"
        );
    }
}
