//! Reference-model checks: the exhaustive SPEC §4 decision table, and a
//! randomized differential model of the SPEC §3.1 rolling-window ledger.

use crate::engine::{decide, AccountState, Decision};
use crate::types::{
    Error, PolicyConfig, ProtocolRule, RecipientCap, SpendEntry, MAX_WINDOW_ENTRIES,
};
use crate::window::Ledger;
use soroban_sdk::auth::{
    Context, ContractContext, ContractExecutable, CreateContractHostFnContext,
};
use soroban_sdk::{vec, Address, BytesN, Env, IntoVal, Symbol, TryFromVal, Val, Vec};
use std::collections::BTreeMap;

const NOW: u64 = 1_000;
const SELF_ADDRESS: u8 = 200;
const ASSET_ADDRESS: u8 = 1;
const PROTOCOL_ADDRESS: u8 = 3;
const RECIPIENT_ADDRESS: u8 = 2;

#[derive(Clone, Copy, Debug)]
enum CallKind {
    SelfCall,
    AssetTransfer,
    AssetOther,
    Protocol,
    CreateContract,
    Unknown,
}

#[derive(Clone, Copy, Debug)]
#[allow(clippy::struct_excessive_bools)]
struct GateRow {
    admin_frozen: bool,
    dms_expired: bool,
    no_policy: bool,
    paused: bool,
    outside_window: bool,
}

#[derive(Clone, Copy, Debug)]
struct ContextInput {
    self_call_ok: bool,
    kind: CallKind,
    valid_detail: bool,
}

fn address(env: &Env, id: u8) -> Address {
    use soroban_sdk::xdr::{ContractId, Hash, ScAddress};
    Address::try_from_val(env, &ScAddress::Contract(ContractId(Hash([id; 32])))).unwrap()
}

fn policy(env: &Env, paused: bool, outside_window: bool, dms_expired: bool) -> PolicyConfig {
    PolicyConfig {
        per_tx_cap: 0,
        window_secs: 86_400,
        window_cap: 0,
        assets: vec![env, address(env, ASSET_ADDRESS)],
        protocols: vec![
            env,
            ProtocolRule {
                contract: address(env, PROTOCOL_ADDRESS),
                fns: Some(vec![env, Symbol::new(env, "swap")]),

                paused: false,
            },
        ],
        recipients: vec![env, address(env, RECIPIENT_ADDRESS)],
        recipient_window_caps: Vec::new(env),
        blocked_recipients: Vec::new(env),
        asset_caps: Vec::new(env),
        allow_any_recipient: false,
        active_from: if outside_window { NOW + 1 } else { 0 },
        active_until: 0,
        paused,
        dms_grace_secs: if dms_expired { 10 } else { 0 },
        protocol_calls_per_window: 0,
    }
}

fn context(env: &Env, self_call_ok: bool, kind: CallKind, valid_detail: bool) -> Context {
    if let CallKind::CreateContract = kind {
        return Context::CreateContractHostFn(CreateContractHostFnContext {
            executable: ContractExecutable::Wasm(BytesN::from_array(env, &[0; 32])),
            salt: BytesN::from_array(env, &[1; 32]),
        });
    }

    let (contract, fn_name, args) = match kind {
        CallKind::SelfCall => (
            address(env, SELF_ADDRESS),
            if self_call_ok {
                "heartbeat"
            } else {
                "set_policy"
            },
            Vec::new(env),
        ),
        CallKind::AssetTransfer => {
            let mut args: Vec<Val> = Vec::new(env);
            args.push_back(address(env, SELF_ADDRESS).into_val(env));
            args.push_back(address(env, RECIPIENT_ADDRESS).into_val(env));
            args.push_back(if valid_detail { 5_i128 } else { 0_i128 }.into_val(env));
            (address(env, ASSET_ADDRESS), "transfer", args)
        }
        CallKind::AssetOther => (address(env, ASSET_ADDRESS), "mint", Vec::new(env)),
        CallKind::Protocol => (
            address(env, PROTOCOL_ADDRESS),
            if valid_detail { "swap" } else { "drain" },
            Vec::new(env),
        ),
        CallKind::CreateContract => unreachable!(),
        CallKind::Unknown => (address(env, 99), "invoke", Vec::new(env)),
    };
    Context::Contract(ContractContext {
        contract,
        fn_name: Symbol::new(env, fn_name),
        args,
    })
}

fn reference_model(row: GateRow, input: ContextInput) -> Decision {
    // These predicates follow the numbered SPEC §4 rules, then the matching §6 rule.
    // DMS requires stored policy data, so it cannot be enabled when policy is absent.
    let reason = if row.admin_frozen {
        Some(Error::AdminFrozen)
    } else if row.dms_expired && !row.no_policy {
        Some(Error::HeartbeatExpired)
    } else if row.no_policy {
        Some(Error::NoPolicy)
    } else if row.paused {
        Some(Error::Paused)
    } else if row.outside_window {
        Some(Error::OutsideActiveWindow)
    } else {
        match input.kind {
            CallKind::SelfCall if !input.self_call_ok => Some(Error::SelfFunctionNotAllowed),
            CallKind::AssetTransfer if !input.valid_detail => Some(Error::InvalidAmount),
            CallKind::AssetOther => Some(Error::AssetFnNotAllowed),
            CallKind::Protocol if !input.valid_detail => Some(Error::FunctionNotAllowed),
            CallKind::CreateContract => Some(Error::CreateContractNotAllowed),
            CallKind::Unknown => Some(Error::UnknownContract),
            _ => None,
        }
    };

    match reason {
        Some(error) => Decision::Blocked(error),
        None => Decision::Allowed,
    }
}

fn decision_table_row_id(row: GateRow, input: ContextInput) -> u64 {
    if row.admin_frozen {
        2
    } else if row.dms_expired && !row.no_policy {
        3
    } else if row.no_policy {
        1
    } else if row.paused {
        4
    } else if row.outside_window {
        5
    } else if matches!(input.kind, CallKind::SelfCall) {
        6
    } else {
        7
    }
}

#[test]
fn decide_matches_specification_truth_table() {
    let env = Env::default();
    let self_address = address(&env, SELF_ADDRESS);
    let kinds = [
        CallKind::SelfCall,
        CallKind::AssetTransfer,
        CallKind::AssetOther,
        CallKind::Protocol,
        CallKind::CreateContract,
        CallKind::Unknown,
    ];
    let mut checked_rows = 0_u32;

    let check_case = |row: GateRow, input: ContextInput, checked_rows: &mut u32| {
        let config = policy(&env, row.paused, row.outside_window, row.dms_expired);
        let account_state = AccountState {
            admin_frozen: row.admin_frozen,
            last_heartbeat: u64::from(row.dms_expired),
        };
        let contexts = vec![
            &env,
            context(&env, input.self_call_ok, input.kind, input.valid_detail),
        ];
        let mut ledger = Ledger::empty(&env);
        let actual = decide(
            &env,
            &self_address,
            if row.no_policy { None } else { Some(&config) },
            &account_state,
            &mut ledger,
            NOW,
            contexts,
        );
        let expected = reference_model(row, input);
        let row_id = decision_table_row_id(row, input);
        assert_eq!(
            actual.first(),
            Some(&expected),
            "decision-table row {row_id}: expected reason {expected:?}; \
             gates={row:?}, context={input:?}, actual={actual:?}"
        );
        *checked_rows += 1;
    };

    // Exhaust account-gate precedence with one admitted call shape. Every call
    // classification is checked separately below, without the redundant
    // Cartesian product of 32 gate combinations and 24 call shapes.
    for gate_bits in 0_u8..32 {
        let row = GateRow {
            admin_frozen: gate_bits & 1 != 0,
            dms_expired: gate_bits & 2 != 0,
            no_policy: gate_bits & 4 != 0,
            paused: gate_bits & 8 != 0,
            outside_window: gate_bits & 16 != 0,
        };
        check_case(
            row,
            ContextInput {
                self_call_ok: true,
                kind: CallKind::AssetTransfer,
                valid_detail: true,
            },
            &mut checked_rows,
        );
    }

    let no_gates = GateRow {
        admin_frozen: false,
        dms_expired: false,
        no_policy: false,
        paused: false,
        outside_window: false,
    };
    for self_call_ok in [false, true] {
        for kind in kinds {
            for valid_detail in [false, true] {
                check_case(
                    no_gates,
                    ContextInput {
                        self_call_ok,
                        kind,
                        valid_detail,
                    },
                    &mut checked_rows,
                );
            }
        }
    }

    assert_eq!(
        checked_rows, 56,
        "expected 32 account-gate combinations and 24 classification cases"
    );
}

// ── Differential model of the rolling-window ledger (issue #567) ─────────
//
// Generated request sequences run through `decide` and through `WindowModel`,
// a std-only restatement of SPEC §3.1. This complements the global-ledger trace
// in `window::tests` by covering cap decisions, batches, recipient overrides,
// protocol-call limits, multiple assets, and storage round-trips. After every request the verdicts, the
// cached totals, and the retained entries must agree.
//
// Model assumptions:
// * Ledger time never decreases, as on-chain.
// * One policy is fixed for the sequence, so `window_secs` never changes.
// * A request's contexts share one timestamp and commit all-or-nothing; a
//   blocked context stages nothing, but later contexts are still judged.
// * Every asset draws on the same global budget.
// * Amounts are small and positive; i128 saturation is covered by unit tests.
// * Past `MAX_WINDOW_ENTRIES` distinct seconds, the oldest bucket moves to the
//   next oldest timestamp. `true_spend` ignores that merge and is the safety
//   floor: the ledger may over-count it, never under-count it.
//
// Reproducing a failure: the panic prints the seed. Re-run only that seed with
//   WINDOW_MODEL_SEED=<seed> cargo test window_ledger_matches_reference_model
// and add it to `REGRESSION_SEEDS` with the fix, so it is replayed forever.

/// Seeds replayed on every run. Append failing seeds; never remove one.
/// No failure has been found yet: these initial entries are fixed smoke seeds.
const REGRESSION_SEEDS: [u64; 3] = [0, 1, u64::MAX];
const GENERATED_SEEDS: u64 = 64;
const STEPS_PER_SEED: u32 = 60;

/// `SplitMix64`: tiny, dependency-free, and stable across toolchains, so a seed
/// always names the same sequence.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

/// Timestamp -> value recorded in that second.
type Buckets = BTreeMap<u64, i128>;

fn expire(buckets: &mut Buckets, now: u64, window_secs: u64) {
    if window_secs > 0 {
        buckets.retain(|ts, _| ts + window_secs > now);
    }
}

/// Returns how many forward merges the write caused (zero or one).
fn record(buckets: &mut Buckets, now: u64, value: i128) -> u32 {
    *buckets.entry(now).or_default() += value;
    if buckets.len() > MAX_WINDOW_ENTRIES as usize {
        let (_, oldest) = buckets.pop_first().unwrap();
        *buckets.first_entry().unwrap().get_mut() += oldest;
        return 1;
    }
    0
}

fn sum(buckets: &Buckets) -> i128 {
    buckets.values().sum()
}

#[derive(Clone, Copy, Debug)]
enum ModelCall {
    /// `capped` selects the recipient that carries a cap override.
    Transfer {
        asset: u8,
        capped: bool,
        amount: i128,
    },
    Protocol,
}

#[derive(Debug)]
struct WindowModel {
    window_secs: u64,
    /// `0` disables the corresponding limit, as in `PolicyConfig`.
    global_cap: i128,
    recipient_cap: i128,
    call_cap: u32,
    global: Buckets,
    recipient: Buckets,
    calls: Buckets,
    /// Every admitted global spend, never merged.
    true_spend: Buckets,
    merges: u32,
}

impl WindowModel {
    fn request(&mut self, now: u64, calls: &[ModelCall]) -> std::vec::Vec<Decision> {
        for buckets in [
            &mut self.global,
            &mut self.recipient,
            &mut self.calls,
            &mut self.true_spend,
        ] {
            expire(buckets, now, self.window_secs);
        }

        let (mut spend, mut recipient_spend, mut call_count) = (0, 0, 0);
        let mut verdicts = std::vec::Vec::new();
        for call in calls {
            verdicts.push(match *call {
                ModelCall::Transfer { capped, amount, .. } => {
                    let overridden = capped && self.recipient_cap > 0;
                    if (self.global_cap > 0 && sum(&self.global) + spend + amount > self.global_cap)
                        || (overridden
                            && sum(&self.recipient) + recipient_spend + amount > self.recipient_cap)
                    {
                        Decision::Blocked(Error::WindowCapExceeded)
                    } else {
                        if self.global_cap > 0 {
                            spend += amount;
                        }
                        if overridden {
                            recipient_spend += amount;
                        }
                        Decision::Allowed
                    }
                }
                ModelCall::Protocol if self.call_cap == 0 => Decision::Allowed,
                ModelCall::Protocol => {
                    if sum(&self.calls) + call_count + 1 > i128::from(self.call_cap) {
                        Decision::Blocked(Error::ProtocolCallRateExceeded)
                    } else {
                        call_count += 1;
                        Decision::Allowed
                    }
                }
            });
        }

        if verdicts.iter().all(|v| *v == Decision::Allowed) {
            if spend > 0 {
                self.merges += record(&mut self.global, now, spend);
                *self.true_spend.entry(now).or_default() += spend;
            }
            if recipient_spend > 0 {
                self.merges += record(&mut self.recipient, now, recipient_spend);
            }
            if call_count > 0 {
                self.merges += record(&mut self.calls, now, call_count);
            }
        }
        verdicts
    }

    fn assert_matches(&self, ledger: &Ledger, capped: &Address, at: &str) {
        let spends = |entries: &Vec<SpendEntry>| -> std::vec::Vec<(u64, i128)> {
            entries.iter().map(|e| (e.ts, e.amount)).collect()
        };
        let expected = |buckets: &Buckets| -> std::vec::Vec<(u64, i128)> {
            buckets.iter().map(|(ts, value)| (*ts, *value)).collect()
        };

        assert_eq!(ledger.total, sum(&self.global), "global total: {at}");
        assert_eq!(
            spends(&ledger.entries),
            expected(&self.global),
            "global entries: {at}"
        );
        assert!(
            ledger.total >= sum(&self.true_spend),
            "ledger under-counts true spend: {at}"
        );

        assert_eq!(
            ledger.recipient_total(capped),
            sum(&self.recipient),
            "recipient total: {at}"
        );
        assert!(
            ledger.recipients.len() <= 1,
            "untracked recipient stored: {at}"
        );
        let recipient_entries = ledger
            .recipients
            .first()
            .map_or_else(std::vec::Vec::new, |r| spends(&r.entries));
        assert_eq!(
            recipient_entries,
            expected(&self.recipient),
            "recipient entries: {at}"
        );

        let calls: std::vec::Vec<(u64, i128)> = ledger
            .protocol_call_entries
            .iter()
            .map(|e| (e.ts, i128::from(e.count)))
            .collect();
        assert_eq!(
            i128::from(ledger.protocol_call_total),
            sum(&self.calls),
            "call total: {at}"
        );
        assert_eq!(calls, expected(&self.calls), "call entries: {at}");
    }
}

/// Run one generated sequence. `prefill` distinct seconds are spent first, to
/// start at the entry bound without generating thousands of requests.
#[allow(clippy::too_many_lines)] // one linear trace: setup, generate, compare
fn run_window_model(seed: u64, prefill: u64, steps: u32) {
    const SECOND_ASSET: u8 = 4;
    const CAPPED: u8 = 5;

    let env = Env::default();
    env.cost_estimate().budget().reset_unlimited();
    let mut rng = Rng(seed);
    let self_address = address(&env, SELF_ADDRESS);
    let capped_address = address(&env, CAPPED);

    // Extra headroom past the prefill, so a bounded run is sure to admit spend.
    let spent = if prefill > 0 {
        i128::from(prefill) + 200
    } else {
        0
    };
    let mut model = WindowModel {
        window_secs: if prefill > 0 {
            // Wider than the bound, so the oldest entries are still live.
            prefill + 8 + rng.below(8)
        } else {
            1 + rng.below(40)
        },
        global_cap: spent + i128::from(rng.below(5) * 25),
        recipient_cap: spent + i128::from(rng.below(4) * 20),
        call_cap: u32::try_from(prefill + rng.below(5)).unwrap(),
        global: Buckets::new(),
        recipient: Buckets::new(),
        calls: Buckets::new(),
        true_spend: Buckets::new(),
        merges: 0,
    };
    // Without a spend cap, zero is a legal width under which nothing expires.
    if model.global_cap == 0 && model.recipient_cap == 0 && rng.below(2) == 0 {
        model.window_secs = 0;
    }

    let mut config = policy(&env, false, false, false);
    config.assets.push_back(address(&env, SECOND_ASSET));
    config.recipients.push_back(capped_address.clone());
    config.window_secs = model.window_secs;
    config.window_cap = model.global_cap;
    config.protocol_calls_per_window = model.call_cap;
    config.recipient_window_caps = vec![
        &env,
        RecipientCap {
            recipient: capped_address.clone(),
            cap: model.recipient_cap,
        },
    ];

    let mut ledger = Ledger::empty(&env);
    for ts in 0..prefill {
        ledger.admit(ts, 1);
        ledger.admit_for_recipient(&env, ts, capped_address.clone(), 1);
        ledger.admit_protocol_call(ts);
        for buckets in [
            &mut model.global,
            &mut model.recipient,
            &mut model.calls,
            &mut model.true_spend,
        ] {
            buckets.insert(ts, 1);
        }
    }

    let account_state = AccountState {
        admin_frozen: false,
        last_heartbeat: 0,
    };
    let mut now = prefill;
    for step in 0..steps {
        // Favour the expiry boundary: same second, adjacent seconds, and one
        // either side of a full window. A prefilled run mostly creeps forward,
        // since a long jump would drain the ledger it was set up to keep full.
        let width = model.window_secs;
        now += match rng.below(if prefill > 0 { 3 } else { 8 }) {
            0 => 0,
            1 | 2 => 1,
            3 => width.saturating_sub(1),
            4 => width,
            5 => width + 1,
            _ => rng.below(width + 2),
        };

        let mut calls = std::vec::Vec::new();
        for _ in 0..=rng.below(3) {
            calls.push(if rng.below(4) == 0 {
                ModelCall::Protocol
            } else {
                ModelCall::Transfer {
                    asset: [ASSET_ADDRESS, SECOND_ASSET][usize::from(rng.below(2) == 0)],
                    capped: rng.below(2) == 0,
                    amount: 1 + i128::from(rng.below(30)),
                }
            });
        }

        let mut contexts = Vec::new(&env);
        for call in &calls {
            contexts.push_back(match *call {
                ModelCall::Protocol => context(&env, true, CallKind::Protocol, true),
                ModelCall::Transfer {
                    asset,
                    capped,
                    amount,
                } => Context::Contract(ContractContext {
                    contract: address(&env, asset),
                    fn_name: Symbol::new(&env, "transfer"),
                    args: vec![
                        &env,
                        self_address.clone().into_val(&env),
                        address(&env, if capped { CAPPED } else { RECIPIENT_ADDRESS })
                            .into_val(&env),
                        amount.into_val(&env),
                    ],
                }),
            });
        }

        // Persistence must be transparent to accounting.
        if rng.below(4) == 0 {
            ledger = Ledger::from_state(&env, ledger.to_state(&env));
        }
        let actual = decide(
            &env,
            &self_address,
            Some(&config),
            &account_state,
            &mut ledger,
            now,
            contexts,
        );
        // `decide` skips the prune when no limit is configured at all; nothing
        // is recorded then, so both sides stay empty.
        let expected = model.request(now, &calls);
        let at = std::format!(
            "seed={seed} prefill={prefill} step={step} now={now} window_secs={} caps=({}, {}, {}) calls={calls:?}",
            model.window_secs, model.global_cap, model.recipient_cap, model.call_cap
        );
        assert_eq!(actual, expected, "verdicts: {at}");
        model.assert_matches(&ledger, &capped_address, &at);
    }

    // The bounded run is only useful if it actually crossed the bound.
    assert!(prefill == 0 || model.merges > 0, "seed={seed} never merged");
}

#[test]
fn window_ledger_matches_reference_model() {
    if let Ok(seed) = std::env::var("WINDOW_MODEL_SEED") {
        let seed = seed.parse().expect("WINDOW_MODEL_SEED must be a u64");
        run_window_model(seed, 0, STEPS_PER_SEED);
        return;
    }
    for seed in REGRESSION_SEEDS.into_iter().chain(2..GENERATED_SEEDS) {
        run_window_model(seed, 0, STEPS_PER_SEED);
    }
}

/// Same model, started at the entry bound so forward merges happen.
#[test]
fn window_ledger_matches_reference_model_at_entry_bound() {
    let seed = std::env::var("WINDOW_MODEL_SEED")
        .map_or(7, |s| s.parse().expect("WINDOW_MODEL_SEED must be a u64"));
    run_window_model(seed, u64::from(MAX_WINDOW_ENTRIES), 20);
}
