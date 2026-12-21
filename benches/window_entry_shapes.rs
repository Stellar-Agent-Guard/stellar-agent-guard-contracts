//! Rolling-window resource benchmarks by entry shape (issue #569).
//!
//! The cost of one guarded transfer depends on the *shape* of the persisted
//! `Window` ledger, not just on the policy. This bench measures the CPU
//! instructions and memory bytes of the full window path the contract runs for
//! one admitted SAC transfer:
//!
//! 1. `Ledger::from_state` — load and re-sum the persisted entries (SPEC §3,
//!    the stored total is never trusted);
//! 2. `decide` — prune expired entries, project the window, admit the spend;
//! 3. `Ledger::to_state` — serialize the ledger for the write back.
//!
//! Named scenarios (every scenario admits the same 1-unit transfer at `NOW`):
//!
//! - `empty` — no history; the floor.
//! - `clustered_recent_896` — 896 entries in the last 896 seconds. Nothing
//!   expires, so prune stops at the first entry; cost is the load/re-sum.
//! - `sparse_partly_expired_896` — 896 entries spaced 110 s apart over ~27 h;
//!   the oldest ~110 have expired, so prune pops that prefix.
//! - `sparse_all_live_896` — 896 entries spaced 96 s apart, all inside the
//!   24 h window. Same count as clustered, different spacing.
//! - `max_length_merge_theoretical` — exactly `MAX_WINDOW_ENTRIES` live entries
//!   in distinct seconds, so the admission crosses the bound and triggers the
//!   merge-forward backstop (SPEC §3.1).
//!
//! 896 entries is the largest round shape that fits Soroban's 64 KiB
//! contract-data entry limit (~72 serialized bytes per entry, ~910 entries
//! maximum; pinned by `full_window_exceeds_host_entry_size_limit`), so the
//! 896-entry rows are the representative on-chain worst case. The
//! `MAX_WINDOW_ENTRIES` row is in-memory only: such a window cannot be
//! persisted on a real network, and the authorization fails closed.
//!
//! Run with:
//! `cargo run --manifest-path benches/Cargo.toml --bin window_entry_shapes`

#![no_std]

extern crate std;

use core::hint::black_box;
use std::println;

use soroban_sdk::{
    auth::{Context, ContractContext},
    vec, Address, Env, IntoVal, Symbol, TryFromVal, Val, Vec,
};
use stellar_agent_guard_contracts::testutils::{
    decide, worst_case_transfer_policy, worst_case_transfer_target, AccountState, Decision, Ledger,
    PolicyConfig, WindowState, MAX_WINDOW_ENTRIES,
};

/// Per-invocation CPU budget, kept in step with `worst_case_decision_path.rs`.
const CPU_BUDGET: u64 = 100_000_000;
/// Rolling window used by every scenario (24 h).
const WINDOW_SECS: u64 = 86_400;
/// Ledger time at which the measured transfer is admitted.
const NOW: u64 = 200_000;

fn alive() -> AccountState {
    AccountState {
        admin_frozen: false,
        last_heartbeat: 0,
    }
}

fn addr(env: &Env, n: u8) -> Address {
    use soroban_sdk::xdr::{ContractId, Hash, ScAddress};
    let sc = ScAddress::Contract(ContractId(Hash([n; 32])));
    Address::try_from_val(env, &sc).unwrap()
}

/// Escape-on policy with no denylist, a 24 h window and an unreachable cap,
/// so the window path — not the recipient sweep — dominates the measurement.
fn window_policy(env: &Env) -> PolicyConfig {
    let mut policy = worst_case_transfer_policy(env, true);
    policy.blocked_recipients = Vec::new(env);
    policy.window_secs = WINDOW_SECS;
    policy.window_cap = i128::MAX;
    policy
}

fn transfer_ctx(env: &Env, asset: &Address, to: &Address, amount: i128) -> Context {
    let mut args: Vec<Val> = Vec::new(env);
    args.push_back(addr(env, 200).into_val(env));
    args.push_back(to.clone().into_val(env));
    args.push_back(amount.into_val(env));
    Context::Contract(ContractContext {
        contract: asset.clone(),
        fn_name: Symbol::new(env, "transfer"),
        args,
    })
}

/// Persisted window state with one 1-unit entry per timestamp.
fn state_from_timestamps(env: &Env, ts: impl Iterator<Item = u64>) -> WindowState {
    let mut ledger = Ledger::empty(env);
    for t in ts {
        ledger.admit(t, 1);
    }
    ledger.to_state(env)
}

struct Measured {
    cpu: u64,
    mem: u64,
    entries_before: u32,
    entries_after: u32,
}

/// Measure load + decide + serialize for one admitted transfer.
fn measure(env: &Env, policy: &PolicyConfig, ctx: &Context, state: &WindowState) -> Measured {
    let self_addr = addr(env, 200);
    let run = || {
        let mut ledger = Ledger::from_state(env, state.clone());
        let verdicts: std::vec::Vec<Decision> = decide(
            env,
            &self_addr,
            Some(policy),
            &alive(),
            &mut ledger,
            NOW,
            vec![env, ctx.clone()],
        );
        assert!(
            verdicts.iter().all(|d| matches!(d, Decision::Allowed)),
            "every scenario must admit the measured transfer"
        );
        let out = ledger.to_state(env);
        (out.entries.len(), black_box(out))
    };
    // Warm-up so one-time host setup is not charged to the scenario.
    black_box(run());
    env.cost_estimate().budget().reset_unlimited();
    let (entries_after, _) = run();
    Measured {
        cpu: env.cost_estimate().budget().cpu_instruction_cost(),
        mem: env.cost_estimate().budget().memory_bytes_cost(),
        entries_before: state.entries.len(),
        entries_after,
    }
}

fn main() {
    let env = Env::default();
    env.cost_estimate().budget().reset_unlimited();
    let policy = window_policy(&env);
    let target = worst_case_transfer_target(&env);
    let ctx = transfer_ctx(&env, &policy.assets.first().unwrap(), &target, 1);
    let max = u64::from(MAX_WINDOW_ENTRIES);

    let scenarios: [(&str, WindowState); 5] = [
        ("empty", state_from_timestamps(&env, core::iter::empty())),
        (
            "clustered_recent_896",
            state_from_timestamps(&env, (NOW - 896)..NOW),
        ),
        (
            "sparse_partly_expired_896",
            state_from_timestamps(&env, (0..896u64).map(|i| NOW - 98_560 + i * 110)),
        ),
        (
            "sparse_all_live_896",
            state_from_timestamps(&env, (0..896u64).map(|i| NOW - 86_016 + i * 96)),
        ),
        (
            "max_length_merge_theoretical",
            state_from_timestamps(&env, (NOW - max)..NOW),
        ),
    ];

    println!("=== Rolling-window entry-shape benchmarks (SPEC §3.1, issue #569) ===");
    println!("window_secs={WINDOW_SECS} now={NOW} MAX_WINDOW_ENTRIES={MAX_WINDOW_ENTRIES}");
    println!();
    println!("| scenario | entries before | entries after | CPU instructions | memory bytes | % of CPU budget |");
    println!("|---|---:|---:|---:|---:|---:|");
    for (name, state) in &scenarios {
        let m = measure(&env, &policy, &ctx, state);
        let bp = (u128::from(m.cpu) * 10_000 + u128::from(CPU_BUDGET) / 2) / u128::from(CPU_BUDGET);
        println!(
            "| {name} | {} | {} | {} | {} | {}.{:02} |",
            m.entries_before,
            m.entries_after,
            m.cpu,
            m.mem,
            bp / 100,
            bp % 100
        );
        if *name == "max_length_merge_theoretical" {
            assert_eq!(
                m.entries_after, MAX_WINDOW_ENTRIES,
                "the merge backstop must keep the ledger at the bound"
            );
        }
    }
    println!();
    println!("Note: instruction counts come from the Soroban test environment; on-chain");
    println!("costs also include storage read/write fees proportional to the serialized");
    println!("Window size (see docs/rent-and-ttl.md).");
}
