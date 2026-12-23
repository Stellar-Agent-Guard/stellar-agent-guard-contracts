# Spend Limits

Stellar Agent Guard enforces spend limits inside `__check_auth` before any value moves. This page covers per-transaction caps (global and per-asset), rolling-window caps (global and per-recipient), and the protocol call rate limit.

## Per-transaction cap

The `per_tx_cap` field sets a maximum amount for any single SAC token transfer call. If the transfer amount exceeds this cap, the transaction is blocked with `PerTxCapExceeded`.

- `per_tx_cap: 0` disables the cap (no per-transaction limit).
- The cap applies to each individual `transfer` or `transfer_from` call, not to the batch of contexts in a single authorization.
- A blocked transaction does **not** consume the rolling window — the staged-admission pattern ensures window accounting only happens for admitted transfers.

```
Policy: per_tx_cap = 1000
Transfer 500 → Allowed (500 ≤ 1000)
Transfer 1100 → Blocked (1100 > 1000)
```

## Per-asset caps

The optional `asset_caps` map lets a single guard account enforce different per-transaction caps for different assets. This is the common case of holding XLM and a stablecoin in the same guard account: e.g. ≤100 XLM per tx, ≤10,000 stablecoin per tx.

- The map is optional. When absent, behavior and encoding are byte-identical to the pre-per-asset configuration.
- Each key is a SAC contract address and each value is the per-transaction cap for that asset.
- An asset with an entry in the map uses that cap instead of the global `per_tx_cap`.
- An asset without an entry falls back to the global `per_tx_cap`.
- A per-asset cap of `0` disables the per-transaction cap for that asset only.

```
Policy: per_tx_cap = 1000, asset_caps = { XKA: 100, USDC: 10000 }
XKA transfer 150      → Blocked (150 > 100)
USDC transfer 5000   → Allowed (5000 ≤ 10000)
Asset without override 500 → Allowed (falls back to 1000)
```

## Rolling window cap

The `window_cap` field sets a maximum total spend within a rolling time window of `window_secs` seconds. This is a **genuinely rolling** window, not a fixed-bucket reset.

### Why rolling matters

A fixed 86,400-second bucket (reset-at-midnight style) is a **different guarantee** from a rolling window. Under a fixed bucket, spend at 23:59 and spend at 00:01 are never counted together even though they are two minutes apart. Under a rolling window, any two spends within any 86,400-second span are counted together. The two guarantees diverge in exactly the burst-boundary cases a spend guard exists to catch.

### How it works

- Entries are append-ordered by unix ledger time (`env.ledger().timestamp()`, 1s granularity). Sortedness (oldest-first, non-decreasing `ts`) is a named invariant checked in tests and debug builds only, so release builds pay no hot-path cost.
- On every evaluation: while `entries[0].ts + window_secs <= now`, pop from the front and subtract from `total`. Evaluation is lazy — no cron, no background writes; the O(expired) pruning cost amortizes over accesses.
- A new spend coalesces into the trailing entry when it shares the same second (`entries.last().ts == now`), so dense bursts in one second stay one entry.
- **Boundedness backstop:** `MAX_WINDOW_ENTRIES = 8192`. If a write would exceed it, the two oldest entries are merged into one whose `ts` is the **newer** of the two and whose `amount` is the sum. Merging forward over-counts (the older amount then expires later than it truly should), which can only make enforcement stricter than policy — it can never admit spend that policy would reject.

### Example

```
Policy: window_cap = 150, window_secs = 60

t=0:    transfer 50  → Allowed (total: 50)
t=30:   transfer 110 → Blocked (50 + 110 = 160 > 150)
t=70:   transfer 50  → Allowed (first entry at t=0 expired: 70 - 60 = 10 > 0)
```

The window is genuinely rolling — the transfer at `t=70` succeeds because the spend at `t=0` has expired from the window.

### Invariant

Entries are sorted oldest-first by non-decreasing `ts`, every entry amount is `> 0`, cached `total` equals the sum of entry amounts, and for every authorization decision, `total` after any admission equals the sum of `entries[i].amount` over entries with `ts + window_secs > now`. A new asset transfer is admitted only if that running total plus the transfer amount ≤ `window_cap`.

### Negative, zero, and malformed amounts

Amounts `<= 0` are blocked with `InvalidAmount`. An amount argument that cannot be decoded as `i128` is blocked as `UnknownContract` (default deny). No malformed amount is ever admitted, and no malformed amount can reduce or consume an existing rolling total. Persisted non-positive entries are dropped when the ledger is loaded.

### Pause and resume

Pause is an admin `pause()` or `set_policy` update with `paused: true`; resume is `resume()` or `set_policy` with `paused: false`. Both preserve the rolling window and the dead-man-switch clock (issues #289 and #290). Therefore pausing and resuming keep accumulated spend history, and the cap still binds after resume; only a first install (including after `revoke_policy`) or an explicit `reset_window()` starts a fresh window. See the [Incident Playbook](../incident-playbook.md).

## Per-recipient window caps

The optional `recipient_window_caps` list sets rolling-window spend overrides for individual recipients. Each entry pairs a `recipient` address with an `i128` `cap`.

- A recipient with an entry and `cap > 0` uses that cap against its own rolling ledger over the same `window_secs`.
- A recipient with no entry, or an entry with `cap == 0`, falls back to the global `window_cap`.
- A recipient override is evaluated **alongside** the global window, not instead of it. A transfer is admitted only if it passes both the global cap (when `window_cap > 0`) and its recipient cap (when an override applies). Whichever cap is tighter blocks first, with `WindowCapExceeded`.
- The per-recipient ledger uses the same rolling semantics as the global window: entries are ordered by ledger time, pruned lazily as they expire past `window_secs`, and same-second spends coalesce.
- `allow_any_recipient` only skips the recipient allowlist check. It does not disable per-recipient caps: listed recipients stay bound by their override, and unlisted recipients use the global cap. Recipients in `blocked_recipients` are still blocked before any cap is checked.

`recipient_window_caps` is validated by `set_policy`: duplicates are rejected (`DuplicateRecipientCap`), negative caps are rejected (`RecipientCapSign`), a cap above zero requires `window_secs > 0` (`WindowRequiresWidth`), and the list is capped at `MAX_RECIPIENT_ENTRIES = 256`.

### Staging within a request

One authorization can carry several contexts. Window accounting is **staged** across the whole batch:

- Projections for each context include the amounts already staged by earlier contexts in the same request, for both the global window and each recipient's ledger.
- If every context passes, all staged global and per-recipient admissions commit together.
- If any context fails, nothing commits: the global window, every per-recipient ledger, and the protocol call counter are all left unchanged.

So two `transfer` contexts to the same recipient in one batch count cumulatively against that recipient's cap, and a rejected batch consumes no budget.

```
Policy: window_cap = 1000, window_secs = 60,
        recipient_window_caps = [{ recipient: R, cap: 100 }]
t=0: transfer 60 to R → Allowed (global 60, R 60)
t=10: transfer 50 to R → Blocked (R: 60 + 50 = 110 > 100)
t=10: transfer 50 to S → Allowed (S uses global cap only)
```

See [SPEC §6.2](../SPEC.md#62-asset-sac-calls--fully-enforced), [policy templates](../policy-templates.md), and the blocked-reason handling table in [examples/agent-loop.md](../../examples/agent-loop.md).

## Window accounting with per-asset caps

When `asset_caps` is set, the window remains a **single window** across all assets. The per-asset map only changes which per-transaction cap a transfer is compared against; it does not create separate windows per asset.

A SAC transfer is admitted only if both of the following hold:

1. The transfer amount is ≤ the asset's *effective* per-tx cap (the per-asset override if present, otherwise the global `per_tx_cap`).
2. The running window total plus the transfer amount is ≤ `window_cap` (when `window_cap > 0`).

### Example: two assets, one budget

```
Policy: assets = [A, B], per_tx_cap = 100, asset_caps = { B: 80 },
        window_cap = 100, window_secs = 3600

t=1000: transfer 60 of A  → Allowed (shared total: 60)
t=1000: transfer 81 of B  → Blocked, per_tx_cap_exceeded (81 > 80)
t=1000: transfer 60 of B  → Blocked, window_cap_exceeded (60 + 60 = 120 > 100)
t=1000: transfer 40 of B  → Allowed (shared total: 100)
t=1000: transfer 1 of A   → Blocked, window_cap_exceeded (100 + 1 = 101 > 100)
t=4600: transfer 100 of A → Allowed (both earlier spends expired)
```

B is blocked at 60 even though no B has been spent yet. The total adds raw token amounts with no price or decimals conversion, so one unit of A and one unit of B count the same. For independent budgets, use a separate guard account per asset.

The window total is therefore shared across assets, while the per-tx admission threshold is per-asset. Full per-asset windows are out of scope for this change and would be a separate feature if demanded.

## Configuration interaction

| `per_tx_cap` | `window_cap` | Behavior |
|---|---|---|
| 0 | 0 | No spend limits at all |
| > 0 | 0 | Per-tx cap only |
| 0 | > 0 | Window cap only |
| > 0 | > 0 | Both enforced (per-tx checked first, then window) |

When `asset_caps` is set, the effective per-tx cap for an asset is its override if present, otherwise the global `per_tx_cap`. A per-asset override of `0` disables the per-tx cap for that asset only.

### Minimum window duration

The smallest supported `window_secs` is **1** whenever `window_cap > 0` or any `recipient_window_caps` entry is positive. `set_policy` rejects `0` in that case with `InvalidConfig` (`validate_policy` reports `WindowRequiresWidth`), and `policy.schema.json` applies the same minimum. `window_secs: 0` is legal only while every spend window is disabled, so it can never turn an enabled cap into an unlimited one.

A one-second window is a per-ledger-timestamp budget: transfers sharing a timestamp share the cap, and the full cap is available again at the next second.

```
Policy: window_cap = 50, window_secs = 1

t=1000: transfer 50 → Allowed (total: 50)
t=1000: transfer 1  → Blocked (50 + 1 = 51 > 50)
t=1001: transfer 50 → Allowed (1000 + 1 <= 1001, so the first entry expired)
```

`protocol_calls_per_window` is not part of this validation rule. With `window_secs: 0`, counted protocol calls never expire, so that limit becomes a lifetime limit until the window is cleared: stricter than a rolling limit, never unlimited. Set `window_secs` to at least 1 when using it.

## Validation

- Every per-asset cap must be ≥ 0. Negative values are rejected by `set_policy`.
- Overrides for assets not present in the configured `assets` list are rejected, not silently ignored. This prevents a mistyped asset address from seemingly accepting an override that never applies.
- An absent map is valid and encodes identically to a config that never had the field.

## Validation cost at scale

Policy validation (`set_policy` → SPEC §8) is O(N) in the total number of list entries across all policy lists. Each list is bounded by a `MAX_*` constant:

| List | Constant | Limit |
|---|---|---|
| `assets` | `MAX_POLICY_ASSETS` | 256 |
| `protocols` | `MAX_POLICY_PROTOCOLS` | 256 |
| `recipients` + `blocked_recipients` | `MAX_RECIPIENT_ENTRIES` each | 256 each |
| `asset_caps` | `MAX_ASSET_CAP_ENTRIES` | 256 |

A maximum-bounds policy (all lists at their individual 256-entry `MAX_*` limits) validates in `set_policy`, **but filling all six lists simultaneously to 256 entries (1,536 total entries) produces a 119,404-byte persistent `ContractData` entry that exceeds Soroban's 65,536-byte ledger-entry size limit and 100M CPU `set_policy` budget.**

The **supported combined maximum** when populating all six lists simultaneously (`assets`, `protocols`, `recipients`, `blocked_recipients`, `recipient_window_caps`, and `asset_caps`) is **128 entries per list (768 total entries)**, which stays within Soroban's per-transaction limits (`set_policy`: ~87.6M CPU instructions and ~60.5 KiB write bytes; host-routed `__check_auth`: ~2.15M CPU instructions), asserted by `worst_case_policy_footprint_stays_within_soroban_limits` in `src/integration_tests.rs`. Individual lists may still use up to 256 entries when the other lists are smaller or empty (e.g., 256 `recipients` + 256 `blocked_recipients` for the §6.2 worst-case decision-path bound). If a deployment approaches any list or combined footprint limit, split the policy across multiple guard accounts (for example, one guard per asset class or workflow) or simplify the rule set (for example, using `allow_any_recipient: true` with a smaller `blocked_recipients` list instead of enumerating hundreds of allowed recipients). The `benches/policy_deserialization.rs` benchmark measures `set_policy` cost at minimum, typical, and maximum bounds and documents the result. Run it with:

```
cargo run --manifest-path benches/Cargo.toml --bin policy_deserialization
```

The rolling window entries (bounded by `MAX_WINDOW_ENTRIES = 8192`) are runtime state, not policy configuration, so they are not part of `set_policy` validation cost.
## Protocol call rate limit

The `protocol_calls_per_window` field limits how many allowlisted protocol calls are admitted within a rolling `window_secs` window. `0` disables the limit.

- It is checked after the protocol allowlist: an unlisted or paused protocol contract is blocked with `ProtocolNotAllowed`, and a function outside the rule's `fns` list is blocked with `FunctionNotAllowed`. Only an otherwise-allowed protocol call counts toward the limit.
- The count uses the same rolling window as spend: protocol calls are appended in ledger-time order, pruned lazily once `ts + window_secs <= now`, and blocked with `ProtocolCallRateExceeded` when admitting the call would push the count above `protocol_calls_per_window`.
- Only protocol contexts count. SAC transfers and the `heartbeat` self-call do not consume the protocol call limit.
- The count is staged per request: earlier protocol contexts in the same authorization batch count toward the projection, and if any context in the batch fails, no protocol calls are recorded.

```
Policy: window_secs = 60, protocol_calls_per_window = 2
t=0:  swap      → Allowed (count: 1)
t=10: swap      → Allowed (count: 2)
t=20: swap      → Blocked (would be 3 > 2)
t=70: swap      → Allowed (t=0 entry expired; count: 1)
```

See [SPEC §6.3](../SPEC.md#63-protocol-calls--allowlist-only-windowpause-state-still-enforced), [policy templates](../policy-templates.md), [reason glossary](../reason-glossary.md), and the blocked-reason handling in [examples/agent-loop.md](../../examples/agent-loop.md).

## Scope

Spending limits (per-tx caps, global and per-recipient rolling-window caps) apply **only to SAC token transfers** (`transfer` / `transfer_from`). The `protocol_calls_per_window` rate limit applies **only to allowlisted protocol calls**. For other Soroban contract calls, the policy engine still enforces account-level gates — admin freeze, dead-man switch, pause, and the active window (`active_from` / `active_until`) — but per-call amount limits and rolling-window spend accounting are not applied. See [Enforcement Scope](../enforcement-scope.md) for details.
