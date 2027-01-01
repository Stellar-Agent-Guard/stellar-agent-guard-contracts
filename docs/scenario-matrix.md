# Scenario matrix — every decision-table row × every call kind

This is the enforcement truth table for `stellar-agent-guard-contracts`, written as one
table instead of something you have to reconstruct by mentally combining SPEC §4 and
SPEC §6. Its second job is to answer **"are we tested?"** as a read rather than a guess:
every kind-independent/pre-decision row and classification cell in
[Table 1](#2-table-1--decision-matrix) is cross-referenced in
[Table 2](#3-table-2--coverage-map) to the test that pins it, and every cell with no
pinning test is named in the [gap list](#4-known-coverage-gaps).

Audience: **contributor**. Nothing here changes behavior — it is a documentation map of
what `src/engine.rs` already does and what the test suite already asserts.

- [1. How to read the matrix](#1-how-to-read-the-matrix)
- [2. Table 1 — decision matrix](#2-table-1--decision-matrix)
- [3. Table 2 — coverage map](#3-table-2--coverage-map)
- [4. Known coverage gaps](#4-known-coverage-gaps)
- [5. Test index](#5-test-index)
- [6. Findings for maintainers](#6-findings-for-maintainers)

---

## 1. How to read the matrix

### 1.1 The two axes

**Rows** are rules 0–7 of the SPEC §4 decision table, in the order `decide()` applies them.
Rule 0 rejects an oversized authorization batch; rules 1–5 are transaction-level gates;
rule 6 admits self-calls; rule 7 classifies and enforces per-context limits.

**Columns** are the six call kinds of SPEC §6, as materialised by the `ParsedCall` enum
(`src/types.rs`) and produced by `parse_call` (`src/engine.rs`):

| key | call kind | `ParsedCall` variant | SPEC ref |
|---|---|---|---|
| **K1** | self | `SelfCall { fname }` | §6.1 |
| **K2** | asset transfer (`transfer` / `transfer_from` on an allowlisted SAC) | `AssetTransfer { asset, to, amount }` | §6.2 |
| **K3** | asset other-fn (`mint`, `burn`, `set_admin`, … on an allowlisted SAC) | `AssetOther { asset, fname }` | §6.2 |
| **K4** | protocol (allowlisted non-asset contract) | `Protocol { contract, fname }` | §6.3 |
| **K5** | create-contract (host-function contract creation) | `CreateContract` | §2, §6.4 |
| **K6** | unknown (not self, not allowlisted asset, not allowlisted protocol) | `Unknown { contract, fname }` | §6.4 |

K5 is the one kind with no dedicated §6 subsection: the host hands contract creation to
`__check_auth` as `Context::CreateContractHostFn` / `CreateContractWithCtorHostFn`, and
`parse_call` maps both to `CreateContract`. It is listed here because it is a real
authorization context an account can be asked to approve, and it has its own reason
`CreateContractNotAllowed`.

### 1.2 Cell vocabulary

| cell | meaning |
|---|---|
| `` `reason_symbol` `` | this cell's first-match outcome is a block with that SPEC §7 / `Error::reason()` symbol |
| **pass** | this cell admits the call (assuming every earlier row passes) |
| `n/a` | **the rule's condition cannot match this kind** — see §1.3 |

`n/a` is *not* a gap. It is a structural fact: rule 6 only fires for K1, and rule 7 only
runs once rules 1–6 have passed. The one class of `n/a` that *is* a gap is an empty
`n/a`-free cell in [Table 2](#3-table-2--coverage-map), which is what the gap list enumerates.

### 1.3 Precedence notes (read before trusting any single cell)

1. **First match wins, and gates 1–5 precede classification.** Rule 0 runs first and rejects
   an oversized authorization batch (>64 contexts) before any gate or context is evaluated.
   Rules 1–5 are then evaluated once per authorization, before any context is parsed. That is
   why their row in Table 1 is *identical across all six columns*: freeze / dead-man /
   no-policy / pause / active-window bind **every** call kind, SAC or protocol. This is the
   SPEC §6 "boundary stated exactly" paragraph, expressed as a table rather than a paragraph.
2. **Rules 1–5 are therefore `n/a` *as classification*, not `n/a` as outcome.** The gate does
   not merely fail to apply — it is *not reached* for the classification logic. A call
   blocked at rule 1 is never parsed, never matched against an allowlist, and never touches
   the rolling window.
3. **`NoPolicy` (rule 1) is evaluated before `AdminFrozen` (rule 2).** The policy snapshot is
   resolved before any account-gate flag is read, and SPEC §4 numbers the rows in that
   same order (issue #299), so the *no-policy + frozen* combination reports `no_policy` in
   both the spec and the code. Pinned by
   `frozen_and_no_policy_reports_no_policy_on_chain` (`src/integration_tests.rs`).
4. **Rule 6 admits `heartbeat` and `self_lock`, not `check`.** SPEC §4 rule 6 used to list
   "(heartbeat, check)"; `decide()` permits `heartbeat` and (since issue #306) `self_lock`,
   and everything else on the account's own address returns `SelfFunctionNotAllowed`.
   `check`/`check_detailed` are views that do not `require_auth`, so they never appear in
   `auth_contexts` in practice. The SPEC cell now names the real allowed set. See
   [finding F-4](#f-4-rule-6-names-check-which-the-engine-does-not-admit).
5. **The window is pruned once, up front, and committed only if every context passes.**
   A `Blocked` decision leaves the ledger untouched (`src/window.rs`), so a denied call can
   never spend the window. This is what makes the K2 column's "no partial commit" claim
   testable, and it is pinned by `E-7`.

---

## 2. Table 1 — decision matrix

Rows = SPEC §4 decision-table rules. Columns = SPEC §6 call kinds. Cell = the expected
first-match outcome of that (rule, kind) pair. This is the "enforcement truth table" the
issue asks for: 8 × 6 = **48 cells, all filled**. Rule 0 is uniform across kinds because
it is evaluated before classification.

| SPEC §4 rule | K1 self | K2 asset transfer | K3 asset other-fn | K4 protocol | K5 create-contract | K6 unknown |
|---|---|---|---|---|---|---|
| **0.** more than 64 auth contexts | `too_many_auth_contexts` | `too_many_auth_contexts` | `too_many_auth_contexts` | `too_many_auth_contexts` | `too_many_auth_contexts` | `too_many_auth_contexts` |
| **1.** no `Policy` stored | `no_policy` ᴬ | `no_policy` ᴬ | `no_policy` ᴬ | `no_policy` ᴬ | `no_policy` ᴬ | `no_policy` ᴬ |
| **2.** `AdminFrozen` set | `admin_frozen` ᴬ | `admin_frozen` ᴬ | `admin_frozen` ᴬ | `admin_frozen` ᴬ | `admin_frozen` ᴬ | `admin_frozen` ᴬ |
| **3.** dead-man grace elapsed | `heartbeat_expired` ᴬ | `heartbeat_expired` ᴬ | `heartbeat_expired` ᴬ | `heartbeat_expired` ᴬ | `heartbeat_expired` ᴬ | `heartbeat_expired` ᴬ |
| **4.** `paused` | `paused` ᴬ | `paused` ᴬ | `paused` ᴬ | `paused` ᴬ | `paused` ᴬ | `paused` ᴬ |
| **5.** outside active window | `outside_active_window` ᴬ | `outside_active_window` ᴬ | `outside_active_window` ᴬ | `outside_active_window` ᴬ | `outside_active_window` ᴬ | `outside_active_window` ᴬ |
| **6.** self-call admission | **pass** (`heartbeat`, `self_lock`) / `self_function_not_allowed` (any other fname) | `n/a` | `n/a` | `n/a` | `n/a` | `n/a` |
| **7.** per-context classification | `self_function_not_allowed` | `invalid_amount` → `recipient_not_allowed` → `per_tx_cap_exceeded` → `window_cap_exceeded` → **pass** ᴮ | `function_not_allowed` | `function_not_allowed` / `protocol_call_rate_exceeded` / **pass** | `create_contract_not_allowed` | `unknown_contract` |

ᴬ = **kind-independent by construction.** The rule's condition is evaluated on account
state, not on the parsed call, so it is checked before any context is parsed and yields
the same reason for every kind. The value of these six identical rows is precisely that
they are *uniform*: no call kind escapes freeze, dead-man, no-policy, pause, or the active
window. Pinning evidence for that uniformity is in Table 2 — and it is where the gaps live.

ᴮ = K2's rule-7 chain is ordered *within* rule 7. The rules are checked in this order and
the first failure is returned: `amount <= 0` is rejected as malformed input before any
policy limit is consulted, recipient admissibility is checked before the per-tx cap, and
the rolling window is checked last because it is the only rule that mutates state. A
transfer that clears all four is admitted and its amount is added to the window ledger.

> **Reading rule 5's row, especially the K6 column.** Every cell says
> `outside_active_window`, including K6 (`unknown`). An unknown contract is *not* exempt
> from the active window just because it would be blocked at rule 7 anyway: rule 5 runs
> first, so a call made outside the window reports `outside_active_window`, and the reason
> an operator sees in the `auth_checked` event depends on which gate fired first. Uniformity
> here is the point — it is the same claim the SPEC §6 boundary paragraph makes, in a form
> that can be checked cell by cell.

---

## 3. Table 2 — coverage map

Same grid as Table 1. Each cell names the test that **pins** that outcome, or `— gap`
with a pointer into the [gap list](#4-known-coverage-gaps). Keys resolve in
[Test index](#5-test-index). `E` = pure engine unit test (`src/engine.rs`),
`I` = on-chain integration test through the host auth flow (`src/integration_tests.rs`),
`W` = window-ledger test (`src/window.rs`).

| SPEC §4 rule | K1 self | K2 asset transfer | K3 asset other-fn | K4 protocol | K5 create-contract | K6 unknown |
|---|---|---|---|---|---|---|
| **0.** `TooManyAuthContexts` | `E-14` | `E-14` | `E-14` | `E-14` | `E-14` | `E-14` |
| **1.** `NoPolicy` | — gap **G6** | `E-1` `I-7` `I-18` | — gap **G6** | — gap **G6** | — gap **G6** | — gap **G6** |
| **2.** `AdminFrozen` | — gap **G5** | `E-9` `I-13` | — gap **G3** | — gap **G3** | — gap **G3** | — gap **G3** |
| **3.** `HeartbeatExpired` | `E-10` `E-12` `I-12` | `E-9` `E-12` `I-12` | — gap **G4** | — gap **G4** | — gap **G4** | — gap **G4** |
| **4.** `Paused` | — gap **G7** | `E-9` | — gap **G7** | — gap **G7** | — gap **G7** | — gap **G7** |
| **5.** `OutsideActiveWindow` | `E-12` `I-21` | `E-12` `I-21` | — gap **G1** | — gap **G1** | — gap **G1** | — gap **G1** |
| **6.** self-call admission | `E-10` `E-11` | `n/a` | `n/a` | `n/a` | `n/a` | `n/a` |
| **7.** classification | `E-10` `E-11` | `E-2` `E-3` `E-4` `E-5` `E-6` `E-7` `E-8` `E-13` `I-8` `I-9` `I-10` `I-11` `I-4` | — gap **G8** | `E-8` `E-15` `E-16` `E-17` | `I-20` | `E-5` `E-8` |

### 3.1 Coverage by call kind (rows = call kinds, columns = gates)

The same information rolled up per kind — this is the view that answers "which gates are
untested *for the thing I am touching*".

| kind | batch bound (rule 0) | frozen | dead-man | no-policy | paused | active-window | self-fn | classification | pinned cells |
|---|---|---|---|---|---|---|---|---|---|
| **K1** self | `E-14` | — | `E-10` `E-12` `I-12` | — | — | `E-12` `I-21` | `E-10` `E-11` | `E-10` `E-11` | 5 / 8 |
| **K2** asset transfer | `E-14` | `E-9` `I-13` | `E-9` `E-12` `I-12` | `E-1` `I-7` `I-18` | `E-9` | `E-12` `I-21` | `n/a` | `E-2`…`E-8`, `E-13`, `I-4`, `I-8`…`I-11` | 7 / 8 |
| **K3** asset other-fn | `E-14` | — | — | — | — | — | `n/a` | — | **1 / 8** |
| **K4** protocol | `E-14` | — | — | — | — | — | `n/a` | `E-8` `E-15` `E-16` `E-17` | 2 / 8 |
| **K5** create-contract | `E-14` | — | — | — | — | — | `n/a` | `I-20` | 2 / 8 |
| **K6** unknown | `E-14` | — | — | — | — | — | `n/a` | `E-5` `E-8` | 2 / 8 |

K2 is now the fully covered kind — every gate that can bind a SAC transfer is pinned at both
layers — which is the correct shape for v1: SAC transfers are the calls whose arguments are
interpretable, so they are the ones with the most enforcement attached. The thin rows are where
the roadmap is.

### 3.2 Rule 7 sub-rules for K2, in engine check order

Because K2 is the only kind with a multi-step rule-7 chain, its individual rules are
broken out here so a contributor changing one knows exactly which test protects it.

| K2 sub-rule (SPEC §6.2) | reason | pinning test |
|---|---|---|
| `amount > 0` | `invalid_amount` | — gap **G10** |
| `allow_any_recipient` or `recipient ∈ recipients` | `recipient_not_allowed` | `E-4` `E-13` `I-10` `I-11` |
| `amount <= per_tx_cap` (when `per_tx_cap != 0`) | `per_tx_cap_exceeded` | `E-3` `E-13` `I-8` |
| `prune(window_secs)`, then `total + pending + amount <= window_cap` | `window_cap_exceeded` | `E-6` `E-7` `W-1` `W-2` `I-9` |
| blocked ⇒ ledger unchanged (no partial commit) | — | `E-7` `E-13` `I-8` `I-19` |
| all four cleared | **pass** | `E-2` `I-4` |

---

## 4. Known coverage gaps

Every gap below is a cell in Table 2 with no pinning test. They are enumerated, not
hidden — the point of this document is that the roadmap is legible. Each is written as a
suggested test, sized for a contributor picking up a first issue.

### G1 — rule 5 `OutsideActiveWindow`: pinned for K1 and K2 only

`outside_active_window` used to be the only account-level gate with **zero** decision tests.
That is no longer true: the gate is now pinned for a self-call (`heartbeat`) and for an asset
transfer, at both layers — `E-12` (unit, the dead-man + active-window combination walking SPEC
§5.2's first table row) and `I-21` (on-chain, `unfreeze` alone not reviving an expired window).
The boundary semantics themselves are pinned by the pre-existing active-window tests in both
files (`outside_active_window_blocks_before_classification` and `active_window_boundaries_are_inclusive`
in `src/engine.rs`, `expired_at_install_policy_results_in_outside_active_window`,
`status_outside_active_window_tracks_bounds` and `active_window_boundaries_are_inclusive` in
`src/integration_tests.rs`); they predate this map's key allocation and are cited by name.

**What is still missing is kind-uniformity, exactly as in G3 and G4**: rules 1–5 are supposed to
bind *every* call kind, and nothing asserts that a protocol, asset-other-fn, create-contract or
unknown context blocked outside the window reports `outside_active_window` rather than
falling through to rule 7.

> **Suggested test:** one `decide()` call per remaining kind with `active_from` in the future,
> asserting `OutsideActiveWindow` uniformly — the same iteration shape G3 and G4 ask for, so the
> three can land as one "transaction-level gates bind every kind" module.

### G2 — rule 4 `Paused` is pinned only for K2, and only at the unit layer

`E-9` asserts `paused` blocks an asset transfer through the pure engine. There is **no
integration test** for `paused` on any kind, so the on-chain path (host auth flow,
`auth_checked` event emission, ledger untouched) is unpinned for the admin kill switch.

> **Suggested test:** an integration test that sets `paused = true` via `set_policy` and
> asserts a transfer and a heartbeat are both blocked, then `paused = false` and both
> pass.

### G3 — rule 2 `AdminFrozen` × {K3, K4, K5, K6}

`I-13` proves freeze blocks a **K2** transfer. Nothing proves it binds the other kinds.
Given SPEC §6's "boundary stated exactly" claim — that freeze applies to *every* call the
account makes — this is the highest-value gap in the list: it is the cell most likely to
be silently broken by a future refactor of `parse_call` or of the pre-gate ordering.

> **Suggested test:** extend `E-9` to iterate the kinds (or add a single test that runs
> `decide()` with `admin_frozen = true` over a self, protocol, create-contract, and
> unknown context and asserts `AdminFrozen` for all four).

### G4 — rule 3 `HeartbeatExpired` × {K3, K4, K5, K6}

Same shape as G3, for the dead-man switch. `E-10` pins heartbeat (K1) and `E-9`/`I-12` pin
transfer (K2); the other four kinds are unpinned.

> **Suggested test:** same iteration as G3 with a stale `last_heartbeat`. Worth pairing
> with G3 in one "transaction-level gates bind every kind" test module.

### G5 — rule 2 `AdminFrozen` × K1 (self)

`I-13` blocks transfers under freeze but not heartbeats. The SPEC §5 / reason-glossary
claim that a frozen account's heartbeat is blocked too is currently unpinned.

> **Suggested test:** assert `heartbeat_expect_blocked()` while frozen, before the
> `unfreeze` half of `I-13`.

### G6 — rule 1 `NoPolicy` × {K1, K3, K4, K5, K6}

`no_policy` is pinned for K2 by `E-1`, `I-7`, and `I-18` — including the revoke path in
`I-18`, which is the more interesting half. The other five kinds are unpinned, including
**K1**: whether a heartbeat is blocked with no policy installed is a real semantic question
(a policy-less account arguably has no `dms_grace_secs` to enforce, so dead-man cannot
fire either) and nothing states the answer.

> **Suggested test:** one test over the six kinds asserting `NoPolicy` uniformly; add the
> K1 case to the table above once the answer is confirmed by a maintainer.

### G7 — rule 4 `Paused` × {K1, K3, K4, K5, K6}

See G2. Unpinned on-chain for every kind, and unit-pinned for none but K2.

### G8 — rule 7 × K3 (`AssetOther` → `function_not_allowed`)

`AssetOther` is constructed by `parse_call` for a non-`transfer`/`transfer_from` call on an
allowlisted asset, and `decide()` blocks it with `FunctionNotAllowed`. **No test
constructs that context.** The only `FunctionNotAllowed` assertions (`E-8`) exercise the
*protocol* function-allowlist path, which is a different arm of the same `match`.

This matters more than the missing assertion suggests: K3 is the arm that stops an agent
from calling `mint`/`burn`/`clawback` on a SAC the account is otherwise allowed to
transfer, which is a fund-safety-relevant boundary.

> **Suggested test:** an engine test calling `decide()` with `proto_ctx`-style context
> pointed at an **allowlisted asset** with `fname = "mint"`, asserting
> `FunctionNotAllowed`. Note the helper `transfer_ctx` in `E`'s module makes this a
> one-line addition; the assertion must target the asset address, not a protocol address.

### G9 — rule 7 × K5 (`CreateContract` → `create_contract_not_allowed`) [RESOLVED]

Closed by `I-20` (`contract_creation_denied_through_real_host_path` in `src/integration_tests.rs`). Exercises
both `Context::CreateContractHostFn` and `Context::CreateContractWithCtorHostFn` through real host
invocation routing (`MockDeployer`), proving the host surfaces both contexts to `__check_auth` and
that the policy engine rejects both with `CreateContractNotAllowed` (code 28, `create_contract_not_allowed`).

### G10 — rule 7 × K2, sub-rule `invalid_amount`

`decide()` returns `InvalidAmount` for `amount <= 0`, and `src/types.rs` carries reason
code 5 and the glossary documents it — but no test ever passes a zero or negative amount.
`I-19` only round-trips the symbol.

> **Suggested test:** assert `InvalidAmount` for `amount = 0` and `amount = -1`, and assert
> the window ledger is untouched in both cases.

### Not gaps (documented so they are not re-reported as such)

- **`protocol_not_allowed` (code 24) has no test and cannot have one.** `parse_call` only
  emits `Protocol` when the contract is already in `cfg.protocols`, so the `!found` branch
  inside `decide()`'s protocol arm is unreachable defensive code. SPEC §6.3 and SPEC §4
  rule 7 both list `ProtocolNotAllowed` as an outcome, but on the current parse-then-decide
  structure it cannot fire. See [finding F-2](#f-2-asset_not_allowed-and-protocol_not_allowed-are-unreachable-in-decide).
  SPEC §11 scenario 7c expects `unknown_contract` for a contract in neither `assets` nor
  `protocols`, matching the engine.
- **`asset_not_allowed` (code 20) has no test and cannot have one either.** An unlisted SAC
  is parsed as `Unknown`, not `AssetTransfer`, so it is blocked with `unknown_contract`
  (pinned by `E-5`), never `asset_not_allowed`. SPEC §6.2 states the latter. See
  [finding F-2](#f-2-asset_not_allowed-and-protocol_not_allowed-are-unreachable-in-decide).
- **`benches/denial_path_gas.rs` is not coverage.** It exercises all seven gates including
  the untested `Paused` and `OutsideActiveWindow` paths, but `measure_decide` only prints
  `cpu_instruction_cost` — there is no `assert!` in the file. A gate appearing in the
  SPEC §4.1 cost table does **not** mean a test pins it.

---

## 5. Test index

`E` = `src/engine.rs` (pure `decide()`, no host). `I` = `src/integration_tests.rs` (real
Ed25519 signatures through the Soroban host auth flow). `W` = `src/window.rs` (ledger).

| key | test | file:line | layer |
|---|---|---|---|
| `E-1` | `no_policy_is_default_deny` | [`src/engine.rs:1062`](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/src/engine.rs#L1062) | unit |
| `E-2` | `allowed_transfer_admits_to_window` | [`src/engine.rs:1147`](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/src/engine.rs#L1147) | unit |
| `E-3` | `per_tx_cap_enforced` | [`src/engine.rs:1366`](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/src/engine.rs#L1366) | unit |
| `E-4` | `recipient_allowlist_enforced_and_escaped` | [`src/engine.rs:1406`](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/src/engine.rs#L1406) | unit |
| `E-5` | `unlisted_asset_is_unknown_contract` | [`src/engine.rs:1659`](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/src/engine.rs#L1659) | unit |
| `E-6` | `window_cap_blocks_across_transactions_and_rolls_over` | [`src/engine.rs:1736`](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/src/engine.rs#L1736) | unit |
| `E-7` | `window_checks_all_contexts_before_commit` | [`src/engine.rs:1780`](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/src/engine.rs#L1780) | unit |
| `E-8` | `protocol_and_function_allowlists` | [`src/engine.rs:1939`](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/src/engine.rs#L1939) | unit |
| `E-9` | `account_gates_order_beats_calls` | [`src/engine.rs:2180`](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/src/engine.rs#L2180) | unit |
| `E-10` | `heartbeat_allowed_but_expired_blocked_even_for_heartbeat` | [`src/engine.rs:2430`](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/src/engine.rs#L2430) | unit |
| `E-11` | `other_self_function_rejected` | [`src/engine.rs:2566`](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/src/engine.rs#L2566) | unit |
| `E-12` | `heartbeat_expiry_and_active_window_both_firing_reports_heartbeat_expired` | [`src/engine.rs:2270`](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/src/engine.rs#L2270) | unit |
| `E-13` | `mixed_multi_context_batch_reports_the_first_failing_context` | [`src/engine.rs:3262`](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/src/engine.rs#L3262) | unit |
| `E-14` | `auth_context_batch_over_limit_fails_before_staging_admissions` | [`src/engine.rs:968`](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/src/engine.rs#L968) | unit |
| `E-15` | `protocol_call_rate_limit_blocks_at_threshold` | [`src/engine.rs:2924`](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/src/engine.rs#L2924) | unit |
| `E-16` | `protocol_call_rate_limit_resets_with_window` | [`src/engine.rs:2978`](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/src/engine.rs#L2978) | unit |
| `E-17` | `protocol_call_rate_limit_stages_within_request` | [`src/engine.rs:3048`](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/src/engine.rs#L3048) | unit |
| `I-4` | `allowed_transaction_succeeds` | [`src/integration_tests.rs:2196`](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/src/integration_tests.rs#L2196) | on-chain |
| `I-7` | `no_policy_is_default_deny_on_chain` | [`src/integration_tests.rs:2402`](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/src/integration_tests.rs#L2402) | on-chain |
| `I-8` | `per_tx_cap_violation_blocked_without_window_effect` | [`src/integration_tests.rs:2429`](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/src/integration_tests.rs#L2429) | on-chain |
| `I-9` | `rolling_window_cap_blocks_and_recovers_after_expiry` | [`src/integration_tests.rs:2478`](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/src/integration_tests.rs#L2478) | on-chain |
| `I-10` | `recipient_allowlist_blocked` | [`src/integration_tests.rs:2900`](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/src/integration_tests.rs#L2900) | on-chain |
| `I-11` | `allow_any_recipient_escape_hatch_still_capped` | [`src/integration_tests.rs:3072`](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/src/integration_tests.rs#L3072) | on-chain |
| `I-12` | `dead_man_switch_freeze_and_admin_reversal` | [`src/integration_tests.rs:3239`](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/src/integration_tests.rs#L3239) | on-chain |
| `I-13` | `admin_freeze_blocks_immediately_and_unfreeze_restores` | [`src/integration_tests.rs:3534`](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/src/integration_tests.rs#L3534) | on-chain |
| `I-18` | `revoke_policy_is_instant_default_deny` | [`src/integration_tests.rs:4714`](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/src/integration_tests.rs#L4714) | on-chain |
| `I-19` | `error_and_block_reason_round_trip` | [`src/integration_tests.rs:5016`](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/src/integration_tests.rs#L5016) | on-chain |
| `I-20` | `contract_creation_denied_through_real_host_path` | [`src/integration_tests.rs:7607`](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/src/integration_tests.rs#L7607) | on-chain |
| `I-21` | `unfreeze_does_not_clear_outside_active_window_until_set_policy` | [`src/integration_tests.rs:7683`](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/src/integration_tests.rs#L7683) | on-chain |
| `W-1` | `window_is_genuinely_rolling` | [`src/window.rs:873`](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/src/window.rs#L873) | unit |
| `W-4` | `exact_boundary_semantics` | [`src/window.rs:887`](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/blob/main/src/window.rs#L887) | unit |

`E-*` and `I-*` keys are allocated in the order tests were added to this map, and they are
**append-only**: a new pin takes the next free number rather than re-sorting the coverage cells
that already cite the old ones, so `E-12`/`E-13` continue the sequence even though both files
hold many unindexed tests between the numbered ones. Gaps in the `I-*` sequence (no `I-1`…`I-3`,
`I-5`…`I-6`, `I-14`…`I-17`) are tests that exist but
pin no matrix cell — they cover lifecycle, key rotation, heartbeat gas, the event audit, and the
agent-loop simulation.

The `file:line` column is a point-in-time snapshot that can drift as both files grow; the rows
above were last re-pointed against the test definitions on `main` (issue #736). **The test name
is the authoritative locator** — `grep -n "fn <name>" src/engine.rs` is always right, the line
number is usually right, and neither can ever contradict what [Table 2](#3-table-2--coverage-map)
claims.

### 5.1 Keeping this document honest

This map is a snapshot. When you add or rename a test that pins a matrix cell, update the
[Test index](#5-test-index) row and the corresponding [Table 2](#3-table-2--coverage-map)
cell in the same commit — an enforcement PR that adds coverage without closing its gap cell
leaves the roadmap lying. Conversely, if you close a gap, delete the `— gap G#` cell and
move the item out of the [gap list](#4-known-coverage-gaps) rather than leaving it stale.

---

## 6. Findings for maintainers

Writing the matrix surfaced four places where **SPEC text, `src/engine.rs`, and the test suite
do not all line up**. F-1 (rule order) and F-4 (the rule-6 self-call set) are now resolved by
issues #299 and #306, with the spec reordered and both behaviours pinned. The remaining two need
a maintainer decision on which side is correct; they are listed in the order a reviewer should
look at them.

<a id="f-1-rule-order-adminfrozen-precedes-no_policy-and-is-unpinned"></a>
### F-1 — rule order: `NoPolicy` precedes `AdminFrozen` — **resolved**

The authorization path resolves the policy snapshot (`AuthSnapshot::load`) before it reads any
account-gate flag, so a frozen *and* policy-less account reports `no_policy` through
`__check_auth`. SPEC §4 previously numbered `AdminFrozen` first; issue #299 reordered the table
to `1 NoPolicy`, `2 AdminFrozen`, `3 HeartbeatExpired`, matching what the host path actually
returns. (Inside `decide`, which only runs once a policy exists, the `admin_frozen` check comes
first — the snapshot has already short-circuited the policy-less case.)

The combination is now pinned end-to-end by
`frozen_and_no_policy_reports_no_policy_on_chain` (`src/integration_tests.rs`), which freezes a
policy-less account and asserts the block reason is `no_policy`.

<a id="f-2-asset_not_allowed-and-protocol_not_allowed-are-unreachable-in-decide"></a>
### F-2 — `asset_not_allowed` and `protocol_not_allowed` are unreachable in `decide()`

`parse_call` maps an unlisted SAC to `ParsedCall::Unknown` and a protocol call to
`ParsedCall::Protocol` *only after* confirming membership in `cfg.protocols`. So
`decide()` blocks an unlisted asset with `unknown_contract` (confirmed by `E-5`), and its
`!found` guard for protocols is unreachable. Yet SPEC §6.2 states unlisted assets are
blocked with `AssetNotAllowed`, and §4 rule 7 plus the reason glossary list both
`asset_not_allowed` (20) and `protocol_not_allowed` (24) as live outcomes.

Consumers (the SDK, the dashboard) mapping reason 20 and 24 will never see them emitted.
This is the same class of drift already tracked for `CreateContractNotAllowed` in
`docs/reason-glossary.md` (issue #132) and the reason
`scripts/check-spec-coverage.sh` reports `CreateContractNotAllowed` as an orphan variant.

<a id="f-3-rule-7-omits-createcontractnotallowed-from-its-reason-list"></a>
### F-3 — SPEC §4 rule 7's reason list omits `CreateContractNotAllowed`

Rule 7 enumerates `AssetNotAllowed`, `RecipientNotAllowed`, `PerTxCapExceeded`,
`WindowCapExceeded`, `ProtocolNotAllowed`, `FunctionNotAllowed`, `UnknownContract`. The
engine also returns `CreateContractNotAllowed` (and `SelfFunctionNotAllowed`, which §4.1's
cost table does list as gate 6). The matrix includes both; §4 rule 7's inline list does not.
This is the same omission issue #132 tracks for the SPEC §7 enum, one section earlier.

<a id="f-4-rule-6-names-check-which-the-engine-does-not-admit"></a>
### F-4 — rule 6 named `check`, which the engine does not admit — **resolved**

SPEC §4 rule 6 used to read "(`heartbeat`, `check`)". `decide()` permits `heartbeat` and
`self_lock`; any other self-function returns `SelfFunctionNotAllowed` (pinned by `E-11`,
which uses `set_policy` as its example). The cell now names the real allowed set, so the
SPEC and the engine agree. (`check`/`check_detailed` are views that never `require_auth`,
so they never appear in `auth_contexts` anyway.)

---

## 7. Related documents

- [SPEC §4 — policy semantics, decision table](../SPEC.md#4-policy-semantics--decision-table)
- [SPEC §6 — per-context classification and rule application](../SPEC.md#6-per-context-classification-and-rule-application)
- [SPEC §6.5 — scenario matrix (cross-reference)](../SPEC.md#65-scenario-matrix--decision-rows--call-kinds)
- [Enforcement scope](enforcement-scope.md) — the prose form of the same boundary this matrix tabulates
- [Reason glossary](reason-glossary.md) — what each reason symbol means per observer
- [CONTRIBUTING coding standards](../CONTRIBUTING.md#coding-standards) — the doc/test consistency rule this matrix serves
