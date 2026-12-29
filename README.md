<p align="center">
<img src="assets/logo.jpeg" alt="Stellar Agent Guard" width="700"/>
</p>
<p align="center">
<a href="https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/actions/workflows/ci.yml">
<img src="https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/actions/workflows/ci.yml/badge.svg" alt="CI"/>
</a>
<a href="https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/actions/workflows/host-watch.yml">
  <img src="https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/actions/workflows/host-watch.yml/badge.svg" alt="Futurenet host watch"/>
</a>
<a href="LICENSE-MIT">
<img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue" alt="License: MIT OR Apache-2.0"/>
</a>
<a href="https://www.rust-lang.org/">
<img src="https://img.shields.io/badge/rust-1.91%2B-blue" alt="Rust 1.91+"/>
</a>
<a href="https://soroban-cost-estimator.gitbook.io/stellar-agent-guard-contracts/">....
<img src="https://img.shields.io/badge/docs-GitBook-blue" alt="Documentation"/>
</a>
</p>

# Stellar Agent Guard — Contracts

📚 **[Documentation](https://soroban-cost-estimator.gitbook.io/stellar-agent-guard-contracts/)** • **[SPEC ↔ GitBook Cross-Reference](docs/README.md#spec--gitbook-cross-reference-map)**

**Non-custodial, account-level spending firewall for autonomous AI agents on Stellar.**

An autonomous agent holding a wallet has a single point of failure: one prompt-injection
or one buggy loop can drain it. Stellar Agent Guard makes that impossible on-chain — the
agent's funds stay in its own smart account, and *every* transaction the account must
authorize is intercepted by the contract's `__check_auth` and rejected pre-broadcast unless
it satisfies a policy the operator installed: per-transaction spend caps, a genuinely
rolling window cap, recipient/asset allowlists, a protocol/function allowlist, a pause
switch, and a dead-man switch (heartbeat with admin-attested reversal).

**Status: Phase 1 complete.** All five enforcement scenarios were proven against live
Stellar testnet (protocol 28) with real contract IDs and transaction hashes — evidence is
recorded in [`tests/fixtures/README.md`](tests/fixtures/README.md), and the deployed
contract's read functions were cross-checked live during this README pass (below).

The weekly [Futurenet host watch](.github/workflows/host-watch.yml) builds the contract, runs the
hermetic suite, then deploys a fresh ephemeral account to Futurenet and exercises
`initialize` → `set_policy` → an agent-signed `heartbeat` (the real `__check_auth` path) → read
`check`/`status` simulations. It also reports the Futurenet protocol version. This is intentionally
a compatibility signal, not a claim that Futurenet state is persistent; a failed run is visible
in Actions and is not silently opened as an issue. The host behaviors this watch covers are
listed in [SPEC §1.1](SPEC.md#11-sdk-and-host-surface-this-is-built-on-soroban-sdk-27).

## 🎯 What makes this different

Enforcement happens **inside the account itself**, via Soroban's native Custom Account
Abstraction — not in a wrapper contract in front of funds, not in an off-chain service.
The guard is a Soroban contract implementing the `CustomAccountInterface`; the agent's
Ed25519 public key is registered at `initialize`, and from then on the agent's address
*is* the contract's address. Any transaction that requires the agent's authorization is
routed by the host through `__check_auth`, which verifies the agent's signature over the
transaction auth payload and then evaluates the policy decision table over every auth
context. Funds never leave the agent's own account — there is no deposit step, no vault,
no `top_up`. (Adopting the guard for an agent that already holds funds does require a
one-time move of the balance to the contract address; that transfer of custody is covered
in the [migration guide](docs/operations/migration-guide.md).)

This is the mechanism the rest of the Soroban spend-guard ecosystem is converging on,
not a niche choice:

- [SpendGuard](https://github.com/deegalabs/stellar-402-spendguard) — "the spending-policy
  contract that was missing for x402 agents on Stellar" — enforces limits around a specific
  payment rail, not at account-authorization time. *(as of 2026-11-19)*
- [stellarspend-contracts](https://github.com/stellarspend/stellarspend-contracts) —
  automated budgets / spending limits — likewise enforces limits around specific apps, not
  at account-authorization time. *(as of 2026-11-19)*
- [AgentGuard](https://github.com/Cowrie-Labs/agentguard) is a policy contract agents
  call into — a guard the agent must choose to route through, rather than the host
  intercepting every authorization. *(as of 2026-11-19)*
- [Watchdog](https://github.com/leticarolina/watchdog) holds funds in a vault contract
  the agent never directly owns — custodial by design, with a one-time deposit step.
  Its own README names the smart-account model as the unbuilt future direction:
  > "Roadmap > smart-account model: move enforcement into the agent's own wallet via a
  > custom Soroban account contract (`__check_auth`), so the wallet itself won't sign a
  > transaction unless Watchdog's rules pass, no deposit step required, funds never leave
  > the agent's own custody."
  >
  > — Watchdog README, quoted as of 2026-11-19.

All links in this comparison were checked on 2026-11-19: every cited repository and this
repo's GitBook site resolved (HTTP 200). Comparative statements reflect each project's
public documentation as of that date, and are not endorsements; later changes to those
projects are not tracked here.

Stellar Agent Guard **is** that model, built and proven: `__check_auth` enforcement,
non-custodial, no proxy wrappers, tested end-to-end on testnet.

### Why non-custodial, concretely

"Non-custodial" is a claim about what each party can reach, not only about where the
balance sits. The contract exposes no sweep, withdraw, or arbitrary-transfer admin
function — but that alone does not tell a reviewer what a compromised admin, SDK, or RPC
can do. Concretely:

| Party | Can reach | Cannot reach |
|---|---|---|
| **Registered agent key** | Move funds inside the policy (caps, rolling window, allowlists, pause/freeze/default-deny all run inside `__check_auth`). Can stop heartbeating and let the account self-freeze. | Exceed the policy, change policy, unfreeze itself, rotate its own key, or authorize a call outside the allowlists. A leaked agent key is bounded by the policy, not by the account balance. |
| **Policy admin key** | Rewrite policy, pause/resume, freeze/unfreeze, rotate the agent key, hand over admin. | No entrypoint transfers value. But be plain about the consequence: an admin-key attacker can install a permissive policy and rotate the agent key to one it controls, so admin-key compromise is a **control compromise** and must be treated as equivalent to control of the balance. The no-fund-moving property describes the ABI, not a defence against a hostile admin (SPEC §1, §10). |
| **SDK / RPC endpoint** | Return wrong or stale pre-flight results, censor or reorder submissions, and broadcast an already-signed payload (which is bound to its exact amount, recipient, and invocation, and is re-evaluated against policy on-chain). | Forge the agent's signature, alter a signed invocation, bypass `__check_auth`, or change policy without admin auth. Pre-flight is advisory; the on-chain decision is authoritative (SPEC §10.1). |
| **Any third party without a key** | Read `policy`, `policy_hash`, `status`, `check*`; submit a transaction the agent already signed. | Spend, change policy, freeze, or write state. Reads are permissionless; writes are authenticated. |

The enforcement boundary is part of the same argument: caps, allowlists, and the rolling
window bind **SAC transfers** fully; arbitrary protocol calls are default-deny by
contract/function, but per-call amount and recipient limits are a v2 item. Read
[Enforcement scope](#enforcement-scope--read-this-before-relying-on-the-caps) and
[SPEC §2](SPEC.md#2-enforcement-scope--sac-token-calls-vs-every-other-soroban-call-required-framing)
together with this table — "non-custodial account" is not the same claim as "every call is
amount-limited."

What this argument does **not** cover is listed rather than implied: non-SAC amount limits,
a live agent key that keeps heartbeating, admin-key compromise, and availability griefing
by an agent-key holder are all in
[SPEC §10](SPEC.md#10-threat-model-what-this-does-and-does-not-do). The admin key's role in
liveness once `dms_grace_secs > 0` is in the same section and in the
[incident playbook](docs/operations/incident-playbook-admin-key-lost.md).

> ⚠️ **Disclaimer:** This is unaudited security tooling that gates real fund access. Do
> not deploy to mainnet without an independent audit. See [SECURITY.md](SECURITY.md).
>
> For future contract versions, review the policy on [Enforcement-Equivalent Upgrades](#enforcement-equivalent-upgrade-policy).
>
## Maintainers

Security review: `@aigbagbobila`

Changes to the enforcement path — `src/engine.rs`, `src/window.rs`, `src/lib.rs`,
`src/types.rs`, the rest of `src/`, `.github/workflows/`, and `SECURITY.md` — are
owned by the maintainer and require one approving review from a security-literate
reviewer before merge. This is enforced automatically via
[`.github/CODEOWNERS`](.github/CODEOWNERS); it is not left to reviewer memory.

A README typo and a policy-semantics change do not get the same review: anything
under `src/` or touching the CI/security files routes to the maintainer.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full review and contribution
process.

## Enforcement scope — read this before relying on the caps

Full recipient/amount enforcement — spend caps, allowlists, per-transaction limits — is native and automatic for SAC token transfers (`transfer`/`transfer_from`), since these are the calls whose arguments the Soroban auth context exposes for inspection. For other Soroban contract calls made by the guarded account (arbitrary DEX/lending/protocol calls), the policy engine still enforces account-level gates — admin freeze, dead-man switch, pause, and the active window (`active_from` / `active_until`) — but per-call amount/recipient limits and rolling-window spend accounting are not applied to non-SAC calls; extending fine-grained enforcement to arbitrary calls is tracked as a v2 item, not implied as already covered. Full statement: [SPEC §2](SPEC.md#2-enforcement-scope--sac-token-calls-vs-every-other-soroban-call-required-framing) (canonical; this paragraph is kept word-for-word identical by `scripts/check-enforcement-scope.sh`). Elaborated with tables in [docs/enforcement-scope.md](docs/enforcement-scope.md).

A SAC context is only classified as a transfer when the guarded account is the `from` party for `transfer`; for `transfer_from`, the guarded account must be the `spender` (args[0] in SEP-41 order `(spender, from, to, amount)`), while the `from` holder is args[1]. A context naming another party (for example the guard only as `to`, or a `transfer_from` whose spender is not the guard) is denied as `UnknownContract` and is never scored against the window. Party binding is specified in [SPEC §6.2](SPEC.md#62-asset-sac-calls--fully-enforced).

**Maximum exposure.** For a policy with `per_tx_cap = P`, `window_cap = W`, and
`window_secs = S`: both disabled → balance-limited; per-tx only → `P` per call,
unbounded over time; window only → `W` per call and `W` per rolling `S` seconds;
both → `P` per call and `W` per rolling `S` seconds. With the documented default
`S = 86_400`, `P = 100`, `W = 1_000` means at most 100 per transfer and 1,000 per
rolling day. This bound covers SAC transfers only — it is not a bound on value an
allowlisted protocol can move, on an admin who rewrites policy, or on a live key
that keeps heartbeating. Full derivation and caveats:
[SPEC §3.3](SPEC.md#33-maximum-exposure-implied-by-a-policy-issue-323).

## Quick Start

```bash
# Build the contract and run the test suite
git clone https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts.git
cd stellar-agent-guard-contracts
cargo build --release --target wasm32v1-none
# → Finished `release` profile [optimized] target(s) in …
#   artifact: target/wasm32v1-none/release/stellar_agent_guard_contracts.wasm
cargo test                                      # 360 tests, isolated (no network)
cargo test                                      # full suite, isolated (no network)
# → one `test result:` line per test binary, each of the form
#   test result: ok. <N> passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
#   summed across every test binary: 360 passed; 0 failed
#   summed across every test binary: 353 passed; 0 failed

# Read live state from the Phase-1 testnet deployment (no auth, simulation only).
# Live, testnet protocol 28, 2026-09-08: the fixture account was DMS-frozen
# (heartbeat_expired: true) — the designed end state after the 60s grace lapsed.
# The read still succeeds because reads are permissionless.
stellar contract invoke --id CAYJZT4XH5SWDXNR7MZJCCUBIDAT2KZDDUTZ7OZQEMKCPJGD4P3X4CU7 \
  --network testnet --source-account guard_admin --send=no -- status
# → {"admin_frozen":false,"has_policy":true,"heartbeat_expired":true,"last_heartbeat":1788855212,"now":1788863857}
```

A read returning those fields proves the deployment is live and readable; an empty
or erroring response is a failure, not a quiet no-op. For the write path, a
successful [`set_policy`](#set-policy) is expected to emit
`Event: EventPolicySet (event_policy_set)` — that section has the full command and
its expected output.

The suite size is a claim CI checks, so it cannot rot silently here: the single
`test-count` marker in [Testing & CI](#testing--ci) is the only number
`scripts/verify-readme.sh` reads, and it fails when that marker differs from the
summed `passed` counts of the test run (reusing CI's existing test output when
given one). When you add or remove tests, update the marker and the totals in
that paragraph in the same PR.

## Public functions

All signatures below are pulled from the deployed source; the write-path examples were
re-verified this session by simulating each call against the live Phase-1 testnet
deployment (no transaction submitted). The Phase-1 fixture policy is
`per_tx_cap: 1000, window_cap: 150, window_secs: 60, assets: [token], recipients: [GDUYLF…],
dms_grace_secs: 60`.

### `initialize`
```rust
pub fn initialize(env: Env, admin: Address, agent_pubkey: BytesN<32>)
```
One-time setup, `require_auth(admin)`. Stores the policy `admin` and the agent's Ed25519
public key (32 bytes) in instance storage, and initializes `AdminFrozen = false`,
`LastHeartbeat = 0`. It also records the policy-model format version
(`PolicyVersion`, readable via [`policy_version`](#policy_version-read)), so tooling can tell
which `PolicyConfig` model this deployment implements. Until `set_policy` runs, the account is
**default-deny** — every authorization is rejected with `not_initialized`/`no_policy`.

Called twice, it fails with `AlreadyInitialized` — verified live:
```bash
# Live, testnet protocol 28, 2026-09-08: the fixture account was already
# initialized, so this second call is rejected — demonstrates the retry hazard
# below, not a failed deployment.
stellar contract invoke --id CAYJZT4XH5SWDXNR7MZJCCUBIDAT2KZDDUTZ7OZQEMKCPJGD4P3X4CU7 \
  --network testnet --source-account guard_admin --send=no -- \
  initialize --admin GD5S5O2MZ6FSMFH6QILG37KSQNRVR3RPSWBTTV4JOUJ7J6TWLLL5LAVS \
  --agent_pubkey 1cb479acb9bb7d9b3a04a6865f5c44216f8a463d64ea7ceeb1447fee21cdcc05
# → ❌ transaction simulation failed: HostError: Error(Contract, #2)   (AlreadyInitialized)
```

> **Recovery: `AlreadyInitialized` is not a failure.** Deploy scripts that retry — a
> fee-bump double-submit or an operator panic-retry — hit `Error(Contract, #2)` on the
> second attempt when the **first** attempt actually succeeded. If you see it, do **not**
> redeploy a fresh guard (you would split your policy admin across two contracts): check
> `status()` first, and only if it reads sane (`has_policy: false`/`admin_frozen: false`,
> agent key as expected) proceed directly to the next step, `set_policy`. Redeploy only
> if `status()` shows the first attempt genuinely failed (nothing was ever initialized).

The Phase-1 deployment's real `initialize` transaction:
`cb17b7b1c65bff74b6bc99f67fe3cf1070c7a28f14bdd71527ba60c9d4a81264`.

### `set_policy`
```rust
pub fn set_policy(env: Env, config: PolicyConfig)
```
Admin-only (`require_auth(Admin)`). Replaces the policy. A policy *edit* — any `set_policy`
while a policy is already installed — **preserves the rolling window and the
dead-man-switch clock** ([issue #289](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/issues/289)):
pausing, tightening, or widening a policy does not hand the agent a fresh budget or a
fresh grace period. Only a *first* install (no policy stored, including an install after
`revoke_policy`) seeds an empty window and arms the dead-man-switch clock at install time
(a fresh policy gets full grace). Pause and resume follow the same rule: `pause()`/`resume()`
or `set_policy` with `paused: true|false` keep accumulated spend counted (see
[`docs/incident-playbook.md`](docs/incident-playbook.md)). To zero the window explicitly,
call [`reset_window`](#reset_window) below. The `PolicyConfig` fields:

> ⚠️ **Caps are not continuous across every policy change.** An ordinary edit keeps the
> ledger, so the cap keeps binding against the same accumulated spend — but two admin-attested
> actions *do* reset the budget. First, editing `window_cap` re-compares the preserved total
> against a new ceiling, so a raise immediately admits the difference the old cap would have
> blocked (the spend history survives; the budget does not). Second, `revoke_policy` followed
> by `set_policy` is a first install: it starts an empty window and re-arms the dead-man
> clock, i.e. a full budget and full grace. Read that pair as a budget reset, not as a policy
> edit. Whether `set_policy` itself should reset the window is discussed in
> [issue #289](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/issues/289)
> and [issue #305](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/issues/305);
> see [SPEC §7](SPEC.md#7-public-surface--exact-signatures-and-auth-placement) for the full
> statement of what survives an edit.

Tooling can validate this CLI JSON shape against the checked-in
[`policy.schema.json`](policy.schema.json); the contract remains the authoritative validator.

| Field | Type | Meaning |
|---|---|---|
| `per_tx_cap` | `i128` | per asset-transfer call cap; `0` = disabled |
| `asset_caps` | `Vec<AssetCap>` | optional per-asset `per_tx_cap` overrides (asset + cap); unlisted assets fall back to the global `per_tx_cap` |
| `window_secs` | `u64` | rolling window width in seconds (default 86_400); minimum `1` when `window_cap` or a recipient cap is enabled |
| `window_cap` | `i128` | rolling cap within `window_secs` (shared across all assets in `assets`); `0` = disabled |
| `assets` | `Vec<Address>` | SAC token contracts whose transfers get parsed and enforced |
| `protocols` | `Vec<ProtocolRule>` | allowlisted non-asset contracts (`contract` + optional `fns: Option<Vec<Symbol>>`); **this authorizes the contract's whole function body — it can move funds beyond `per_tx_cap`/`window_cap`** ([SPEC §2.2](SPEC.md#22-what-a-protocol-allowlist-entry-actually-authorizes-issue-322)) |
| `recipients` | `Vec<Address>` | allowed SAC transfer destinations (account or contract addresses; sending to an allowlisted contract hands value to that contract's logic — see [SPEC §2](SPEC.md#2-enforcement-scope--sac-token-calls-vs-every-other-soroban-call-required-framing)) |
| `recipient_window_caps` | `Vec<RecipientCap>` | per-recipient rolling-window cap overrides; recipients not listed use the global `window_cap` |
| `blocked_recipients` | `Vec<Address>` | denied SAC transfer destinations; checked before the allowlist and `allow_any_recipient` |
| `allow_any_recipient` | `bool` | escape hatch: skip the recipient allowlist (caps still apply) |
| `active_from` / `active_until` | `u64` | active window (unix seconds); `0` = unrestricted |
| `paused` | `bool` | admin kill switch |
| `dms_grace_secs` | `u64` | dead-man grace in seconds; `0` = disabled |

Config is validated **before** anything is written; invalid config fails with
`InvalidConfig` and the policy is left unchanged (fail-closed). Verified live — the
fixture policy installs cleanly (emits `EventPolicySet`), and an invalid active window
(`active_until <= active_from`) is rejected with `Error(Contract, #4)`.
This capture is from the Phase-1 deployment, which predates later `PolicyConfig` fields; a
current build needs every field in `policy.schema.json`, as in the
[`set_policy` example](docs/functions/set-policy.md#example):

<!-- policy-json: skip: historical capture from the Phase-1 deployment, which predates later PolicyConfig fields -->
```bash
# Live, testnet protocol 28, 2026-09-08: simulated against the deployed account
# while it was DMS-frozen. The admin write is still admitted — the dead-man gate
# guards agent authorizations, not admin policy writes — and emits EventPolicySet.
# Simulation does not persist this call.
stellar contract invoke --id CAYJZT4XH5SWDXNR7MZJCCUBIDAT2KZDDUTZ7OZQEMKCPJGD4P3X4CU7 \
  --network testnet --source-account guard_admin --send=no -- set_policy --config '{
    "active_from": 0, "active_until": 0, "allow_any_recipient": false,
    "assets": ["CBLQLJAG72M4XQRJMQHSKYIFVHQD7LNTNOQH2GRMCMBWMSLBSLTGTJC7"],
    "dms_grace_secs": 60, "paused": false, "per_tx_cap": "1000",
    "protocols": [], "recipients": ["GDUYLFVFLVISVOM5FK5KTBA446VQQ7NBRRFMLNLKLISKL26LJGKUVRRX"],
    "window_cap": "150", "window_secs": 60 }'
# → Event: EventPolicySet (event_policy_set)
```
Other validation rules (SPEC §8): negative caps, caps above `MAX_CAP_MAGNITUDE`
(`10^24` smallest units, on the global and override caps alike), `window_cap > 0` or a positive
`recipient_window_caps` entry with `window_secs == 0`, duplicate
assets/recipients/blocked_recipients/protocol contracts, duplicate recipients in
`recipient_window_caps`, a non-empty intersection between `recipients` and
`blocked_recipients`, more than 256 `assets`, `protocols`, or `recipients` (and more
than 256 `blocked_recipients` or per-recipient cap entries), empty per-protocol fn
lists, or the self-address in `assets`/`protocols`/`recipients`/`blocked_recipients`
all fail with `InvalidConfig`.

Per-asset caps are additive: an absent `asset_caps` entry (or an empty
vector) leaves the global `per_tx_cap` in force for every asset, so existing
policies encode byte-identically. A `asset_caps` entry whose asset is not
listed in `assets` is rejected with `InvalidConfig` rather than silently
ignored, and every per-asset cap must be `>= 0`. Window accounting stays a
single rolling window: an admitted transfer is compared against the asset's
*effective* per-tx cap (override if present, else the global `per_tx_cap`),
and the shared `window_cap` still bounds total spend across assets.

**Not sure where to start?** Copy-paste presets for common operator personas —
day-trader agent, payments bot, watch-only + heartbeat, max security — live as
loadable JSON files in [`examples/policies/`](examples/policies/), with rationale,
explicit "what it does NOT protect against", and unaudited/mainnet/DMS-grace
warnings in [`docs/policy-templates.md`](docs/policy-templates.md). A CI test
discovers and installs every file in that directory, so a preset cannot be added
without validation.

| Preset | File |
|---|---|
| Day-trader agent | [`examples/policies/day-trader-agent.json`](examples/policies/day-trader-agent.json) |
| Payments bot | [`examples/policies/payments-bot.json`](examples/policies/payments-bot.json) |
| Watch-only + heartbeat | [`examples/policies/watch-only-heartbeat.json`](examples/policies/watch-only-heartbeat.json) |
| Max security | [`examples/policies/max-security.json`](examples/policies/max-security.json) |

### `reset_window`
```rust
pub fn reset_window(env: Env)
```
Admin-only. Explicitly zeroes the rolling spend window — the admin-attested reset that
`set_policy` no longer performs implicitly ([issue #289](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/issues/289)).
Idempotent (resetting an absent or already-empty window is a no-op that still records the
admin action); it does not touch the policy, `PolicyRevision`, or the dead-man-switch
clock. Emits `EventWindowReset`. Reach for it only when a fresh budget is actually
intended (e.g. after raising `window_cap` mid-incident); a pause, a tightening, or any
routine policy edit leaves the window intact.

### `increase_window_cap`
```rust
pub fn increase_window_cap(env: Env, new_cap: i128)
```
Admin-only. Raises the installed policy's global `window_cap` **in place** without
resetting the rolling spend ledger or touching the dead-man-switch clock
([issue #349](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/issues/349),
companion to `set_policy`'s window-preservation and explicit `reset_window` in
[issue #289](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/issues/289)
and [issue #305](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/issues/305)).
Prunes the loaded ledger against `now` to evaluate the live rolling total, rejects
`NoPolicy` when no policy is installed, and rejects `InvalidConfig` if
`new_cap <= cfg.window_cap` (not an increase, including `<= 0`), if `new_cap` is below
the current live total (silently setting a cap below already-spent volume would block the
account with no recourse), or if the updated policy violates SPEC §8 (e.g.
`window_secs == 0` or `per_tx_cap > new_cap`). Increments `PolicyRevision` and emits
`EventWindowCapIncreased` carrying `by`, `old_cap`, `new_cap`, and `revision`.

### `revoke_policy`
```rust
pub fn revoke_policy(env: Env)
```
Admin-only. Removes the policy and the rolling window → the account is immediately
default-deny. Verified live (simulation): emits `EventPolicyRevoked`.

### `rotate_agent_key`
```rust
pub fn rotate_agent_key(env: Env, new_pubkey: BytesN<32>)
```
Admin-only. Re-binds the agent's Ed25519 public key. The admin never gains fund-moving
power — it can only replace the key the account will authenticate. Verified live
(simulation): emits `EventAgentRotated`.

Full operational runbook — scheduled hygiene, lost-key recovery (handling DMS
expiration via `unfreeze`), suspected-leak ordering (freeze → rotate → unfreeze),
rollback, and the admin-key handover ceremony: [`docs/key-rotation.md`](docs/key-rotation.md).

### `propose_admin_rotation` / `confirm_admin_rotation` / `cancel_admin_rotation`
```rust
pub fn propose_admin_rotation(env: Env, new_admin: Address)  // require_auth(Admin)
pub fn confirm_admin_rotation(env: Env)                       // require_auth(pending admin)
pub fn cancel_admin_rotation(env: Env)                        // require_auth(Admin)
```
Two-step admin handover (SPEC §7.0). The current admin proposes; only the
*proposed* admin can confirm — the confirmation proves the new key is live, so
a typo'd proposal can never lock out policy management (it just sits pending
until cancelled or overwritten). The old admin loses all authority in the same
write that installs the new one; policy, window, heartbeat, freeze state, and
`PolicyRevision` are untouched. Proposing the current admin fails with
`InvalidConfig`; confirming/cancelling with nothing pending fails with
`NoPendingAdmin`. Emits `EventAdminRotationProposed` (`by`, `proposed`),
`EventAdminRotated` (`old`, `new`), and `EventAdminRotationCancelled` (`by`,
`cancelled`) respectively.

### `heartbeat`
```rust
pub fn heartbeat(env: Env)
```
One of the two self-calls the policy allows (`heartbeat` and `self_lock`); only
`heartbeat` records liveness. A valid caller is the **registered agent key and
nothing else**: `heartbeat` does `require_auth` on the contract itself, so it routes
through `__check_auth`, which verifies the agent's Ed25519 signature over the auth
payload. It records `LastHeartbeat = now` and emits `EventHeartbeat`. A heartbeat arriving
after the grace window expired is rejected (`heartbeat_expired`) — silence cannot
self-revive; only the admin's `unfreeze` restores the account. After `active_until`
passes, even `heartbeat` is blocked (`outside_active_window`) and `unfreeze` cannot revive
it — only an admin `set_policy` with a renewed window restores the account.

The `stellar` CLI cannot invoke it, because it cannot sign Soroban auth entries whose
address is a contract. Use the repo's submission helper instead:
```bash
cargo build --release --manifest-path tools/agent-tx/Cargo.toml
# Read without echo so the secret is not saved in shell history.
read -rsp "Agent secret: " AGENT_SECRET; echo; export AGENT_SECRET
./tools/agent-tx/target/release/agent-tx heartbeat \
  --guard CAYJZT4XH5SWDXNR7MZJCCUBIDAT2KZDDUTZ7OZQEMKCPJGD4P3X4CU7
```

For the full steady-state loop an agent must run (heartbeat cadence, per-transfer
pre-flight, blocked-reason handling, DMS stop conditions), see
[`examples/agent-loop.md`](examples/agent-loop.md).
The TypeScript equivalent is the SDK's
[agent-runtime guide issue](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-sdk/issues/74).

#### Check a transfer without broadcasting

`agent-tx preflight` simulates a transfer against current ledger state and
never submits it. With the registered agent secret, the signed auth entry runs
the real `__check_auth`; an admitted transfer prints an estimated fee, while a
policy denial prints the `auth_checked` diagnostic reason. The estimate is
`minResourceFee + inclusion fee + guard-footprint fee allowance`; it is not a
guarantee of the eventual inclusion fee.

```bash
cargo build --release --manifest-path tools/agent-tx/Cargo.toml
# Read without echo so the secret is not saved in shell history.
read -rsp "Agent secret: " AGENT_SECRET; echo; export AGENT_SECRET
./tools/agent-tx/target/release/agent-tx preflight \
  --guard CAYJZT4XH5SWDXNR7MZJCCUBIDAT2KZDDUTZ7OZQEMKCPJGD4P3X4CU7 \
  --asset CBLQLJAG72M4XQRJMQHSKYIFVHQD7LNTNOQH2GRMCMBWMSLBSLTGTJC7 \
  --to GDUYLFVFLVISVOM5FK5KTBA446VQQ7NBRRFMLNLKLISKL26LJGKUVRRX \
  --amount 1100
# BLOCKED (pre-broadcast, guard auth_checked)
# diagnostic event: auth_checked, blocked, per_tx_cap_exceeded
# broadcast: no
```

The example exceeds the fixture policy's `per_tx_cap: 1000`. Exit codes:
`0` means signed simulation admitted the call, `1` means signed simulation
blocked it, and `2` means the unsigned simulation was inconclusive. With
`--expect-blocked`, `0` means only that the guard policy blocked the call: an
admitted call, a non-policy rejection, or a transaction that fails on-chain exits
`1`. The secret is optional: without `AGENT_SECRET` the tool retrieves the
registered public key and estimates a fee, but cannot sign the custom-account
authorization, so it cannot establish whether `__check_auth` will admit the
transfer. The command above prompts without echo so the secret is not saved in
shell history. See [`tools/agent-tx/README.md`](tools/agent-tx/README.md) for details.

### `freeze` / `unfreeze`
```rust
pub fn freeze(env: Env)      // admin only — sets AdminFrozen = true
pub fn unfreeze(env: Env)    // admin only — clears AdminFrozen, LastHeartbeat = now
```
`freeze` is the immediate admin kill switch (blocks even a live, heartbeating agent);
`unfreeze` is the admin's liveness attestation that revives a dead-man-frozen account.
Both are admin-only (`require_auth(Admin)`). Verified live (simulation): `freeze` emits
`EventFrozen`, `unfreeze` emits `EventUnfrozen`.

With a policy installed, `AdminFrozen` and the policy's `paused` field are separate gates on
account authorization (both also block heartbeat authorization); changing one does not clear the
other:

| Control | How to set / clear | Operational effect |
|---|---|---|
| `AdminFrozen` | `freeze()` / `unfreeze()` | Immediate halt without changing the policy or rolling window. `unfreeze()` also sets `LastHeartbeat = now`, re-arming the dead-man clock when needed. |
| `PolicyConfig.paused` | `pause()` / `resume()` | Flips the stored flag in place. The rolling window, the dead-man-switch clock, and every other field are untouched, so it does not hand the agent a fresh budget or a fresh grace period. |
| `PolicyConfig.paused` (legacy route) | `set_policy()` with `paused: true` / `false` | Replaces the whole policy each time; an *edit* preserves the rolling window and the dead-man clock (issue #289), so it is a config change, not a budget reset. Prefer `pause()`/`resume()` for a pause-only change. |

For gate ordering and full incident guidance, see [SPEC §4.2](SPEC.md#42-admin-freeze-and-policy-pause).

> ⚠️ **`unfreeze` re-arms the dead-man switch.** One call does two jobs: it clears
> `AdminFrozen` *and* sets `LastHeartbeat = now` on the admin's authority. If the DMS
> grace had already elapsed when you unfreeze, you have just silently restarted the
> liveness clock — the account will not self-freeze again until the grace lapses once
> more. The emitted `event_unfrozen` carries `rearmed_dms: bool` (`true` = the call
> changed `LastHeartbeat`, i.e. the clock was re-armed; `false` = it was already
> `now`) so telemetry and audits can surface exactly that side effect. See [SPEC §5](SPEC.md#5-dead-man-switch--precise-definition).
>
> **If the admin key is unavailable, there is no reversal.** `unfreeze` is admin-only and
> `propose_admin_rotation` needs the current admin's signature, so a lost admin key cannot be
> replaced. Recognise the state with `status()` and plan for it before arming a grace:
> [incident playbook — account DMS-frozen, admin key unavailable](docs/operations/incident-playbook-admin-key-lost.md).

The real Phase-1 unfreeze — the DMS-reversal transaction verified on-chain (tx
`dd327d32b18bfc6cebdf6c956503fe5318e28f8a8bc86a88cb7ee42c5d46b5e5`):
```bash
# Live, testnet protocol 28, 2026-09-08 (on-chain): the account had self-frozen
# when the 60s grace lapsed; this admin unfreeze is the only path back (the
# agent's own heartbeat is rejected while expired). Submitted and confirmed.
stellar contract invoke --id CAYJZT4XH5SWDXNR7MZJCCUBIDAT2KZDDUTZ7OZQEMKCPJGD4P3X4CU7 \
  --network testnet --source guard_admin --send=yes -- unfreeze
# → ✅ Transaction submitted successfully!  tx=dd327d32b18bfc6cebdf6c956503fe5318e28f8a8bc86a88cb7ee42c5d46b5e5
```

### `pause` / `resume`
```rust
pub fn pause(env: Env)    // admin only — sets PolicyConfig.paused = true in place
pub fn resume(env: Env)   // admin only — sets PolicyConfig.paused = false in place
```
Policy-level kill switch ([issue #290](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/issues/290)):
flips the stored policy's `paused` flag **in place** — the rolling window, the
dead-man-switch clock, and every other field are untouched, so pausing mid-incident and
resuming does not hand the agent a fresh budget or a fresh grace period. It is the same
field the §4 rule #4 gate and `set_policy` write (`PolicyConfig.paused`); there is no
second pause flag anywhere in storage. Both functions are admin-only
(`require_auth(Admin)`), idempotent (pausing a paused account — or resuming a running one
— is not an error; the event still records the action), and require an installed policy
(`NoPolicy` otherwise — with no policy the account is default-deny and there is nothing to
pause). Emits `EventPaused` / `EventResumed` carrying `by` and `revision`;
`PolicyRevision` advances only when the call actually flips the flag, so `revision`
changing is exactly “the effective policy changed”. `resume` restores admissibility, not
budget: it does not refund what was spent while paused.

> **Which lever — `pause` or `freeze`?** Reach for `pause`/`resume` for routine,
> policy-level halts and restarts: they bind only while a policy is installed and preserve
> spend accounting. Reach for `freeze`/`unfreeze` in an emergency: `freeze` sets the
> account-level `AdminFrozen` brake that binds even a policyless account — and note that
> `unfreeze` also re-arms the dead-man-switch clock (warning above), while `resume` touches
> nothing but the flag.

### `self_lock` (agent)
```rust
pub fn self_lock(env: Env)   // agent only — sets AdminFrozen = true
```
The agent can stop its own spending when the admin key is unavailable (issue #306). It
routes through `__check_auth`, so the registered agent's signature is verified and the
normal account gates apply. It is strictly a capability *reduction*: no funds move, and
the agent cannot clear the flag — only the admin's `unfreeze` revives the account. It
emits `event_self_locked`. See [SPEC §5](SPEC.md#5-dead-man-switch--precise-definition).

### `policy` (read)
```rust
pub fn policy(env: Env) -> Option<PolicyConfig>
```
No auth. Returns the current policy, or `None` (default-deny). When submitted on-ledger, this
read may extend the policy TTL and incur rent if it is below the threshold in [SPEC §9.5](SPEC.md#95-persistent-storage-ttl-liveness);
simulation does not persist the extension. Verified live against the deployed contract — this is
the real installed fixture policy, whose deployment predates later `PolicyConfig` fields:

<!-- policy-json: skip: historical capture from the Phase-1 deployment, which predates later PolicyConfig fields -->
```bash
# Live, testnet protocol 28, 2026-09-08: the account is DMS-frozen but the
# policy still reads — permissionless reads are not gated by the dead-man switch.
# This is the policy currently installed on the fixture account (DMS grace 60s).
stellar contract invoke --id CAYJZT4XH5SWDXNR7MZJCCUBIDAT2KZDDUTZ7OZQEMKCPJGD4P3X4CU7 \
  --network testnet --source-account guard_admin --send=no -- policy
# → {"active_from":0,"active_until":0,"allow_any_recipient":false,
#    "assets":["CBLQLJAG72M4XQRJMQHSKYIFVHQD7LNTNOQH2GRMCMBWMSLBSLTGTJC7"],
#    "dms_grace_secs":60,"paused":false,"per_tx_cap":"1000","protocols":[],
#    "recipients":["GDUYLFVFLVISVOM5FK5KTBA446VQQ7NBRRFMLNLKLISKL26LJGKUVRRX"],
#    "window_cap":"150","window_secs":60}
```

### `policy_version` (read)
```rust
pub fn policy_version(env: Env) -> u32
```
No auth. Returns the policy-model format version recorded in instance storage at `initialize`
(`1` for this release), or `0` before initialization — a value that is never a valid format
version, so the read never traps. The value is written once and never changed by `set_policy`,
`revoke_policy`, `pause`/`resume`, or key rotation: those change policy *content*, not the
*model*. A future change to `PolicyConfig`'s shape or meaning — additive fields included —
bumps it, so an indexer can distinguish an upgraded deployment from the one it replaced and
a migration runbook can assert the starting state. SDKs should refuse to construct a policy
for a version they do not know. The version policy is recorded in
[SPEC §7.4](SPEC.md#74-policy-format-version--migration-hook-issue-339).

### `policy_hash` (read) — cheap drift detection
```rust
pub fn policy_hash(env: Env) -> BytesN<32>
```
No auth. Returns the SHA-256 over the canonical (ScVal XDR)
encoding of the installed policy, so SDKs/dashboards can detect policy drift by comparing
one value instead of shipping and diffing the full `PolicyConfig`, and can record the hash
alongside `auth_checked` events as a tamper-evident log anchor. With no policy installed the
read returns the documented sentinel `NO_POLICY_DIGEST` = `sha256("")`
(`e3b0c442…b855`) — never a trap; `revoke_policy()` restores it. The encoding, field order,
and sentinel are pinned in [SPEC §7.3](SPEC.md#73-policy-hash--cheap-drift-detection-policy_hash)
and locked by `tests/policy_hash_encoding.rs`; off-chain, reproduce the hash by SHA-256-ing
the XDR bytes of the same policy value your SDK builds for `set_policy`.

### `validate_policy` / `dry_run_set_policy` (read)
```rust
pub fn validate_policy(env: Env, config: PolicyConfig) -> ValidationOutcome
pub fn dry_run_set_policy(env: Env, config: PolicyConfig) -> ValidationOutcome
```
No auth, no events, no state writes. Both names are one read ([issue #352](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/issues/352)):
they validate the **candidate** `config` against the same SPEC §8 rules, in the same order,
that `set_policy` enforces, and return `Valid` or `Invalid(rule)` naming the **first** failing
rule. Nothing is installed, so an SDK or dashboard can preflight a policy — and point at the
offending field — before asking the admin to sign the `set_policy` transaction, instead of
deducing the cause from `set_policy`'s single opaque `InvalidConfig` code. The rule →
`PolicyRuleId` mapping is in [SPEC §8](SPEC.md#8-config-validation-set_policy); the equality
between the two names and the write they preflight is asserted for every rule in the test
suite. Like `set_policy`, both are only meaningful after `initialize` (the self-address rules
compare against the contract's own address).

### `status` (read)
```rust
pub fn status(env: Env) -> Status
pub fn status_at(env: Env, as_of: u64) -> Status
```
No auth. Returns `{ has_policy, admin_frozen, heartbeat_expired, last_heartbeat, now }` plus
the additive operational fields `paused` (the policy's kill switch; `false` with no policy),
`window_remaining` (global `window_cap - spent` on the pruned ledger; `null` when the global
cap is disabled — mirrors `check_detailed`'s `remaining_window` for recipients without an
override), and `outside_active_window` (`now` outside the policy's `active_from`/`active_until`
bounds, both inclusive; `false` with no policy or an unrestricted window), `dms_grace_secs`,
and `heartbeat_expires_at` (`last_heartbeat + dms_grace_secs`, or `null` when DMS is disabled
or no heartbeat is recorded). The new `status_at` read evaluates the same snapshot at the
caller-supplied Unix timestamp without changing the existing `status()` signature. At the
exact expiry timestamp, `heartbeat_expired` remains false; it becomes true strictly afterward,
matching the enforcement gate. For example, with a heartbeat at `1000` and a 60-second grace,
`status_at(1060)` reports `heartbeat_expires_at: 1060` and `heartbeat_expired: false`, while
`status_at(1061)` reports `heartbeat_expired: true`. After
`active_until` passes, even `heartbeat` is blocked (`outside_active_window`) and
`unfreeze` cannot revive it — only an admin `set_policy` with a renewed window restores the
account. When submitted on-ledger, this read may extend persistent-entry TTLs and incur rent;
simulation does not persist those extensions (SPEC §9.5).

For example, the projected snapshot at the exact 60-second boundary is:
```json
{
  "dms_grace_secs": 60,
  "heartbeat_expires_at": 1060,
  "heartbeat_expired": false,
  "last_heartbeat": 1000,
  "now": 1060
}
```

Verified live:
```bash
# Live, testnet protocol 28, 2026-09-08: the fixture account's 60s DMS grace
# lapsed after the Phase-1 runs, so it reports heartbeat_expired: true. That is
# the self-freeze working as designed, not a broken read.
stellar contract invoke --id CAYJZT4XH5SWDXNR7MZJCCUBIDAT2KZDDUTZ7OZQEMKCPJGD4P3X4CU7 \
  --network testnet --source-account guard_admin --send=no -- status
# → {"admin_frozen":false,"has_policy":true,"heartbeat_expired":true,"last_heartbeat":1788855212,"now":1788863857}
```
Note the deployed account now reads `heartbeat_expired: true` — the 60s DMS grace lapsed
after the Phase-1 fixture runs, exactly as the design specifies: a silent account freezes
itself with zero transactions.

### `window_consumption` (read)
```rust
pub fn window_consumption(env: Env) -> WindowConsumption
```
No auth. Returns the live rolling-window consumption — `{ total, entries }`
— so an operator or dashboard can answer "how much of the allowance is left?" without a
`check()` simulation ([issue #348](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/issues/348)).
The ledger is loaded and pruned at the current ledger timestamp, so `total` is the sum of
non-expired global spend entries and `entries` counts those live entries (same-second spends
coalesce, so it is an entry count, not a transaction count). With no policy
installed the read returns `{"total":"0","entries":0}` — it never traps.
Per-recipient override headroom stays recipient-targeted; use `check_detailed`
for that. Like every persistent read, a submitted (non-simulated) call may extend TTLs and
incur rent (SPEC §9.5).

### `check` — Preflight / simulate a transfer (read, permissionless)
```rust
pub fn check(env: Env, asset: Address, to: Address, amount: i128) -> CheckResult
```
> **SDK discoverability alias:** `check` is the permissionless **preflight** /
> **simulate** entrypoint — search for "preflight", "simulate", or
> `simulate_transfer` to find this section. These are documentation aliases
> only: the on-chain ABI is frozen as `check` (and `check_detailed`); there is
> no `simulate_transfer` function to invoke.
No auth. A pre-flight replica of the SAC-transfer decision path: lets agents/SDKs simulate a
transfer *before* signing, emitting the same `auth_checked` events as an in-path decision so
telemetry sees one vocabulary. Submitting it on-ledger may extend persistent-entry TTLs and
incur rent (SPEC §9.5); simulation does not persist those extensions. Verified live (this account is
DMS-frozen, so the honest answer today is blocked):
```bash
# Live, testnet protocol 28, 2026-09-08: the account was DMS-frozen, so this
# simulated 50-unit transfer is blocked at the dead-man gate (heartbeat_expired)
# before caps or allowlists are consulted. That is a correct answer to "can this
# transfer go through right now?", not a failure of the contract.
stellar contract invoke --id CAYJZT4XH5SWDXNR7MZJCCUBIDAT2KZDDUTZ7OZQEMKCPJGD4P3X4CU7 \
  --network testnet --source-account guard_admin --send=no -- \
  check --asset CBLQLJAG72M4XQRJMQHSKYIFVHQD7LNTNOQH2GRMCMBWMSLBSLTGTJC7 \
  --to GDUYLFVFLVISVOM5FK5KTBA446VQQ7NBRRFMLNLKLISKL26LJGKUVRRX --amount 50
# → {"Blocked":"heartbeat_expired"}
```

`check()` uses the ledger timestamp at the time that invocation executes; it does not use the
client's wall clock and cannot reserve capacity for a later transaction. Ledger time has
one-second granularity, so activity sharing a timestamp has ledger-defined ordering rather
than sub-second ordering. A later transaction can see a different result if another spend
consumes the cap or time crosses a window/activation boundary. Treat pre-flight results as
advisory: re-run `check()` if more than one ledger has elapsed before submission, and handle
the authoritative on-ledger authorization result even after a fresh check. The exact expiry
boundary (a spend at `t` expiring when `now == t + window_secs`) is demonstrated in the
`ledger_second_changes_window_membership_at_boundary` test (SPEC §3.1).

For operator triage, `check_detailed` returns the same verdict plus current headroom and
effective caps without changing spend accounting. A submitted call may extend persistent-entry
TTLs and incur rent (SPEC §9.5); simulation does not persist those extensions:
```rust
pub fn check_detailed(env: Env, asset: Address, to: Address, amount: i128) -> CheckDetail
```
Example CLI read for a policy with a 150-unit rolling cap and 40 units already spent:
```bash
# Illustrative shape, not a live capture: a 150-unit window with 40 already
# spent, 25 more requested → Allowed, 110 remaining. Replace the placeholders
# with real IDs; this block documents the fields, not a verified run.
stellar contract invoke --id GUARD_CONTRACT_ID --network testnet --source-account operator --send=no -- \
  check_detailed --asset ASSET_CONTRACT_ID --to RECIPIENT_ADDRESS --amount 25
# → {"result":"Allowed","remaining_window":"110","per_tx_cap":"1000",\
#    "effective_per_tx_cap":"1000","effective_window_cap":"150"}
```
When a cap is disabled, its corresponding detail is `None` rather than a sentinel value.
The SDK and dashboard should consume these fields for pre-signing warnings and blocked-call
operator reports.

For a payment run, `check_batch` evaluates transfers in order while staging each allowed
admission in memory. It does not write state, so callers can inspect every per-transfer
verdict and the overall admissibility before signing the run:
```rust
pub fn check_batch(env: Env, asset: Address, transfers: Vec<BatchTransfer>) -> BatchCheckResult
```
For example, if a 60-unit transfer is allowed under the remaining window cap, a subsequent
50-unit transfer can be returned as `WindowCapExceeded` because it is evaluated against the
first transfer's staged admission. The result is overall inadmissible when any item is blocked;
the caller must then adjust the run rather than submit a batch that the authorization path would
reject.

### `__check_auth` (host-invoked — not callable by anyone)
```rust
fn __check_auth(env: Env, signature_payload: Hash<32>, signatures: BytesN<64>,
                auth_contexts: Vec<Context>) -> Result<(), Error>
```
This is the enforcement entrypoint, and it is **not** a user-callable function: the Soroban
host invokes it automatically on every authorization the account must approve. Step by step:

1. Load the registered agent pubkey from instance storage — missing means
   `NotInitialized` (default-deny until `initialize`).
2. Verify the agent's Ed25519 signature over `signature_payload` via
   `env.crypto().ed25519_verify` — a wrong key or bad signature traps the frame before any
   policy evaluation.
3. Snapshot policy state: `PolicyConfig` (missing → `NoPolicy`), `AdminFrozen`,
   `LastHeartbeat`, ledger time.
4. Run the decision table (`decide`) — account-level gates first, then a per-context
   decision loop. Asset transfers check asset pause, positive amount, blocked
   recipient, recipient allowlist, per-transaction cap, then window cap, in the
   stable precedence documented in [SPEC §6.2](SPEC.md#62-asset-sac-calls--fully-enforced).
   Window admissions commit only if every context passed.
5. Return `Ok(())` to approve the transaction, or `Err(reason)` to reject it — and emit
   the `auth_checked` event either way, with real topics in both cases:
   `[event_auth_checked, allowed, ok]` on approval and
   `[event_auth_checked, blocked, <reason>]` on denial (SPEC §9). **Observability caveat:** a blocked decision rolls
   back with its transaction, so its `auth_checked` event never becomes a committed ledger
   event — blocks reach observers via simulation diagnostics and the SDK telemetry listener
   (dual-stream), not via raw RPC `getEvents`. See
   [SPEC §9](SPEC.md#9-events-and-telemetry).

See [How it works](#how-it-works) below for the full flow through `parse_call`/`decide`.

## Troubleshooting — Submission Errors

When submitting transactions via `agent-tx` (run `agent-tx --help` for usage and troubleshooting reference) or the RPC, submission failures are mapped to actionable operator guidance. Common submission error classes and their exact fixes:

| Error Class / Code | What Happened | Exact Flag / Remediation | SPEC Ref / Notes |
|---|---|---|---|
| `tx_insufficient_fee` / `insufficient` | The transaction inclusion fee or resource fee was lower than the network minimum or insufficient to cover the footprint. | Resubmit with a higher inclusion fee: `agent-tx` accepts `--inclusion-fee <stroops>`, and `stellar contract invoke` accepts `--inclusion-fee <stroops>` (the deprecated `--fee` is an alias). The resource fee comes from simulation; `stellar contract invoke` also accepts `--resource-fee <stroops>` to override it. | Stellar Core transaction pre-check |
| `tx_bad_seq` / `seq` | Sequence number collision or mismatch. The source account sequence has advanced or needs a refresh. | Fetch the latest account sequence from RPC (`agent-tx` fetches this automatically on run) and resubmit with the correct sequence. | Stellar Core sequence check |
| `tx_too_early` | Transaction precondition ledger bounds are not yet met (ledger time is before `min_ledger`). | Wait for the next ledger or check node time synchronization. | Preconditions check |
| `tx_late_expiration` | Transaction or signature expiration ledger has passed (`max_ledger` or `signature_expiration_ledger`). | No CLI flag sets this. `agent-tx` builds the expiration from the current ledger plus 10,000 ledgers, and `stellar contract invoke` derives it from the current ledger. Resubmit or re-run the command so a fresh expiration is built from the latest ledger; check the RPC endpoint is returning a current ledger. | Signature expiration check |

## Installation

### Prerequisites
- **The pinned Rust toolchain** — `rust-toolchain.toml` in this repository root
  pins the exact compiler, the `wasm32v1-none` target (Soroban 27 targets
  `wasm32v1-none`, not `wasm32-unknown-unknown`), and `clippy`/`rustfmt`.
  `rustup` reads that file automatically, so from a clone inside this
  repository `cargo build`, `cargo test`, and `cargo fmt` already use it —
  `rustup toolchain install` once, or just run a `cargo` command and let rustup
  install it. Confirm with `rustc --version` (issue #67, see
  [Reproducible builds](#reproducible-builds)).
- **Soroban CLI** (`stellar` / `stellar-cli` 22+ — verified against 28.0.0, the version
  pinned in `.github/workflows/host-watch.yml`) for deployment and admin invocations
- **Network access** to a Soroban RPC endpoint for anything on-chain

| Network | Endpoint |
|---|---|
| `testnet` | `https://soroban-testnet.stellar.org` |
| `mainnet` | `https://soroban.stellar.org` |
| `futurenet` | `https://rpc-futurenet.stellar.org` |

#### Network presets in `agent-tx`

The submission helper resolves its endpoint from a named preset — both the RPC URL
*and* the network passphrase, which is what the signed auth payload commits to — so
`--network` replaces the raw URL instead of adding a flag to remember:

```bash
agent-tx status --guard C...                    # no flag needed: testnet is the default
agent-tx status --guard C... --network futurenet
agent-tx preflight --guard C... --asset C... --to G... --amount 1100 --network testnet
```

| `--network` | Endpoint | Network passphrase |
|---|---|---|
| `testnet` (default) | `https://soroban-testnet.stellar.org` | `Test SDF Network ; September 2015` |
| `futurenet` | `https://rpc-futurenet.stellar.org` | `Test SDF Future Network ; October 2022` |
| `mainnet` | `https://soroban.stellar.org` | `Public Global Stellar Network ; September 2015` |

- `--rpc-url <url>` still overrides the endpoint for a custom or self-hosted node.
  Passing `--network` *and* `--rpc-url` together is an error that names both flags
  rather than a silent precedence rule. An `https://` preset URL given through
  `--rpc-url` is recognised and gets that preset's passphrase, including with an
  explicit port `:443`, a path, or different host letter case. A non-default port
  or a plaintext `http://` URL is a custom endpoint: it is not mapped to a named
  network and requires `--network-passphrase`.
- `--network-passphrase <phrase>` overrides the passphrase — for a local
  `stellar standalone` instance or a fork.
- Selecting mainnet, by preset or by URL, prints a one-line reminder to stderr: this
  contract is unaudited and gates real funds (see [SECURITY.md](SECURITY.md)).
- Every address flag (`--guard`, `--asset`/`--token`, `--to`, and the `guards add`
  address and admin) is validated as a StrKey of the right kind before any network
  call, so a truncated or mistyped ID fails locally instead of burning a simulation.
  The leading character is a *key type*, not a network (`G` account, `C` contract),
  so no prefix check can catch a testnet ID aimed at mainnet — the preset plus the
  passphrase decide where a call lands.

### Build from source
```bash
git clone https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts.git
cd stellar-agent-guard-contracts

# contract wasm (the artifact to deploy)
cargo build --release --target wasm32v1-none
# → target/wasm32v1-none/release/stellar_agent_guard_contracts.wasm

# submission helper (agent-tx: signs auth entries for the guard address; the
# stellar CLI cannot — see "heartbeat" above)
cargo build --release --manifest-path tools/agent-tx/Cargo.toml
# → tools/agent-tx/target/release/agent-tx
```

Both builds are covered by the full local gate; the complete list of commands CI
runs, in CI's order, is in [Testing & CI](#testing--ci).

The ordered on-chain sequence — upload → create → initialize → set_policy → `status`
verification, with the expected output and the most likely failure of each step — is the
[deployment runbook](docs/operations/deployment-runbook.md).

### Download a released artifact (instead of building)

Each tagged release (`v*`) publishes the contract WASM built by the
[`release` workflow](.github/workflows/release.yml) — after the full gate
suite (format, clippy, tests) went green — together with a SHA-256 checksum,
a build-provenance file (git tag, commit SHA, toolchain version), and a
CycloneDX SBOM. Prefer this over a local build when you want the exact bytes
CI blessed:

```bash
VERSION=v0.1.0  # pick a release from the Releases page
REPO=Stellar-Agent-Guard/stellar-agent-guard-contracts
curl -sSL -O https://github.com/$REPO/releases/download/$VERSION/stellar_agent_guard_contracts.wasm
curl -sSL -O https://github.com/$REPO/releases/download/$VERSION/stellar_agent_guard_contracts.wasm.sha256
sha256sum -c stellar_agent_guard_contracts.wasm.sha256
# → stellar_agent_guard_contracts.wasm: OK
```

Then cross-check `provenance.txt` from the same release (it pins the git tag,
commit, and `rustc` version the WASM was built from — see
[Reproducible builds](#reproducible-builds)) and `sbom.cdx.json` for the
dependency inventory. See [SECURITY.md](SECURITY.md) for the full verification
steps.

### Reproducible builds

The released WASM ships with a SHA-256 checksum, and downstream bytecode
verification pins that hash. A pinned hash only means something if the build is
deterministic, so the compiler is pinned too:

- `rust-toolchain.toml` pins `channel`, the `wasm32v1-none` target, and the
  `clippy`/`rustfmt` components. It is the single place the version is written;
  every workflow reads it from there.
- CI job `wasm-reproducible` builds the contract **twice in clean target
  directories** and fails unless both builds produce the same SHA-256. It runs
  no cargo cache on purpose — a warm `target/` could hide non-determinism.

Run exactly the same check locally:

```bash
./scripts/check-wasm-reproducible.sh
# toolchain: rustc 1.99.0 …
# cargo:     cargo 1.99.0 …
# target:    wasm32v1-none
# commit:    3f1c9ab
# tree:      clean
# build A: 3f1c…
# build B: 3f1c…
# OK: both builds produced 3f1c…
# summary: commit=3f1c9ab… tree=clean sha256=3f1c… tied_to_commit=true status=reproducible
```

The script first checks `git status --porcelain` and exits 3 on a dirty tree: a
hash is evidence only when it is tied to a commit, so an uncommitted change
must be committed or stashed before the result can be compared with a release.
`--allow-dirty` runs the check anyway and reports `tree=dirty` with
`tied_to_commit=false` — useful while iterating, never as provenance.

The script creates a unique `target/repro-check.XXXXXX` directory and removes it
on exit. `REPRO_WORK_DIR` may override that directory only with a path strictly
inside the repository's `target/` directory; paths containing `..`, `target/`
itself, and paths that traverse symlinks are rejected before any cleanup runs.

Two honest caveats:

- **No hash was pinned in this repository before this pin existed.** The
  `f47919…` prefix some consumers reference predates `rust-toolchain.toml`: it
  was produced by whatever `stable` happened to be on the build runner at the
  time, and it cannot be reproduced from this repository today — the compiler
  version that produced it was never recorded. Treat any hash from before the
  pin as historical, not verifiable. From this commit on, every release records
  the exact `rustc` version in `provenance.txt`, and the double-build check
  keeps that record meaningful.
- The script compares **two builds of the same working tree**. It proves the
  build is deterministic; it does not prove your tree matches a release tag.
  To check that, check out the tag and compare against the published
  `stellar_agent_guard_contracts.wasm.sha256`.

Bumping `channel` in `rust-toolchain.toml` changes the artifact hash. Do it in
its own commit so the hash change is reviewable on its own.

## How it works

```
┌──────────────────────┐    ┌──────────────────────┐    ┌──────────────────────┐
│ Transaction requires │───▶│ __check_auth         │───▶│ Verify agent Ed25519 │
│ the account's auth   │    │ (host-invoked)       │    │ signature over auth  │
│                      │    │                      │    │ payload              │
│ [HOLDS FUNDS]        │    │ [HOST-ENFORCED]      │    │                      │
│ Contract is account; │    │ Single enforcement   │    │ [HOST-ENFORCED]      │
│ funds live in agent's│    │ vector (SPEC §1)     │    │ Host ed25519_verify; │
│ own smart account    │    │                      │    │ bad sig traps frame  │
│ with balances held   │    │ [NO FUNDS]           │    │ before policy eval   │
│ at contract address  │    │ No third-party vault,│    │ (SPEC §1.1, §4.1)    │
│ by SAC (SPEC §1)     │    │ no top_up, no deposit│    │                      │
│                      │    │ step (SPEC §1)       │    │                      │
└──────────────────────┘    └──────────────────────┘    └──────────┬───────────┘
                                                [POLICY-BOUND]     │
                                                From here, auth is │
                                                policy-bound       ▼
┌──────────────────────┐    ┌──────────────────────┐    ┌──────────────────────┐
│ Load PolicyConfig,   │◀───│ Contexts >64 block   │◀───│ Load instance +      │
│ AdminFrozen,         │    │ before gates; else   │    │ persistent state     │
│ LastHeartbeat, now   │    │ no policy → frozen → │    │ (agent key, policy,  │
└──────────┬───────────┘    │ DMS → pause → window │    │ window, heartbeat)   │
           │                └──────────────────────┘    └──────────────────────┘
           ▼
┌──────────────────────┐    ┌──────────────────────┐    ┌──────────────────────┐
│ Per-context decision │───▶│ parse_call: classify │───▶│ Enforce per kind:    │
│ loop — every context │    │ each auth context    │    │ • AssetTransfer →    │
│ must pass            │    │ (SelfCall /          │    │   recipient allowlist│
└──────────────────────┘    │  CreateContract /    │    │   + per-tx cap +     │
                            │  Unknown / AssetOther│    │   rolling window     │
                            │  / AssetTransfer /   │    │ • Protocol → contract│
                            │  Protocol)           │    │   + fn allowlist     │
                            └──────────────────────┘    │ • anything else →    │
                                                        │   default-deny       │
                                                        └──────────┬───────────┘
                                                                   ▼
                          ┌────────────────────────────────────────────────────┐
                          │ All contexts admissible?  Yes → commit staged      │
                          │ window admissions → Ok(()).  No → Err(reason) —    │
                          │ the whole transaction is rejected pre-broadcast.   │
                          └────────────────────────────────────────────────────┘

Trust boundaries & custody legend (SPEC §1):
  [HOST-ENFORCED] Host-enforced step: Soroban host routes require_auth through
                  __check_auth (SPEC §1); host crypto verification traps
                  on bad signature (SPEC §1.1, §4.1).
  [HOLDS FUNDS]   Contract is account (SPEC §1); funds live in agent's own
                  smart account with balances held at contract address by
                  Stellar Asset Contracts (SPEC §1).
  [NO FUNDS]      Check logic takes no custody: there is no third-party vault,
                  no top_up, no deposit step (SPEC §1).
  [POLICY-BOUND]  From here, agent authorization is policy-bound: policy admin
                  holds no fund-moving authority of any kind (admin functions
                  change policy and freeze state only) (SPEC §1).
```

Walkthrough, matching the real code path in `src/lib.rs` / `src/engine.rs`:

1. **Signature verification.** `__check_auth` loads the registered agent pubkey and calls
   `env.crypto().ed25519_verify` over the transaction auth payload. This runs before any
   policy logic, so a compromised-but-unregistered key never reaches the decision table.
2. **Policy snapshot.** The current `PolicyConfig`, `AdminFrozen`, `LastHeartbeat`, and
   ledger time are loaded. No policy stored ⇒ `NoPolicy` — the account is default-deny.
3. **Context-count bound.** After loading the snapshot, `decide` rejects more than
   `MAX_AUTH_CONTEXTS` (64) contexts as one aggregate block before account gates or parsing.
4. **Account-level gates** (in this order): no policy (default deny), admin freeze
   (admin `freeze` or agent `self_lock`), dead-man switch (grace elapsed since last
   heartbeat), pause, active window. Any one firing rejects the transaction regardless
   of what the call is. The order is stated once in [SPEC §4](SPEC.md#4-policy-semantics--decision-table);
   this walkthrough references that table. Every context in the transaction is evaluated against
   the pre-transaction snapshot, so the dead-man gate evaluates the pre-transaction
   heartbeat for every context in the transaction, including the heartbeat self-call — a
   bundle of `[heartbeat, transfer]` against an expired account is judged against the
   expired state and blocked, never updating `LastHeartbeat`.
5. **Per-context classification.** `parse_call` turns each `Context` into a typed call:
   `SelfCall` (only `heartbeat` and `self_lock` are allowed), `CreateContract` (denied in v1),
   `Unknown`/`AssetOther` (denied), `AssetTransfer` (a known SAC transfer with parsed
   recipient and amount), or `Protocol` (a call to an allowlisted contract).
6. **Per-kind enforcement.** Asset transfers get the full treatment, in this fixed
   order: amount validity (`amount > 0`), recipient denylist (checked before the
   allowlist and before `allow_any_recipient`), recipient allowlist, per-tx cap, then
   the rolling-window projection (existing total + amounts staged earlier in the same
   request). Only the **first** failing rule is the reported reason — a transfer to a
   disallowed recipient that also exceeds the per-tx cap reports `recipient_not_allowed`
   ([SPEC §6.2](SPEC.md#62-asset-sac-calls--fully-enforced)). Protocol calls get contract
   + per-function allowlisting. Everything else is denied by default.
7. **All-or-nothing commit.** Window admissions are staged and only committed to storage
   if *every* context passes — a partially-validating batch can never spend. `Ok(())`
   approves; `Err(reason)` rejects the entire transaction, and the `auth_checked` event
  records the outcome either way. Its data includes the authorized contract and function, so
  a blocked decision identifies the denied call. The event has the same observability caveat as step 6 above:
   an allowed decision's event is committed, a blocked one exists only in diagnostics
   (the transaction it rolled back with carried it away). See [SPEC §9](SPEC.md#9-events-and-telemetry).

## Storage

On-chain state, keyed per the `DataKey` enum in `src/types.rs` (SPEC §3):

| Key | Type | Kind | Purpose |
|---|---|---|---|
| `Initialized` | `bool` | instance | one-time flag for `initialize` |
| `Admin` | `Address` | instance | policy admin; set at `initialize`, rotated via propose/confirm |
| `PendingAdmin` | `Address` | instance | proposed admin awaiting confirmation (absent = none pending) |
| `AgentPubkey` | `BytesN<32>` | instance | the registered agent's Ed25519 public key |
| `PolicyVersion` | `u32` | instance | policy-model format version recorded by `initialize`; read via `policy_version()` |
| `Policy` | `PolicyConfig` | persistent | current policy (`None` = default-deny) |
| `Window` | `WindowState` | persistent | rolling spend ledger (`total` + chronological `entries`) |
| `LastHeartbeat` | `u64` | persistent | unix seconds of the last agent heartbeat (`0` = never) |
| `AdminFrozen` | `bool` | persistent | admin-initiated freeze flag |
| `AutoFrozenAt` | `u64` | persistent | first ledger timestamp at which DMS expiry was explicitly recorded (`0` = not recorded) |
| `PolicyRevision` | `u64` | persistent | monotonic policy/operational revision join key used by policy and telemetry events |

Instance keys auto-refresh TTL on every invocation; persistent keys are extended to the
maximum TTL on writes and refreshed to maximum when a read finds less than half the maximum
TTL remaining (`persist_get`; SPEC §9.5). The `Window` ledger is bounded at
`MAX_WINDOW_ENTRIES = 8192` — beyond that, the two oldest entries merge *forward*
(conservative over-count), so the `window_cap` ceiling is never exceeded (SPEC §3.1).
Because the ledger holds at most one entry per second, accounting is exact for any
`window_secs <= 8192` (2 h 16 min 32 s); a wider window (`window_secs = 604800`, say) stays
exact for a sparse spender but falls back to the conservative merge once spending sustains
1 Hz for 8192 s, and that merge can only make enforcement stricter, never looser (SPEC §3.1).
Each successful admission that triggers the merge emits `event_window_merged` with the ledger
kind, retained timestamp, and merged spend amount or protocol call count (SPEC §9). Entries are
kept sorted oldest-first (a named invariant checked in tests/debug builds only), only positive
amounts are admitted (zero/negative/malformed amounts are blocked and never reduce the total),
and a long idle gap is pruned lazily on the next transfer (see `tests/fixtures/index.json`).
See [Storage rent and TTL cost model](docs/rent-and-ttl.md) for approximate XLM costs,
who pays extension rent, and the underfunded-expiry failure mode.

## Architecture

Stellar Agent Guard operates across three dedicated repositories:

```
┌─────────────────────────────────────────────────────────────────────────┐
│                      Operator (Browser / Freighter)                     │
│                                     │                                   │
│                                     ▼                                   │
│              stellar-agent-guard-dashboard (Next.js / UI)               │
└─────────────────────────────────────┬───────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                   AI Agent Runtime (LangChain / ElizaOS)                │
│                                     │                                   │
│                                     ▼                                   │
│                stellar-agent-guard-sdk (TypeScript / RPC)               │
│               • Pre-flight policy check  • Cost pre-checks              │
│               • Agent-auth tx signing    • Event telemetry              │
└─────────────────────────────────────┬───────────────────────────────────┘
                                      │
                                      ▼ Soroban RPC
┌─────────────────────────────────────────────────────────────────────────┐
│              stellar-agent-guard-contracts (Soroban / Rust)             │
│                               [THIS REPO]                               │
│            • CustomAccount interface (`__check_auth`)                   │
│            • Spend caps, rolling window, allowlists, dead-man switch    │
└─────────────────────────────────────────────────────────────────────────┘
```

| Repository | Role | Documentation |
|---|---|---|
| [**stellar-agent-guard-contracts**](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts) (this repo) | Soroban smart contracts implementing Custom Account Abstraction and spending policy firewall | [GitBook Docs](https://soroban-cost-estimator.gitbook.io/stellar-agent-guard-contracts/) |
| [**stellar-agent-guard-sdk**](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-sdk) | TypeScript SDK for pre-flight interception, simulation pricing, and AI agent framework integration | [GitHub](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-sdk) |
| [**stellar-agent-guard-dashboard**](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-dashboard) | Client-side operator dashboard for policy deployment, inspection, and emergency panic-button freeze | [GitHub](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-dashboard) |

## Repository layout

- `src/` — contract: `__check_auth` (CustomAccount), policy engine, rolling window,
  dead-man switch, admin controls, events.
- `src/integration_tests.rs` — contract-level tests that exercise the real
  `__check_auth` path, including Ed25519 auth-signature verification (SPEC §11).
- `tools/agent-tx/` — submission helper that signs Soroban auth entries for the guard
  (custom-account) address and submits real testnet transactions. See [tools/agent-tx/README.md](tools/agent-tx/README.md) for install, usage, secret handling, and what it is for. The `stellar` CLI
  cannot sign auth entries whose address is a contract, so this tool fills that gap; it
  is the prototype of the Phase 2 SDK's signing path.
- `examples/agent-loop.md` — the steady-state **24/7 agent runtime loop**: heartbeat
  cadence formula (`interval ≤ grace / 3`), pre-flight `check()`, blocked-reason
  handling table, and stop conditions, with tested `agent-tx` commands.
- `examples/policies/` — the **policy presets** as loadable JSON files
  (day-trader, payments bot, watch-only, max security), one file per preset, each
  validated against `policy.schema.json` and installed via `set_policy` in CI.
- `docs/policy-templates.md` — the rationale, warnings, and "what it does NOT
  protect against" for each preset, linking to the files in `examples/policies/`
  as the source of truth.
- `tests/fixtures/README.md` — the real testnet evidence for the five scenarios,
  with a machine-readable scenario index in
  [`tests/fixtures/index.json`](tests/fixtures/index.json) (scenario → tx hash →
  ledger → expected reason → contract ID) that CI keeps consistent with the prose.
- [`decision-table.json`](decision-table.json) — the machine-readable twin of the
  SPEC §4 decision table: every row, the `Error` variants the engine can return
  for it, and the test that pins each one. `tests/decision_table.rs` fails the
  build if that file, the SPEC §4 table, the “How it works” walkthrough above, the
  `Error` enum, and `src/engine.rs` disagree — so the three artifacts cannot drift
  apart silently.
- `docs/README.md` — documentation contributor guide and the [SPEC ↔ GitBook cross-reference map](docs/README.md#spec--gitbook-cross-reference-map).
- `SPEC.md` — the full architecture specification (normative source of truth).

## ✅ Verified against live testnet

### How to read the output blocks in this README

One convention applies to every fenced block, so a copied snippet keeps its caveat
(issue #418):

- **`# Live, <network> protocol <n>, <date>: <account state>. <what the result
  demonstrates>.`** The first line inside a live block names the state the account
  was in and what the output is evidence for. Live values are historical: they
  describe the account at capture time, not today.
- A block **without** a `# Live` line is not evidence of on-chain behaviour: it is
  a command (no output shown), local build/tool output (`# → target/...`), or an
  illustrative shape with placeholders such as `GUARD_CONTRACT_ID`.
- [`tests/fixtures/README.md`](tests/fixtures/README.md) uses the same convention,
  and each of its scenario blocks also carries the transaction hash and ledger that
  prove it.

Phase 1 was proven end-to-end against a **real deployed contract** on Stellar testnet
(protocol 28, `Test SDF Network ; September 2015`), cross-checked on-chain. The values
below are the Phase-1 record from 2026-09-08 — history, not a claim about the account's
current state (the `status` block in the function reference above shows that):

- **Guard (custom account) contract ID**:
  `CAYJZT4XH5SWDXNR7MZJCCUBIDAT2KZDDUTZ7OZQEMKCPJGD4P3X4CU7`
- **SAC token**: `CBLQLJAG72M4XQRJMQHSKYIFVHQD7LNTNOQH2GRMCMBWMSLBSLTGTJC7`
- **Allowed transfer** (scenario 1), ledger 4566285, `successful: true`:
  `4c5759298c0364b01d386a5935b964532b04978ea595d96d904d9011f58d64b8`
- **Post-unfreeze transfer** (scenario 5 reversal), ledger 4566327:
  `b39457afa59f20d6ac90cd137e917c7efd51e27af4913c6c6308a6e5d0eff512`
- **Admin unfreeze** (DMS reversal):
  `dd327d32b18bfc6cebdf6c956503fe5318e28f8a8bc86a88cb7ee42c5d46b5e5`

The fixture index records these setup and transfer transactions:

| Fixture transaction | Hash |
|---|---|
| Upload guard WASM | `d43edd086ac9b376371f33b72ad89b37a9b6b4d43bf34dfea9717a29688b887c` |
| Create guard contract | `a968bc517af34b0cb1ed53a4523d1cb8b9e562e9a9b1e8367acfabcbf18211b1` |
| Create token (SAC) | `19f1e36cf4c67feab4e6eb490b4ef424a7fbcc978fcbfa2cad96a079e93ec828` |
| Mint tokens to guard | `bdeab1808f83c8db3c7a8cf675690afa7039a7aaae5e92fdc9fb7d6700adfeb2` |
| Initialize guard | `cb17b7b1c65bff74b6bc99f67fe3cf1070c7a28f14bdd71527ba60c9d4a81264` |
| Policy for scenarios 1-4 | `6f17c5707d86754cc64f7f5adf6d9b9840904f0bea4d10ae5620ffe065c61174` |
| Recipient trustline | `81479a058dd03457fb91e7b129f941eef64e0bc0752a7f0a5fb3928d5f644fb4` |
| Policy with DMS grace | `1ddad388f914e267b282855ddc8e5478fabfb8542e7798e4402447e5341e3f9a` |
| Admin unfreeze | `dd327d32b18bfc6cebdf6c956503fe5318e28f8a8bc86a88cb7ee42c5d46b5e5` |
| Allowed transfer | `4c5759298c0364b01d386a5935b964532b04978ea595d96d904d9011f58d64b8` |
| Debug-era transfer | `6f5dd410d62e8d83b4d70330d3541ac40678f05b545a4584cbf8e4dce6d07d9b` |
| Transfer after unfreeze | `b39457afa59f20d6ac90cd137e917c7efd51e27af4913c6c6308a6e5d0eff512` |

The five scenarios — allowed transfer, per-tx cap block, rolling-window cap block,
recipient-allowlist block, and dead-man trigger + reversal — plus the setup transaction
hashes, the event output from the contract's own `auth_checked` topics, and full
reproduction steps live in
[`tests/fixtures/README.md`](tests/fixtures/README.md). During this README pass the
deployed contract's `status`/`policy`/`check` functions were invoked live again (results
pasted in the function reference above) — the account is still on-chain and readable,
and honestly reports the DMS has since expired, exactly as designed.

## Project Status

Status legend: ✅ completed; 🚧 in progress; 🔲 not started/open. A “v2, tracked as issue” status must include a direct link to its tracking issue.

| Feature | Status |
|---|---|
| Custom-account `__check_auth` enforcement | ✅ |
| Per-transaction spend cap | ✅ |
| Per-asset per-transaction spend caps (override global `per_tx_cap`) | ✅ |
| Rolling window spend cap | ✅ |
| Recipient allowlist (SAC transfers) | ✅ |
| Recipient denylist / blocklist (SAC transfers) | ✅ |
| Protocol/function allowlist (contract + function-name match; amounts/recipients on non-SAC calls are not enforced) | ✅ |
| Dead-man switch (freeze on missed heartbeat) | ✅ |
| Admin unfreeze | ✅ |
| Verified against live testnet (cross-checked) | ✅ |
| Fine-grained amount/recipient enforcement for non-SAC calls | 🔲 (v2, tracked as [issue #1](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/issues/1)) |

## Testing & CI

360 tests (unit + integration) cover the policy decision engine — including the regression
<!-- test-count: 351 -->
351 tests (unit + integration) cover the policy decision engine — including the regression
<!-- test-count: 353 -->
353 tests (unit + integration) cover the policy decision engine — including the regression
for the rolling-window prune underflow at low timestamps, the per-tx-cap arithmetic that
proves blocked transactions never consume the window, and dead-man-switch timeline edge
cases — plus `__check_auth` Ed25519 signature verification and the full enforcement
scenario matrix (SPEC §11). Verified green locally on the pinned `1.99.0` toolchain
(`cargo fmt --check`, `cargo clippy --all-targets --all-features -- -D warnings`,
`cargo test`): **360 passed; 0 failed**, summed across every test binary. That total
is not a hand-maintained guess — `scripts/verify-readme.sh` runs `cargo test` and
fails if the number above drifts from reality, so adding tests means updating the
quick-start comment and this paragraph in the same PR.
`cargo test`): **351 passed; 0 failed**, summed across every test binary. That total
`cargo test`): **353 passed; 0 failed**, summed across every test binary. That total
is not a hand-maintained guess — the `test-count` marker above is the explicit
claim `scripts/verify-readme.sh` parses (exactly one marker, no prose scraping),
and it fails if the marker drifts from the summed `passed` counts, so adding
tests means updating the marker and this paragraph in the same PR.

These are the commands CI runs, in the order the `ci` job runs them — the same
block a contributor can copy (see also
[CONTRIBUTING.md](CONTRIBUTING.md#development-setup)):

```bash
# Dependency policy: one run per lockfile (needs `cargo install --locked cargo-deny`)
for crate in . tools/agent-tx benches fuzz; do
  cargo deny --all-features --locked --manifest-path "$crate/Cargo.toml" --config deny.toml check
done
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings   # -D warnings makes the Cargo.toml lint groups a gate
cargo test
cargo test --release                                         # same suite under [profile.release] (issue #121)
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
cargo build --release --target wasm32v1-none
bash tests/scripts/run.sh                                    # shell-script regression tests
scripts/verify-readme.sh
scripts/verify-docs-reachability.sh
# tools/agent-tx is a separate cargo project — CI gates it explicitly too
cargo fmt --manifest-path tools/agent-tx/Cargo.toml --check
cargo clippy --manifest-path tools/agent-tx/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path tools/agent-tx/Cargo.toml
cargo build --release --manifest-path tools/agent-tx/Cargo.toml
```

The suite runs twice on purpose: `cargo test` in the dev profile and
`cargo test --release` in the release profile. The contract ships as
`--release` wasm, and release codegen is not debug codegen — optimizations change
panic paths, and release builds do not check arithmetic overflow by default.
This crate keeps `overflow-checks = true` in `[profile.release]` and
`cargo test --release` compiles the test binaries with those exact settings
(`opt-level = "z"`, LTO, `panic = "abort"`, `overflow-checks = true`), so the
behaviour that is tested and the behaviour that is shipped are the same. The
second run costs about 2 seconds on a warm `target` cache; a cold cache adds
roughly two minutes of dependency compilation once (issue #121).

Every push runs these gates on GitHub Actions (`.github/workflows/ci.yml`, job `ci`):
dependency policy (root, `tools/agent-tx`, `benches`, `fuzz`) → format → unwrap/expect guard → clippy (`-D warnings`) → unit + integration tests
(dev and release profiles) → public-API docs (`-D warnings`) → contract wasm build →
README claim audit → docs link check → shell script regression tests → `agent-tx` format, clippy, tests, and build.
The unwrap/expect guard is a grep over the enforcement sources and has no separate
local command.

A second job, `msrv`, reads `rust-version` from `Cargo.toml`
(currently `1.91.0`), installs that release with the `wasm32v1-none` target, and runs
clippy, the test suite, and the contract build on it — so the declared minimum is a
tested fact rather than an aspiration. Formatting stays on the pinned channel in that
job because rustfmt output is version-sensitive. A third job, `wasm-reproducible`,
builds the contract twice in clean target directories and fails unless both builds hash
identically (see [Reproducible builds](#reproducible-builds)). Neither is a required
check.

`main` is protected by the `main-protection` ruleset: the status check named exactly
`ci` must be green, the branch must be up to date with `main`, and one approving review
is required (a new push dismisses it). The ruleset is recorded in the repository —
[`.github/rulesets/main-protection.json`](.github/rulesets/main-protection.json) and
[`.github/BRANCH_PROTECTION.md`](.github/BRANCH_PROTECTION.md) — because a rule that
exists only in GitHub settings is invisible in review and lost if the settings change.
The `ci` job key is load-bearing: required checks match the check-run name, so renaming
that job leaves every PR waiting for a check that is never reported.

## Topics

`stellar`, `soroban`, `smart-contracts`, `rust`, `ai-agents`, `security`,
`custom-account`, `spending-limits`

## Community

Start at **[SUPPORT.md](SUPPORT.md)** — it says which channel is for what and
what response time to expect on each.

- [Telegram](https://t.me/+EzSusj-2vVhhNmI0) — Stellar Agent Guard community group
- [Discord](https://discord.gg/Z766vsgjg) — Stellar Agent Guard community server
- [GitHub issues](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/issues) — bugs and feature requests

## Maintainers

| Name | GitHub | Telegram |
|---|---|---|
| Hybrid | [@aigbagbobila](https://github.com/aigbagbobila) | [community group invite](https://t.me/+EzSusj-2vVhhNmI0) — an invite link, not a personal handle |

## Socials

- [Telegram](https://t.me/+EzSusj-2vVhhNmI0)
- [Discord](https://discord.gg/Z766vsgjg)

## Which repository? — Decision table for cross-repo questions

Stellar Agent Guard spans three repositories. Use this table to file issues in the right place.

| Symptom / Question | Repository | Issue Template |
|---|---|---|
| My transfer is blocked unexpectedly / spend caps not working | [stellar-agent-guard-contracts](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts) | [Bug report](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/issues/new?template=bug_report.yml) |
| Middleware/SDK throws wrong error / pre-flight check mismatch | [stellar-agent-guard-sdk](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-sdk) | [Bug report](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-sdk/issues/new?template=bug_report.yml) |
| Panic button won't confirm / dashboard UI issue | [stellar-agent-guard-dashboard](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-dashboard) | [Bug report](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-dashboard/issues/new?template=bug_report.yml) |
| Policy encode/decode mismatch between contract and SDK | [stellar-agent-guard-contracts](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts) + [stellar-agent-guard-sdk](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-sdk) | File in both (link each other) |
| Dead-man switch / heartbeat not firing as expected | [stellar-agent-guard-contracts](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts) | [Bug report](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/issues/new?template=bug_report.yml) |
| Agent transaction signing / auth entry construction failing | [stellar-agent-guard-sdk](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-sdk) | [Bug report](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-sdk/issues/new?template=bug_report.yml) |
| Contract deployment / initialization / admin functions | [stellar-agent-guard-contracts](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts) | [Bug report](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/issues/new?template=bug_report.yml) |
| Dashboard not showing correct policy state / events | [stellar-agent-guard-dashboard](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-dashboard) | [Bug report](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-dashboard/issues/new?template=bug_report.yml) |

> **Note:** If unsure, file in **stellar-agent-guard-contracts** — maintainers will triage and redirect.

## Contact

- GitHub issues: <https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/issues>
- Maintainer (GitHub): [@aigbagbobila](https://github.com/aigbagbobila)
- Which channel for which question, and expected response times:
  [SUPPORT.md](SUPPORT.md)
- Security disclosures: [SECURITY.md](SECURITY.md), through **GitHub private
  vulnerability reporting** (or its email fallback) — not Telegram, not Discord,
  not a public issue

## License

Licensed under either of [MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE) at your option.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for details on coding standards, PR process, and
project structure — including the strict one-commit-per-logical-unit rule.

Looking for something to work on? The
[issue backlog](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/issues)
holds scoped issues with Summary / Acceptance Criteria / Tech Stack — good first tasks for
the Drips Stellar Wave contributor sprints.

![Contributors](https://contrib.rocks/image?repo=Stellar-Agent-Guard/stellar-agent-guard-contracts)
