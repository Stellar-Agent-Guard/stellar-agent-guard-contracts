# Policy templates / presets — named starter configs for common operator personas

Every new operator faces a blank `PolicyConfig` and must learn the semantics from
[SPEC §8](../SPEC.md#8-config-validation-set_policy). This page documents four named
presets for the most common operator personas, each with a one-paragraph rationale and
an explicit list of what it does **not** protect against. The presets themselves are
loadable JSON files in [`examples/policies/`](../examples/policies/) — that directory,
not this page, is the source of truth. A CI test discovers every file there, validates
it against `policy.schema.json`, and installs it via `set_policy`.

> ⚠️ **Read first — these are unaudited starting points, not security advice.**
>
> - **Unaudited code.** This contract is unaudited security tooling that gates real
>   fund access. Do not deploy to mainnet without an independent audit. See
>   [SECURITY.md](../SECURITY.md) and the README disclaimer.
> - **Mainnet.** Every preset below is written for **testnet** evaluation. The example
>   addresses are either the real Phase-1 testnet fixture addresses (the SAC token
>   `CBLQLJAG…` and recipient `GDUYLF…`) or clearly-marked placeholder strkeys with valid
>   checksums — replace them with your own asset, recipient, and protocol addresses
>   before any real deployment.
> - **DMS grace.** The short grace values (minutes) exist so the dead-man switch is
>   observable in testing. **Production guidance is ≥ several days** (SPEC §5) — a
>   multi-day grace tolerates agent restarts and operator absence without freezing the
>   account. Raise `dms_grace_secs` accordingly before mainnet.

## How to install a preset

Each preset file is valid JSON in the exact shape the `stellar` CLI expects for
`set_policy --config`. Copy the file, substitute your own addresses, and:

```bash
stellar contract invoke --id GUARD_CONTRACT_ID --network testnet \
  --source-account guard_admin --send=yes -- set_policy --config '<PASTE JSON>'
```

A *first* `set_policy` (no policy stored — including after `revoke_policy`) starts an
empty rolling window and arms the dead-man-switch clock at install time (full grace). A
policy *edit* preserves both the window and the clock (issue #289); use `reset_window()`
for an explicit, admin-attested window reset. Invalid configs are rejected with
`InvalidConfig` and leave the existing policy unchanged (fail-closed, SPEC §8).

`policy.schema.json` sets `additionalProperties: false` at both the top level and on
nested rule objects (`protocolRule`, `assetCap`, `recipientCap`), so unknown JSON fields
are **rejected** rather than silently ignored (preventing typos from weakening a policy).

## The presets

### 1. Day-trader agent — high per-tx, tight window

**File:** [`examples/policies/day-trader-agent.json`](../examples/policies/day-trader-agent.json)

**Rationale.** A high-frequency trading agent needs room to move: large per-transaction
caps and a tight rolling window so that even a fully-compromised agent key cannot drain
more than `window_cap` units inside any `window_secs` span. The dead-man grace matches
the window (5 minutes) so a frozen or killed trading agent stops spending almost
immediately, and a DEX protocol rule lets the agent call only the specific swap/liquidity
functions it needs — everything else is default-deny.

**What it does NOT protect against:**

- A live attacker who keeps the agent key heartbeating — the caps still bind them to
  250,000 units per 5-minute window; the dead-man switch only fires on *silence*
  (SPEC §5, §10).
- Fine-grained amount/recipient limits on non-SAC protocol calls (v2 item) — the DEX
  rule allowlists functions, not arguments.
- Admin compromise — the admin can rewrite the policy or rotate the agent key (that is
  its function; it still cannot move funds).
- Transfers to an allowlisted recipient that is itself compromised — the recipient
  allowlist is an authorization boundary, not a judgment of the recipient's security.

### 2. Payments bot — fixed recipients, modest caps

**File:** [`examples/policies/payments-bot.json`](../examples/policies/payments-bot.json)

**Rationale.** A payroll/vendor payments bot sends known amounts to known recipients on
a schedule. Modest caps bound the blast radius of any single buggy run, the recipient
allowlist is the whole security model (only the payroll, vendor, and treasury addresses
can ever receive funds), and a 1-day dead-man grace tolerates a weekend outage without
freezing the account.

**What it does NOT protect against:**

- Payments to an allowlisted recipient that is itself compromised — the allowlist
  authorizes the *address*, not the legitimacy of the payment.
- A live, heartbeating attacker — still bounded to 10,000 units/hour and the two
  fixed recipients.
- Non-SAC protocol calls — `protocols` is empty, so every non-transfer contract call
  is default-deny (which is the point for a payments bot).
- Admin compromise (policy rewrite / key rotation; funds still cannot move).

### 3. Watch-only + heartbeat — paused baseline

**File:** [`examples/policies/watch-only-heartbeat.json`](../examples/policies/watch-only-heartbeat.json)

**Rationale.** The safest possible baseline: `paused: true` blocks **every**
authorization — transfers, protocol calls, and even `heartbeat` (SPEC §4 gate #4 runs
before the self-call allowance in gate #6). Deploy in this posture while you audit the
agent, then flip to a live preset with a fresh `set_policy`. Caps are disabled and the
allowlists are empty, so even an unpause without further edits cannot move funds. The
7-day dead-man grace gives you a week to notice a silent account before it freezes.

**Operational note.** Because `paused` blocks `heartbeat` too, the account will
dead-man-freeze after the grace period and stay frozen until the admin runs `unfreeze`
*and* installs a policy with `paused: false`. If you want the agent to keep
heartbeating while spending stays impossible, drop `paused` to `false` — the empty
`assets`/`recipients` lists still block every transfer.

**What it does NOT protect against:**

- Nothing on the spend side — every authorization is blocked by design.
- Admin compromise — the admin can unpause and rewrite the policy (funds still cannot
  move without allowlists and caps of the admin's choosing).
- Loss of the admin key — a frozen account needs the admin's `unfreeze`; without the
  admin key the account is permanently frozen (no admin = no reversal path).

### 4. Max security — tiny caps, short DMS

**File:** [`examples/policies/max-security.json`](../examples/policies/max-security.json)

**Rationale.** For an account that should barely move: 100 units per transaction, 500
units per hour, a single cold-wallet recipient, and a 1-hour dead-man grace so silence
freezes the account within the hour. This is the right posture for a long-horizon
savings account an agent can top up but never meaningfully spend from.

**What it does NOT protect against:**

- A live, heartbeating attacker — still bounded to 500 units/hour to the one
  recipient; the dead-man switch fires only on silence.
- Slow drainage — 500 units/hour is a *cap*, not a monitoring alert; pair the policy
  with off-chain event monitoring (`auth_checked` events) if you need anomaly
  detection, not just ceilings.
- Admin compromise (policy rewrite / key rotation; funds still cannot move).
- Non-SAC protocol calls — default-deny via the empty `protocols` list.

## Warnings that apply to every preset

- **Unaudited.** This contract is unaudited security tooling. Independent audit before
  mainnet is not optional.
- **Mainnet.** Presets ship with testnet fixture addresses and short DMS grace values
  for observability. Production deployments need real addresses and `dms_grace_secs` of
  **≥ several days** (SPEC §5).
- **Caps are ceilings, not alarms.** The contract rejects violations; it does not page
  anyone. Wire the `auth_checked` event stream into monitoring if you want alerts.
- **The admin key is a real trust root.** It can rewrite the policy, rotate the agent
  key, and freeze/unfreeze the account. Guard it like a key that can reconfigure the
  firewall — because that is what it is.

## Check and fingerprint a policy before installing it

Two offline `agent-tx` commands work on a policy file (no network, no keys):

```bash
# Catch mistakes: contract-invalid settings are errors, surprising ones are warnings.
agent-tx policy-lint my-policy.json --guard C...GUARD

# Print the canonical form and the hash the guard will report from policy_hash().
agent-tx policy-hash my-policy.json
```

**`policy-lint`** reports each finding with a JSON-pointer field path, for example
`error /recipients/1: is also in /blocked_recipients/0 ...` or
`warning /dms_grace_secs: 0 disables the dead-man switch ...`. An *error* means the
contract would reject the policy (`InvalidConfig`, SPEC §8); a *warning* is accepted by
the contract but is probably not what you meant (an ignored allowlist, no spend cap, a
disabled dead-man switch, a wildcard protocol, a paused policy). Pass `--guard` to also
catch the guard's own address in a list. Exit code 1 means errors; `--deny-warnings`
turns warnings into exit code 2 for CI. The lint does not replace the on-chain
`validate_policy` read, which stays authoritative.

**`policy-hash`** prints the canonical JSON (sorted keys, 128-bit caps as decimal
strings, optional fields written out, no whitespace) and then `policy_hash: <hex>`. Files
that differ only in formatting, key order or optional-field spelling print identical
output. List order is significant and is preserved, because the contract hashes lists in
the order given. The hash is the SHA-256 of the canonical XDR of the policy, i.e. the same
value `policy_hash()` returns once the policy is installed, so a deployment reviewer can
compare the approved file with the installed policy. `--json` adds the XDR hex.

Both commands accept exactly the shape of
[`policy.schema.json`](../policy.schema.json): all fifteen fields present, no unknown
keys, addresses of the right kind.

## CI keeps these files honest

`src/policy_preset_tests.rs` discovers every `*.json` file in
[`examples/policies/`](../examples/policies/), deserializes it into a `PolicyConfig`,
installs it via `set_policy` against the real contract in the Soroban test environment
(running the production `validate_config` path, SPEC §8), and reads the policy back to
assert a faithful round-trip. `tests/policy_schema.rs` separately validates every file
against [`policy.schema.json`](../policy.schema.json). If a preset stops parsing, stops
validating, or stops round-tripping, `cargo test` fails — preset rot cannot ship
silently, and adding a file without validation is impossible because discovery is
dynamic.

`tests/fixtures/policy-hash-vectors.json` records the expected hash for every preset and
for a policy that exercises every nested field. The contract tests
(`src/policy_preset_tests.rs`, `tests/policy_hash_encoding.rs`) and the `agent-tx` tests
(`tools/agent-tx/src/policy.rs`) both check against it, so the CLI and the contract
cannot disagree on the hash without a failing test.

## Field-by-field examples

Every policy field has one example the schema accepts and one it rejects. The
examples live in [`tests/fixtures/policy-field-examples.json`](../tests/fixtures/policy-field-examples.json)
and are validated against `policy.schema.json` in `tests/policy_schema.rs`, so
this table cannot drift from the schema. Each example is substituted into an
otherwise valid policy; nested fields (`protocols[]`, `asset_caps[]`,
`recipient_window_caps[]`) are substituted into a single array entry. Window
caps, per-recipient caps, per-asset caps, assets, protocols, recipients and the
activation bounds (`active_from`, `active_until`) are all covered.

| Field | Valid example | Rejected example | Why it is rejected |
|---|---|---|---|
| `per_tx_cap` | `"500"` | `"-5"` | Caps are non-negative decimal strings; a minus sign does not match the pattern. |
| `window_secs` | `3600` | `-1` | Window length is an unsigned integer; negative values are below the minimum. |
| `window_cap` | `"150"` | `"1.5"` | Caps are whole-number decimal strings; fractions are rejected. |
| `assets` | `["CBLQLJAG72M4XQRJMQHSKYIFVHQD7LNTNOQH2GRMCMBWMSLBSLTGTJC7"]` | `["not-a-contract"]` | Every asset must be a contract StrKey (C...). |
| `protocols` | `[{"contract":"CBLQLJAG72M4XQRJMQHSKYIFVHQD7LNTNOQH2GRMCMBWMSLBSLTGTJC7","fns":["swap"],"paused":false}]` | `[{"contract":"GDUYLFVFLVISVOM5FK5KTBA446VQQ7NBRRFMLNLKLISKL26LJGKUVRRX"}]` | A protocol rule needs a contract StrKey (C...), not an account address (G...). |
| `recipients` | `["GDUYLFVFLVISVOM5FK5KTBA446VQQ7NBRRFMLNLKLISKL26LJGKUVRRX"]` | `["CBLQLJAG72M4XQRJMQHSKYIFVHQD7LNTNOQH2GRMCMBWMSLBSLTGTJC7"]` | Recipients are account StrKeys (G...); a contract address is rejected. |
| `recipient_window_caps` | `[{"recipient":"GDUYLFVFLVISVOM5FK5KTBA446VQQ7NBRRFMLNLKLISKL26LJGKUVRRX","cap":"10"}]` | `[{"recipient":"GDUYLFVFLVISVOM5FK5KTBA446VQQ7NBRRFMLNLKLISKL26LJGKUVRRX"}]` | Each entry needs both `recipient` and `cap`. |
| `blocked_recipients` | `["GDUYLFVFLVISVOM5FK5KTBA446VQQ7NBRRFMLNLKLISKL26LJGKUVRRX"]` | `["not-an-account"]` | Blocked recipients are account StrKeys (G...). |
| `asset_caps` | `[{"asset":"CBLQLJAG72M4XQRJMQHSKYIFVHQD7LNTNOQH2GRMCMBWMSLBSLTGTJC7","per_tx_cap":"10","paused":false}]` | `[{"asset":"CBLQLJAG72M4XQRJMQHSKYIFVHQD7LNTNOQH2GRMCMBWMSLBSLTGTJC7"}]` | Each entry needs both `asset` and `per_tx_cap`. |
| `allow_any_recipient` | `true` | `"yes"` | Must be a JSON boolean, not a string. |
| `active_from` | `1700000000` | `-1` | Activation start is an unsigned Unix timestamp; negative values are rejected. |
| `active_until` | `1800000000` | `"tomorrow"` | Activation end is an unsigned Unix timestamp (0 means unrestricted); text is rejected. |
| `paused` | `true` | `1` | Must be a JSON boolean, not a number. |
| `dms_grace_secs` | `60` | `-60` | Dead-man's-switch grace is an unsigned integer; negative values are rejected. |
| `protocol_calls_per_window` | `5` | `4294967296` | Fits in a u32; 2^32 is one above the maximum. |
| `protocols[].contract` | `"CBLQLJAG72M4XQRJMQHSKYIFVHQD7LNTNOQH2GRMCMBWMSLBSLTGTJC7"` | `"GDUYLFVFLVISVOM5FK5KTBA446VQQ7NBRRFMLNLKLISKL26LJGKUVRRX"` | Contract StrKey (C...) required. |
| `protocols[].fns` | `["swap","deposit"]` | `["swap","swap"]` | Function names must be unique; null (wildcard) is also valid. |
| `protocols[].paused` | `true` | `"true"` | Must be a JSON boolean, not a string. |
| `asset_caps[].asset` | `"CBLQLJAG72M4XQRJMQHSKYIFVHQD7LNTNOQH2GRMCMBWMSLBSLTGTJC7"` | `"GDUYLFVFLVISVOM5FK5KTBA446VQQ7NBRRFMLNLKLISKL26LJGKUVRRX"` | Contract StrKey (C...) required. |
| `asset_caps[].per_tx_cap` | `"0"` | `"-1"` | Non-negative decimal string required. |
| `asset_caps[].paused` | `true` | `"no"` | Must be a JSON boolean. |
| `recipient_window_caps[].recipient` | `"GDUYLFVFLVISVOM5FK5KTBA446VQQ7NBRRFMLNLKLISKL26LJGKUVRRX"` | `"CBLQLJAG72M4XQRJMQHSKYIFVHQD7LNTNOQH2GRMCMBWMSLBSLTGTJC7"` | Account StrKey (G...) required. |
| `recipient_window_caps[].cap` | `"0"` | `10` | Caps are decimal strings, not JSON numbers. |

## See also

- [SPEC §8 — Config validation](../SPEC.md#8-config-validation-set_policy)
- [SPEC §5 — Dead-man switch](../SPEC.md#5-dead-man-switch--precise-definition)
- [set_policy function reference](functions/set-policy.md)
- [Enforcement scope](enforcement-scope.md) — what the policy can and cannot enforce
- [README — Public functions](../README.md#public-functions)
