# agent-tx

`agent-tx` builds Soroban authorization entries for the guard's custom-account address. Build it from the repository root with:

```bash
cargo build --release --manifest-path tools/agent-tx/Cargo.toml
```

## Why this tool exists

The `stellar` CLI builds Soroban auth entries and signs them with the transaction source key, but for a *custom account* the auth entry's address is a **contract** (the guard), not the source account, and the CLI refuses ("Missing signing key for account C..."). The only way to exercise the guard's `__check_auth` on-chain is to build the `SorobanAuthorizationEntry` for the guard address and sign its payload with the registered agent Ed25519 key — exactly what this tool does.

## Five-step flow

Every signed transaction follows this sequence:

1. **Simulate the call with no auths** (records requirements + footprint).
2. **Merge the guard's own storage keys** into the footprint (policy, window, heartbeat, freeze, instance — the parts only `__check_auth` touches).
3. **Sign each returned auth entry** (address = guard) with the agent key over the `HashIdPreimage::SorobanAuthorization` payload.
4. **Re-simulate with the signed entries** — this runs the *real* `__check_auth` against live testnet state, so policy blocks surface here, pre-broadcast.
5. **On success, send the transaction and poll for the result**.

## Network selection

Every subcommand resolves its endpoint from a named preset, which fixes both the RPC URL and the network passphrase the signed auth payload commits to:

```bash
agent-tx status --guard C...                    # testnet is the default
agent-tx status --guard C... --network futurenet
```

| `--network` | Endpoint | Passphrase |
|---|---|---|
| `testnet` (default) | `https://soroban-testnet.stellar.org` | `Test SDF Network ; September 2015` |
| `futurenet` | `https://rpc-futurenet.stellar.org` | `Test SDF Future Network ; October 2022` |
| `mainnet` | `https://soroban.stellar.org` | `Public Global Stellar Network ; September 2015` |

- `--rpc-url <url>` points at a custom or self-hosted node instead. `--network` and
  `--rpc-url` together are rejected: they name two endpoints, and guessing which one
  an operator meant is exactly the failure mode presets exist to remove. An
  `https://` URL that *is* a preset endpoint is recognised, so `--rpc-url
  https://soroban.stellar.org` still signs the mainnet payload. Host case, paths,
  and an explicit default port (`:443`) do not change the match. A non-default
  port or an `http://` URL is a custom endpoint, not a preset: plaintext HTTP does
  not authenticate the endpoint, so it never selects a network's passphrase or
  warning. An unrecognized URL requires an explicit `--network-passphrase`; the
  tool never guesses the network identity.
- `--network-passphrase <phrase>` overrides a preset passphrase or specifies the
  network identity for a custom node (for example, a local `stellar standalone`
  network or a fork). The resolved passphrase source is printed before submission.
- `--rpc-timeout <secs>` bounds every RPC request (connect, send, and reading the
  response; default 30). A stalled endpoint ends the invocation with
  `RESULT: RPC TIMEOUT`, exit code 3 and a message naming the RPC method, instead
  of hanging. A timed-out `getTransaction` poll counts as still pending; a
  timed-out `sendTransaction` prints the locally computed tx hash so you can check
  it before resubmitting. The tool does not retry on its own: retries belong to
  the caller (see the Troubleshooting table).
- Selecting mainnet prints a one-line reminder on stderr that this contract is
  unaudited and gates real funds; see the repository [SECURITY.md](../../SECURITY.md).

## Input validation

`--guard`, `--asset`/`--token`, `--to`, the `guards add` address and its admin, and
`AGENT_SECRET` are validated as StrKeys *of the expected kind* before any RPC
request is made: `C...` for contract IDs (guard, token), `G...` for account IDs
(recipients accepted as either, admin must be an account), `S...` for the secret seed.
Length, the base-32 alphabet, and the CRC16 checksum are all checked, so a copy-paste
that lost a character fails with a message naming the flag, the value, and the rule.

The leading character encodes the key *type*, never the network, so validation cannot (and does not claim to) catch a testnet contract ID used against mainnet — the `--network` preset and passphrase decide that.

## Guard registry and aliases

`agent-tx guards` manages a local registry at `~/.config/agent-tx/guards.json`
(override the path with `AGENT_TX_GUARDS_PATH`).

```bash
agent-tx guards add <alias> <address> <admin> [options]
agent-tx guards list
agent-tx guards remove <alias>
agent-tx guards set-default <alias>
```

Aliases are validated before any RPC verification and before `guards.json` is
read or written, so an invalid alias leaves an existing registry unchanged.
The rules are:

- **Length:** 1 to 64 characters.
- **Allowed characters:** the first character must be an ASCII letter or digit
  (`A-Z`, `a-z`, `0-9`); the rest may also contain `.`, `_`, or `-`.
- **No whitespace:** empty, whitespace-only, and aliases containing spaces or
  control characters are rejected.
- **No flag-like names:** aliases cannot start with `-` (for example `--prod`
  or `-p`).
- **Reserved names:** `default`, `help`, and `none` are reserved
  (case-insensitive).
- **Unique:** duplicate detection is ASCII case-insensitive, so `Prod` and
  `prod` cannot both be registered. Lookup by `remove`, `set-default`, and the
  registry's default guard follow the same rule, and the stored spelling is
  kept.

Valid examples: `prod`, `ops-prod_1`, `testnet.guard`. Invalid examples:
`""`, `"   "`, `"--prod"`, `"prod guard"`, `"prod/guard"`, `"default"`, and
any alias longer than 64 characters.

The `help`, `--help`, and `-h` values remain special and print subcommand help
instead of being registered as aliases.

## Machine-readable output (`--json`)

The human-readable prose used throughout this guide is the default, so nothing
that reads `agent-tx` today changes. Add `--json` to a subcommand and stdout
carries **exactly one JSON object** for that run instead; the identical
human-readable report moves to stderr, so a driver parsing stdout never touches
prose while a debugging operator still gets every diagnostic.

```bash
agent-tx check --guard C... --asset C... --to G... --amount 1100 --json
agent-tx preflight --guard C... --asset C... --to G... --amount 1100 \
    --agent-secret "$AGENT_SECRET" --json
agent-tx transfer --guard C... --token C... --to G... --amount 110 \
    --agent-secret "$AGENT_SECRET" --json
```

These shapes cover every run. An admitted decision, with the ledger the run
observed:

```json
{"outcome":"allowed","ledger":4566285,"network":"testnet"}
```

A successful unsigned `check` simulation — well-formed and costed, but **not** a
policy verdict because no auth entry or `__check_auth` evaluation occurred:

```json
{"outcome":"simulated","network":"testnet","auth_checked":false,"note":"unsigned simulation: no authorization entry or __check_auth evaluation occurred; this is not a policy verdict"}
```

A transfer the policy rejected before broadcast, with the guard's own reason
symbol:

```json
{"outcome":"blocked","reason":"per_tx_cap_exceeded","ledger":4566285,"network":"testnet"}
```

A submitted, confirmed transfer — fixture scenario 1 — carrying the hash to
track:

```json
{"outcome":"allowed","tx_hash":"4c5759298c0364b01d386a5935b964532b04978ea595d96d904d9011f58d64b8","ledger":4566285,"network":"testnet"}
```

A run that never produced an admission verdict, or whose submission failed —
here a submitted transfer that was never confirmed. The hash is still present so
the transaction stays trackable:

```json
{"outcome":"failed","reason":"timeout","tx_hash":"4c5759298c0364b01d386a5935b964532b04978ea595d96d904d9011f58d64b8","ledger":4566285,"network":"testnet"}
```

That same shape covers a transaction the RPC refused
(`{"outcome":"failed","reason":"submission_failed",...}`), an unsigned
`preflight` (`unsigned_simulation`), and a failed on-chain inclusion
(`tx_failed`, with its `tx_hash`).

`ledger` is absent where the command never queries one (`check`), and `network`
is absent where no preset named the endpoint (a custom `--rpc-url`); neither is
guessed.

Every example above is safe to copy as-is: the agent secret is passed by
reference (`"$AGENT_SECRET"`) rather than written on the command line, and the
object never contains the seed, an address, or a signature — only the documented
fields below. When pasting a real run into an issue or a report, the guard and
recipient addresses and the `tx_hash` are public, but treat the surrounding
`AGENT_TX_DEBUG` envelope as sensitive: it prints signed XDR, never the seed.

### Fields

Optional fields are omitted when they do not apply — never sent as `null`.

| Field | Type | Present | Meaning |
|---|---|---|---|
| `outcome` | string | always | `allowed` — the call was admitted. `blocked` — the policy rejected it. `simulated` — `check` simulated the unsigned call successfully; it is **not** a policy verdict. `failed` — the run produced no admission verdict, or its submission failed. |
| `reason` | string | when `outcome` is `blocked` or `failed` | The policy reason symbol of the block, or the stable symbol naming the failure. |
| `tx_hash` | string | once a transaction was broadcast | The hash to track: present from submission onward, including when it later failed or timed out. |
| `ledger` | number | when the run queried one | The latest ledger sequence observed before the verdict or submission. `check` never queries one, so it is absent there. |
| `network` | string | when the endpoint is a named preset | `testnet`, `futurenet` or `mainnet`. Omitted — not guessed — for a custom `--rpc-url` that matches no preset. |
| `auth_checked` | boolean | on successful `check` | `false`: the unsigned simulation sent no authorization entry, so the guard's `__check_auth` never ran. |
| `note` | string | on successful `check` | The plain-language caveat that no auth entry or `__check_auth` evaluation occurred and the result is not a policy verdict. |

The field names are a stable contract for the agent runtime and the sibling
SDK: an existing field is never renamed or retyped, and new fields may only be
added (the cost-estimate issue #435 is expected to append fee fields under this
same rule rather than inventing parallel names). `check` reports the new
`simulated` outcome so an unsigned simulation cannot be mistaken for an
`allowed` guard verdict.

### `reason` values

On a `blocked` run `agent-tx` reports the best reason available, in this order:

1. the guard's own diagnostic event topic — `event_auth_checked, blocked,
   <symbol>` (the vocabulary pinned by
   [`tests/fixtures/auth-checked-vocabulary.json`](../../tests/fixtures/auth-checked-vocabulary.json)),
   which is what the enforced `preflight` / `transfer` / `heartbeat` paths
   return from `__check_auth`;
2. the symbol in the simulation error message: the same event as the host's
   event log prints it, or an `auth_checked: <symbol>` tail;
3. the RPC error code the failure arrived with (for example `simulation`), or
   an error string that is itself a symbol (`tx_insufficient_fee`);
4. `unknown` — the response carried no readable symbol at all.

Both response shapes are read: soroban-rpc's `result.error` string with
top-level `result.events`, and the legacy `error` object with nested
`error.data.events`. An event that does not decode is skipped, never fatal.

On a `failed` run the symbol names the failure itself:

| Symbol | Meaning |
|---|---|
| `unsigned_simulation` | No agent secret, so admission is inconclusive (exit code `2`). |
| `expect_block_unmet` | `--expect-blocked` on a simulation the policy admitted. |
| `submission_failed` | The RPC refused the transaction (see Troubleshooting in the repository README). |
| `tx_failed` | The transaction was included and failed on-chain. |
| `timeout` | No terminal status arrived within the polling window. |

### Subcommands without a transfer verdict

- `status` and `verify` already print a single documented JSON object (below);
  `--json` is accepted there and does not change that output.
- `policy` prints `null` or the rendered policy as prose by default, and a
  single `{"policy": ...}` object under `--json` (the same rendering, as a JSON
  string).
- `guards` edits the local registry and rejects `--json`.
- Usage errors — a malformed address, an unknown flag — stay human-readable on
  stderr with exit code `1` in both modes: they are mistakes, not runs, and
  never produce an object.

For the subcommands that produce a verdict (`check`, `preflight`, `transfer`,
`heartbeat`), exit codes are identical with and without `--json`, so switching
a fixture or a script to the structured output cannot change what either of
them treats as success:

| Exit code | Meaning |
|---|---|
| `0` | Admitted without `--expect-blocked`; with it, only a verified guard `auth_checked` policy block whose reason matches `--expect-reason` when that flag is given. |
| `1` | Blocked by policy, rejected pre-broadcast, or `failed` (`expect_block_unmet`, `submission_failed`, `tx_failed`, `timeout`) — with or without `--expect-blocked`, which only turns a policy block into `0`; also a usage error, in both modes. |
| `2` | `preflight` without an agent secret: admission is inconclusive (`unsigned_simulation`). |
| `3` | RPC timeout, transport, or HTTP failure. |
| `4` | JSON-RPC rejection or an invalid RPC response. |

Exit codes `3` and `4` end the run inside the RPC layer before any verdict
exists, so they print no object even under `--json` (the diagnostic goes to
stderr). A driver should read a missing object with a nonzero exit as a
transport failure rather than as an absent verdict.

## Read-only diagnostics

Read the guard's current state without signing or submitting anything.

### `status`

Print the contract's own `status()` snapshot (SPEC §7) as one JSON object — the
same 11-field shape as `verify`'s `status` member:

```bash
agent-tx status --guard C...
```

| Field | Type | Meaning |
|---|---|---|
| `has_policy` | bool | Whether a policy is installed. |
| `policy_revision` | number | Incremented by every policy install or revoke. |
| `admin_frozen` | bool | Whether the admin has frozen the account. |
| `heartbeat_expired` | bool | Whether the dead-man switch has triggered. `false` before the first heartbeat (`last_heartbeat == 0`) and at the exact boundary `now - last_heartbeat == dms_grace_secs`; the contract expires only when elapsed time is strictly greater than the grace. |
| `last_heartbeat` | number | Unix seconds of the last heartbeat (`0` = never). |
| `now` | number | Ledger close time the snapshot was taken at, in unix seconds. |
| `paused` | bool | The policy's own kill switch. |
| `window_remaining` | number, string or `null` | Global rolling-window headroom; `null` when `window_cap` is disabled. A value beyond the 64-bit range is a decimal string. |
| `outside_active_window` | bool | Whether `now` is outside `active_from`/`active_until`. |
| `dms_grace_secs` | number | Heartbeat grace in seconds (`0` = disabled). |
| `heartbeat_expires_at` | number or `null` | When the grace elapses, in unix seconds; `null` when disabled or never heartbeated. |

Example:
```json
{
  "admin_frozen": false,
  "dms_grace_secs": 86400,
  "has_policy": true,
  "heartbeat_expired": false,
  "heartbeat_expires_at": 1788941612,
  "last_heartbeat": 1788855212,
  "now": 1788863857,
  "outside_active_window": false,
  "paused": false,
  "policy_revision": 1,
  "window_remaining": 500
}
```

The snapshot is simulated, so it needs no auth and writes nothing. A guard
deployed before some of these fields existed cannot report them: they are left
out of the object and named in a `warning:` on stderr, never filled in with a
guess. If the read itself fails, nothing is printed on stdout and the exit code
is `1` (`3`/`4` for an RPC failure).

### `verify`

Confirm the live configuration in one read-only pass: the policy hash, the pause
and freeze state, and the registered admin and agent key.

```bash
agent-tx verify --guard C...
```

It simulates the contract's own `status()` and `policy_hash()` reads and fetches
the instance entry, so it signs nothing, submits nothing, and writes nothing —
run it as often as needed, including as a scheduled drift check. RPC failures
exit `3`/`4` like every other subcommand; a readable configuration always exits
`0`.

Example (a freshly deployed, policy-installed guard with the DMS disabled):

```json
{
  "guard": "C...",
  "network": "testnet",
  "ledger": 123456,
  "initialized": true,
  "admin": "G...",
  "agent_pubkey": "<64 hex characters>",
  "policy_version": 1,
  "policy_hash": "<64 hex characters>",
  "status": {
    "admin_frozen": false,
    "dms_grace_secs": 0,
    "has_policy": true,
    "heartbeat_expired": false,
    "heartbeat_expires_at": null,
    "last_heartbeat": 1788855212,
    "now": 1788863857,
    "outside_active_window": false,
    "paused": false,
    "policy_revision": 1,
    "window_remaining": 500
  }
}
```

Fields:

- `guard`, `network` (absent for a custom `--rpc-url`), `ledger`: what was read.
- `initialized`, `admin`, `agent_pubkey`, `policy_version`: the instance
  configuration (`initialize`, SPEC §7). `null` before initialization.
- `policy_hash`: SPEC §7.3 digest, or `NO_POLICY_DIGEST`
  (`e3b0c4…b855`) when no policy is installed.
- `status`: the contract's `status()` snapshot verbatim (SPEC §7), including
  `paused` and `outside_active_window`.

A `policy_hash` that differs from the value recorded at deployment means the
policy changed — every field, including `paused`, is part of the digest.

The command reads `status()` and `policy_hash()`, so a guard whose WASM predates
those entrypoints (the recorded `phase1-testnet` fixture does not export
`policy_hash`) ends in a simulation error naming the missing function instead of
a configuration object. That is a property of the old deployment, not a
wrong-address or wrong-network symptom.

### `policy`

Fetch and display the installed policy (or `null` if none):

```bash
agent-tx policy --guard C...
```

Returns the current `PolicyConfig` structure, or `null` if no policy is installed (default-deny state).

### `check`

Simulate a prospective transfer and display the decision without submitting:

```bash
agent-tx check --guard C... --asset C... --to G... --amount 1100
```

Output shows:
- `result`: `allowed` or `blocked`
- If blocked: `reason` (the RPC error code or decoded symbol, `unknown` when
  none is available), `diagnostic_reason` only from the guard's own
  `event_auth_checked, blocked, <reason>` event, and the `message` for string
  errors. Events from other contracts are ignored.
- If allowed: `estimated_fee_stroops` (RPC's `minResourceFee`)

With `--json`, a successful `check` reports `outcome: "simulated"`,
`auth_checked: false`, and a `note` stating that no auth entry or `__check_auth`
evaluation occurred. It never reports `outcome: "allowed"`; the exit code is
still `0`.

Example (blocked by per-tx cap):
```text
result: blocked
reason: per_tx_cap_exceeded
```

**`check` is not a policy verdict.** It simulates the SAC transfer with **no
authorization entry** (`src/main.rs`, `cmd_check`: `invoke_op(&invocation,
VecM::default())`), so the host never calls the guard's `__check_auth` and the
policy engine never runs. Recorded against the live testnet deployment, the
same 1100-unit transfer printed `result: allowed` here while a signed
`preflight` blocked it with `heartbeat_expired`. What `check` reports
is whether the *unsigned* simulation succeeds — i.e. the operation shape,
footprint and fee — so treat `allowed` from `check` as "the call is well-formed
and costed", never as "the policy admits it". For an enforced answer use a
signed `preflight` with `AGENT_SECRET` (below) or the on-chain `check` / `check_detailed`
read-only contract views (SPEC section 7), which run the same decision path
without needing auth.

These reads use `getLedgerEntries` and `simulateTransaction` — no auth, no submission, no sequence advancement.

## Offline policy tools

These two commands read a policy JSON file (the shape of
[`policy.schema.json`](../../policy.schema.json)) and never touch the network.

### `policy-hash`

```bash
agent-tx policy-hash policy.json            # canonical JSON, then `policy_hash: <hex>`
agent-tx policy-hash policy.json --canonical
agent-tx policy-hash policy.json --json     # {"canonical_policy", "policy_hash", "xdr_hex"}
```

Prints the canonical form of the policy and the hash the guard reports from
`policy_hash()` once the policy is installed (SHA-256 of the canonical XDR). Key order,
whitespace and optional-field spelling do not change the output; list order does. An
invalid document exits 1 with one `error <field path>: <reason>` line per problem on
stderr.

### `policy-lint`

```bash
agent-tx policy-lint policy.json --guard C...  [--json] [--deny-warnings]
```

Reports findings as `error` (the contract rejects this policy) or `warning` (accepted,
but likely a mistake), each with a field path such as `/recipients/1`. Exit codes: `0`
no errors, `1` errors or an unreadable file, `2` warnings only with `--deny-warnings`.
`--guard` adds the "guard's own address in a list" check. See
[docs/policy-templates.md](../../docs/policy-templates.md) for what is flagged.

## Preflight (deprecated in favor of `check`)

Run a transfer simulation without submitting a transaction:

```bash
# Read without echo so the secret is not saved in shell history.
read -rsp "Agent secret: " AGENT_SECRET; echo; export AGENT_SECRET
agent-tx preflight --guard C... --asset C... --to G... --amount 1100
```

Run `unset AGENT_SECRET` when you finish the shell session to clear it from
subsequent commands.

The signed path uses the registered agent secret from `AGENT_SECRET` to
simulate through the live
`__check_auth`. A policy denial is returned with diagnostic event details. For
example, with the repository fixture policy's `per_tx_cap: 1000`:

```text
BLOCKED (pre-broadcast, guard auth_checked):
  message: auth_checked: per_tx_cap_exceeded
  diagnostic events:
  event [C...] topics=(event_auth_checked, blocked, per_tx_cap_exceeded) data=...
  broadcast: no
```

Read the reason from the `auth_checked` event's third topic. `preflight` is the
only local path that is guaranteed to see it, because it is the only one that
signs: the simulation failure comes back as `result.error` plus base64
diagnostic events in `result.events`, and a submitted transaction that fails
carries no readable reason field at all. The full observable-error → policy-reason
mapping, with a verbatim live capture, is
[`docs/functions/check-auth.md`](../../docs/functions/check-auth.md#what-an-operator-sees-when-this-rejects-issue-425)
and the reason vocabulary is
[`docs/reason-glossary.md`](../../docs/reason-glossary.md).

An admitted signed simulation prints `RESULT: ALLOWED (preflight only)`, the
estimated fee in stroops, and `broadcast: no`. The fee estimate is the RPC's
`minResourceFee`, plus the inclusion fee and the guard-footprint fee allowance;
actual inclusion costs can differ.

Every preflight invocation begins with `send=no (preflight only)`, including blocked and inconclusive outcomes.

The secret is optional. Without `AGENT_SECRET`, `agent-tx` reads the registered
public key from guard instance storage and builds an unsigned simulation. This can provide
a fee estimate, but it cannot authenticate the custom account or establish
that `__check_auth` would admit the transfer. The result is therefore marked
`INDETERMINATE`, with exit code `2` even if the unsigned simulation itself
succeeds. Use the signed path for an admission verdict.

| Exit code | Meaning |
|---|---|
| `0` | Signed simulation admitted the call; under `--expect-blocked`, the guard policy blocked it (and matched `--expect-reason` when that flag is given). |
| `1` | Signed simulation blocked the call (inspect its diagnostic reason); under `--expect-blocked`, the call was admitted or was rejected for a non-policy reason. |
| `2` | Unsigned simulation; admission is inconclusive. |

The preflight implementation only reads ledger state and invokes `simulateTransaction`; its RPC interface has no transaction-submission method. It does not increment the account sequence or broadcast a transaction.

### Exact denial assertions with `--expect-reason`

`--expect-blocked` accepts any verified guard policy block. When a script must
prove a specific denial, add `--expect-reason <symbol>` with
`--expect-blocked`:

```bash
agent-tx preflight --guard C... --asset C... --to G... --amount 1100 \
    --expect-blocked --expect-reason per_tx_cap_exceeded
agent-tx transfer --guard C... --token C... --to G... --amount 110 \
    --expect-blocked --expect-reason window_cap_exceeded
```

- The value must be a lowercase reason symbol (letters, digits and underscores,
  for example `per_tx_cap_exceeded` or `heartbeat_expired`). An invalid symbol
  exits `1` with a usage error before any RPC request.
- The flag is only valid with `--expect-blocked`; using it alone is a usage
  error (`--expect-reason requires --expect-blocked`). It is accepted by
  `preflight`, `transfer`, and `transfer-from`, the subcommands that support
  `--expect-blocked`.
- The reported reason is the same `reason` symbol the JSON report carries (the
  guard's own `auth_checked` blocked-event topic, with the documented fallback
  order). If the guard blocks for a different reason, the command exits `1` and
  prints both the expected and the actual reason:
  `expected reason '<expected>', but the guard policy blocked with '<actual>'`.
  A non-policy rejection, an admitted call, or an on-chain failure still exits
  `1`, exactly as with `--expect-blocked` alone.
- When `--expect-reason` is omitted, `--expect-blocked` behaves exactly as
  before.

## Submission commands

`transfer` and `heartbeat` submit transactions after successful simulation and
require the registered agent secret in `AGENT_SECRET`. They are distinct from the
non-broadcasting `preflight` command. See the repository README for the
submission error mapping and troubleshooting guidance.

`transfer-from` constructs the token call in the exact order
`transfer_from(spender, from, to, amount)`. It requires `--from`; the guard is
the spender and receives the signed authorization, while `--to` and `--amount`
occupy argument positions 2 and 3. The token must already have an allowance for
the guard as spender. This command uses the same simulate, sign, and submit flow
as `transfer`.

Submission fees use RPC `getFeeStats.inclusionFee.mode` plus the simulated
`minResourceFee` and the guard-footprint fee allowance. `--inclusion-fee
<stroops>` overrides the network-reported inclusion fee. If fee statistics are
unavailable, the tool reports that it is using the 100-stroop fallback. The
signature expiration ledger is built from the latest ledger plus 10,000; there
is no flag for it, so resubmit after re-running the command if `tx_late_expiration`
appears.

RPC transport failures, HTTP failures, JSON-RPC rejections, and simulation-level
transaction rejections are reported as distinct outcomes. `--expect-blocked`
returns success only when the simulation contains a guard `auth_checked` block.
Any other failure — a fee, sequence or expiration error, a refused submission, or
a transaction that fails on-chain — exits `1`, so a script never mistakes a
broken run for an enforced policy.

## Planned: generic `invoke` subcommand (scenario 7)

Transfer tokens via the guard's custom account:

```bash
# Read without echo so the secret is not saved in shell history.
read -rsp "Agent secret: " AGENT_SECRET; echo; export AGENT_SECRET
agent-tx invoke --guard C... --contract C... --fn <name> [--arg <type:value> ...]
```

## Secret handling

For security, prefer supplying the agent secret via:
- Environment variable: `AGENT_SECRET` (recommended for automation)
- File flag: `--agent-secret <path-to-file>` (reads the secret from a file)

Avoid passing the secret directly on the command line (`--agent-secret S...`) as it may be exposed in shell history or process listings. The file flag and environment variable prevent the secret from appearing in `ps` output or shell history.

If using `--agent-secret` with a value, the secret is still accepted but less secure. The tool will accept it for backward compatibility, but users are strongly encouraged to use `AGENT_SECRET` or a file.

Contract addresses (`C...`) or other non-secret-seed values are rejected deterministically before submission:

```json
{"outcome":"failed","reason":"--agent-secret must be a Stellar secret seed ('S...') or a path to a file containing one"}
```

## AGENT_TX_DEBUG output

Set the `AGENT_TX_DEBUG` environment variable to enable detailed diagnostic output to stderr, including:
- Simulated transaction keys and error details
- Footprint merge statistics
- minResourceFee, resourceFee, and final fee calculations
- Submitted transaction envelope (XDR base64)
- Send transaction response
- Transaction status polling details

Example:
```bash
AGENT_TX_DEBUG=1 agent-tx check --guard C... --asset C... --to G... --amount 1100
```

## Prototype for SDK signing path

This tool serves as the prototype for the SDK signing path. Its design decisions — particularly the five-step flow, strict input validation, and separation of read-only vs submission commands — are informed by the architecture described in [ARCHITECTURE.md](../../ARCHITECTURE.md). The SDK will follow the same principles for constructing and signing Soroban transactions on behalf of the guard's custom account.

## Troubleshooting

See the [Troubleshooting section in the root README](../../README.md#troubleshooting--submission-errors) for submission error mappings and remediation flags (e.g., `--inclusion-fee`).

---
*Link this file from the root README's repository-layout section and from CONTRIBUTING.md's project structure.*
