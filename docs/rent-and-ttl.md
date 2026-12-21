# Storage rent and TTL cost model

This note is for operators and contributors maintaining a long-lived guard account. The guard keeps `Policy`, `Window`, `LastHeartbeat`, and `AdminFrozen` in persistent storage. Writes extend each key to the host's maximum TTL (currently about 180 days at the usual five-second ledger close time); successful reads refresh a key to maximum TTL if less than half remains. The `Window` value grows with its spend entries, up to the code-level `MAX_WINDOW_ENTRIES` limit of 8,192.

## Who pays

Soroban rent is part of the transaction resource fee and is paid by that transaction's fee-paying account in XLM. In the ordinary self-paid setup, budget XLM in the guard account for operations it submits. If a relayer or fee-bump sponsor pays, that payer funds the rent instead. Contract storage itself does not have an independently debited XLM balance. Rent is charged when an entry is created, grows, or gets a longer TTL; deleting or shrinking it does not refund prior rent.

## Approximate scale

Rent is proportional to the serialized persistent-entry size and the number of ledgers added to its TTL. It is network-configurable, so these are order-of-magnitude planning figures, not a quote. For a reproducible baseline, use the Protocol 23+ rent equation in [CAP-66](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0066.md):

```text
rent (stroops) ≈ bytes × ledgers × rent_fee_per_1kb / (1024 × persistentRentRateDenominator)
```

Using the mainnet settings queried on 2026-09-29 (3,110,400 ledgers maximum TTL; persistent rent denominator 1,215; 10,000 stroops per KiB as the high-state reference rate) gives about **2.56 XLM per KiB per maximum-TTL extension**. This is an upper-baseline estimate: the actual rent rate is dynamic with live Soroban state size. Reproduce the inputs with `stellar network settings --network mainnet`, apply the [CAP-66](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0066.md) rate formula, or simulate the exact transaction before budgeting.

| Window size | Approximate storage basis | Approximate rent for one maximum-TTL extension |
|---|---:|---:|
| 1 spend entry (smallest nonempty window) | ~128 bytes including key/entry overhead | ~0.32 XLM |
| 8,192 spend entries (configured ceiling, theoretical) | ~576 KiB, using ~72 serialized bytes per entry | ~1,475 XLM |
| Largest entry Soroban can serialize | 64 KiB | ~163.84 XLM |

The 8,192-entry figure is a cost-model extrapolation, not a claim that one Soroban value can hold that many entries. Contract-data ledger entries have a 64 KiB serialized size limit, so an actual `Window` reaches that limit well before the configured entry ceiling: at ~72 serialized bytes per distinct-second entry the usable count is about **910 global entries** (fewer when per-recipient or protocol-call ledgers share the value). The test `full_window_exceeds_host_entry_size_limit` pins that figure. Keep the operational window bounded well below both limits. The max-TTL estimate is for extending the full remaining lifetime from near expiry; if a write only adds `L` ledgers, scale the rent component by `L / 3,110,400`. Each extension also has a TTL-entry write fee, and live rates may differ. For transaction-specific fees, simulate with the intended footprint and payer.

The entry-count cap is still useful as a defensive bound: it prevents unbounded growth in contract logic and makes the rent exposure finite. Same-second spends coalesce, and when the cap is exceeded, the oldest two entries merge forward (conservative accounting); see [SPEC §3.1](../SPEC.md#31-the-window-is-genuinely-rolling--not-a-fixed-bucket). Submitting a successful read call can incur rent when it refreshes TTL; RPC simulations (`send=no`) do not persist the TTL update.

## Window storage key and lifecycle

All rolling-window state lives under **one** persistent key, `DataKey::Window`, holding a single `WindowState` value. There are no per-entry or per-recipient keys:

| `WindowState` field | Holds | Bounded by |
|---|---|---|
| `entries` | Global rolling ledger (`SpendEntry { ts, amount }`, oldest first) | `MAX_WINDOW_ENTRIES` (8,192) in code; ~910 in practice (64 KiB entry limit) |
| `recipients` | Per-recipient ledgers, only for recipients with a `recipient_window_caps` override | `MAX_RECIPIENT_ENTRIES` recipients, each ledger bounded as above |
| `protocol_call_entries` | Protocol-call rate-limit counter | `MAX_WINDOW_ENTRIES` |
| `total` | Cached total for observability only; recomputed from `entries` on every load | — |

Because the whole ledger is one value, every admitted write rewrites (and pays rent and write fees for) the full serialized window, and the window's size is the sum of all three ledgers.

| Event | Effect on `Window` | TTL after |
|---|---|---|
| First `set_policy` | Created empty | Extended to `max_ttl()` |
| Later `set_policy` / `increase_window_cap` | Untouched (spend stays counted) | Unchanged |
| Admitted transfer or protocol call | Rewritten with the new entry | Extended to `max_ttl()` |
| Authorization that only prunes expired entries | Rewritten without them | Extended to `max_ttl()` |
| Read (`check`, `check_detailed`, `status`, a denied auth) | Not modified | Refreshed to `max_ttl()` only if below `max_ttl() / 2` |
| `reset_window` | **Removed** (recreated lazily by the next admitted spend) | — |
| `revoke_policy` | **Removed** together with `Policy` | — |
| No activity | Ages until archived; restored intact on the next access | Counts down to 0 |

**Inactive policies leave state behind** until archival: expired spend entries are only pruned on access, so an idle account keeps its last `Window` value (and its rent) until TTL runs out. To reclaim it explicitly, call `reset_window` (keeps the policy) or `revoke_policy` (removes both). Removal does not refund rent already paid. `window_key_lifecycle_create_extend_refresh_and_remove` in `src/integration_tests.rs` covers every row above that the test host can observe; archival and restoration are covered by `archived_policy_window_and_heartbeat_restore_without_resetting_limits`.

### Compute cost by entry shape

Measured by `cargo run --manifest-path benches/Cargo.toml --bin window_entry_shapes` (issue #569): load + re-sum, `decide`, and serialize for one admitted transfer, in the Soroban test environment.

| Scenario | Entries before → after | CPU instructions | Memory bytes | % of 100M CPU budget |
|---|---:|---:|---:|---:|
| `empty` | 0 → 1 | 18,875 | 1,549 | 0.02 % |
| `clustered_recent_896` | 896 → 897 | 5,228,954 | 6,732,301 | 5.23 % |
| `sparse_partly_expired_896` | 896 → 786 | 5,683,832 | 7,487,989 | 5.68 % |
| `sparse_all_live_896` | 896 → 897 | 5,228,954 | 6,732,301 | 5.23 % |
| `max_length_merge_theoretical` | 8,192 → 8,192 | 167,193,258 | 539,887,541 | 167.19 % |

Cost is linear in the number of persisted entries; time spacing matters only through how many entries prune drops (the expired prefix adds ~9 %). A window that fits on-chain (≤ ~910 entries) stays near 5–6 % of the CPU budget. The `MAX_WINDOW_ENTRIES` row would exceed both the CPU budget and the entry-size limit, so it is unreachable on a real network; there the authorization fails closed. Deployment guidance: keep `window_secs` × the agent's peak distinct-second spend rate well under ~900 entries, or the account will stop admitting spends until entries expire or the admin calls `reset_window`.

## What to monitor

Every guard entry has its own TTL, and the contract **cannot** read it: Soroban exposes no host
function that returns an entry's remaining TTL to contract logic, so the guard cannot alert on
its own rent or extend itself in the background (see [SPEC §9.5](../SPEC.md#95-persistent-storage-ttl-liveness)).
Monitoring is therefore an off-chain operator responsibility. The keys are fixed and their exact
ScVal encodings are checked into [`tools/agent-tx/guard-storage-keys.json`](../tools/agent-tx/guard-storage-keys.json)
(regenerated by a test whenever the `DataKey` enum changes).

| Key | Storage | Low TTL means | Renewal action |
|---|---|---|---|
| `Initialized`, `Admin`, `PendingAdmin`, `AgentPubkey`, `PolicyVersion` | instance | The whole contract instance is near archival: **every** entrypoint, including admin recovery, fails until it is restored. Individual instance keys have no separate TTL. | Any successful contract call that writes instance state (`initialize`, policy change, rotation) extends the instance entry to the maximum. Restore and extend the instance explicitly if it is already archived. |
| `Policy` | persistent | Agent authorization fails before a decision can be read; admin reads and policy edits cannot run until restoration. Funds are not lost — the SAC balance is a separate ledger entry. | Successful `set_policy` / `pause` / `revoke_policy` writes extend it; otherwise the next successful read once remaining TTL is below half of maximum. |
| `Window` | persistent | Spend accounting is unavailable, so admissions fail closed. After restoration the accumulated window is intact. | Successful admitted transfers and `heartbeat` extend it (the window is written on admission); otherwise a read refresh. |
| `LastHeartbeat` | persistent | The dead-man clock's stored timestamp is unavailable; the account fails closed until restored. Restoration does **not** clear an elapsed grace. | `heartbeat` and `unfreeze` extend it. |
| `AdminFrozen` | persistent | The freeze flag is unreadable, so authorization fails closed; an unfreeze cannot be processed until restoration. | `freeze` / `unfreeze` extend it. |
| `AutoFrozenAt` | persistent | The recorded expiry marker is unreadable; enforcement is unaffected because the deadline is derived from `LastHeartbeat`, but telemetry loses the marker. | `refresh_deadman` extends it when it records an expiry. |
| `PolicyRevision` | persistent | The revision join key used by telemetry is unreadable; policy writes fail until restoration. | Any `set_policy`, `revoke_policy`, `pause`/`resume` that flips the flag, or `increase_window_cap`. |

**Alert before the half-life, not at expiry.** A successful read only refreshes an entry when
its remaining TTL is already below half of `max_ttl()` ([SPEC §9.5](../SPEC.md#95-persistent-storage-ttl-liveness)),
so a keeper that runs at half the maximum TTL keeps state alive with a full window of slack.
Using the 3,110,400-ledger maximum TTL from the rent baseline below (about 180 days at five-second
ledgers, about 17,280 ledgers per day):

| Remaining TTL | Approximate remaining time | Action |
|---|---|---|
| > 1,555,200 ledgers | > 90 days | Healthy. |
| 1,555,200 ledgers (half of maximum) | ~90 days | Schedule the next keeper run; a read from here refreshes to maximum. |
| 518,400 ledgers | ~30 days | Page the operator. Fund the fee payer and run the renewal now. |
| 120,960 ledgers | ~7 days | Incident: assume the next transaction may fail. Fund restoration and rehearse it. |
| 0 | archived | Restore the entry before any guard call can succeed; see below. |

## Verifying remaining TTL

Read the entries off-chain with RPC `getLedgerEntries`, which returns `liveUntilLedgerSeq` for
each entry it finds (the contract itself has no equivalent read):

```bash
# Keys are the base64-encoded ScVal XDR for the DataKey variants in
# tools/agent-tx/guard-storage-keys.json (that file records the hex form).
curl -s https://soroban-testnet.stellar.org -H 'content-type: application/json' -d '{
  "jsonrpc": "2.0", "id": 1, "method": "getLedgerEntries",
  "params": { "keys": ["<BASE64_SCVAL_KEY>", "<BASE64_SCVAL_KEY>"] }
}'
# → result.entries[].liveUntilLedgerSeq, and result.latestLedger
# → remaining = liveUntilLedgerSeq - latestLedger
```

Query the **instance** entry (the contract's ledger key with `LedgerEntryType.contractData` and
`SCVal::LedgerKeyContractInstance`) separately from the persistent keys above: an archived
instance takes the whole contract offline even when every persistent key is healthy. Compare
`liveUntilLedgerSeq` against the current ledger from the same response, not against a cached
sequence number.

The renewal for a healthy-but-aging key is simply to touch it: an admitted transfer or a
`heartbeat` extends `Window` and `LastHeartbeat`, and an admin read (`status`, `policy`) that
crosses the half-life threshold extends what it reads. If nothing is touching the key and the
alert fires, either schedule an explicit TTL extension from the admin account before the
half-life or fund a keeper that performs one of those calls; a `send=no` simulation never
persists the extension.

## Underfunded extension and expiry

If the transaction's fee payer cannot cover the resource fee, including rent for a TTL extension, the transaction fails and the extension does not take effect. The stored key keeps its prior TTL. If no later successful write or TTL extension occurs before that TTL reaches zero, the persistent entry is archived. A later transaction must include it in a restore footprint before contract code can read it; current RPC simulation normally adds archived entries automatically. If restoration cannot be funded, or an archived entry is omitted from the footprint, that transaction fails before the guard can authorize a spend. A successful read refreshes the restored entry's TTL as described in [SPEC §9.5](../SPEC.md#95-persistent-storage-ttl-liveness). This is the behavior investigated by [issue #43: prove Window/Policy cannot silently expire mid-window](https://github.com/Stellar-Agent-Guard/stellar-agent-guard-contracts/issues/43).

Operators should keep the configured fee payer funded, monitor successful guard writes, and restore archived persistent state before relying on an account whose keys have expired. Read Stellar's [state archival guide](https://developers.stellar.org/docs/learn/fundamentals/contract-development/storage/state-archival) for the network restoration flow.
