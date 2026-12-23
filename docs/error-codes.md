# Error code compatibility reference

This is the stable lookup table for decoding a contract failure. A failed
simulation or transaction reports `Error(Contract, #N)`; `N` is the
discriminant below. The symbol is the `reason()` string that `auth_checked`
events and `check()` results use.

**Compatibility rule.** Discriminants are frozen once released. A variant is
never renumbered, repurposed or deleted; new variants take the next free
number in their group. Numbers are intentionally not contiguous (groups: 1-6
lifecycle and input, 10-14 account state, 20-33 policy decisions). The
discriminant order in the table is the source order of `pub enum Error` in
`src/types.rs`.

Per-seat guidance (agent, operator, auditor) for each reason lives in the
[reason glossary](reason-glossary.md). The table below is the short
operator-facing meaning only.

A test (`tests/error_code_doc.rs`) fails if this table and the `Error` enum
(as pinned by `tests/snapshots/abi_snapshot.txt`) disagree on any code,
variant name or symbol, or if a public error is missing or listed twice.

| Code | Variant | Symbol | Operator meaning |
|---|---|---|---|
| 1 | `Unauthorized` | `unauthorized` | Reserved. A wrong key surfaces as a host signature abort, not this code. |
| 2 | `AlreadyInitialized` | `already_initialized` | `initialize` was called on an account that is already set up. |
| 3 | `NotInitialized` | `not_initialized` | The account has no admin or agent key yet; initialize it first. |
| 4 | `InvalidConfig` | `invalid_config` | The submitted policy or setting failed validation and was refused. |
| 5 | `InvalidAmount` | `invalid_amount` | A zero or negative amount reached the guard; a caller bug, not a limit. |
| 6 | `NoPendingAdmin` | `no_pending_admin` | An admin rotation was accepted or cancelled with none proposed. |
| 10 | `AdminFrozen` | `admin_frozen` | The account is frozen; admin and agent actions are blocked until cleared. |
| 11 | `HeartbeatExpired` | `heartbeat_expired` | The dead-man switch fired; the agent missed its heartbeat grace window. |
| 12 | `NoPolicy` | `no_policy` | No policy is installed; default-deny applies. |
| 13 | `Paused` | `paused` | The operator paused the agent. |
| 14 | `OutsideActiveWindow` | `outside_active_window` | The request is outside the policy's allowed time-of-day window. |
| 20 | `AssetNotAllowed` | `asset_not_allowed` | The asset is not on the policy allowlist. |
| 21 | `RecipientNotAllowed` | `recipient_not_allowed` | The recipient is not on the policy allowlist. |
| 22 | `PerTxCapExceeded` | `per_tx_cap_exceeded` | A single transfer exceeds the per-transaction cap. |
| 23 | `WindowCapExceeded` | `window_cap_exceeded` | The rolling-window spend cap would be exceeded. |
| 24 | `ProtocolNotAllowed` | `protocol_not_allowed` | The target protocol contract is not allowlisted. |
| 25 | `FunctionNotAllowed` | `function_not_allowed` | The protocol function is not allowlisted. |
| 32 | `AssetFnNotAllowed` | `asset_fn_not_allowed` | The asset function used is not a supported SAC transfer function. |
| 26 | `UnknownContract` | `unknown_contract` | The contract is unknown to the policy; unknown contracts are denied. |
| 27 | `SelfFunctionNotAllowed` | `self_function_not_allowed` | A guard self-call outside the fixed [SPEC §6.1](../SPEC.md#61-self-calls) allowlist (`heartbeat`, `self_lock`) was attempted. |
| 28 | `CreateContractNotAllowed` | `create_contract_not_allowed` | Contract creation is never authorized by this account. |
| 29 | `RecipientBlocked` | `recipient_blocked` | The recipient is on the policy blocklist. |
| 30 | `ProtocolCallRateExceeded` | `protocol_call_rate_exceeded` | The protocol call rate limit in the rolling window is exhausted. |
| 31 | `DecisionInvariantViolation` | `decision_invariant_violation` | Internal guard for impossible verdict data; report it as a bug. |
| 33 | `TooManyAuthContexts` | `too_many_auth_contexts` | The authorization batch has more contexts than the guard allows. |
