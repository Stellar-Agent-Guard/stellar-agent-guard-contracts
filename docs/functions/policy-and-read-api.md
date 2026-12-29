# Policy management and read API

This page covers public `PolicyEngine` entry points that do not have a
dedicated function page. Admin operations require the configured admin's
authorization; read and preflight operations are permissionless.

## Admin policy operations

### Increase the rolling-window cap

```rust
pub fn increase_window_cap(env: Env, new_cap: i128)
```

Raises the installed global window cap without resetting recorded spend. It
updates the policy and revision and emits `window_cap_increased`. It rejects a
missing policy, a non-increase, a cap below current spend, or an invalid
resulting policy.

### Manage recipients

```rust
pub fn add_recipient(env: Env, recipient: Address)
pub fn remove_recipient(env: Env, recipient: Address)
```

Adds or removes a recipient in the policy allowlist. Each operation updates the
policy revision and emits the corresponding policy event; neither resets the
rolling spend window.

### Revoke the policy

```rust
pub fn revoke_policy(env: Env)
```

Removes the installed policy and leaves the account default-deny. The policy
revision advances and a revocation event is emitted.

### Rotate the agent key

```rust
pub fn rotate_agent_key(env: Env, new_pubkey: BytesN<32>)
```

Replaces the Ed25519 public key used by the custom-account authorization path.
The new key must be nonzero; the update is admin-authorized and emits the key
rotation event.

### Agent-initiated stop and dead-man refresh

```rust
pub fn self_lock(env: Env)
pub fn refresh_deadman(env: Env)
```

`self_lock` sets the admin-frozen state as a capability-reducing emergency
stop; only the admin can later clear it with `unfreeze`. `refresh_deadman` is a
permissionless telemetry helper: when the DMS grace has elapsed and
`AutoFrozenAt` is unset, it records that already-true expiry once as
`AutoFrozenAt` and emits `dms_auto_frozen`. It never rewrites or clears the
latch, does not refresh the heartbeat, and does not unfreeze the account; later
heartbeats and unfreezes do not reset it.

## Policy and status reads

```rust
pub fn policy(env: Env) -> Option<PolicyConfig>
pub fn policy_version(env: Env) -> u32
pub fn policy_hash(env: Env) -> BytesN<32>
pub fn validate_policy(env: Env, config: PolicyConfig) -> ValidationOutcome
pub fn dry_run_set_policy(env: Env, config: PolicyConfig) -> ValidationOutcome
pub fn dms_health(env: Env) -> crate::types::DmsHealthStatus
pub fn status(env: Env) -> Status
pub fn status_at(env: Env, as_of: u64) -> Status
pub fn window_consumption(env: Env) -> WindowConsumption
```

These permissionless reads expose the installed policy, its format version and
canonical hash, policy-validation results, DMS health, operational status, and
the current rolling-window total. `status_at` evaluates time-based status at
the supplied timestamp. Persistent reads may refresh storage TTLs as described
in SPEC §9.5; they do not authorize a transfer or change the policy.

## Transfer preflight

```rust
pub fn check(env: Env, asset: Address, to: Address, amount: i128) -> CheckResult
pub fn check_detailed(
    env: Env,
    asset: Address,
    to: Address,
    amount: i128,
) -> CheckDetail
pub fn check_batch(
    env: Env,
    asset: Address,
    transfers: Vec<BatchTransfer>,
) -> BatchCheckResult
```

These permissionless entry points simulate the policy decision without
authorizing a host invocation or changing rolling-window spend. `check`
returns a single verdict, `check_detailed` also reports cap headroom, and
`check_batch` evaluates transfers in order against one local ledger copy.
Each publishes the decision event; persistent reads may refresh TTLs.
