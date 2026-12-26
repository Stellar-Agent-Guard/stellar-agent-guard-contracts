# heartbeat

Agent liveness signal. Records the current time as the last heartbeat, keeping the account alive past the dead-man switch grace period.

## Signature

```rust
pub fn heartbeat(env: Env)
```

## Auth placement

`require_auth(env.current_contract_address())` — this is a self-call. The host routes it through `__check_auth`, which verifies the registered agent's Ed25519 signature. Only the agent can heartbeat.

## Behavior

1. Records `LastHeartbeat = now` (current ledger timestamp) in persistent storage.
2. Emits `EventHeartbeat` with `at: now`.

## Why it routes through `__check_auth`

`heartbeat` does `require_auth` on the contract itself. Since the contract is a custom account, the host invokes `__check_auth` to verify the authorization. This means:

- The agent's Ed25519 signature is verified.
- All account-level gates are evaluated: no policy, admin freeze (including an agent `self_lock`), dead-man switch, pause, active window.
- A heartbeat arriving after the grace window expired is **rejected** — silence cannot self-revive.
- A heartbeat while admin-frozen is **rejected**.

This is the precise freeze/reversal boundary: the only way to revive a frozen account is the admin's `unfreeze()`.

## Example

The `stellar` CLI cannot invoke `heartbeat` directly because it cannot sign Soroban auth entries whose address is a contract. Use the `agent-tx` submission helper instead, passing the agent secret from a file or stdin so the seed never appears on the command line:

```bash
cargo build --release --manifest-path tools/agent-tx/Cargo.toml

# Option 1: read the seed from a file containing only the S... seed.
./tools/agent-tx/target/release/agent-tx heartbeat \
  --guard <GUARD_CONTRACT_ID> \
  --agent-secret-file /path/to/agent.secret

# Option 2: read the seed from stdin without echoing it.
read -rsp "Agent secret seed: " AGENT_SECRET; echo
printf '%s' "$AGENT_SECRET" | ./tools/agent-tx/target/release/agent-tx heartbeat \
  --guard <GUARD_CONTRACT_ID> \
  --agent-secret-file -
```

`--agent-secret-file <path>` reads the seed from the named file (trailing whitespace is trimmed). `--agent-secret-file -` reads it from stdin. The `AGENT_SECRET` environment variable is also supported for automation; avoid passing `--agent-secret S...` directly because the seed is visible in process listings and shell history.

> **Warning:** If you copied a secret seed that was ever published in an earlier version of this page, rotate that agent key now and treat it as compromised. Anyone who saw the seed can sign as the agent until the admin runs `rotate_agent_key` (see [Key rotation](../key-rotation.md)). Never paste a real seed into documentation, issues, or logs.

## Edge cases

### Heartbeat after grace expires

`dms_grace_secs` is measured in **seconds** and is **inclusive** at the boundary:
- **Fresh (allowed):** `now - last_heartbeat <= dms_grace_secs` (including `now - last_heartbeat == dms_grace_secs`).
- **Stale (blocked):** `now - last_heartbeat > dms_grace_secs` — the heartbeat is blocked with `HeartbeatExpired`. The agent cannot revive itself — only the admin's `unfreeze()` can.

### Heartbeat while admin-frozen

If `AdminFrozen` is set, the heartbeat is blocked with `AdminFrozen`. Again, only `unfreeze()` can clear this.

### Heartbeat with no policy

If no policy is installed, the account is default-deny and the heartbeat is blocked with `NoPolicy`.

## Storage keys touched

| Key | Type | Action |
|---|---|---|
| `LastHeartbeat` | `u64` | Set to now |

## See also

- [Dead-Man Switch](../concepts/dead-man-switch.md) — the full mechanism
- [freeze / unfreeze](freeze-unfreeze.md) — admin freeze and reversal
