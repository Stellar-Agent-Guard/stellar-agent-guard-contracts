# Incident Playbook

This playbook covers the operator actions for the account-level gates: pause,
admin freeze, dead-man freeze, and policy revocation. All admin functions
require `require_auth(Admin)` and never grant fund-moving power.

## Pause and resume

`paused` is a field in `PolicyConfig`. The admin can pause with `pause()` and
resume with `resume()` (issue #290), or with `set_policy` carrying
`paused: true|false` (issue #289).

**Chosen behavior (pinned by issue #571): pause and resume preserve the
rolling spend history.** Both entry points leave the rolling window and the
dead-man-switch clock untouched. Therefore:

1. Spend recorded before the pause remains counted after pause and after
   resume.
2. After resume, the cap still binds against the preserved total; the agent
   does not get a fresh `window_cap`.
3. While `paused: true`, every authorization is blocked with `Paused`,
   including heartbeats and asset transfers.

Only a first install (no policy stored, including an install after
`revoke_policy`) starts from an empty window and a fresh dead-man grace. Use
`reset_window()` when an explicit budget reset is intended.

### Procedure

1. Pause: call `pause()` (preferred) or `set_policy` with `paused: true`.
2. Confirm `status().has_policy == true` and that agent transfers fail with
   `Paused` (`auth_checked, blocked, paused` event).
3. Investigate and remediate off-chain. Ledger time keeps advancing while
   paused; entries expire by their own timestamps as usual.
4. Resume: call `resume()` (preferred) or `set_policy` with `paused: false`
   and the reviewed config. The preserved window still binds.
5. Verify with an allowed small transfer (`auth_checked, allowed`) that fits
   the remaining headroom.

## Admin freeze and unfreeze

- `freeze()` sets `AdminFrozen = true` immediately. It blocks every call,
  including heartbeats, and is independent of pause.
- `unfreeze()` clears `AdminFrozen` and sets `LastHeartbeat = now`. It is the
  reversal path for both admin freeze and dead-man expiry.

## Dead-man switch expiry

- Trigger: `dms_grace_secs > 0` and `now - LastHeartbeat > dms_grace_secs`.
- Blocked with `HeartbeatExpired`; heartbeats cannot self-revive after expiry.
- Recovery: admin `unfreeze()`, then the agent sends a fresh `heartbeat()`.
  The rolling window is not reset by `unfreeze`; spend history remains and
  continues to expire by its own timestamps.

## Policy revocation

`revoke_policy()` removes the policy and the rolling window. The account is
default-deny (`NoPolicy`) until the admin installs a new policy with
`set_policy`.

## Fixtures and verification

The replay scenarios for pause/resume, malformed amounts, and long inactive
intervals are indexed in [`tests/fixtures/index.json`](../tests/fixtures/index.json)
and documented in [`tests/fixtures/README.md`](../tests/fixtures/README.md).
