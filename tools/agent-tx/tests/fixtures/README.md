# `simulateTransaction` fixtures

`result` objects in the shape live soroban-rpc returns for a failed simulation:
`error` is a string and `events` is a top-level array of base64
`DiagnosticEvent` XDR.

They are **reconstructions**, not raw captures: the text and events follow the
verbatim capture in
[`docs/functions/check-auth.md`](../../../../docs/functions/check-auth.md#surface-1--simulation-the-reason-is-fully-visible),
re-encoded with the test contract IDs and with the `fn_call` data (payload,
signature) dropped.

| File | Case |
|---|---|
| `sim-blocked-live.json` | The guard blocked the call: `event_auth_checked, blocked, heartbeat_expired`. |
| `sim-rejected-live.json` | Authentication failed before the policy ran, so no guard event exists. Not a policy block. |
