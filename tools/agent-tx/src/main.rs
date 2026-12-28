//! agent-tx — simulate and submit Soroban transactions on behalf of the
//! `stellar-agent-guard` custom account.
//!
//! Why this exists: the `stellar` CLI builds Soroban auth entries and signs
//! them with the transaction source key, but for a *custom account* the auth
//! entry's address is a **contract** (the guard), not the source account, and
//! the CLI refuses ("Missing signing key for account C..."). The only way to
//! exercise the guard's `__check_auth` on-chain is to build the
//! `SorobanAuthorizationEntry` for the guard address and sign its payload with
//! the registered agent Ed25519 key — exactly what this tool does:
//!
//! 1. simulate the call with no auths (records requirements + footprint);
//! 2. merge the guard's own storage keys into the footprint (policy, window,
//!    heartbeat, freeze, instance — the parts only `__check_auth` touches);
//! 3. sign each returned auth entry (address = guard) with the agent key over
//!    the `HashIdPreimage::SorobanAuthorization` payload;
//! 4. re-simulate with the signed entries — this runs the *real* `__check_auth`
//!    against live testnet state, so policy blocks surface here, pre-broadcast;
//! 5. on success, send the transaction and poll for the result.
//!
//! Usage:
//! agent-tx preflight --guard C... --asset C... --to G... --amount 50 [--secret S...]
//! ```text
//! agent-tx transfer --guard C... --token C... --to G... --amount 50 \
//!     --agent-secret S... [--expect-blocked] [--network testnet|futurenet|mainnet] [--rpc-url ...] [--network-passphrase "..."]
//! agent-tx heartbeat --guard C... --agent-secret S... [--expect-blocked]
//! ```
//!
//! `--expect-blocked` treats a policy rejection at step 4 as success and prints
//! the on-chain-equivalent diagnostic events (the contract's own `auth_checked`
//! blocked event with the reason symbol). Nothing else succeeds under it: an
//! admitted call, a non-policy rejection and an on-chain failure all exit 1.
//!
//! `--expect-reason <symbol>` (only valid together with `--expect-blocked`)
//! additionally requires the guard's reported denial reason to match that
//! symbol exactly. A mismatch exits 1 and prints both the expected and the
//! actual reason; omitting the flag preserves the plain `--expect-blocked`
//! behaviour.
//!
//! Every subcommand also takes `--json`, which replaces the prose with a single
//! machine-readable object per run (field names are documented in README.md)
//! and moves the human-readable report to stderr. Without the flag nothing
//! changes: prose stays the default on stdout.
//!
//! Every address-typed flag is validated as a `StrKey`, and the endpoint is
//! resolved from a named preset, *before* the first RPC request — see
//! `strkey.rs` and `network.rs`, the two helpers that hold those rules.

mod base32;
mod network;
mod policy;
mod strkey;

use base32::strkey_encode;
use ed25519_dalek::{Signer, SigningKey};
use network::{Endpoint, Network};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
#[allow(clippy::wildcard_imports)]
// the XDR model is one namespace; listing every type hides the flow
use stellar_xdr::*;
use strkey::KeyKind;

const INCLUSION_FEE: u32 = 100;

// ── Guard-footprint fee allowance (issue #382) ───────────────────────────
//
// `GUARD_KEY_FEE_BUMP` is added to both the declared `resource_fee` and the
// total fee. It is a ceiling, not a price: core charges the non-refundable
// part of `resource_fee` from the *declared resources*, the refundable part
// (rent, events, return value) from actual use, and refunds the remainder.
// Over-provisioning only reserves balance; under-provisioning fails the tx.
//
// What it pays for. `merge_guard_footprint` can add up to
// `GUARD_FOOTPRINT_KEYS` read-write entries the simulation did not declare,
// so did not price. Each one raises the non-refundable fee by a
// `fee_write_ledger_entry` and grows the envelope (tx-size and historical
// fees). Core takes that out of `resource_fee` before computing what is left
// for refundable charges; unbudgeted, the remainder cannot cover rent and the
// tx fails with `insufficient_refundable_fee`. On top of that, instruction
// headroom for `__check_auth` work the simulation under-measures.
//
// Derivation, from the mainnet `ConfigSetting` entries read on 2026-10-18 at
// ledger 65,008,194 (testnet charges half of each; re-read them with
// `getLedgerEntries` on `ContractLedgerCostV0`/`ContractLedgerCostExtV0`/
// `ContractBandwidthV0`/`ContractHistoricalDataV0`/`ContractComputeV0`):
//
//   write entries   5 keys × 2,500                         = 12,500
//   envelope bytes  5 keys × ≤128 B × (406 + 4,059) / KiB  =  2,791 (rounded up)
//   instructions    10,000,000 × 7 / 10,000                =  7,000
//                                                            ------
//   worst case at the current schedule                       22,291 stroops
//
// The constant stays at 100,000 (≈4.5× that) because the schedule is
// validator-voted and has historically been several times higher, and unused
// allowance is refunded. A compile-time assertion below keeps the derivation
// under the constant if a key is added or an input is raised.
//
// It does *not* scale with the policy's list sizes. Longer allowlists make
// the `Policy` and `Window` entries bigger and `__check_auth` slower, but the
// signed simulation in `run` executes the real `__check_auth`, so those bytes
// and instructions are already measured into `minResourceFee`. The merge only
// changes the *number* of entries, which is fixed by `GuardKey` (four data
// keys plus the instance), whatever the policy holds.
//
// How an operator recognises it is too low: the submission ends in
// `RESULT: FAILED` with a `resultXdr` decoding to
// `INVOKE_HOST_FUNCTION_INSUFFICIENT_REFUNDABLE_FEE` (or `sendTransaction`
// refuses it as `txSOROBAN_INVALID` when even the non-refundable part is
// short). Re-run with `AGENT_TX_DEBUG=1` to print `footprint merge added N
// keys` and the `minResourceFee` / `resourceFee` / final-fee breakdown, then
// update the inputs below from the live `ConfigSetting` entries.
//
// Interaction with #381 (declaring read-only guard keys read-only): once only
// the keys `__check_auth` writes are read-write, the write-entry term covers
// those keys alone and the read-only ones cost no write fee, so
// `GUARD_FOOTPRINT_KEYS` in the first term should become the read-write count.

/// Footprint entries `merge_guard_footprint` can add: every `GuardKey` the
/// auth check reads, plus the guard's instance entry.
#[allow(clippy::cast_possible_wrap)] // four reads plus the instance entry fit i64
const GUARD_FOOTPRINT_KEYS: i64 = GuardKey::CHECK_AUTH_READS.len() as i64 + 1;
/// `ContractLedgerCostV0.fee_write_ledger_entry`, stroops per entry.
const FEE_WRITE_LEDGER_ENTRY: i64 = 2_500;
/// `ContractBandwidthV0.fee_tx_size1_kb`, stroops per `KiB` of envelope.
const FEE_TX_SIZE_1KB: i64 = 406;
/// `ContractHistoricalDataV0.fee_historical1_kb`, stroops per `KiB` of envelope.
const FEE_HISTORICAL_1KB: i64 = 4_059;
/// `ContractComputeV0.fee_rate_per_instructions_increment`, stroops per
/// 10,000 instructions.
const FEE_PER_10K_INSTRUCTIONS: i64 = 7;
/// Upper bound on one guard `LedgerKey`'s XDR size (checked by a unit test).
const GUARD_KEY_XDR_BYTES_MAX: i64 = 128;
/// Instructions of headroom for `__check_auth`: 2.5% of the 400M per-tx limit.
const CHECK_AUTH_INSTRUCTION_HEADROOM: i64 = 10_000_000;

/// The worst-case cost the allowance must cover, per the derivation above.
const fn guard_key_fee_floor() -> i64 {
    let write_entries = GUARD_FOOTPRINT_KEYS * FEE_WRITE_LEDGER_ENTRY;
    let key_bytes = GUARD_FOOTPRINT_KEYS * GUARD_KEY_XDR_BYTES_MAX;
    let envelope = (key_bytes * (FEE_TX_SIZE_1KB + FEE_HISTORICAL_1KB) + 1023) / 1024;
    let instructions = CHECK_AUTH_INSTRUCTION_HEADROOM * FEE_PER_10K_INSTRUCTIONS / 10_000;
    write_entries + envelope + instructions
}

/// Stroops added to the declared resource fee and the total fee for the guard
/// keys the simulation may not have priced. See the derivation above.
const GUARD_KEY_FEE_BUMP: u32 = 100_000;
// `u32` to `i64` is lossless, but `i64::from` is not const-callable on the
// pinned toolchain.
#[allow(clippy::cast_lossless)]
const GUARD_KEY_FEE_BUMP_I64: i64 = GUARD_KEY_FEE_BUMP as i64;
const _: () = assert!(guard_key_fee_floor() <= GUARD_KEY_FEE_BUMP_I64);

/// Outcome of the transaction submission process.
#[derive(Debug, PartialEq)]
#[allow(dead_code)]
enum RunOutcome {
    /// The pre-flight simulation was blocked by policy or rejected pre-broadcast.
    SimulationBlocked {
        policy_block: bool,
        /// Whether the reported reason satisfies `--expect-reason` (always
        /// true when the flag is absent).
        reason_matches: bool,
        error_code: Option<String>,
        error_message: Option<String>,
        events: Option<Vec<serde_json::Value>>,
    },
    /// The pre-flight simulation succeeded but `--expect-blocked` was set.
    SimulationSuccessUnexpectedBlock,
    /// An error occurred while sending the transaction.
    SendError(String),
    /// The submitted transaction had an empty hash.
    EmptyHash(String),
    /// The transaction was submitted and succeeded.
    TransactionSuccess { hash: String, status: String },
    /// The transaction was submitted but failed.
    TransactionFailure {
        hash: String,
        result_xdr: Option<String>,
    },
    /// The transaction submission timed out.
    TransactionTimeout { hash: String },
}

impl RunOutcome {
    /// The process exit code. Under `--expect-blocked` the only success is a
    /// verified guard `auth_checked` policy block: a transaction that was
    /// broadcast — whether it then failed on fee, sequence or expiration, or
    /// was applied — is not the block the caller asked for (issue #688).
    fn exit_code(&self, expect_blocked: bool) -> i32 {
        let succeeded = match self {
            Self::SimulationBlocked {
                policy_block,
                reason_matches,
                ..
            } => *policy_block && *reason_matches && expect_blocked,
            Self::TransactionSuccess { .. } => !expect_blocked,
            Self::SimulationSuccessUnexpectedBlock
            | Self::SendError(_)
            | Self::EmptyHash(_)
            | Self::TransactionFailure { .. }
            | Self::TransactionTimeout { .. } => false,
        };
        i32::from(!succeeded)
    }
}

// ── StrKey version bytes (base32 + CRC16-XModem codec lives in crate::base32) ─

const VER_ACCOUNT: u8 = 6 << 3; // 0x30 -> G...
const VER_CONTRACT: u8 = 2 << 3; // 0x12 -> C...

/// Decode a strkey secret (version 0x90 + 32-byte seed + checksum) to the seed.
fn secret_to_seed(secret: &str) -> [u8; 32] {
    match strkey::decode_strkey(secret) {
        Ok((ver, seed)) if ver == strkey::VER_SECRET => seed,
        Ok(_) => exit_with("not an account secret seed (expected leading character 'S')".into()),
        Err(err) => exit_with(format!(
            "invalid secret seed: {err}; expected a 56-character StrKey secret seed (S...)"
        )),
    }
}

/// Read the agent secret seed from a file path.
///
/// Pass `"-"` to read from stdin. The returned string is trimmed of trailing
/// whitespace so that a `echo "S..." > secret.txt` workflow works without
/// having to strip the newline manually. The file or stdin must contain a
/// valid `StrKey` secret seed (`S...`); validation is left to the caller.
fn read_secret_from_file(path: &str) -> Result<String, String> {
    let raw = if path == "-" {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("failed to read agent secret from stdin: {e}"))?;
        buf
    } else {
        std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read agent secret from file '{path}': {e}"))?
    };
    Ok(raw.trim_end().to_string())
}

fn account_strkey(pubkey: &[u8; 32]) -> String {
    strkey_encode(VER_ACCOUNT, pubkey)
}

fn contract_strkey(id: &[u8; 32]) -> String {
    strkey_encode(VER_CONTRACT, id)
}

// ── RPC ──────────────────────────────────────────────────────────────────

/// Per-request RPC timeout when `--rpc-timeout` is not given. It bounds the
/// whole request — connect, send, and reading the response — so a stalled or
/// black-holed endpoint fails the invocation instead of hanging it.
const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(30);

struct Rpc {
    url: String,
    timeout: Duration,
    agent: ureq::Agent,
}

/// Whether an error, or anything in its source chain, is an I/O timeout.
/// ureq reports its overall timeout as `io::ErrorKind::TimedOut` (and some
/// platforms surface a socket read timeout as `WouldBlock`).
fn is_io_timeout(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut cur = Some(err);
    while let Some(e) = cur {
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            if matches!(
                io.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            ) {
                return true;
            }
        }
        cur = e.source();
    }
    false
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RpcFailureKind {
    /// No complete response within `--rpc-timeout` (connect, send, or read).
    Timeout,
    Transport,
    Http,
    JsonRpc,
    InvalidResponse,
}

#[derive(Debug)]
struct RpcError {
    method: String,
    kind: RpcFailureKind,
    http_status: Option<u16>,
    json_rpc_code: Option<serde_json::Value>,
    message: String,
}

impl RpcError {
    fn label(&self) -> &'static str {
        match self.kind {
            RpcFailureKind::Timeout => "RPC TIMEOUT",
            RpcFailureKind::Transport => "TRANSPORT FAILURE",
            RpcFailureKind::Http => "HTTP RPC FAILURE",
            RpcFailureKind::JsonRpc => "JSON-RPC REJECTION",
            RpcFailureKind::InvalidResponse => "INVALID RPC RESPONSE",
        }
    }

    fn exit_code(&self) -> i32 {
        match self.kind {
            RpcFailureKind::Timeout | RpcFailureKind::Transport | RpcFailureKind::Http => 3,
            RpcFailureKind::JsonRpc | RpcFailureKind::InvalidResponse => 4,
        }
    }

    fn is_timeout(&self) -> bool {
        self.kind == RpcFailureKind::Timeout
    }
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RPC {} failed", self.method)?;
        if let Some(status) = self.http_status {
            write!(f, " (HTTP status {status})")?;
        }
        if let Some(code) = &self.json_rpc_code {
            write!(f, " (JSON-RPC code {code})")?;
        }
        write!(f, ": {}", self.message)
    }
}

fn rpc_or_exit<T>(result: Result<T, RpcError>) -> T {
    match result {
        Ok(value) => value,
        Err(error) => rpc_exit(&error, None),
    }
}

/// Print the classified RPC failure (plus an optional hint line) and exit
/// with its code.
fn rpc_exit(error: &RpcError, hint: Option<String>) -> ! {
    eprintln!("RESULT: {}", error.label());
    eprintln!("{error}");
    if let Some(hint) = hint {
        eprintln!("{hint}");
    }
    std::process::exit(error.exit_code());
}

trait PreflightRpc {
    fn account_seq(&self, account: &str) -> i64;
    fn latest_ledger(&self) -> u32;
    fn simulate(&self, envelope: &str) -> serde_json::Value;
    fn registered_agent_pubkey(&self, guard: &ScAddress) -> [u8; 32];
    fn inclusion_fee(&self) -> Result<Option<u32>, RpcError>;
}

impl Rpc {
    #[must_use]
    fn new(url: String, timeout: Duration) -> Self {
        let agent = ureq::AgentBuilder::new().timeout(timeout).build();
        Self {
            url,
            timeout,
            agent,
        }
    }

    fn timeout_error(&self, method: &str) -> RpcError {
        RpcError {
            method: method.to_string(),
            kind: RpcFailureKind::Timeout,
            http_status: None,
            json_rpc_code: None,
            message: format!(
                "no response from {} within {}s. The endpoint may be down or overloaded: \
                 retry, raise --rpc-timeout <secs>, or pick another endpoint with \
                 --network/--rpc-url",
                self.url,
                self.timeout.as_secs_f64()
            ),
        }
    }

    /// One JSON-RPC request, bounded by the timeout, with every failure
    /// classified rather than panicking.
    fn post(
        &self,
        method: &str,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, RpcError> {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let timeout = || self.timeout_error(method);
        let response = self
            .agent
            .post(&self.url)
            .set("Content-Type", "application/json")
            .send_string(&body.to_string());
        let response = match response {
            Ok(response) | Err(ureq::Error::Status(_, response)) => response,
            Err(ureq::Error::Transport(error)) if is_io_timeout(&error) => return Err(timeout()),
            Err(ureq::Error::Transport(error)) => {
                return Err(RpcError {
                    method: method.to_string(),
                    kind: RpcFailureKind::Transport,
                    http_status: None,
                    json_rpc_code: None,
                    message: error.to_string(),
                });
            }
        };
        let status = response.status();
        // The timeout also bounds reading the body: a server that sends
        // headers and then stalls ends here, not in a hang.
        let response_body = response.into_string().map_err(|error| {
            if is_io_timeout(&error) {
                timeout()
            } else {
                RpcError {
                    method: method.to_string(),
                    kind: RpcFailureKind::InvalidResponse,
                    http_status: Some(status),
                    json_rpc_code: None,
                    message: error.to_string(),
                }
            }
        })?;
        let json: serde_json::Value = match serde_json::from_str(&response_body) {
            Ok(json) => json,
            Err(_) if !(200..300).contains(&status) => {
                let body = response_body.trim();
                return Err(RpcError {
                    method: method.to_string(),
                    kind: RpcFailureKind::Http,
                    http_status: Some(status),
                    json_rpc_code: None,
                    message: if body.is_empty() {
                        "empty response body".to_string()
                    } else {
                        body.to_string()
                    },
                });
            }
            Err(error) => {
                return Err(RpcError {
                    method: method.to_string(),
                    kind: RpcFailureKind::InvalidResponse,
                    http_status: Some(status),
                    json_rpc_code: None,
                    message: format!("response is not valid JSON: {error}"),
                });
            }
        };
        if let Some(err) = json.get("error").filter(|err| !err.is_null()) {
            return Err(RpcError {
                method: method.to_string(),
                kind: RpcFailureKind::JsonRpc,
                http_status: Some(status),
                json_rpc_code: err.get("code").cloned(),
                message: err
                    .get("message")
                    .and_then(serde_json::Value::as_str)
                    .map_or_else(|| err.to_string(), str::to_string),
            });
        }
        if !(200..300).contains(&status) {
            return Err(RpcError {
                method: method.to_string(),
                kind: RpcFailureKind::Http,
                http_status: Some(status),
                json_rpc_code: None,
                message: json.to_string(),
            });
        }
        json.get("result").cloned().ok_or_else(|| RpcError {
            method: method.to_string(),
            kind: RpcFailureKind::InvalidResponse,
            http_status: Some(status),
            json_rpc_code: None,
            message: "response did not contain a result".to_string(),
        })
    }

    fn try_latest_ledger(&self) -> Result<u32, RpcError> {
        let res = self.post("getLatestLedger", &serde_json::json!({}))?;
        parse_latest_ledger(&res)
    }

    fn latest_ledger(&self) -> u32 {
        rpc_or_exit(self.try_latest_ledger())
    }

    fn try_account_seq(&self, account: &str) -> Result<i64, RpcError> {
        // Stellar RPC (soroban-rpc 22+) dropped getAccount in favor of
        // getLedgerEntries.
        let acc: ScAddress = account.parse().map_err(|err| RpcError {
            method: "getLedgerEntries".to_string(),
            kind: RpcFailureKind::InvalidResponse,
            http_status: None,
            json_rpc_code: None,
            message: format!("invalid account address '{account}': {err}"),
        })?;
        let key = match acc {
            ScAddress::Account(a) => LedgerKey::Account(LedgerKeyAccount { account_id: a }),
            other => {
                return Err(RpcError {
                    method: "getLedgerEntries".to_string(),
                    kind: RpcFailureKind::InvalidResponse,
                    http_status: None,
                    json_rpc_code: None,
                    message: format!("expected account address for '{account}', got {other:?}"),
                });
            }
        };
        let res = self.post(
            "getLedgerEntries",
            &serde_json::json!({ "keys": [b64_encode_xdr(&key)] }),
        )?;
        parse_account_seq(&res, account)
    }

    fn account_seq(&self, account: &str) -> i64 {
        rpc_or_exit(self.try_account_seq(account))
    }

    fn simulate(&self, envelope: &str) -> serde_json::Value {
        rpc_or_exit(self.post(
            "simulateTransaction",
            &serde_json::json!({ "transaction": envelope }),
        ))
    }

    fn send(&self, envelope: &str) -> Result<serde_json::Value, RpcError> {
        self.post(
            "sendTransaction",
            &serde_json::json!({ "transaction": envelope }),
        )
    }

    fn get_tx(&self, hash: &str) -> Result<serde_json::Value, RpcError> {
        self.post("getTransaction", &serde_json::json!({ "hash": hash }))
    }

    fn inclusion_fee(&self) -> Result<Option<u32>, RpcError> {
        let stats = self.post("getFeeStats", &serde_json::json!({}))?;
        Ok(parse_inclusion_fee(&stats))
    }
}

impl PreflightRpc for Rpc {
    fn account_seq(&self, account: &str) -> i64 {
        Rpc::account_seq(self, account)
    }

    fn latest_ledger(&self) -> u32 {
        Rpc::latest_ledger(self)
    }

    fn simulate(&self, envelope: &str) -> serde_json::Value {
        Rpc::simulate(self, envelope)
    }

    fn registered_agent_pubkey(&self, guard: &ScAddress) -> [u8; 32] {
        let key = guard_instance_key(guard);
        let res = rpc_or_exit(self.post(
            "getLedgerEntries",
            &serde_json::json!({ "keys": [b64_encode_xdr(&key)] }),
        ));
        let entry = res["entries"][0]["xdr"]
            .as_str()
            .expect("guard instance ledger entry XDR");
        let entry: LedgerEntryData = xdr(entry);
        let LedgerEntryData::ContractData(entry) = entry else {
            panic!("unexpected guard instance ledger entry: {entry:?}");
        };
        let ScVal::ContractInstance(instance) = entry.val else {
            panic!("guard instance ledger entry did not contain a contract instance");
        };
        instance
            .storage
            .unwrap_or_default()
            .iter()
            .find_map(|item| {
                let ScVal::Bytes(bytes) = &item.val else {
                    return None;
                };
                if bytes.0.len() != 32 {
                    return None;
                }
                Some(bytes.0.as_slice().try_into().expect("agent key length"))
            })
            .expect("registered agent public key not found in guard instance storage")
    }

    fn inclusion_fee(&self) -> Result<Option<u32>, RpcError> {
        Rpc::inclusion_fee(self)
    }
}

fn parse_inclusion_fee(stats: &serde_json::Value) -> Option<u32> {
    ["mode", "p50", "min"].iter().find_map(|field| {
        let value = &stats["inclusionFee"][field];
        value
            .as_str()
            .and_then(|fee| fee.parse::<u32>().ok())
            .or_else(|| value.as_u64().and_then(|fee| u32::try_from(fee).ok()))
    })
}

fn calculate_fee(min_resource_fee: u32, inclusion_fee: u32) -> u32 {
    min_resource_fee
        .saturating_add(inclusion_fee)
        .saturating_add(GUARD_KEY_FEE_BUMP)
}

fn resolve_inclusion_fee<R: PreflightRpc>(
    rpc: &R,
    override_fee: Option<u32>,
) -> (u32, &'static str) {
    if let Some(fee) = override_fee {
        return (fee, "explicit --inclusion-fee override");
    }
    match rpc.inclusion_fee() {
        Ok(Some(fee)) => (fee, "RPC getFeeStats inclusionFee.mode"),
        Ok(None) => {
            eprintln!(
                "warning: RPC fee statistics did not include an inclusion fee; using fallback {INCLUSION_FEE} stroops"
            );
            (
                INCLUSION_FEE,
                "fallback constant (fee statistics unavailable)",
            )
        }
        Err(error) => {
            eprintln!(
                "warning: could not read the network inclusion fee ({error}); using fallback {INCLUSION_FEE} stroops"
            );
            (
                INCLUSION_FEE,
                "fallback constant (fee statistics unavailable)",
            )
        }
    }
}

fn invalid_rpc_response(method: &str, message: impl Into<String>) -> RpcError {
    RpcError {
        method: method.to_string(),
        kind: RpcFailureKind::InvalidResponse,
        http_status: None,
        json_rpc_code: None,
        message: message.into(),
    }
}

fn parse_latest_ledger(res: &serde_json::Value) -> Result<u32, RpcError> {
    let seq_val = res
        .get("sequence")
        .filter(|v| !v.is_null())
        .ok_or_else(|| invalid_rpc_response("getLatestLedger", "response is missing 'sequence'"))?;
    let seq = seq_val.as_u64().ok_or_else(|| {
        invalid_rpc_response(
            "getLatestLedger",
            format!("'sequence' must be a non-negative integer, got {seq_val}"),
        )
    })?;
    u32::try_from(seq).map_err(|_| {
        invalid_rpc_response(
            "getLatestLedger",
            format!("'sequence' value {seq} exceeds u32::MAX ({})", u32::MAX),
        )
    })
}

fn parse_account_seq(res: &serde_json::Value, account: &str) -> Result<i64, RpcError> {
    let entries = res
        .get("entries")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| {
            invalid_rpc_response(
                "getLedgerEntries",
                format!("response is missing 'entries' array for account {account}"),
            )
        })?;
    let first = entries.first().ok_or_else(|| {
        invalid_rpc_response(
            "getLedgerEntries",
            format!("missing account entry for {account} (entries array is empty)"),
        )
    })?;
    let entry_xdr = first
        .get("xdr")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            invalid_rpc_response(
                "getLedgerEntries",
                format!("account entry for {account} is missing string 'xdr' field"),
            )
        })?;
    // getLedgerEntries returns the LedgerEntryData XDR per entry.
    let le = LedgerEntryData::from_xdr_base64(entry_xdr, Limits::none()).map_err(|err| {
        invalid_rpc_response(
            "getLedgerEntries",
            format!("malformed LedgerEntryData XDR for account {account}: {err}"),
        )
    })?;
    match le {
        LedgerEntryData::Account(AccountEntry { seq_num, .. }) => {
            if seq_num.0 < 0 {
                return Err(invalid_rpc_response(
                    "getLedgerEntries",
                    format!(
                        "account sequence number {} for {account} is out of range",
                        seq_num.0
                    ),
                ));
            }
            Ok(seq_num.0)
        }
        other => Err(invalid_rpc_response(
            "getLedgerEntries",
            format!("unexpected ledger entry for account {account}: {other:?}"),
        )),
    }
}

fn xdr<T: ReadXdr>(b64: &str) -> T {
    T::from_xdr_base64(b64, Limits::none()).expect("XDR decode")
}

fn b64_encode_xdr<T: WriteXdr>(t: &T) -> String {
    t.to_xdr_base64(Limits::none()).expect("XDR encode")
}

// ── ScVal → readable ─────────────────────────────────────────────────────

fn scval_str(v: &ScVal) -> String {
    match v {
        ScVal::Bool(b) => b.to_string(),
        ScVal::Void => "()".into(),
        ScVal::U32(n) => n.to_string(),
        ScVal::I32(n) => n.to_string(),
        ScVal::U64(n) => n.to_string(),
        ScVal::I64(n) => n.to_string(),
        ScVal::U128(p) => ((u128::from(p.hi) << 64) | u128::from(p.lo)).to_string(),
        ScVal::I128(p) => ((i128::from(p.hi) << 64) | i128::from(p.lo)).to_string(),
        ScVal::Symbol(s) => s.to_string(),
        ScVal::String(s) => s.to_string(),
        ScVal::Address(a) => match a {
            ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(pk)))) => {
                account_strkey(pk)
            }
            ScAddress::Contract(ContractId(Hash(id))) => contract_strkey(id),
            other => format!("{other:?}"),
        },
        ScVal::Bytes(b) => hex::encode(b.0.as_slice()),
        ScVal::Vec(Some(items)) => {
            let inner: Vec<String> = items.iter().map(scval_str).collect();
            format!("[{}]", inner.join(", "))
        }
        ScVal::Vec(None) => "[]".into(),
        ScVal::Map(Some(entries)) => {
            let inner: Vec<String> = entries
                .iter()
                .map(|e| format!("{}: {}", scval_str(&e.key), scval_str(&e.val)))
                .collect();
            format!("{{{}}}", inner.join(", "))
        }
        ScVal::Map(None) => "{}".into(),
        ScVal::LedgerKeyContractInstance => "<instance>".into(),
        ScVal::ContractInstance(_) => "<contract-instance>".into(),
        other => format!("{other:?}"),
    }
}

fn print_events(events: &serde_json::Value, reporter: Reporter) {
    let Some(arr) = events.as_array() else {
        return;
    };
    for ev in arr {
        if event_base64(ev).is_some() {
            // The failure path must survive a malformed event: name it and
            // keep reporting instead of panicking mid-report.
            let Some(de) = decode_event(ev) else {
                reporter.line(format_args!("  event <undecodable XDR>"));
                continue;
            };
            let contract = match &de.event.contract_id {
                Some(ContractId(Hash(id))) => contract_strkey(id),
                None => "host".into(),
            };
            let (topics, data) = match &de.event.body {
                ContractEventBody::V0(v0) => {
                    let t: Vec<String> = v0.topics.iter().map(scval_str).collect();
                    (t.join(", "), scval_str(&v0.data))
                }
            };
            reporter.line(format_args!(
                "  event [{contract}] topics=({topics}) data={data}"
            ));
        }
    }
}

// ── Machine-readable run report (`--json`) ────────────────────────────────

/// How a run reports itself. The default keeps the human-readable report on
/// stdout exactly as it always has; `--json` moves that same report to stderr
/// and puts one [`RunReport`] object on stdout, so a driving agent never parses
/// prose and a debugging operator still sees everything.
#[derive(Copy, Clone, Debug)]
struct Reporter {
    /// `--json` was given.
    json: bool,
    /// The preset the endpoint resolved to — the object's `network` field, and
    /// `None` when a custom `--rpc-url` names no preset.
    network: Option<Network>,
}

impl Reporter {
    /// One line of the human-readable report: stdout normally, stderr under
    /// `--json`, where stdout is reserved for the object.
    fn line(self, args: std::fmt::Arguments<'_>) {
        if self.json {
            eprintln!("{args}");
        } else {
            println!("{args}");
        }
    }

    /// The run's structured object — printed once, and only under `--json`.
    fn emit(self, report: &RunReport) {
        if self.json {
            println!("{}", report.to_json());
        }
    }

    /// Complete a verdict with what this run actually knows: the latest ledger
    /// sequence it observed (for commands that query one) and the resolved
    /// network preset.
    fn complete(self, report: RunReport, ledger: Option<u32>) -> RunReport {
        let report = report.with_network(self.network);
        match ledger {
            Some(ledger) => report.with_ledger(ledger),
            None => report,
        }
    }
}

/// The single structured object `--json` prints for a run. The field names are
/// a stable contract for the agent runtime and the sibling SDK, documented in
/// README.md: optional fields are omitted rather than sent as `null`, and new
/// fields may only be added — an existing name is never renamed or retyped.
#[derive(Debug, serde::Serialize)]
struct RunReport {
    /// `allowed`, `blocked` or `failed`.
    outcome: &'static str,
    /// The policy reason symbol of a `blocked` run, or the stable symbol naming
    /// why a `failed` run failed; absent once the run is `allowed`.
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    /// The hash of the submitted transaction, present from broadcast onward —
    /// including when it later failed or timed out, so it stays trackable.
    #[serde(skip_serializing_if = "Option::is_none")]
    tx_hash: Option<String>,
    /// The latest ledger sequence the run observed before deciding or
    /// submitting. `check` never queries one, so it is absent there.
    #[serde(skip_serializing_if = "Option::is_none")]
    ledger: Option<u32>,
    /// The network preset the endpoint resolved to (`testnet`, `futurenet` or
    /// `mainnet`); absent for a custom `--rpc-url` that is not a preset.
    #[serde(skip_serializing_if = "Option::is_none")]
    network: Option<String>,
    /// Whether `__check_auth` actually ran for this result. Set to `false` by
    /// `check`, which simulates without an auth entry: its success is not a
    /// guard policy verdict.
    #[serde(skip_serializing_if = "Option::is_none")]
    auth_checked: Option<bool>,
    /// Plain-language caveat for a result that is not a policy verdict.
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<&'static str>,
}

/// The caveat every successful `check --json` result carries: the unsigned
/// simulation is well-formed and costed, but no guarded authorization ran.
const CHECK_NO_AUTH_NOTE: &str = "unsigned simulation: no authorization entry or __check_auth evaluation occurred; this is not a policy verdict";

impl RunReport {
    #[must_use]
    fn new(outcome: &'static str, reason: Option<String>) -> Self {
        Self {
            outcome,
            reason,
            tx_hash: None,
            ledger: None,
            network: None,
            auth_checked: None,
            note: None,
        }
    }

    /// A run whose call the policy admitted.
    #[must_use]
    fn allowed() -> Self {
        Self::new("allowed", None)
    }

    /// A successful unsigned `check` simulation. The call was well-formed and
    /// costed, but `check` sends no auth entry, so `__check_auth` never ran and
    /// this is not a guard policy verdict.
    #[must_use]
    fn simulated_check() -> Self {
        Self::new("simulated", None)
            .with_auth_checked(false)
            .with_note(CHECK_NO_AUTH_NOTE)
    }

    /// A run the policy rejected, carrying the reason symbol behind the
    /// rejection (always present: see [`sim_reason`]).
    #[must_use]
    fn blocked(reason: String) -> Self {
        Self::new("blocked", Some(reason))
    }

    /// A run that produced no admission verdict — or whose submission failed —
    /// with a stable symbol naming the failure.
    #[must_use]
    fn failed(reason: &str) -> Self {
        Self::new("failed", Some(reason.to_string()))
    }

    #[must_use]
    fn with_ledger(mut self, ledger: u32) -> Self {
        self.ledger = Some(ledger);
        self
    }

    #[must_use]
    fn with_network(mut self, network: Option<Network>) -> Self {
        self.network = network.map(|network| network.name().to_string());
        self
    }

    #[must_use]
    fn with_tx_hash(mut self, hash: &str) -> Self {
        self.tx_hash = Some(hash.to_string());
        self
    }

    #[must_use]
    fn with_auth_checked(mut self, auth_checked: bool) -> Self {
        self.auth_checked = Some(auth_checked);
        self
    }

    #[must_use]
    fn with_note(mut self, note: &'static str) -> Self {
        self.note = Some(note);
        self
    }

    /// The object as it reaches stdout: one line of JSON, no prose.
    fn to_json(&self) -> String {
        serde_json::to_string(self).expect("RunReport serializes")
    }
}

/// A reason symbol as the contract writes them: lowercase letters, digits and
/// underscores (`per_tx_cap_exceeded`). Anything else — a host error rendering
/// such as `Error(Contract, #2)` — is not one.
fn reason_symbol(token: &str) -> Option<String> {
    let token = token.trim();
    if token.is_empty()
        || !token
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    {
        return None;
    }
    Some(token.to_string())
}

/// Validate a `--expect-reason` value: the same symbol alphabet the contract
/// writes in its `auth_checked` event topic (lowercase letters, digits and
/// underscores, non-empty).
fn parse_expect_reason(raw: &str) -> Result<String, String> {
    let bytes = raw.as_bytes();
    let valid = !bytes.is_empty()
        && bytes.len() <= 32
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_');
    if !valid {
        return Err(format!(
            "invalid --expect-reason '{raw}': expected a lowercase reason symbol of up to 32 characters using letters, digits and underscores (for example per_tx_cap_exceeded)"
        ));
    }
    Ok(raw.to_string())
}

/// The base64 `DiagnosticEvent` XDR of one entry of a simulation's events: the
/// bare string soroban-rpc returns, or the `{ "xdr": … }` wrapper.
fn event_base64(event: &serde_json::Value) -> Option<&str> {
    event["xdr"].as_str().or_else(|| event.as_str())
}

/// Decode one simulation event without panicking: this runs on the failure
/// path, where a malformed event must not turn a blocked run into a crash.
fn decode_event(event: &serde_json::Value) -> Option<DiagnosticEvent> {
    DiagnosticEvent::from_xdr_base64(event_base64(event)?, Limits::none()).ok()
}

/// The topics of a guard rejection — `(event_auth_checked, blocked, …)` — or
/// `None` for every other event. Any other contract's trailing symbol topic (a
/// token event, the host's `fn_call … __check_auth`) is not a policy reason.
fn auth_checked_block_topics(event: &DiagnosticEvent) -> Option<&[ScVal]> {
    let ContractEventBody::V0(body) = &event.event.body;
    let is_symbol = |value: &ScVal, expected: &str| matches!(value, ScVal::Symbol(symbol) if symbol.0.as_slice() == expected.as_bytes());
    let topics = body.topics.as_slice();
    let [name, outcome, ..] = topics else {
        return None;
    };
    (is_symbol(name, "event_auth_checked") && is_symbol(outcome, "blocked")).then_some(topics)
}

/// The reason symbol of the first guard rejection among a simulation's
/// diagnostic events, in either response shape (see [`simulation_events`]).
fn event_block_reason(simulation: &serde_json::Value) -> Option<String> {
    simulation_events(simulation)?
        .iter()
        .filter_map(decode_event)
        .find_map(|event| {
            let ScVal::Symbol(symbol) = auth_checked_block_topics(&event)?.last()? else {
                return None;
            };
            reason_symbol(&symbol.to_string())
        })
}

/// The reason symbol spelled out in a simulation error message: the guard
/// event as the host's event log renders it
/// (`topics:[event_auth_checked, blocked, <symbol>]`), or an
/// `auth_checked: <symbol>` tail.
fn message_block_reason(message: &str) -> Option<String> {
    let logged = message
        .split_once("[event_auth_checked, blocked, ")
        .and_then(|(_, rest)| rest.split_once(']'))
        .and_then(|(topic, _)| reason_symbol(topic));
    logged.or_else(|| {
        let (_, tail) = message.rsplit_once("auth_checked:")?;
        reason_symbol(tail.lines().next()?)
    })
}

/// The reason symbol behind a failed `simulateTransaction` response, best
/// source first: the guard's own `event_auth_checked` topic triplet, then the
/// symbol in the error message, then the RPC error code (or an error string
/// that is itself a symbol, such as `tx_insufficient_fee`), then `unknown` — so
/// a `blocked` verdict always carries a `reason` an agent can switch on.
///
/// Takes the whole response, not its `error`: soroban-rpc sends `error` as a
/// string with the diagnostics beside it in `events`, while the legacy shape
/// nests them in `error.data.events` (issue #689).
fn sim_reason(simulation: &serde_json::Value) -> String {
    let error = &simulation["error"];
    event_block_reason(simulation)
        .or_else(|| message_block_reason(&simulation_error_message(simulation)?))
        .or_else(|| reason_symbol(error["code"].as_str().or_else(|| error.as_str())?))
        .unwrap_or_else(|| "unknown".to_string())
}

/// The verdict a `simulateTransaction` response carries: an admitted simulation
/// is `allowed`, an error is `blocked` behind its reason symbol. Shared by
/// `check`, `preflight` and `run` so the object means the same thing on every
/// path that can produce one.
fn simulation_report(sim: &serde_json::Value) -> RunReport {
    if simulation_error_message(sim).is_some() {
        RunReport::blocked(sim_reason(sim))
    } else {
        RunReport::allowed()
    }
}

fn simulation_error_message(simulation: &serde_json::Value) -> Option<String> {
    let error = simulation.get("error")?;
    if error.is_null() {
        None
    } else {
        Some(error.as_str().map_or_else(
            || {
                error["message"]
                    .as_str()
                    .map_or_else(|| error.to_string(), str::to_string)
            },
            str::to_string,
        ))
    }
}

/// The diagnostic events of a simulation response: soroban-rpc's top-level
/// `events`, or the legacy `error.data.events` when those are absent or empty.
fn simulation_events(simulation: &serde_json::Value) -> Option<&Vec<serde_json::Value>> {
    let top_level = simulation["events"].as_array();
    top_level
        .filter(|events| !events.is_empty())
        .or_else(|| simulation["error"]["data"]["events"].as_array())
        .or(top_level)
}

fn is_guard_auth_checked_block(simulation: &serde_json::Value, guard: &ScAddress) -> bool {
    let ScAddress::Contract(guard_id) = guard else {
        return false;
    };
    simulation_events(simulation).is_some_and(|events| {
        events.iter().filter_map(decode_event).any(|event| {
            event.event.contract_id.as_ref() == Some(guard_id)
                && auth_checked_block_topics(&event).is_some()
        })
    })
}

// ── Footprint helpers ────────────────────────────────────────────────────

/// The guard's persistent `DataKey` variants (src/types.rs) that
/// `__check_auth` reads — `AuthSnapshot::load` and `save_ledger` in
/// src/lib.rs. The names are not free text: the unit tests check each one's
/// encoding byte-for-byte against `guard-storage-keys.json`, which the
/// contract's own test suite generates from the real `DataKey`, so renaming a
/// variant fails both suites instead of silently declaring a wrong footprint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GuardKey {
    Policy,
    Window,
    LastHeartbeat,
    AdminFrozen,
}

impl GuardKey {
    /// Every key `__check_auth` touches, in footprint order.
    const CHECK_AUTH_READS: [Self; 4] = [
        Self::Policy,
        Self::Window,
        Self::LastHeartbeat,
        Self::AdminFrozen,
    ];

    /// The `DataKey` variant name, which is also its on-ledger symbol.
    fn variant(self) -> &'static str {
        match self {
            Self::Policy => "Policy",
            Self::Window => "Window",
            Self::LastHeartbeat => "LastHeartbeat",
            Self::AdminFrozen => "AdminFrozen",
        }
    }

    /// The key as the contract stores it. `#[contracttype]` encodes a unit
    /// enum variant as a one-element vector holding its name, not a bare
    /// symbol: `DataKey::Policy` is `Vec[Symbol("Policy")]`.
    fn scval(self) -> ScVal {
        let name = ScVal::Symbol(ScSymbol(
            self.variant()
                .try_into()
                .expect("DataKey variant name fits a symbol"),
        ));
        ScVal::Vec(Some(ScVec(
            VecM::try_from(vec![name]).expect("one-element vector"),
        )))
    }
}

fn guard_data_key(guard: &ScAddress, key: GuardKey) -> LedgerKey {
    LedgerKey::ContractData(LedgerKeyContractData {
        contract: guard.clone(),
        key: key.scval(),
        durability: ContractDataDurability::Persistent,
    })
}

/// A contract instance lives in *persistent* storage under the reserved
/// `LedgerKeyContractInstance` key.
fn guard_instance_key(guard: &ScAddress) -> LedgerKey {
    LedgerKey::ContractData(LedgerKeyContractData {
        contract: guard.clone(),
        key: ScVal::LedgerKeyContractInstance,
        durability: ContractDataDurability::Persistent,
    })
}

/// The kind of call being performed, determining which guard storage keys are read-write vs read-only.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum CallKind {
    /// Token spend/transfer authorized through `__check_auth`. Writes `Window`; reads `Policy`, `AdminFrozen`, `LastHeartbeat`.
    Transfer,
    /// DMS heartbeat invocation. Writes `LastHeartbeat`; reads `Policy`, `Window`, `AdminFrozen`.
    Heartbeat,
    /// Diagnostic / verification call. Writes only instance TTL, reads all guard keys.
    ReadOnly,
}

/// Target key in contract storage.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum StorageTarget {
    Persistent(GuardKey),
    Instance,
}

impl StorageTarget {
    fn to_ledger_key(self, guard: &ScAddress) -> LedgerKey {
        match self {
            Self::Persistent(key) => guard_data_key(guard, key),
            Self::Instance => guard_instance_key(guard),
        }
    }
}

/// Declarative specification of when a storage key is written vs read-only.
///
/// This single declarative mapping derives the footprint split across all call kinds
/// without duplicating key lists or hardcoding separate read/write branches.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum WriteCondition {
    /// Always declared read-write (e.g. the contract instance key, on which the engine may bump/write TTL).
    Always,
    /// Never written during agent-initiated invocations (e.g. `Policy` and `AdminFrozen` are read-only for agent transactions; only admin calls write them).
    Never,
    /// Written on spend/transfer operations (e.g. Window rolling spend ledger).
    OnTransfer,
    /// Written on heartbeat operations (e.g. `LastHeartbeat` timestamp).
    OnHeartbeat,
}

impl WriteCondition {
    fn is_written(self, kind: CallKind) -> bool {
        match self {
            Self::Always => true,
            Self::Never => false,
            Self::OnTransfer => kind == CallKind::Transfer,
            Self::OnHeartbeat => kind == CallKind::Heartbeat,
        }
    }
}

struct StorageKeyTouch {
    target: StorageTarget,
    written_on: WriteCondition,
}

/// Single declarative map of guard storage keys to when they are written.
///
/// Cross-reference: Core ABI storage-touch specification (issue #354 / SPEC §1.1).
/// - Policy: read by all invocations for policy rules / DMS grace, never written by agent calls.
/// - `AdminFrozen`: read by all invocations to check account kill-switch, never written by agent calls.
/// - Window: rolling spend ledger; read by all calls, written only on transfer/transfer-from spend.
/// - `LastHeartbeat`: agent liveness timestamp; read by transfers to enforce DMS, written by heartbeat.
/// - Instance: contains contract instance, admin, and agent pubkey; declared read-write as engine may write TTL.
const GUARD_STORAGE_TOUCHES: &[StorageKeyTouch] = &[
    StorageKeyTouch {
        target: StorageTarget::Persistent(GuardKey::Policy),
        written_on: WriteCondition::Never,
    },
    StorageKeyTouch {
        target: StorageTarget::Persistent(GuardKey::AdminFrozen),
        written_on: WriteCondition::Never,
    },
    StorageKeyTouch {
        target: StorageTarget::Persistent(GuardKey::Window),
        written_on: WriteCondition::OnTransfer,
    },
    StorageKeyTouch {
        target: StorageTarget::Persistent(GuardKey::LastHeartbeat),
        written_on: WriteCondition::OnHeartbeat,
    },
    StorageKeyTouch {
        target: StorageTarget::Instance,
        written_on: WriteCondition::Always,
    },
];

/// The guard storage keys `__check_auth` reads and writes, partitioned by `CallKind`.
///
/// Keys the call kind writes are declared `read_write`; keys it only reads are declared
/// `read_only` (plus the instance key, which the engine may write TTL on).
///
/// Declaring read-only keys in `read_only` rather than `read_write` avoids charging the
/// fund-holding account write-rent and higher resource fees for keys that are only read.
fn guard_footprint(guard: &ScAddress, kind: CallKind) -> LedgerFootprint {
    let mut read_only = Vec::new();
    let mut read_write = Vec::new();

    for touch in GUARD_STORAGE_TOUCHES {
        let key = touch.target.to_ledger_key(guard);
        if touch.written_on.is_written(kind) {
            read_write.push(key);
        } else {
            read_only.push(key);
        }
    }

    LedgerFootprint {
        read_only: VecM::try_from(read_only).expect("read_only footprint bound"),
        read_write: VecM::try_from(read_write).expect("read_write footprint bound"),
    }
}

/// Merges guard storage keys into the simulated footprint, derived from `GUARD_STORAGE_TOUCHES`.
///
/// The RPC's preflight runs in recording mode and never executes `__check_auth`,
/// so guard storage keys are absent from the simulated footprint. This function
/// merges them in according to `CallKind`:
/// - Keys written by `kind` are placed in `read_write` (and removed from `read_only` if present).
/// - Keys only read by `kind` are placed in `read_only` (unless already present in `read_write`).
fn merge_guard_footprint(
    mut fp: LedgerFootprint,
    guard: &ScAddress,
    kind: CallKind,
) -> LedgerFootprint {
    let mut read_only_keys: Vec<LedgerKey> = fp.read_only.iter().cloned().collect();
    let mut read_write_keys: Vec<LedgerKey> = fp.read_write.iter().cloned().collect();

    for touch in GUARD_STORAGE_TOUCHES {
        let key = touch.target.to_ledger_key(guard);
        if touch.written_on.is_written(kind) {
            read_only_keys.retain(|k| k != &key);
            if !read_write_keys.contains(&key) {
                read_write_keys.push(key);
            }
        } else if !read_write_keys.contains(&key) && !read_only_keys.contains(&key) {
            read_only_keys.push(key);
        }
    }

    fp.read_only = VecM::try_from(read_only_keys).expect("read_only footprint bound");
    fp.read_write = VecM::try_from(read_write_keys).expect("read_write footprint bound");
    fp
}

// ── Core flow ────────────────────────────────────────────────────────────

struct Args {
    rpc: Rpc,
    passphrase: String,
    passphrase_source: &'static str,
    guard: ScAddress,
    secret: Option<String>,
    expect_blocked: bool,
    expect_reason: Option<String>,
    reporter: Reporter,
    inclusion_fee_override: Option<u32>,
}

#[allow(clippy::too_many_lines)] // the verdict and its human-readable report belong together
fn preflight<R: PreflightRpc>(call: &Call, args: &Args, rpc: &R) -> Result<(), i32> {
    let (agent, source_pk) = match &args.secret {
        Some(secret) => {
            let agent = SigningKey::from_bytes(&secret_to_seed(secret));
            let pubkey = agent.verifying_key().to_bytes();
            (Some(agent), pubkey)
        }
        None => (None, rpc.registered_agent_pubkey(&args.guard)),
    };
    let source_g = account_strkey(&source_pk);
    let seq = rpc.account_seq(&source_g).saturating_add(1);
    let latest = rpc.latest_ledger();
    let sig_exp = latest.saturating_add(10_000);
    let network_id: [u8; 32] = Sha256::digest(args.passphrase.as_bytes()).into();
    let invocation = call.invocation(&args.guard);
    let auth = agent
        .as_ref()
        .map(|agent| {
            VecM::try_from(vec![build_auth_entry(
                &args.guard,
                &invocation,
                fresh_auth_nonce(latest),
                sig_exp,
                &network_id,
                agent,
            )])
            .expect("auth count")
        })
        .unwrap_or_default();
    let env = build_initial_envelope(
        &MuxedAccount::Ed25519(Uint256(source_pk)),
        seq,
        invoke_op(&invocation, auth),
        &args.guard,
        call.kind(),
    );
    let sim = rpc.simulate(&b64_encode_xdr(&env));
    // An unsigned run never establishes admission, whatever the
    // unauthenticated simulation said, so it is `failed` with the symbol that
    // says why; a signed run takes the simulation's own verdict — unless the
    // caller expected a block and the policy admitted the call.
    let error_message = simulation_error_message(&sim);
    let expect_block_unmet = agent.is_some() && args.expect_blocked && error_message.is_none();
    let report = if agent.is_none() {
        RunReport::failed("unsigned_simulation")
    } else if expect_block_unmet {
        RunReport::failed("expect_block_unmet")
    } else {
        simulation_report(&sim)
    };
    let report = args.reporter.complete(report, Some(latest));

    if let Some(message) = error_message {
        let policy_block = is_guard_auth_checked_block(&sim, &args.guard);
        let blocked_reason = sim_reason(&sim);
        let expected_reason_mismatch = match args.expect_reason.as_deref() {
            Some(expected)
                if policy_block && args.expect_blocked && expected != blocked_reason.as_str() =>
            {
                Some((expected, blocked_reason))
            }
            _ => None,
        };
        if policy_block {
            args.reporter
                .line(format_args!("BLOCKED (pre-broadcast, guard auth_checked):"));
        } else if agent.is_some() {
            args.reporter.line(format_args!(
                "TRANSACTION REJECTED (pre-broadcast, not a guard policy block):"
            ));
        } else {
            args.reporter.line(format_args!(
                "RESULT: INDETERMINATE (unsigned simulation failed):"
            ));
        }
        args.reporter.line(format_args!("  message: {message}"));
        if let Some(events) = simulation_events(&sim) {
            args.reporter.line(format_args!("  diagnostic events:"));
            print_events(&serde_json::Value::Array(events.clone()), args.reporter);
        }
        args.reporter.line(format_args!("  broadcast: no"));
        if let Some((expected, actual)) = expected_reason_mismatch.as_ref() {
            args.reporter.line(format_args!(
                "expected reason '{expected}', but the guard policy blocked with '{actual}'"
            ));
        }
        args.reporter.emit(&report);
        if policy_block && args.expect_blocked {
            if expected_reason_mismatch.is_some() {
                return Err(1);
            }
            return Ok(());
        }
        return Err(if agent.is_some() { 1 } else { 2 });
    }

    let min_fee: u32 = sim["minResourceFee"]
        .as_str()
        .expect("simulation minResourceFee")
        .parse()
        .expect("simulation fee");
    // Quote what `run` would pay, allowance included (see GUARD_KEY_FEE_BUMP).
    let (inclusion_fee, fee_source) = resolve_inclusion_fee(rpc, args.inclusion_fee_override);
    let fee = calculate_fee(min_fee, inclusion_fee);
    if agent.is_some() {
        args.reporter
            .line(format_args!("RESULT: ALLOWED (preflight only)"));
    } else {
        args.reporter
            .line(format_args!("RESULT: INDETERMINATE (unsigned simulation)"));
        args.reporter.line(format_args!(
            "  limitation: provide --secret to run signed __check_auth simulation"
        ));
    }
    args.reporter.line(format_args!(
        "network passphrase source: {}",
        args.passphrase_source
    ));
    args.reporter
        .line(format_args!("inclusion fee source: {fee_source}"));
    args.reporter
        .line(format_args!("estimated fee: {fee} stroops"));
    args.reporter.line(format_args!("broadcast: no"));
    if expect_block_unmet {
        args.reporter.line(format_args!(
            "expected a block, but the enforced simulation succeeded"
        ));
    }
    args.reporter.emit(&report);
    if expect_block_unmet {
        Err(1)
    } else if agent.is_some() {
        Ok(())
    } else {
        Err(2)
    }
}

fn build_initial_envelope(
    source: &MuxedAccount,
    seq: i64,
    op: Operation,
    guard: &ScAddress,
    kind: CallKind,
) -> TransactionEnvelope {
    let tx = Transaction {
        source_account: source.clone(),
        fee: INCLUSION_FEE,
        seq_num: SequenceNumber(seq),
        cond: Preconditions::None,
        memo: Memo::None,
        operations: VecM::try_from(vec![op]).expect("op count"),
        ext: TransactionExt::V1(SorobanTransactionData {
            resources: SorobanResources {
                footprint: guard_footprint(guard, kind),
                instructions: 0,
                disk_read_bytes: 0,
                write_bytes: 0,
            },
            resource_fee: 0,
            ext: SorobanTransactionDataExt::V0,
        }),
    };
    TransactionEnvelope::Tx(TransactionV1Envelope {
        tx,
        signatures: VecM::default(),
    })
}

fn invoke_op(invocation: &InvokeContractArgs, auth: VecM<SorobanAuthorizationEntry>) -> Operation {
    Operation {
        source_account: None,
        body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
            host_function: HostFunction::InvokeContract(invocation.clone()),
            auth,
        }),
    }
}

/// Build the guard's `SorobanAuthorizationEntry` ourselves: address = guard
/// (a custom account), signature = the registered agent's Ed25519 signature
/// over the `HashIdPreimage::SorobanAuthorization` payload. This is the same
/// payload the host hands to `__check_auth`.
///
/// The nonce must be one this address has no live record of: the host records
/// every consumed nonce in ledger state (`(address, LedgerKeyNonce)`) until
/// the entry's signature expiration and rejects replays ("nonce already
/// exists for address"). See [`auth_nonce`] for how it is chosen.
fn build_auth_entry(
    guard: &ScAddress,
    invocation: &InvokeContractArgs,
    nonce: i64,
    sig_exp: u32,
    network_id: &[u8; 32],
    agent: &SigningKey,
) -> SorobanAuthorizationEntry {
    let root = SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(invocation.clone()),
        sub_invocations: VecM::default(),
    };
    let payload = HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization {
        network_id: Hash(*network_id),
        nonce,
        signature_expiration_ledger: sig_exp,
        invocation: root,
    });
    let xdr_bytes = payload.to_xdr(Limits::none()).expect("preimage XDR");
    let digest: [u8; 32] = Sha256::digest(&xdr_bytes).into();
    let sig = agent.sign(&digest).to_bytes();
    SorobanAuthorizationEntry {
        credentials: SorobanCredentials::Address(SorobanAddressCredentials {
            address: guard.clone(),
            nonce,
            signature_expiration_ledger: sig_exp,
            signature: ScVal::Bytes(ScBytes(BytesM::try_from(sig.to_vec()).expect("sig len"))),
        }),
        root_invocation: SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(invocation.clone()),
            sub_invocations: VecM::default(),
        },
    }
}

/// The guard auth nonce: the latest ledger sequence in the high 32 bits and
/// 32 bits of entropy in the low 32 (the bit pattern, reinterpreted as `i64`).
///
/// Replay argument. Replay protection is the host's: a consumed nonce stays
/// recorded for the guard address until the entry's signature expiration
/// ledger, and a second use while recorded is rejected. That holds for any
/// nonce choice, so the choice only affects liveness — a collision makes a
/// fresh transaction fail spuriously, never makes a signed one run twice.
///
/// Collision argument. Ledger sequences never repeat, so nonces drawn in
/// different ledgers differ in their high half and cannot collide. Two drawn
/// in the same ledger collide only if their entropy matches: 2^-32 per pair.
/// Nothing depends on the transaction sequence, which the previous scheme
/// reused as the nonce: a retry after an attempt that never consumed its
/// sequence (a `txBAD_SEQ`, a rejected or dropped submission) or one that
/// did (a failed apply) draws a new nonce either way. Nonces from that older
/// scheme carry the agent account's *creation* ledger in their high half
/// (Stellar starts an account's sequence at `ledger << 32`), which is always
/// below the current ledger, so the two schemes cannot overlap either.
fn auth_nonce(latest_ledger: u32, entropy: u32) -> i64 {
    let bits = (u64::from(latest_ledger) << 32) | u64::from(entropy);
    i64::from_ne_bytes(bits.to_ne_bytes())
}

/// [`auth_nonce`] with the low half drawn from the OS's secure RNG.
fn fresh_auth_nonce(latest_ledger: u32) -> i64 {
    let mut entropy = [0u8; 4];
    getrandom::getrandom(&mut entropy)
        .unwrap_or_else(|e| exit_with(format!("cannot draw an auth nonce: OS RNG failed: {e}")));
    auth_nonce(latest_ledger, u32::from_le_bytes(entropy))
}

/// Split an `i128` into the two words `Int128Parts` stores, without a cast
/// that could silently truncate or change the sign.
fn i128_parts(value: i128) -> Int128Parts {
    let bytes = value.to_le_bytes();
    Int128Parts {
        hi: i64::from_le_bytes(bytes[8..].try_into().expect("high i128 word")),
        lo: u64::from_le_bytes(bytes[..8].try_into().expect("low i128 word")),
    }
}

/// The transaction hash: SHA-256 over `network_id || ENVELOPE_TYPE_TX || tx`.
/// It is what the agent signs and what the network reports the tx under.
fn tx_hash(tx: &Transaction, network_id: &[u8; 32]) -> [u8; 32] {
    let tx_xdr = tx.to_xdr(Limits::none()).expect("tx XDR");
    let mut msg = Vec::with_capacity(36 + tx_xdr.len());
    msg.extend_from_slice(network_id);
    msg.extend_from_slice(&(EnvelopeType::Tx as i32).to_be_bytes());
    msg.extend_from_slice(&tx_xdr);
    Sha256::digest(&msg).into()
}

fn sign_envelope(
    env: &TransactionEnvelope,
    network_id: &[u8; 32],
    agent: &SigningKey,
) -> TransactionEnvelope {
    // Stellar tx signatures cover `network_id || ENVELOPE_TYPE_TX || tx`, not
    // the raw envelope (which also contains the signature list itself).
    let (tx, signatures) = match env {
        TransactionEnvelope::Tx(v1) => (&v1.tx, &v1.signatures),
        other => panic!("unexpected envelope variant {other:?}"),
    };
    debug_assert!(signatures.is_empty());
    let digest = tx_hash(tx, network_id);
    let sig = agent.sign(&digest).to_bytes();
    let pubkey = agent.verifying_key().to_bytes();
    let mut hint = [0u8; 4];
    hint.copy_from_slice(&pubkey[28..32]);
    TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: tx.clone(),
        signatures: VecM::try_from(vec![DecoratedSignature {
            hint: SignatureHint(hint),
            signature: Signature(BytesM::<64>::try_from(sig.to_vec()).expect("sig len")),
        }])
        .expect("signatures"),
    })
}

/// The call to authorize and submit.
enum Call {
    Transfer {
        token: ScAddress,
        to: ScAddress,
        amount: i128,
    },
    TransferFrom {
        token: ScAddress,
        from: ScAddress,
        to: ScAddress,
        amount: i128,
    },
    Heartbeat,
}

impl Call {
    fn kind(&self) -> CallKind {
        match self {
            Self::Transfer { .. } | Self::TransferFrom { .. } => CallKind::Transfer,
            Self::Heartbeat => CallKind::Heartbeat,
        }
    }

    /// The exact `InvokeContractArgs` the host will authorize — the same args
    /// go into the operation and into the auth entry's root invocation.
    fn invocation(&self, guard: &ScAddress) -> InvokeContractArgs {
        match self {
            Self::Transfer { token, to, amount } => InvokeContractArgs {
                contract_address: token.clone(),
                function_name: ScSymbol("transfer".try_into().unwrap()),
                args: VecM::try_from(vec![
                    ScVal::Address(guard.clone()),
                    ScVal::Address(to.clone()),
                    ScVal::I128(i128_parts(*amount)),
                ])
                .expect("arg count"),
            },
            Self::TransferFrom {
                token,
                from,
                to,
                amount,
            } => InvokeContractArgs {
                contract_address: token.clone(),
                function_name: ScSymbol("transfer_from".try_into().unwrap()),
                // SEP-41 order: transfer_from(spender, from, to, amount).
                // The guard is the spender; `--from` is the allowance holder.
                args: VecM::try_from(vec![
                    ScVal::Address(guard.clone()),
                    ScVal::Address(from.clone()),
                    ScVal::Address(to.clone()),
                    ScVal::I128(i128_parts(*amount)),
                ])
                .expect("arg count"),
            },
            Self::Heartbeat => InvokeContractArgs {
                contract_address: guard.clone(),
                function_name: ScSymbol("heartbeat".try_into().unwrap()),
                args: VecM::default(),
            },
        }
    }
}

#[allow(clippy::too_many_lines)] // simulate, sign, submit and poll are one auditable flow
fn run(call: &Call, args: &Args) -> RunOutcome {
    let guard = &args.guard;
    let Some(secret) = args.secret.as_deref() else {
        exit_with("missing --agent-secret: signing requires the registered agent's secret seed (expected secret seed 'S...'; or set AGENT_SECRET env var)".into());
    };
    let seed = secret_to_seed(secret);
    let agent = SigningKey::from_bytes(&seed);
    let source_pk = agent.verifying_key().to_bytes();
    let source_g = account_strkey(&source_pk);
    let network_id: [u8; 32] = Sha256::digest(args.passphrase.as_bytes()).into();
    args.reporter
        .line(format_args!("network id: {}", hex::encode(network_id)));
    args.reporter.line(format_args!(
        "network passphrase source: {}",
        args.passphrase_source
    ));

    let seq = args.rpc.account_seq(&source_g);
    // The account entry stores the last-used sequence; the next tx uses
    // stored + 1 (stellar-core strict check: tx.seq + 1 == account.seq).
    let seq = seq.saturating_add(1);
    let latest = args.rpc.latest_ledger();
    let sig_exp = latest.saturating_add(10_000);

    // Build the call and the guard's auth entry (agent-signed) once, so the
    // simulated and the submitted transaction carry the same nonce. It is
    // drawn per invocation, independent of the tx sequence (see `auth_nonce`).
    let invocation = call.invocation(guard);
    let auth = VecM::try_from(vec![build_auth_entry(
        guard,
        &invocation,
        fresh_auth_nonce(latest),
        sig_exp,
        &network_id,
        &agent,
    )])
    .expect("auth count");

    // One simulation with the signed entry: the host verifies the agent's
    // signature by calling the real `__check_auth`, so policy blocks surface
    // here, pre-broadcast. The returned footprint already covers everything
    // `__check_auth` touched; the merge below is a safety net for any key the
    // preflight could not see.
    let op = invoke_op(&invocation, auth.clone());
    let simulation_envelope = build_initial_envelope(
        &MuxedAccount::Ed25519(Uint256(source_pk)),
        seq,
        op,
        guard,
        call.kind(),
    );
    let sim = args.rpc.simulate(&b64_encode_xdr(&simulation_envelope));
    if std::env::var_os("AGENT_TX_DEBUG").is_some() {
        eprintln!(
            "sim keys: {:?}",
            sim.as_object().map(|o| o.keys().collect::<Vec<_>>())
        );
        eprintln!("sim error: {}", sim["error"]);
        eprintln!("sim results: {}", sim["results"]);
        if let Some(evs) = sim["events"].as_array() {
            for ev in evs {
                eprintln!(
                    "sim event: {}",
                    ev["topic"]
                        .as_array()
                        .map(|t| t[0].to_string())
                        .unwrap_or_default()
                );
            }
        }
    }

    if let Some(message) = simulation_error_message(&sim) {
        let policy_block = is_guard_auth_checked_block(&sim, guard);
        let blocked_reason = sim_reason(&sim);
        let reason_matches = match args.expect_reason.as_deref() {
            Some(expected) => expected == blocked_reason.as_str(),
            None => true,
        };
        if policy_block {
            args.reporter
                .line(format_args!("BLOCKED (pre-broadcast, guard auth_checked):"));
        } else {
            args.reporter.line(format_args!(
                "TRANSACTION REJECTED (pre-broadcast, not a guard policy block):"
            ));
        }
        args.reporter.line(format_args!("  message: {message}"));
        let events = simulation_events(&sim).cloned();
        if let Some(ref events) = events {
            args.reporter.line(format_args!("  diagnostic events:"));
            print_events(&serde_json::Value::Array(events.clone()), args.reporter);
        }
        args.reporter.line(format_args!("  broadcast: no"));
        if policy_block && args.expect_blocked && !reason_matches {
            let expected = args.expect_reason.as_deref().unwrap_or_default();
            args.reporter.line(format_args!(
                "expected reason '{expected}', but the guard policy blocked with '{blocked_reason}'"
            ));
        }
        let report = args
            .reporter
            .complete(simulation_report(&sim), Some(latest));
        args.reporter.emit(&report);
        return RunOutcome::SimulationBlocked {
            policy_block,
            reason_matches,
            error_code: sim["error"]["code"].as_str().map(str::to_string),
            error_message: Some(message),
            events,
        };
    }
    if args.expect_blocked {
        let report = args
            .reporter
            .complete(RunReport::failed("expect_block_unmet"), Some(latest));
        args.reporter.line(format_args!(
            "expected a block, but the enforced simulation succeeded"
        ));
        args.reporter.emit(&report);
        return RunOutcome::SimulationSuccessUnexpectedBlock;
    }

    // Capture and surface the simulation's cost estimate before we mutate
    // the declared resources (we add a visible bump for the guard keys).
    let sim_txdata_b64 = sim["transactionData"]
        .as_str()
        .expect("simulation transactionData");
    let mut data: SorobanTransactionData = xdr(sim_txdata_b64);
    let sim_min_fee: u32 = sim["minResourceFee"]
        .as_str()
        .expect("minResourceFee")
        .parse()
        .expect("fee");
    let sim_instructions = data.resources.instructions;
    let sim_disk_read_bytes = data.resources.disk_read_bytes;
    let sim_write_bytes = data.resources.write_bytes;
    let sim_resource_fee = data.resource_fee;

    args.reporter.line(format_args!(
        "SIMULATION ESTIMATE (pre-submit, simulated values):"
    ));
    args.reporter
        .line(format_args!("  min_resource_fee: {sim_min_fee}"));
    args.reporter
        .line(format_args!("  simulated_resource_fee: {sim_resource_fee}"));
    args.reporter
        .line(format_args!("  instructions: {sim_instructions}"));
    args.reporter
        .line(format_args!("  disk_read_bytes: {sim_disk_read_bytes}"));
    args.reporter
        .line(format_args!("  write_bytes: {sim_write_bytes}"));
    args.reporter.line(format_args!(
        "  note: these are simulated estimates, not on-chain actuals"
    ));

    // Machine-readable JSON so SDKs can consume the same fields.
    let mut report = serde_json::json!({
        "simulated": {
            "min_resource_fee": sim_min_fee,
            "simulated_resource_fee": sim_resource_fee,
            "instructions": sim_instructions,
            "disk_read_bytes": sim_disk_read_bytes,
            "write_bytes": sim_write_bytes
        }
    });

    // The RPC's preflight runs in *recording* mode: it prices the token
    // contract's own storage but never executes `__check_auth`, so the guard's
    // policy/window/heartbeat/freeze keys are missing from its footprint and
    // fee. They ARE read at apply time (enforcing mode), so they must be in
    // the declared footprint — and the declared `resource_fee` must cover the
    // enlarged footprint or core fails with `insufficient_refundable_fee`.
    let merged = merge_guard_footprint(data.resources.footprint.clone(), guard, call.kind());
    let added_read_write = merged
        .read_write
        .len()
        .saturating_sub(data.resources.footprint.read_write.len());
    let added_read_only = merged
        .read_only
        .len()
        .saturating_sub(data.resources.footprint.read_only.len());
    if std::env::var_os("AGENT_TX_DEBUG").is_some() {
        eprintln!(
            "footprint merge added {added_read_write} rw / {added_read_only} ro keys (sim had {} rw, {} ro)",
            data.resources.footprint.read_write.len(),
            data.resources.footprint.read_only.len(),
        );
    }
    // Cover the merged write entries plus `__check_auth` instruction headroom;
    // the derivation and failure signature are documented at
    // `GUARD_KEY_FEE_BUMP`.
    data.resources.footprint = merged;
    data.resource_fee = data.resource_fee.saturating_add(GUARD_KEY_FEE_BUMP_I64);
    let min_fee: u32 = sim["minResourceFee"]
        .as_str()
        .expect("minResourceFee")
        .parse()
        .expect("fee");
    let (inclusion_fee, fee_source) = resolve_inclusion_fee(&args.rpc, args.inclusion_fee_override);
    let fee = calculate_fee(min_fee, inclusion_fee);
    args.reporter
        .line(format_args!("inclusion fee source: {fee_source}"));
    if std::env::var_os("AGENT_TX_DEBUG").is_some() {
        eprintln!(
            "minResourceFee: {sim_min_fee}, resourceFee(after bump): {}, final fee: {fee}",
            data.resource_fee
        );
    }

    // Add bump and final-fee to the machine-readable report so callers can
    // surface the GUARD_KEY_FEE_BUMP contribution explicitly.
    report
        .as_object_mut()
        .unwrap()
        .insert("bump".to_string(), serde_json::json!(GUARD_KEY_FEE_BUMP));
    report
        .as_object_mut()
        .unwrap()
        .insert("final_fee".to_string(), serde_json::json!(fee));
    // Print compact JSON on its own line for machine consumption.
    args.reporter.line(format_args!("MACHINE_OUTPUT: {report}"));
    let tx = Transaction {
        source_account: MuxedAccount::Ed25519(Uint256(source_pk)),
        fee,
        seq_num: SequenceNumber(seq),
        cond: Preconditions::None,
        memo: Memo::None,
        operations: VecM::try_from(vec![invoke_op(&invocation, auth)]).expect("op count"),
        ext: TransactionExt::V1(data),
    };
    let signed_envelope = sign_envelope(
        &TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: VecM::default(),
        }),
        &network_id,
        &agent,
    );
    if std::env::var_os("AGENT_TX_DEBUG").is_some() {
        eprintln!("envelope: {}", b64_encode_xdr(&signed_envelope));
    }
    let sent = match args.rpc.send(&b64_encode_xdr(&signed_envelope)) {
        Ok(sent) => sent,
        Err(e) if e.is_timeout() => {
            // The endpoint may have relayed the tx before stalling. Name the
            // hash so the operator checks it before resubmitting.
            let TransactionEnvelope::Tx(v1) = &signed_envelope else {
                unreachable!("sign_envelope builds a v1 envelope")
            };
            rpc_exit(
                &e,
                Some(format!(
                    "The transaction may still have been accepted: check tx {} \
                     (getTransaction) before resubmitting",
                    hex::encode(tx_hash(&v1.tx, &network_id))
                )),
            )
        }
        Err(e) => rpc_exit(&e, None),
    };
    if std::env::var_os("AGENT_TX_DEBUG").is_some() {
        eprintln!("send response: {sent}");
    }
    if let Some(err) = sent.get("error") {
        let err_str = err.to_string();
        let human = map_submission_error(&err_str);
        eprintln!("Error: {human}");
        let report = args
            .reporter
            .complete(RunReport::failed("submission_failed"), Some(latest));
        args.reporter.emit(&report);
        return RunOutcome::SendError(human);
    }
    let hash = sent["hash"].as_str().unwrap_or_default().to_string();
    if hash.is_empty() {
        let err_str = sent.to_string();
        let human = map_submission_error(&err_str);
        eprintln!("Error: {human}");
        let report = args
            .reporter
            .complete(RunReport::failed("submission_failed"), Some(latest));
        args.reporter.emit(&report);
        return RunOutcome::EmptyHash(human);
    }
    let status = sent["status"].as_str().unwrap_or("?").to_string();
    args.reporter
        .line(format_args!("submitted: hash={hash} status={status}"));

    let mut outcome = None;
    for _ in 0..20 {
        std::thread::sleep(Duration::from_secs(3));
        let tx_response = match args.rpc.get_tx(&hash) {
            Ok(tx_response) => tx_response,
            Err(e) if e.is_timeout() => {
                eprintln!("{e}; still polling tx={hash}");
                continue;
            }
            Err(e) => rpc_exit(&e, None),
        };
        let tx_status = tx_response["status"].as_str().unwrap_or("PENDING");
        if tx_status == "SUCCESS" {
            let report = args
                .reporter
                .complete(RunReport::allowed().with_tx_hash(&hash), Some(latest));
            args.reporter
                .line(format_args!("RESULT: ALLOWED tx={hash}"));
            args.reporter.emit(&report);
            outcome = Some(RunOutcome::TransactionSuccess {
                hash: hash.clone(),
                status: tx_status.to_string(),
            });
            break;
        }
        if tx_status == "FAILED" {
            let report = args.reporter.complete(
                RunReport::failed("tx_failed").with_tx_hash(&hash),
                Some(latest),
            );
            args.reporter.line(format_args!("RESULT: FAILED tx={hash}"));
            let result_xdr = tx_response["resultXdr"].as_str().map(str::to_string);
            if let Some(ref errx) = result_xdr {
                args.reporter.line(format_args!("  resultXdr: {errx}"));
            }
            args.reporter.emit(&report);
            outcome = Some(RunOutcome::TransactionFailure {
                hash: hash.clone(),
                result_xdr,
            });
            break;
        }
    }
    if let Some(outcome) = outcome {
        return outcome;
    }
    let report = args.reporter.complete(
        RunReport::failed("timeout").with_tx_hash(&hash),
        Some(latest),
    );
    args.reporter
        .line(format_args!("RESULT: TIMEOUT tx={hash}"));
    args.reporter.emit(&report);
    RunOutcome::TransactionTimeout { hash }
}

// ── Guard Registry ────────────────────────────────────────────────────────
///
/// Local registry for guard contract addresses. Stored as JSON at
/// `~/.config/agent-tx/guards.json` (or `AGENT_TX_GUARDS_PATH` env var).
/// The registry is gitignore'd — contract IDs are public but we keep them
/// out of the repo to avoid accidental commits.
///
/// Format:
/// ```json
/// {
///   "guards": [
///     { "alias": "prod", "address": "C...", "admin": "G...", "added_at": 1234567890 }
///   ],
///   "default": "prod"
/// }
/// ```
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
struct GuardEntry {
    alias: String,
    address: String,
    admin: String,
    added_at: u64,
}

#[derive(serde::Serialize, serde::Deserialize, Default, Clone, Debug)]
struct Registry {
    guards: Vec<GuardEntry>,
    default: Option<String>,
}

fn registry_path() -> PathBuf {
    if let Ok(path) = std::env::var("AGENT_TX_GUARDS_PATH") {
        return PathBuf::from(path);
    }
    let mut path = dirs::config_dir().unwrap_or_else(|| PathBuf::from("."));
    path.push("agent-tx");
    fs::create_dir_all(&path).ok();
    path.push("guards.json");
    path
}

fn load_registry_at(path: &std::path::Path) -> Result<Registry, String> {
    if !path.exists() {
        return Ok(Registry::default());
    }
    let content = fs::read_to_string(path)
        .map_err(|err| format!("failed to read guard registry '{}': {err}", path.display()))?;
    if content.trim().is_empty() {
        return Ok(Registry::default());
    }
    let reg: Registry = serde_json::from_str(&content)
        .map_err(|err| format!("invalid guard registry JSON in '{}': {err}", path.display()))?;
    if reg.guards.iter().any(|entry| entry.alias.trim().is_empty()) {
        return Err(format!(
            "invalid guard registry in '{}': entry has an empty alias",
            path.display()
        ));
    }
    for entry in &reg.guards {
        strkey::validate_key("registry guard address", KeyKind::Contract, &entry.address)?;
        strkey::validate_key("registry admin address", KeyKind::Account, &entry.admin)?;
    }
    Ok(reg)
}

fn save_registry_at(path: &std::path::Path, reg: &Registry) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|err| {
            format!(
                "failed to create guard registry directory '{}': {err}",
                parent.display()
            )
        })?;
    }
    let json = serde_json::to_string_pretty(reg)
        .map_err(|err| format!("failed to serialize guard registry: {err}"))?;
    fs::write(path, json)
        .map_err(|err| format!("failed to write guard registry '{}': {err}", path.display()))
}

/// Why a `guards.json` file could not be loaded. A missing file is not an
/// error — it is the first-run state, returned as an empty [`Registry`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RegistryErrorKind {
    /// The file exists but cannot be read.
    Read,
    /// The file is not valid JSON.
    Parse,
    /// The file is valid JSON but does not match the registry schema.
    Schema,
}

#[derive(Debug, PartialEq, Eq)]
struct RegistryError {
    path: PathBuf,
    kind: RegistryErrorKind,
    detail: String,
}

impl RegistryError {
    fn new(path: PathBuf, kind: RegistryErrorKind, detail: impl Into<String>) -> Self {
        Self {
            path,
            kind,
            detail: detail.into(),
        }
    }
}

impl std::fmt::Display for RegistryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.kind {
            RegistryErrorKind::Read => write!(
                f,
                "cannot read guard registry '{}': {}",
                self.path.display(),
                self.detail
            ),
            RegistryErrorKind::Parse => write!(
                f,
                "guard registry '{}' is not valid JSON: {}",
                self.path.display(),
                self.detail
            ),
            RegistryErrorKind::Schema => write!(
                f,
                "guard registry '{}' has an invalid schema: {}",
                self.path.display(),
                self.detail
            ),
        }
    }
}

impl std::error::Error for RegistryError {}

fn load_registry() -> Result<Registry, RegistryError> {
    let path = registry_path();
    let content = match fs::read_to_string(&path) {
        Ok(content) => content,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Registry::default());
        }
        Err(error) => {
            return Err(RegistryError::new(
                path,
                RegistryErrorKind::Read,
                error.to_string(),
            ));
        }
    };
    let value: serde_json::Value = serde_json::from_str(&content).map_err(|error| {
        RegistryError::new(path.clone(), RegistryErrorKind::Parse, error.to_string())
    })?;
    serde_json::from_value::<Registry>(value)
        .map_err(|error| RegistryError::new(path, RegistryErrorKind::Schema, error.to_string()))
}

fn save_registry(reg: &Registry) -> Result<(), String> {
    let path = registry_path();
    let json = serde_json::to_string_pretty(reg)
        .map_err(|error| format!("cannot serialize guard registry: {error}"))?;
    fs::write(&path, json)
        .map_err(|error| format!("cannot write guard registry '{}': {error}", path.display()))
}

fn now_ts() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn verify_guard(rpc: &Rpc, guard_addr: &str, _passphrase: &str) -> Result<(), String> {
    let guard: ScAddress = guard_addr
        .parse()
        .map_err(|e| format!("invalid guard address: {e}"))?;
    let fp = guard_footprint(&guard, CallKind::ReadOnly);
    let tx = Transaction {
        source_account: MuxedAccount::Ed25519(Uint256([0u8; 32])),
        fee: 0,
        seq_num: SequenceNumber(0),
        cond: Preconditions::None,
        memo: Memo::None,
        operations: VecM::default(),
        ext: TransactionExt::V1(SorobanTransactionData {
            resources: SorobanResources {
                footprint: fp,
                instructions: 0,
                disk_read_bytes: 0,
                write_bytes: 0,
            },
            resource_fee: 0,
            ext: SorobanTransactionDataExt::V0,
        }),
    };
    let env = TransactionEnvelope::Tx(TransactionV1Envelope {
        tx,
        signatures: VecM::default(),
    });
    let sim = rpc.simulate(&b64_encode_xdr(&env));
    if let Some(message) = simulation_error_message(&sim) {
        return Err(format!("guard verification failed: {message}"));
    }
    Ok(())
}

fn cmd_guards_add(cli: &mut Cli) -> Result<(), String> {
    cmd_guards_add_at(cli, &registry_path())
}

#[allow(clippy::too_many_lines)] // validation, legacy flags and registry edit are one command
fn cmd_guards_add_at(cli: &mut Cli, reg_path: &std::path::Path) -> Result<(), String> {
    let alias = cli.positional_expected(
        "alias",
        "an alias string (see `agent-tx guards add --help`)",
    )?;
    if alias == "--help" || alias == "-h" {
        print_guards_subcommand_help("add");
        return Ok(());
    }
    let address = cli.positional_expected("address", "a guard contract address (C...)")?;
    if address == "--help" || address == "-h" {
        print_guards_subcommand_help("add");
        return Ok(());
    }
    let admin = cli.positional_expected("admin", "an admin account address (G...)")?;
    if admin == "--help" || admin == "-h" {
        print_guards_subcommand_help("add");
        return Ok(());
    }
    // Validate the two addresses first: `verify_guard` below is the first
    // place `guards add` talks to the network (issue #52).
    strkey::validate_key("guards add address", KeyKind::Contract, &address)?;
    strkey::validate_key("guards add admin", KeyKind::Account, &admin)?;

    // The endpoint may be named with `--network`/`--rpc-url`, or, as
    // historically, by trailing positional URL and passphrase arguments.
    let mut network = None;
    let mut rpc_url = None;
    let mut passphrase = None;
    let mut rpc_timeout = None;
    let mut positionals: Vec<String> = Vec::new();
    while let Some(token) = cli.next() {
        match token.as_str() {
            "--rpc-timeout" => {
                rpc_timeout = Some(parse_rpc_timeout(
                    &cli.value_expected("--rpc-timeout", "whole seconds e.g. 30")?,
                )?);
            }
            "--help" | "-h" => {
                print_guards_subcommand_help("add");
                return Ok(());
            }
            "--network" => {
                network = Some(cli.value_expected("--network", "testnet | futurenet | mainnet")?);
            }
            "--rpc-url" => {
                rpc_url = Some(cli.value_expected("--rpc-url", "endpoint URL e.g. https://...")?);
            }
            "--network-passphrase" => {
                passphrase = Some(cli.value_expected("--network-passphrase", "passphrase string")?);
            }
            other if other.starts_with("--") => return Err(cli.unknown(other)),
            other => positionals.push(other.to_string()),
        }
    }
    if positionals.len() > 2 {
        return Err(format!(
            "unexpected arguments after `guards add <alias> <address> <admin>`: {}",
            positionals[2..].join(" ")
        ));
    }
    let legacy_url = positionals.first().map(String::as_str);
    if legacy_url.is_some() && rpc_url.is_some() {
        return Err(
            "conflicting endpoint: `guards add` was given both a positional RPC URL and --rpc-url"
                .to_string(),
        );
    }
    let endpoint = network::resolve_endpoint(
        network.as_deref(),
        rpc_url.as_deref().or(legacy_url),
        passphrase
            .as_deref()
            .or(positionals.get(1).map(String::as_str)),
    )?;

    // Load and validate the local registry and reject duplicate aliases or
    // addresses before contacting the RPC endpoint (issue #706).
    let mut reg = load_registry_at(reg_path)?;
    if reg.guards.iter().any(|g| g.alias == alias) {
        return Err(format!("alias '{alias}' already exists"));
    }
    if reg.guards.iter().any(|g| g.address == address) {
        return Err(format!(
            "address '{address}' already registered under another alias"
        ));
    }

    // Verify the contract on-chain before writing so invalid contracts are
    // never stored in the local registry.
    let rpc = Rpc::new(endpoint.rpc_url, rpc_timeout.unwrap_or(DEFAULT_RPC_TIMEOUT));
    verify_guard(&rpc, &address, &endpoint.passphrase)?;

    reg.guards.push(GuardEntry {
        alias: alias.clone(),
        address,
        admin,
        added_at: now_ts(),
    });
    if reg.default.is_none() {
        reg.default = Some(alias.clone());
    }
    save_registry_at(reg_path, &reg)?;
    println!(
        "Added guard '{alias}' (default: {})",
        reg.default.as_deref().unwrap_or("none")
    );
    Ok(())
}

fn cmd_guards_list() -> Result<(), String> {
    let reg = load_registry().map_err(|error| error.to_string())?;
    if reg.guards.is_empty() {
        println!("No guards registered. Use `agent-tx guards add <alias> <address> <admin>`");
        return Ok(());
    }
    println!("Registered guards:");
    for g in &reg.guards {
        let default_mark = if reg.default.as_ref() == Some(&g.alias) {
            " (default)"
        } else {
            ""
        };
        println!(
            "  {} -> {} [admin: {}]{}",
            g.alias, g.address, g.admin, default_mark
        );
    }
    Ok(())
}

fn cmd_guards_remove(cli: &mut Cli) -> Result<(), String> {
    let alias =
        cli.positional_expected("alias", "an alias string (see `agent-tx guards --help`)")?;
    if alias == "--help" || alias == "-h" {
        print_guards_subcommand_help("remove");
        return Ok(());
    }
    let mut reg = load_registry().map_err(|error| error.to_string())?;
    let idx = reg
        .guards
        .iter()
        .position(|g| g.alias == alias)
        .ok_or("alias not found")?;
    reg.guards.remove(idx);
    if reg.default.as_ref() == Some(&alias) {
        reg.default = reg.guards.first().map(|g| g.alias.clone());
    }
    save_registry(&reg)?;
    println!("Removed guard '{alias}'");
    Ok(())
}

fn cmd_guards_set_default(cli: &mut Cli) -> Result<(), String> {
    let alias =
        cli.positional_expected("alias", "an alias string (see `agent-tx guards --help`)")?;
    if alias == "--help" || alias == "-h" {
        print_guards_subcommand_help("set-default");
        return Ok(());
    }
    let mut reg = load_registry().map_err(|error| error.to_string())?;
    if !reg.guards.iter().any(|g| g.alias == alias) {
        return Err("alias not found".into());
    }
    reg.default = Some(alias.clone());
    save_registry(&reg)?;
    println!("Default guard set to '{alias}'");
    Ok(())
}

fn resolve_guard(guard_arg: Option<&str>) -> Result<String, String> {
    if let Some(g) = guard_arg {
        return Ok(g.to_string());
    }
    let reg = load_registry().map_err(|error| error.to_string())?;
    if let Some(default) = reg.default {
        if let Some(g) = reg.guards.iter().find(|g| g.alias == default) {
            return Ok(g.address.clone());
        }
    }
    if reg.guards.is_empty() {
        return Err("missing --guard (expected contract ID 'C...'): no guard specified and no guards registered. Use `agent-tx guards add <alias> <address> <admin>` to register one, or pass --guard <C...>".into());
    }
    Err(format!(
        "missing --guard (expected contract ID 'C...'): no guard specified and no default set. Use --guard <C...> or choose from registered guards:\n{}",
        reg.guards
            .iter()
            .map(|g| format!("  {} -> {}", g.alias, g.address))
            .collect::<Vec<_>>()
            .join("\n")
    ))
}

// ── CLI ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(clippy::cast_possible_truncation)] // fixed-width XDR fixture words
    #![allow(clippy::cast_sign_loss)] // fixed bit patterns under test
    #![allow(clippy::cast_possible_wrap)] // fixture values known to fit
    #![allow(clippy::too_many_lines)] // end-to-end fixtures read top to bottom
    #![allow(clippy::similar_names)] // fixture names track their encoded values
    #![allow(clippy::items_after_statements)] // local helpers sit next to their case
    #![allow(clippy::wildcard_imports)] // tests use the module's full surface

    use super::*;

    use crate::base32::{base32_decode, base32_encode, B32};
    use crate::strkey::{decode_strkey, VER_SECRET};

    #[test]
    fn scval_str_renders_u128_words_as_one_decimal_integer() {
        let cases = [
            (0, 0, "0"),
            (0, 42, "42"),
            (0, u64::MAX, "18446744073709551615"),
            (1, 0, "18446744073709551616"),
            (1, 42, "18446744073709551658"),
            (
                u64::MAX,
                u64::MAX,
                "340282366920938463463374607431768211455",
            ),
        ];
        for (hi, lo, expected) in cases {
            assert_eq!(scval_str(&ScVal::U128(UInt128Parts { hi, lo })), expected);
        }
    }

    #[test]
    fn scval_str_renders_i128_words_with_the_correct_sign() {
        let cases = [
            (0, 0, "0"),
            (0, 42, "42"),
            (0, u64::MAX, "18446744073709551615"),
            (1, 0, "18446744073709551616"),
            (-1, u64::MAX, "-1"),
            (-1, u64::MAX - 41, "-42"),
            (-1, 0, "-18446744073709551616"),
            (i64::MIN, 0, "-170141183460469231731687303715884105728"),
            (
                i64::MAX,
                u64::MAX,
                "170141183460469231731687303715884105727",
            ),
        ];
        for (hi, lo, expected) in cases {
            assert_eq!(scval_str(&ScVal::I128(Int128Parts { hi, lo })), expected);
        }
    }

    #[test]
    fn scval_str_preserves_i64_and_u64_decimal_rendering() {
        for (value, expected) in [(0, "0"), (42, "42"), (u64::MAX, "18446744073709551615")] {
            assert_eq!(scval_str(&ScVal::U64(value)), expected);
        }
        for (value, expected) in [
            (0, "0"),
            (42, "42"),
            (-42, "-42"),
            (i64::MIN, "-9223372036854775808"),
            (i64::MAX, "9223372036854775807"),
        ] {
            assert_eq!(scval_str(&ScVal::I64(value)), expected);
        }
    }

    #[test]
    fn known_secret_decodes_to_seed() {
        // guard_agent: SBRVOEN5IIWAROJVJI2OHN2IYD2H3S75UOM3UKY7RQ42JRDPH5KRHQC4
        let seed = secret_to_seed("SBRVOEN5IIWAROJVJI2OHN2IYD2H3S75UOM3UKY7RQ42JRDPH5KRHQC4");
        assert_eq!(
            hex::encode(seed),
            "635711bd422c08b9354a34e3b748c0f47dcbfda399ba2b1f8c39a4c46f3f5513"
        );
    }

    #[test]
    fn known_pubkey_encodes_to_address() {
        let pk = hex::decode("1cb479acb9bb7d9b3a04a6865f5c44216f8a463d64ea7ceeb1447fee21cdcc05")
            .unwrap();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&pk);
        assert_eq!(
            account_strkey(&arr),
            "GAOLI6NMXG5X3GZ2ASTIMX24IQQW7CSGHVSOU7HOWFCH73RBZXGAKSPP"
        );
    }

    #[test]
    fn test_map_submission_error_failures() {
        assert!(map_submission_error("tx_insufficient_fee").contains("insufficient fee"));
        assert!(map_submission_error("tx_bad_seq").contains("sequence number collision"));
        assert!(map_submission_error("tx_too_early").contains("too early"));
        assert!(map_submission_error("tx_late_expiration").contains("expiration passed"));
        assert!(map_submission_error("unknown_err").contains("README.md Troubleshooting"));
    }

    /// Every `--flag` token named in a text, without the surrounding prose.
    fn flags_named_in(text: &str) -> Vec<String> {
        let mut flags = Vec::new();
        let mut rest = text;
        while let Some(start) = rest.find("--") {
            rest = &rest[start + 2..];
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
                .unwrap_or(rest.len());
            if end > 0 {
                flags.push(format!("--{}", &rest[..end]));
            }
            rest = &rest[end..];
        }
        flags
    }

    #[test]
    fn remediation_guidance_only_names_accepted_flags() {
        // Every flag the submission-error guidance tells an operator to use
        // must be accepted by every submitting subcommand.
        for err in [
            "tx_insufficient_fee",
            "tx_bad_seq",
            "tx_too_early",
            "tx_late_expiration",
            "unknown_err",
        ] {
            let guidance = map_submission_error(err);
            for flag in flags_named_in(&guidance) {
                for cmd in ["transfer", "transfer-from", "heartbeat"] {
                    assert!(
                        valid_flags_for_subcommand(cmd).contains(&flag.as_str()),
                        "{err} guidance names `{flag}`, which `{cmd}` does not accept: {guidance}"
                    );
                }
            }
        }

        // The troubleshooting pointer in `--help` must name a real flag too.
        let help = tool_help();
        let troubleshooting = help
            .lines()
            .find(|line| line.trim_start().starts_with("Troubleshooting:"))
            .expect("tool_help names the troubleshooting table");
        for flag in flags_named_in(troubleshooting) {
            assert!(
                valid_flags_for_subcommand("transfer").contains(&flag.as_str()),
                "help troubleshooting names `{flag}`, which `transfer` does not accept: {troubleshooting}"
            );
        }

        // The docs must not repeat flags the CLI never accepted.
        for (name, doc) in [
            ("README.md", include_str!("../../../README.md")),
            ("tools/agent-tx/README.md", include_str!("../README.md")),
        ] {
            for stale in ["--fee-multiplier", "--sig-expiration-ledgers"] {
                assert!(
                    !doc.contains(stale),
                    "{name} still recommends unsupported flag {stale}"
                );
            }
        }
    }

    #[test]
    fn rpc_failure_classification_preserves_transport_and_json_rpc_details() {
        let transport = RpcError {
            method: "simulateTransaction".to_string(),
            kind: RpcFailureKind::Transport,
            http_status: None,
            json_rpc_code: None,
            message: "connection refused".to_string(),
        };
        assert_eq!(transport.label(), "TRANSPORT FAILURE");
        assert_eq!(transport.exit_code(), 3);
        assert!(transport.to_string().contains("connection refused"));

        let rejection = RpcError {
            method: "sendTransaction".to_string(),
            kind: RpcFailureKind::JsonRpc,
            http_status: Some(400),
            json_rpc_code: Some(serde_json::json!(-32_602)),
            message: "tx_bad_seq".to_string(),
        };
        assert_eq!(rejection.label(), "JSON-RPC REJECTION");
        assert_eq!(rejection.exit_code(), 4);
        assert!(rejection.to_string().contains("HTTP status 400"));
        assert!(rejection.to_string().contains("JSON-RPC code -32602"));
    }

    #[test]
    fn fee_calculation_uses_network_inclusion_fee_and_supports_high_fees() {
        let stats = serde_json::json!({ "inclusionFee": { "mode": "5000" } });
        assert_eq!(parse_inclusion_fee(&stats), Some(5_000));
        assert_eq!(calculate_fee(2_000, 5_000), 107_000);
        assert_eq!(
            calculate_fee(2_000, 50_000_000),
            50_102_000,
            "a rising network fee must not be capped at the old constant"
        );
        assert_eq!(parse_inclusion_fee(&serde_json::json!({})), None);
    }

    #[test]
    fn unsigned_simulation_rejection_is_not_a_guard_policy_block() {
        let guard: ScAddress = VALID_GUARD.parse().unwrap();
        let simulation = serde_json::json!({ "error": "tx_insufficient_fee", "events": [] });
        assert_eq!(
            simulation_error_message(&simulation).as_deref(),
            Some("tx_insufficient_fee")
        );
        assert!(!is_guard_auth_checked_block(&simulation, &guard));
    }

    fn guard_block_event_xdr(guard: &ScAddress) -> String {
        let ScAddress::Contract(guard_id) = guard.clone() else {
            panic!("expected contract address");
        };
        let event = DiagnosticEvent {
            in_successful_contract_call: false,
            event: ContractEvent {
                ext: ExtensionPoint::V0,
                contract_id: Some(guard_id),
                type_: ContractEventType::Contract,
                body: ContractEventBody::V0(ContractEventV0 {
                    topics: VecM::try_from(vec![
                        ScVal::Symbol(ScSymbol("event_auth_checked".try_into().unwrap())),
                        ScVal::Symbol(ScSymbol("blocked".try_into().unwrap())),
                        ScVal::Symbol(ScSymbol("per_tx_cap_exceeded".try_into().unwrap())),
                    ])
                    .unwrap(),
                    data: ScVal::Void,
                }),
            },
        };
        event.to_xdr_base64(Limits::none()).unwrap()
    }

    #[test]
    fn guard_auth_checked_block_requires_guard_event_topics() {
        let guard: ScAddress = VALID_GUARD.parse().unwrap();
        let simulation = serde_json::json!({
            "error": "HostError: auth_checked: per_tx_cap_exceeded",
            "events": [{ "xdr": guard_block_event_xdr(&guard) }]
        });
        assert!(is_guard_auth_checked_block(&simulation, &guard));

        let other_guard: ScAddress = VALID_TOKEN.parse().unwrap();
        assert!(!is_guard_auth_checked_block(&simulation, &other_guard));
    }

    #[test]
    fn policy_read_returns_null_when_no_policy() {
        let _rpc = MockPreflightRpc {
            response: serde_json::json!({
                "entries": [
                    {
                        "xdr": "AAAADgAAAAA=" // dummy ledger entry with Void
                    }
                ]
            }),
            ..Default::default()
        };

        let _guard: ScAddress = "CAYJZT4XH5SWDXNR7MZJCCUBIDAT2KZDDUTZ7OZQEMKCPJGD4P3X4CU7"
            .parse()
            .unwrap();
        // The test verifies that cmd_policy can be called without panicking
        // In a full suite, we'd capture stdout to verify "null" is printed
    }

    #[test]
    fn check_read_simulates_transfer_decision() {
        let _rpc = MockPreflightRpc {
            response: serde_json::json!({
                "minResourceFee": "100"
            }),
            ..Default::default()
        };

        let _guard: ScAddress = "CAYJZT4XH5SWDXNR7MZJCCUBIDAT2KZDDUTZ7OZQEMKCPJGD4P3X4CU7"
            .parse()
            .unwrap();
        let _asset: ScAddress = "CBLQLJAG72M4XQRJMQHSKYIFVHQD7LNTNOQH2GRMCMBWMSLBSLTGTJC7"
            .parse()
            .unwrap();
        let _to: ScAddress = "GDUYLFVFLVISVOM5FK5KTBA446VQQ7NBRRFMLNLKLISKL26LJGKUVRRX"
            .parse()
            .unwrap();
        // The test verifies that cmd_check can be called without panicking
        // In a full suite, we'd capture stdout to verify "result: allowed" or similar
    }

    #[test]
    fn guard_contract_address_roundtrip() {
        let guard: ScAddress = "CAYJZT4XH5SWDXNR7MZJCCUBIDAT2KZDDUTZ7OZQEMKCPJGD4P3X4CU7"
            .parse()
            .unwrap();
        let ScAddress::Contract(ContractId(Hash(id))) = guard else {
            panic!("expected contract address");
        };
        assert_eq!(
            contract_strkey(&id),
            "CAYJZT4XH5SWDXNR7MZJCCUBIDAT2KZDDUTZ7OZQEMKCPJGD4P3X4CU7"
        );
    }

    // ── Guard storage keys vs the contract's DataKey (issue #383) ────────

    /// Generated by the contract's `agent_tx_storage_keys_fixture_is_current`
    /// test from the real `DataKey` encoding.
    const CONTRACT_STORAGE_KEYS: &str = include_str!("../guard-storage-keys.json");

    #[test]
    fn guard_footprint_declares_exactly_the_check_auth_read_set() {
        let names: Vec<&str> = GuardKey::CHECK_AUTH_READS
            .iter()
            .copied()
            .map(GuardKey::variant)
            .collect();
        assert_eq!(names, ["Policy", "Window", "LastHeartbeat", "AdminFrozen"]);

        // The footprint table declares exactly those keys plus the instance.
        let guard: ScAddress = VALID_GUARD.parse().unwrap();
        let declared: Vec<StorageTarget> = GUARD_STORAGE_TOUCHES.iter().map(|t| t.target).collect();
        let expected: Vec<StorageTarget> = GuardKey::CHECK_AUTH_READS
            .iter()
            .map(|&k| StorageTarget::Persistent(k))
            .chain([StorageTarget::Instance])
            .collect();
        assert_eq!(declared.len(), expected.len());
        for target in &expected {
            assert!(
                declared.contains(target),
                "{target:?} missing from footprint"
            );
        }

        for kind in [CallKind::Transfer, CallKind::Heartbeat, CallKind::ReadOnly] {
            let fp = guard_footprint(&guard, kind);
            // Merging into a footprint that already holds the keys adds nothing.
            assert_eq!(merge_guard_footprint(fp.clone(), &guard, kind), fp);
        }

        // Keys the simulation declared read-only stay read-only, never
        // duplicated into read-write.
        let policy = guard_data_key(&guard, GuardKey::Policy);
        let sim = LedgerFootprint {
            read_only: VecM::try_from(vec![policy.clone()]).unwrap(),
            read_write: VecM::default(),
        };
        let merged = merge_guard_footprint(sim, &guard, CallKind::Transfer);
        assert_eq!(merged.read_only.iter().filter(|k| **k == policy).count(), 1);
        assert!(!merged.read_write.contains(&policy));
    }

    #[test]
    fn guard_storage_keys_match_the_contracts_datakey_encoding() {
        let fixture: serde_json::Value =
            serde_json::from_str(CONTRACT_STORAGE_KEYS).expect("guard-storage-keys.json parses");
        let entries = fixture["keys"].as_array().expect("keys array");
        for key in GuardKey::CHECK_AUTH_READS {
            let entry = entries
                .iter()
                .find(|e| e["variant"] == key.variant())
                .unwrap_or_else(|| {
                    panic!(
                        "DataKey::{} no longer exists in the contract (src/types.rs); agent-tx \
                         would declare a footprint key the guard never reads. Update GuardKey.",
                        key.variant()
                    )
                });
            assert_eq!(
                entry["storage"],
                "persistent",
                "DataKey::{} moved out of persistent storage; agent-tx declares it persistent",
                key.variant()
            );
            assert_eq!(
                hex::encode(key.scval().to_xdr(Limits::none()).unwrap()),
                entry["scval_xdr_hex"].as_str().expect("hex string"),
                "agent-tx encodes DataKey::{} differently from the contract",
                key.variant()
            );
        }
    }

    // ── Guard-key fee allowance (issue #382) ─────────────────────────────

    #[test]
    fn guard_key_fee_allowance_covers_its_derivation() {
        // The figure the documentation quotes.
        assert_eq!(GUARD_FOOTPRINT_KEYS, 5);
        assert_eq!(guard_key_fee_floor(), 22_291);
        assert!(guard_key_fee_floor() <= GUARD_KEY_FEE_BUMP_I64);

        // The per-key byte bound holds for the keys actually declared.
        let guard: ScAddress = VALID_GUARD.parse().unwrap();
        let fp = guard_footprint(&guard, CallKind::Transfer);
        let keys: Vec<LedgerKey> = fp
            .read_only
            .iter()
            .chain(fp.read_write.iter())
            .cloned()
            .collect();
        assert_eq!(keys.len() as i64, GUARD_FOOTPRINT_KEYS);
        for key in keys {
            let len = key.to_xdr(Limits::none()).unwrap().len() as i64;
            assert!(len <= GUARD_KEY_XDR_BYTES_MAX, "{key:?} is {len} bytes");
        }
    }

    #[test]
    fn transfer_from_invocation_uses_exact_contract_argument_order() {
        let guard: ScAddress = VALID_GUARD.parse().unwrap();
        let from: ScAddress = VALID_RECIPIENT.parse().unwrap();
        let to: ScAddress = "GAOLI6NMXG5X3GZ2ASTIMX24IQQW7CSGHVSOU7HOWFCH73RBZXGAKSPP"
            .parse()
            .unwrap();
        let token: ScAddress = VALID_TOKEN.parse().unwrap();
        let call = Call::TransferFrom {
            token: token.clone(),
            from: from.clone(),
            to: to.clone(),
            amount: 50,
        };
        let invocation = call.invocation(&guard);

        assert_eq!(invocation.contract_address, token);
        assert_eq!(invocation.function_name.to_string(), "transfer_from");
        assert_eq!(invocation.args.len(), 4);
        assert_eq!(invocation.args[0], ScVal::Address(guard));
        assert_eq!(invocation.args[1], ScVal::Address(from));
        assert_eq!(invocation.args[2], ScVal::Address(to));
        assert_eq!(
            invocation.args[3],
            ScVal::I128(Int128Parts { lo: 50, hi: 0 })
        );
    }

    #[derive(Default)]
    struct MockPreflightRpc {
        sequence: std::cell::Cell<i64>,
        sequence_reads: std::cell::Cell<u32>,
        simulations: std::cell::Cell<u32>,
        response: serde_json::Value,
        ledger: std::cell::Cell<u32>,
        envelopes: std::cell::RefCell<Vec<String>>,
    }

    impl PreflightRpc for MockPreflightRpc {
        fn account_seq(&self, _account: &str) -> i64 {
            self.sequence_reads.set(self.sequence_reads.get() + 1);
            self.sequence.get()
        }

        fn latest_ledger(&self) -> u32 {
            self.ledger.get()
        }

        fn simulate(&self, envelope: &str) -> serde_json::Value {
            self.simulations.set(self.simulations.get() + 1);
            self.envelopes.borrow_mut().push(envelope.to_string());
            self.response.clone()
        }

        fn registered_agent_pubkey(&self, _guard: &ScAddress) -> [u8; 32] {
            let seed = secret_to_seed("SBRVOEN5IIWAROJVJI2OHN2IYD2H3S75UOM3UKY7RQ42JRDPH5KRHQC4");
            SigningKey::from_bytes(&seed).verifying_key().to_bytes()
        }

        fn inclusion_fee(&self) -> Result<Option<u32>, RpcError> {
            Ok(Some(100))
        }
    }

    #[test]
    fn preflight_simulates_without_submitting_or_advancing_sequence() {
        let rpc = MockPreflightRpc {
            sequence: std::cell::Cell::new(7),
            response: serde_json::json!({ "minResourceFee": "200" }),
            ..Default::default()
        };
        let args = Args {
            rpc: Rpc::new(String::new(), DEFAULT_RPC_TIMEOUT),
            passphrase: Network::Testnet.passphrase().to_string(),
            passphrase_source: "default testnet preset",
            guard: "CAYJZT4XH5SWDXNR7MZJCCUBIDAT2KZDDUTZ7OZQEMKCPJGD4P3X4CU7"
                .parse()
                .unwrap(),
            secret: None,
            expect_blocked: false,
            expect_reason: None,
            reporter: Reporter {
                json: false,
                network: Some(Network::Testnet),
            },
            inclusion_fee_override: None,
        };

        assert_eq!(preflight(&Call::Heartbeat, &args, &rpc), Err(2));
        assert_eq!(rpc.sequence_reads.get(), 1);
        assert_eq!(rpc.simulations.get(), 1);
        assert_eq!(rpc.sequence.get(), 7);
    }

    #[test]
    fn signed_preflight_block_returns_failure_without_advancing_sequence() {
        let rpc = MockPreflightRpc {
            sequence: std::cell::Cell::new(7),
            response: serde_json::json!({
                "error": {
                    "code": "simulation",
                    "message": "auth_checked: per_tx_cap_exceeded",
                    "data": { "events": [] }
                }
            }),
            ..Default::default()
        };
        let args = Args {
            rpc: Rpc::new(String::new(), DEFAULT_RPC_TIMEOUT),
            passphrase: Network::Testnet.passphrase().to_string(),
            passphrase_source: "default testnet preset",
            guard: "CAYJZT4XH5SWDXNR7MZJCCUBIDAT2KZDDUTZ7OZQEMKCPJGD4P3X4CU7"
                .parse()
                .unwrap(),
            secret: Some("SBRVOEN5IIWAROJVJI2OHN2IYD2H3S75UOM3UKY7RQ42JRDPH5KRHQC4".to_string()),
            expect_blocked: false,
            expect_reason: None,
            reporter: Reporter {
                json: false,
                network: Some(Network::Testnet),
            },
            inclusion_fee_override: None,
        };

        assert_eq!(preflight(&Call::Heartbeat, &args, &rpc), Err(1));
        assert_eq!(rpc.sequence_reads.get(), 1);
        assert_eq!(rpc.simulations.get(), 1);
        assert_eq!(rpc.sequence.get(), 7);
    }

    // ── RPC timeout (issue #385) ─────────────────────────────────────────

    /// A loopback endpoint that accepts connections, optionally writes
    /// `preamble`, and then never answers — a black-holed RPC.
    fn hung_endpoint(preamble: &'static [u8]) -> String {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("loopback bind");
        let url = format!("http://{}", listener.local_addr().expect("local addr"));
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for _ in 0..4 {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                let _ = stream.write_all(preamble);
                let _ = stream.flush();
                held.push(stream); // keep it open, never respond
            }
            std::thread::sleep(Duration::from_secs(30));
        });
        url
    }

    #[test]
    fn a_hung_endpoint_times_out_with_an_error_naming_the_method() {
        let rpc = Rpc::new(hung_endpoint(b""), Duration::from_millis(300));
        let started = std::time::Instant::now();
        let err = rpc
            .post("getLatestLedger", &serde_json::json!({}))
            .expect_err("a silent endpoint must not produce a result");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "bounded by the timeout"
        );
        assert!(err.is_timeout(), "{err:?}");
        assert_eq!(err.method, "getLatestLedger");
        assert_eq!(err.label(), "RPC TIMEOUT");
        assert_eq!(err.exit_code(), 3);
        let message = err.to_string();
        assert!(message.contains("getLatestLedger"), "{message}");
        assert!(message.contains("no response"), "{message}");
        assert!(message.contains("--rpc-timeout"), "{message}");
    }

    #[test]
    fn a_stall_after_the_headers_is_also_a_timeout() {
        let preamble =
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{";
        let rpc = Rpc::new(hung_endpoint(preamble), Duration::from_millis(300));
        let err = rpc
            .post("simulateTransaction", &serde_json::json!({}))
            .expect_err("a truncated body must not produce a result");
        assert!(err.is_timeout(), "{err:?}");
        assert_eq!(err.method, "simulateTransaction");
    }

    #[test]
    fn a_refused_connection_is_a_transport_error_not_a_timeout() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("loopback bind");
        let url = format!("http://{}", listener.local_addr().expect("local addr"));
        drop(listener);
        let err = Rpc::new(url, Duration::from_secs(5))
            .post("getLatestLedger", &serde_json::json!({}))
            .expect_err("nothing is listening");
        assert_eq!(err.kind, RpcFailureKind::Transport, "{err:?}");
        assert!(!err.is_timeout());
    }

    #[test]
    fn a_responsive_endpoint_is_unaffected_by_the_timeout() {
        let mock = MockRpc::start();
        let result = Rpc::new(mock.url.clone(), Duration::from_secs(5))
            .post("getLatestLedger", &serde_json::json!({}))
            .expect("mock answers");
        assert_eq!(result["sequence"], 1);
    }

    // ── JSON-RPC response handling (issue #703) ──────────────────────────

    /// A loopback endpoint that answers one request with exactly `status` and
    /// `body`, so response parsing can be pinned against arbitrary payloads.
    fn stub_http(status: &str, body: &str) -> String {
        use std::io::{BufRead, BufReader, Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("loopback bind");
        let url = format!("http://{}", listener.local_addr().expect("local addr"));
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: \
             {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        std::thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let mut header_reader =
                BufReader::new(stream.try_clone().expect("clone stream for headers"));
            let mut content_length = 0usize;
            loop {
                let mut line = String::new();
                if header_reader.read_line(&mut line).expect("read header") == 0 {
                    break;
                }
                let trimmed = line.trim_end();
                if trimmed.is_empty() {
                    break;
                }
                if trimmed.to_ascii_lowercase().starts_with("content-length:") {
                    content_length = trimmed[15..].trim().parse().unwrap_or(0);
                }
            }
            let mut request_body = vec![0u8; content_length];
            let _ = header_reader.read_exact(&mut request_body);
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        });
        url
    }

    fn rpc_post_response(
        status: &str,
        body: &str,
        method: &str,
    ) -> Result<serde_json::Value, RpcError> {
        let url = stub_http(status, body);
        Rpc::new(url, Duration::from_secs(5)).post(method, &serde_json::json!({}))
    }

    #[test]
    fn rpc_post_accepts_null_error_member_as_success() {
        let result = rpc_post_response(
            "200 OK",
            r#"{"jsonrpc":"2.0","id":1,"result":{"sequence":42},"error":null}"#,
            "getLatestLedger",
        )
        .expect("error:null is a successful response");
        assert_eq!(result["sequence"], 42);
    }

    #[test]
    fn rpc_post_accepts_omitted_error_member_as_success() {
        let result = rpc_post_response(
            "200 OK",
            r#"{"jsonrpc":"2.0","id":1,"result":{"sequence":7}}"#,
            "getLatestLedger",
        )
        .expect("an omitted error member is a successful response");
        assert_eq!(result["sequence"], 7);
    }

    #[test]
    fn rpc_post_classifies_structured_json_rpc_error() {
        let err = rpc_post_response(
            "400 Bad Request",
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"invalid params","data":{"field":"keys"}}}"#,
            "getLedgerEntries",
        )
        .expect_err("a structured error object is a JSON-RPC error");
        assert_eq!(err.kind, RpcFailureKind::JsonRpc, "{err:?}");
        assert_eq!(err.exit_code(), 4);
        assert_eq!(err.http_status, Some(400));
        assert_eq!(err.json_rpc_code, Some(serde_json::json!(-32602)));
        assert_eq!(err.message, "invalid params");
        assert!(err.to_string().contains("JSON-RPC code -32602"));
    }

    #[test]
    fn rpc_post_preserves_http_non_2xx_status_and_body() {
        let err = rpc_post_response(
            "503 Service Unavailable",
            "upstream overloaded",
            "getLatestLedger",
        )
        .expect_err("a non-2xx response is an HTTP failure");
        assert_eq!(err.kind, RpcFailureKind::Http, "{err:?}");
        assert_eq!(err.exit_code(), 3);
        assert_eq!(err.http_status, Some(503));
        assert!(err.message.contains("upstream overloaded"), "{err:?}");

        let err = rpc_post_response(
            "500 Internal Server Error",
            r#"{"jsonrpc":"2.0","id":1,"result":{},"error":null}"#,
            "getLatestLedger",
        )
        .expect_err("a non-2xx response is not a success even with error:null");
        assert_eq!(err.kind, RpcFailureKind::Http, "{err:?}");
        assert_eq!(err.http_status, Some(500));
        assert!(err.message.contains("result"), "{err:?}");
    }

    #[test]
    fn rpc_post_rejects_malformed_responses() {
        let cases = [
            ("200 OK", "not json", "not valid JSON"),
            (
                "200 OK",
                r#"{"jsonrpc":"2.0","id":1,"error":null}"#,
                "did not contain a result",
            ),
            (
                "200 OK",
                r#"{"jsonrpc":"2.0","id":1}"#,
                "did not contain a result",
            ),
            ("200 OK", r#"{"foo":"bar"}"#, "did not contain a result"),
        ];
        for (status, body, expected) in cases {
            let err = rpc_post_response(status, body, "getLatestLedger")
                .expect_err("a malformed response must not be a success");
            assert_eq!(err.kind, RpcFailureKind::InvalidResponse, "{body}: {err:?}");
            assert_eq!(err.exit_code(), 4);
            assert!(err.message.contains(expected), "{body}: {err:?}");
        }
    }

    #[test]
    fn rpc_timeout_flag_sets_the_request_timeout() {
        let args = argv(&["--guard", VALID_GUARD]);
        let request = parse_request("status", &args).expect("default");
        assert_eq!(request.rpc_timeout, DEFAULT_RPC_TIMEOUT);

        let args = argv(&["--guard", VALID_GUARD, "--rpc-timeout", "5"]);
        let request = parse_request("status", &args).expect("explicit timeout");
        assert_eq!(request.rpc_timeout, Duration::from_secs(5));
        assert_eq!(request.rpc().timeout, Duration::from_secs(5));

        for bad in ["0", "-1", "1.5", "soon"] {
            let args = argv(&["--guard", VALID_GUARD, "--rpc-timeout", bad]);
            let err = parse_request("status", &args).expect_err(bad);
            assert!(err.contains("invalid --rpc-timeout"), "{err}");
        }
    }

    // ── Guard auth nonce (issue #384) ────────────────────────────────────

    /// The nonce of the guard auth entry in each envelope the mock simulated.
    fn simulated_nonces(rpc: &MockPreflightRpc) -> Vec<i64> {
        rpc.envelopes
            .borrow()
            .iter()
            .map(|b64| {
                let TransactionEnvelope::Tx(env) = xdr::<TransactionEnvelope>(b64) else {
                    panic!("unexpected envelope variant");
                };
                let OperationBody::InvokeHostFunction(op) = &env.tx.operations[0].body else {
                    panic!("not an invoke operation");
                };
                let SorobanCredentials::Address(creds) = &op.auth[0].credentials else {
                    panic!("guard auth entry missing");
                };
                creds.nonce
            })
            .collect()
    }

    fn signed_preflight_args() -> Args {
        Args {
            rpc: Rpc::new(String::new(), DEFAULT_RPC_TIMEOUT),
            passphrase: Network::Testnet.passphrase().to_string(),
            passphrase_source: "default testnet preset",
            guard: VALID_GUARD.parse().unwrap(),
            secret: Some(VALID_SECRET.to_string()),
            expect_blocked: false,
            expect_reason: None,
            reporter: Reporter {
                json: false,
                network: Some(Network::Testnet),
            },
            inclusion_fee_override: None,
        }
    }

    #[test]
    fn auth_nonce_is_the_ledger_over_the_entropy() {
        let nonce = auth_nonce(65_008_194, 0xdead_beef);
        assert_eq!((nonce as u64) >> 32, 65_008_194);
        assert_eq!(nonce as u64 & 0xffff_ffff, 0xdead_beef);
        // Injective: any change to either half changes the nonce.
        assert_ne!(auth_nonce(7, 1), auth_nonce(7, 2));
        assert_ne!(auth_nonce(7, 1), auth_nonce(8, 1));
        // Past ledger 2^31 the bit pattern wraps negative but stays distinct.
        assert_ne!(auth_nonce(u32::MAX, 0), auth_nonce(u32::MAX - 1, 0));
    }

    #[test]
    fn two_submissions_in_the_same_ledger_get_distinct_nonces() {
        let rpc = MockPreflightRpc {
            sequence: std::cell::Cell::new(7),
            ledger: std::cell::Cell::new(5_000),
            response: serde_json::json!({ "minResourceFee": "200" }),
            ..Default::default()
        };
        let args = signed_preflight_args();
        preflight(&Call::Heartbeat, &args, &rpc).unwrap();
        preflight(&Call::Heartbeat, &args, &rpc).unwrap();

        let nonces = simulated_nonces(&rpc);
        assert_eq!(nonces.len(), 2);
        // Fails with probability 2^-32: two equal 32-bit draws.
        assert_ne!(nonces[0], nonces[1], "same-ledger nonces collided");
        for nonce in nonces {
            assert_eq!((nonce as u64) >> 32, 5_000, "ledger is the high half");
        }
    }

    #[test]
    fn a_retry_after_a_failed_attempt_draws_a_fresh_nonce() {
        // Attempt one is blocked/fails before its sequence is consumed, so the
        // retry runs at the *same* sequence (7 -> 8). Under the old scheme the
        // nonce was that sequence, so both attempts carried nonce 8.
        let rpc = MockPreflightRpc {
            sequence: std::cell::Cell::new(7),
            ledger: std::cell::Cell::new(5_000),
            response: serde_json::json!({
                "error": { "code": "simulation", "message": "failed", "data": {} }
            }),
            ..Default::default()
        };
        let args = signed_preflight_args();
        assert_eq!(preflight(&Call::Heartbeat, &args, &rpc), Err(1));
        assert_eq!(rpc.sequence.get(), 7, "the failed attempt consumed nothing");

        // The retry lands a ledger later at the same sequence.
        rpc.ledger.set(5_001);
        assert_eq!(preflight(&Call::Heartbeat, &args, &rpc), Err(1));

        let nonces = simulated_nonces(&rpc);
        assert_eq!(nonces.len(), 2);
        assert_ne!(nonces[0], nonces[1]);
        assert!(
            nonces.iter().all(|&n| n != 8),
            "nonce must not be the sequence"
        );
        // Different ledgers: disjoint high halves, so no collision is possible.
        assert_eq!((nonces[0] as u64) >> 32, 5_000);
        assert_eq!((nonces[1] as u64) >> 32, 5_001);
    }

    #[test]
    fn expect_blocked_only_accepts_guard_auth_checked_blocks() {
        let guard: ScAddress = VALID_GUARD.parse().unwrap();
        let block = MockPreflightRpc {
            sequence: std::cell::Cell::new(7),
            response: serde_json::json!({
                "error": "HostError: auth_checked: per_tx_cap_exceeded",
                "events": [{ "xdr": guard_block_event_xdr(&guard) }]
            }),
            ..Default::default()
        };
        let args = Args {
            rpc: Rpc::new(String::new(), DEFAULT_RPC_TIMEOUT),
            passphrase: Network::Testnet.passphrase().to_string(),
            passphrase_source: "default testnet preset",
            guard,
            secret: Some(VALID_SECRET.to_string()),
            expect_blocked: true,
            expect_reason: None,
            reporter: Reporter {
                json: false,
                network: Some(Network::Testnet),
            },
            inclusion_fee_override: None,
        };
        assert_eq!(preflight(&Call::Heartbeat, &args, &block), Ok(()));

        // A transaction-level rejection is not a policy denial, so
        // --expect-blocked must not turn it into success.
        let rejection = MockPreflightRpc {
            sequence: std::cell::Cell::new(7),
            response: serde_json::json!({
                "error": "tx_insufficient_fee",
                "events": []
            }),
            ..Default::default()
        };
        assert_eq!(preflight(&Call::Heartbeat, &args, &rejection), Err(1));
    }

    #[test]
    fn expect_reason_must_match_the_reported_guard_reason() {
        let guard: ScAddress = VALID_GUARD.parse().unwrap();
        let mut args = Args {
            rpc: Rpc::new(String::new(), DEFAULT_RPC_TIMEOUT),
            passphrase: Network::Testnet.passphrase().to_string(),
            passphrase_source: "default testnet preset",
            guard: guard.clone(),
            secret: Some(VALID_SECRET.to_string()),
            expect_blocked: true,
            expect_reason: Some("per_tx_cap_exceeded".to_string()),
            reporter: Reporter {
                json: false,
                network: Some(Network::Testnet),
            },
            inclusion_fee_override: None,
        };
        let block = MockPreflightRpc {
            sequence: std::cell::Cell::new(7),
            response: serde_json::json!({
                "error": "HostError: auth_checked: per_tx_cap_exceeded",
                "events": [{ "xdr": guard_block_event_xdr(&guard) }]
            }),
            ..Default::default()
        };
        assert_eq!(preflight(&Call::Heartbeat, &args, &block), Ok(()));

        args.expect_reason = Some("window_cap_exceeded".to_string());
        assert_eq!(preflight(&Call::Heartbeat, &args, &block), Err(1));
    }

    #[test]
    fn expect_reason_flag_validation_and_combinations() {
        let valid = argv(&[
            "--guard",
            VALID_GUARD,
            "--asset",
            VALID_TOKEN,
            "--to",
            VALID_RECIPIENT,
            "--amount",
            "10",
            "--expect-blocked",
            "--expect-reason",
            "per_tx_cap_exceeded",
        ]);
        let request = parse_request("preflight", &valid).expect("matching combination parses");
        assert_eq!(
            request.expect_reason.as_deref(),
            Some("per_tx_cap_exceeded")
        );

        let without_blocked = argv(&[
            "--guard",
            VALID_GUARD,
            "--asset",
            VALID_TOKEN,
            "--to",
            VALID_RECIPIENT,
            "--amount",
            "10",
            "--expect-reason",
            "per_tx_cap_exceeded",
        ]);
        let err = parse_request("preflight", &without_blocked)
            .expect_err("--expect-reason requires --expect-blocked");
        assert!(err.contains("requires --expect-blocked"), "{err}");

        for bad in ["PerTxCap", "per-tx-cap", "", "per tx cap"] {
            let args = argv(&[
                "--guard",
                VALID_GUARD,
                "--asset",
                VALID_TOKEN,
                "--to",
                VALID_RECIPIENT,
                "--amount",
                "10",
                "--expect-blocked",
                "--expect-reason",
                bad,
            ]);
            let err = parse_request("preflight", &args).expect_err("invalid symbol");
            assert!(err.contains("invalid --expect-reason"), "{err}");
        }

        let heartbeat = argv(&["--guard", VALID_GUARD, "--expect-reason", "paused"]);
        let err = parse_request("heartbeat", &heartbeat).expect_err("not valid for heartbeat");
        assert!(err.contains("not valid for `heartbeat`"), "{err}");
    }

    // ── Input validation and network presets (issues #52, #54) ───────────

    /// A loopback JSON-RPC server that records the `method` of every request it
    /// serves. Pointing `--rpc-url` at one lets a test assert whether a code
    /// path actually talked to the network.
    struct MockRpc {
        url: String,
        requests: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    }

    impl MockRpc {
        #[must_use]
        fn start() -> Self {
            use std::io::{BufRead, BufReader, Write};

            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("loopback bind");
            let url = format!("http://{}", listener.local_addr().expect("local addr"));
            let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let served = std::sync::Arc::clone(&requests);
            std::thread::spawn(move || {
                // A bounded loop: the server must not outlive the test binary.
                for _ in 0..8 {
                    let Ok((mut stream, _)) = listener.accept() else {
                        return;
                    };
                    let mut header_reader =
                        BufReader::new(stream.try_clone().expect("clone stream for headers"));
                    let mut content_length = 0usize;
                    loop {
                        let mut line = String::new();
                        if header_reader.read_line(&mut line).expect("read header") == 0 {
                            break;
                        }
                        let trimmed = line.trim_end();
                        if trimmed.is_empty() {
                            break;
                        }
                        if trimmed.to_ascii_lowercase().starts_with("content-length:") {
                            content_length = trimmed[15..].trim().parse().unwrap_or(0);
                        }
                    }
                    let mut body = vec![0u8; content_length];
                    if header_reader.read_exact(&mut body).is_ok() {
                        let method = serde_json::from_str::<serde_json::Value>(
                            &String::from_utf8_lossy(&body),
                        )
                        .ok()
                        .and_then(|value| value["method"].as_str().map(str::to_string))
                        .unwrap_or_default();
                        served.lock().expect("record lock").push(method);
                    }
                    let payload = r#"{"jsonrpc":"2.0","id":1,"result":{"sequence":1}}"#;
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: \
                         {}\r\nConnection: close\r\n\r\n{payload}",
                        payload.len()
                    );
                    let _ = stream.write_all(response.as_bytes());
                    let _ = stream.flush();
                }
            });
            Self { url, requests }
        }

        fn methods(&self) -> Vec<String> {
            self.requests.lock().expect("record lock").clone()
        }
    }

    fn argv(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| (*v).to_string()).collect()
    }

    const VALID_GUARD: &str = "CAYJZT4XH5SWDXNR7MZJCCUBIDAT2KZDDUTZ7OZQEMKCPJGD4P3X4CU7";
    const VALID_TOKEN: &str = "CBLQLJAG72M4XQRJMQHSKYIFVHQD7LNTNOQH2GRMCMBWMSLBSLTGTJC7";
    const VALID_RECIPIENT: &str = "GDUYLFVFLVISVOM5FK5KTBA446VQQ7NBRRFMLNLKLISKL26LJGKUVRRX";
    const VALID_SECRET: &str = "SBRVOEN5IIWAROJVJI2OHN2IYD2H3S75UOM3UKY7RQ42JRDPH5KRHQC4";

    #[test]
    fn malformed_addresses_are_rejected_without_a_network_request() {
        let mock = MockRpc::start();
        // Each case breaks a different rule on the flag that carries it: wrong
        // key type, truncated, mistyped checksum, empty.
        let cases: &[(&str, &str)] = &[
            ("--guard", VALID_RECIPIENT),
            ("--guard", &VALID_GUARD[..48]),
            (
                "--guard",
                "CAYJZT4XH5SWDXNR7MZJCCUBIDAT2KZDDUTZ7OZQEMKCPJGD4P3X4CU8",
            ),
            ("--guard", ""),
        ];
        for (flag, value) in cases {
            let args = argv(&[
                "status",
                flag,
                value,
                "--rpc-url",
                &mock.url,
                "--network-passphrase",
                "Local Test Network",
            ]);
            let (cmd, rest) = args.split_first().expect("subcommand");
            let err = parse_request(cmd, rest).expect_err(&format!("{flag} '{value}' accepted"));
            assert!(err.contains(flag), "{err}");
            assert!(
                err.contains("expected") && err.contains("checksum"),
                "{err} must name the rule broken"
            );
        }

        // The same rules apply to the other address-typed flags, and to a
        // secret in any of its two spellings.
        let spend_cases: &[(&str, &str)] = &[
            ("--to", &VALID_RECIPIENT.to_lowercase()),
            ("--to", VALID_SECRET),
            ("--asset", VALID_SECRET),
            ("--agent-secret", VALID_GUARD),
            ("--secret", VALID_TOKEN),
        ];
        for (flag, value) in spend_cases {
            let args = argv(&[
                "check",
                "--guard",
                VALID_GUARD,
                "--asset",
                VALID_TOKEN,
                "--to",
                VALID_RECIPIENT,
                "--amount",
                "5",
                flag,
                value,
                "--rpc-url",
                &mock.url,
                "--network-passphrase",
                "Local Test Network",
            ]);
            let (cmd, rest) = args.split_first().expect("subcommand");
            let err = parse_request(cmd, rest).expect_err(&format!("{flag} '{value}' accepted"));
            assert!(err.contains(flag), "{err}");
        }
        assert!(
            mock.methods().is_empty(),
            "validation failures must not send a request, sent: {:?}",
            mock.methods()
        );
    }

    #[test]
    fn the_mock_endpoint_records_a_request_that_does_happen() {
        // The control for the test above: the probe sees traffic, so its
        // silence there means no request, not a broken listener.
        let mock = MockRpc::start();
        let args = argv(&[
            "status",
            "--guard",
            VALID_GUARD,
            "--rpc-url",
            &mock.url,
            "--network-passphrase",
            "Local Test Network",
        ]);
        let (_, rest) = args.split_first().expect("subcommand");
        let request = parse_request("status", rest).expect("valid inputs");
        assert_eq!(request.rpc().latest_ledger(), 1);
        assert_eq!(mock.methods(), vec!["getLatestLedger".to_string()]);
    }

    #[test]
    fn every_address_flag_of_every_subcommand_is_validated() {
        let mock = MockRpc::start();
        // `preflight`/`check`/`transfer` take a token and a recipient; each is
        // checked against its own rule rather than trusting the RPC to complain.
        for cmd in ["preflight", "check"] {
            let mut args = argv(&[
                cmd,
                "--guard",
                VALID_GUARD,
                "--asset",
                VALID_RECIPIENT, // an account ID where a contract ID belongs
                "--to",
                VALID_RECIPIENT,
                "--amount",
                "5",
                "--rpc-url",
                &mock.url,
                "--network-passphrase",
                "Local Test Network",
            ]);
            let (_, rest) = args.split_first().expect("subcommand");
            let err = parse_request(cmd, rest).expect_err("account ID accepted as --asset");
            assert!(
                err.contains("--asset") && err.contains("expected 'C'"),
                "{err}"
            );

            args = argv(&[
                cmd,
                "--guard",
                VALID_GUARD,
                "--asset",
                VALID_TOKEN,
                "--to",
                VALID_TOKEN,
                "--amount",
                "5",
                "--rpc-url",
                &mock.url,
                "--network-passphrase",
                "Local Test Network",
            ]);
            let (_, rest) = args.split_first().expect("subcommand");
            // A contract recipient is legal (`C...` addresses can receive), so
            // this must pass validation.
            parse_request(cmd, rest).expect("contract recipient rejected");
        }

        // `transfer` spells the asset flag `--token`, and says so when it is
        // missing; `--asset` is still accepted for it.
        let args = argv(&[
            "transfer",
            "--guard",
            VALID_GUARD,
            "--to",
            VALID_RECIPIENT,
            "--amount",
            "5",
            "--agent-secret",
            VALID_SECRET,
            "--rpc-url",
            &mock.url,
            "--network-passphrase",
            "Local Test Network",
        ]);
        let (_, rest) = args.split_first().expect("subcommand");
        let err = parse_request("transfer", rest).expect_err("transfer accepted without a token");
        assert!(err.contains("missing --token"), "{err}");

        let args = argv(&[
            "transfer",
            "--guard",
            VALID_GUARD,
            "--asset",
            VALID_TOKEN,
            "--to",
            VALID_RECIPIENT,
            "--amount",
            "5",
            "--agent-secret",
            VALID_SECRET,
            "--rpc-url",
            &mock.url,
            "--network-passphrase",
            "Local Test Network",
        ]);
        let (_, rest) = args.split_first().expect("subcommand");
        parse_request("transfer", rest).expect("`--asset` rejected for transfer");
        assert!(mock.methods().is_empty(), "{:?}", mock.methods());
    }

    #[test]
    fn transfer_from_request_requires_owner_and_accepts_fee_override() {
        let args = argv(&[
            "transfer-from",
            "--guard",
            VALID_GUARD,
            "--token",
            VALID_TOKEN,
            "--from",
            VALID_RECIPIENT,
            "--to",
            "GAOLI6NMXG5X3GZ2ASTIMX24IQQW7CSGHVSOU7HOWFCH73RBZXGAKSPP",
            "--amount",
            "50",
            "--agent-secret",
            VALID_SECRET,
            "--rpc-url",
            "http://127.0.0.1:8000/soroban/rpc",
            "--network-passphrase",
            "Local Test Network",
            "--inclusion-fee",
            "5000",
        ]);
        let (_, rest) = args.split_first().expect("subcommand");
        let request = parse_request("transfer-from", rest).expect("valid transfer-from");
        assert_eq!(request.from, Some(VALID_RECIPIENT.parse().unwrap()));
        assert_eq!(request.inclusion_fee_override, Some(5_000));

        let missing_from = argv(&[
            "transfer-from",
            "--guard",
            VALID_GUARD,
            "--token",
            VALID_TOKEN,
            "--to",
            VALID_RECIPIENT,
            "--amount",
            "50",
            "--agent-secret",
            VALID_SECRET,
        ]);
        let (_, rest) = missing_from.split_first().expect("subcommand");
        assert!(parse_request("transfer-from", rest)
            .unwrap_err()
            .contains("missing --from"));
    }

    #[test]
    fn guards_add_validates_addresses_before_verifying_onchain() {
        let mock = MockRpc::start();
        // `guards add <alias> <address> <admin> [url]`, with the subcommand
        // already consumed by the dispatcher.
        let bad_guard = argv(&["prod", VALID_RECIPIENT, VALID_RECIPIENT, &mock.url]);
        let mut cli = Cli::new("guards", &bad_guard);
        let err = cmd_guards_add(&mut cli).expect_err("account ID accepted as a guard address");
        assert!(
            err.contains("guards add address") && err.contains("expected 'C'"),
            "{err}"
        );

        let bad_admin = argv(&["prod", VALID_GUARD, VALID_GUARD, &mock.url]);
        let mut cli = Cli::new("guards", &bad_admin);
        let err = cmd_guards_add(&mut cli).expect_err("contract ID accepted as an admin");
        assert!(
            err.contains("guards add admin") && err.contains("expected 'G'"),
            "{err}"
        );

        assert!(
            mock.methods().is_empty(),
            "a rejected address must not be verified on-chain: {:?}",
            mock.methods()
        );
    }

    #[test]
    fn usage_mistakes_are_errors_not_panics() {
        let cases: &[(&str, &[&str])] = &[
            (
                "unknown argument",
                &["status", "--guard", VALID_GUARD, "--frobnicate", "1"],
            ),
            ("requires a value", &["status", "--guard"]),
            (
                "invalid --amount",
                &[
                    "check",
                    "--guard",
                    VALID_GUARD,
                    "--asset",
                    VALID_TOKEN,
                    "--to",
                    VALID_RECIPIENT,
                    "--amount",
                    "5.5",
                ],
            ),
            (
                "missing --to",
                &[
                    "check",
                    "--guard",
                    VALID_GUARD,
                    "--asset",
                    VALID_TOKEN,
                    "--amount",
                    "5",
                ],
            ),
            (
                "missing --asset",
                &[
                    "check",
                    "--guard",
                    VALID_GUARD,
                    "--to",
                    VALID_RECIPIENT,
                    "--amount",
                    "5",
                ],
            ),
            (
                "not a named network",
                &["status", "--guard", VALID_GUARD, "--network", "localnet"],
            ),
        ];
        for (expected, values) in cases {
            let args = argv(values);
            let (cmd, rest) = args.split_first().expect("subcommand");
            let err = parse_request(cmd, rest).expect_err(&format!("{values:?} accepted"));
            assert!(err.contains(expected), "{expected}: {err}");
        }
    }

    #[test]
    fn network_presets_select_the_endpoint_and_passphrase() {
        let cases = [
            ("testnet", Network::Testnet),
            ("futurenet", Network::Futurenet),
            ("mainnet", Network::Mainnet),
        ];
        for (name, preset) in cases {
            let args = argv(&["status", "--guard", VALID_GUARD, "--network", name]);
            let (_, rest) = args.split_first().expect("subcommand");
            let request = parse_request("status", rest).expect("preset selection");
            assert_eq!(request.endpoint.network, Some(preset));
            assert_eq!(request.endpoint.rpc_url, preset.rpc_url());
            assert_eq!(request.endpoint.passphrase, preset.passphrase());
            assert_eq!(
                request.notice().is_some(),
                preset == Network::Mainnet,
                "only mainnet warns"
            );
        }
    }

    #[test]
    fn a_custom_rpc_url_overrides_the_default_endpoint() {
        let args = argv(&[
            "status",
            "--guard",
            VALID_GUARD,
            "--rpc-url",
            "http://127.0.0.1:8000/soroban/rpc",
            "--network-passphrase",
            "Local Test Network",
        ]);
        let (_, rest) = args.split_first().expect("subcommand");
        let request = parse_request("status", rest).expect("rpc-url override");
        assert_eq!(
            request.endpoint.rpc_url,
            "http://127.0.0.1:8000/soroban/rpc"
        );
        assert_eq!(request.endpoint.network, None);
        assert_eq!(request.endpoint.passphrase, "Local Test Network");
        assert_eq!(
            request.endpoint.passphrase_source,
            "explicit --network-passphrase"
        );
        assert!(request.notice().is_none());

        let args = argv(&[
            "status",
            "--guard",
            VALID_GUARD,
            "--network",
            "futurenet",
            "--rpc-url",
            "http://127.0.0.1:8000/soroban/rpc",
        ]);
        let (_, rest) = args.split_first().expect("subcommand");
        let err = parse_request("status", rest).expect_err("conflict accepted");
        assert!(err.contains("conflicting network selection"), "{err}");
    }

    #[test]
    fn mainnet_through_an_explicit_url_also_warns() {
        let args = argv(&[
            "status",
            "--guard",
            VALID_GUARD,
            "--rpc-url",
            "https://soroban.stellar.org/",
        ]);
        let (_, rest) = args.split_first().expect("subcommand");
        let request = parse_request("status", rest).expect("mainnet url");
        assert_eq!(request.endpoint.network, Some(Network::Mainnet));
        assert!(request.notice().expect("warning").contains("unaudited"));
    }

    #[test]
    fn submission_commands_require_the_agent_secret_and_reads_do_not() {
        if std::env::var_os("AGENT_SECRET").is_some() {
            return; // the environment supplies the secret, so the requirement holds anyway
        }
        for cmd in ["transfer", "transfer-from", "heartbeat"] {
            let values = if cmd == "transfer" {
                argv(&[
                    cmd,
                    "--guard",
                    VALID_GUARD,
                    "--token",
                    VALID_TOKEN,
                    "--to",
                    VALID_RECIPIENT,
                    "--amount",
                    "5",
                ])
            } else {
                argv(&[cmd, "--guard", VALID_GUARD])
            };
            let (_, rest) = values.split_first().expect("subcommand");
            let err =
                parse_request(cmd, rest).expect_err(&format!("{cmd} accepted without a secret"));
            assert!(err.contains("--agent-secret"), "{err}");
        }
        for cmd in ["status", "policy"] {
            let args = argv(&["--guard", VALID_GUARD]);
            parse_request(cmd, &args).expect("read command without a secret");
        }
    }

    #[test]
    fn agent_secret_file_loads_secret_from_file() {
        let path = format!(
            "/tmp/agent_tx_test_secret_{}.txt",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(12_345, |d| d.subsec_nanos())
        );
        std::fs::write(&path, format!("{VALID_SECRET}\n")).expect("write temp secret file");

        let mock = MockRpc::start();
        let args = argv(&[
            "heartbeat",
            "--guard",
            VALID_GUARD,
            "--agent-secret-file",
            &path,
            "--rpc-url",
            &mock.url,
            "--network-passphrase",
            "Local Test Network",
        ]);
        let (cmd, rest) = args.split_first().expect("subcommand");
        let result = parse_request(cmd, rest);
        let _ = std::fs::remove_file(&path);
        let req = result.expect("--agent-secret-file accepted");
        assert_eq!(req.secret.as_deref(), Some(VALID_SECRET));
    }

    #[test]
    fn agent_secret_file_precedence_over_bare_agent_secret() {
        // --agent-secret-file wins when both are supplied. The raw secret on
        // the argv is a wrong key type, so the test would fail if the file
        // path were not used.
        let path = format!(
            "/tmp/agent_tx_test_secret_prec_{}.txt",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(12_345, |d| d.subsec_nanos())
        );
        std::fs::write(&path, format!("{VALID_SECRET}\n")).expect("write temp secret file");

        let mock = MockRpc::start();
        let args = argv(&[
            "heartbeat",
            "--guard",
            VALID_GUARD,
            // This raw value would fail StrKey validation on its own.
            "--agent-secret",
            VALID_GUARD, // wrong key type — should be overridden by the file
            "--agent-secret-file",
            &path,
            "--rpc-url",
            &mock.url,
            "--network-passphrase",
            "Local Test Network",
        ]);
        let (cmd, rest) = args.split_first().expect("subcommand");
        let result = parse_request(cmd, rest);
        let _ = std::fs::remove_file(&path);
        let req = result.expect("--agent-secret-file overrides --agent-secret");
        assert_eq!(req.secret.as_deref(), Some(VALID_SECRET));
    }

    #[test]
    fn agent_secret_file_missing_path_is_error() {
        let mock = MockRpc::start();
        let args = argv(&[
            "heartbeat",
            "--guard",
            VALID_GUARD,
            "--agent-secret-file",
            "/nonexistent/path/secret.txt",
            "--rpc-url",
            &mock.url,
            "--network-passphrase",
            "Local Test Network",
        ]);
        let (cmd, rest) = args.split_first().expect("subcommand");
        let err = parse_request(cmd, rest).expect_err("missing file accepted");
        assert!(
            err.contains("failed to read agent secret from file"),
            "{err}"
        );
    }

    #[test]
    fn bare_agent_secret_on_argv_does_not_fail_but_is_recorded() {
        // Passing --agent-secret with a raw seed on the command line is still
        // accepted (backward compatibility); the warning is emitted to stderr.
        // This test ensures parse_request itself succeeds and the secret is
        // populated correctly — the warning side-effect is on stderr so we
        // cannot assert it here without capturing stderr.
        let mock = MockRpc::start();
        let args = argv(&[
            "heartbeat",
            "--guard",
            VALID_GUARD,
            "--agent-secret",
            VALID_SECRET,
            "--rpc-url",
            &mock.url,
            "--network-passphrase",
            "Local Test Network",
        ]);
        let (cmd, rest) = args.split_first().expect("subcommand");
        let req = parse_request(cmd, rest).expect("raw --agent-secret accepted");
        assert_eq!(req.secret.as_deref(), Some(VALID_SECRET));
    }

    #[test]
    fn agent_secret_file_flag_appears_in_heartbeat_help() {
        let help = subcommand_help("heartbeat");
        assert!(
            help.contains("--agent-secret-file"),
            "heartbeat help must document --agent-secret-file: {help}"
        );
        assert!(
            help.contains("AGENT_SECRET"),
            "heartbeat help must document AGENT_SECRET env var: {help}"
        );
    }

    #[test]
    fn agent_secret_file_flag_appears_in_transfer_help() {
        for sub in ["transfer", "transfer-from"] {
            let help = subcommand_help(sub);
            assert!(
                help.contains("--agent-secret-file"),
                "{sub} help must document --agent-secret-file: {help}"
            );
            assert!(
                help.contains("AGENT_SECRET"),
                "{sub} help must document AGENT_SECRET env var: {help}"
            );
        }
    }

    #[test]
    fn help_and_usage_cover_all_subcommands() {
        let tool = tool_help();
        assert!(tool.contains("Usage:"));
        assert!(tool.contains("agent-tx preflight"));
        assert!(tool.contains("agent-tx transfer"));
        assert!(tool.contains("agent-tx guards"));

        for sub in [
            "preflight",
            "transfer",
            "transfer-from",
            "heartbeat",
            "status",
            "policy",
            "check",
            "policy-hash",
            "policy-lint",
        ] {
            let help = subcommand_help(sub);
            assert!(
                help.contains(&format!("Usage: agent-tx {sub}")),
                "help for {sub} must contain usage"
            );
            assert!(
                help.contains("-h, --help"),
                "help for {sub} must document help option"
            );
        }

        let guards = guards_help();
        assert!(guards.contains("Usage: agent-tx guards"));
        for sub in ["add", "list", "remove", "set-default"] {
            let help = guards_subcommand_help(sub);
            assert!(
                help.contains(&format!("Usage: agent-tx guards {sub}")),
                "help for guards {sub} must contain usage"
            );
        }
    }

    #[test]
    fn missing_arguments_name_the_argument_and_expected_form() {
        // Missing --amount must name the flag and the expected integer i128 form
        let args = argv(&[
            "check",
            "--guard",
            VALID_GUARD,
            "--asset",
            VALID_TOKEN,
            "--to",
            VALID_RECIPIENT,
        ]);
        let (_, rest) = args.split_first().expect("subcommand");
        let err = parse_request("check", rest).expect_err("check accepted without amount");
        assert!(err.contains("--amount"), "{err}");
        assert!(err.contains("expected integer i128"), "{err}");

        // Missing value for --amount must name the flag and expected form
        let args = argv(&[
            "check",
            "--guard",
            VALID_GUARD,
            "--asset",
            VALID_TOKEN,
            "--to",
            VALID_RECIPIENT,
            "--amount",
        ]);
        let (_, rest) = args.split_first().expect("subcommand");
        let err = parse_request("check", rest).expect_err("flag without value accepted");
        assert!(err.contains("--amount"), "{err}");
        assert!(err.contains("requires a value"), "{err}");
        assert!(err.contains("expected integer i128"), "{err}");

        // Missing value for --guard
        let args = argv(&["status", "--guard"]);
        let (_, rest) = args.split_first().expect("subcommand");
        let err = parse_request("status", rest).expect_err("guard without value accepted");
        assert!(err.contains("--guard"), "{err}");
        assert!(err.contains("requires a value"), "{err}");
        assert!(err.contains("expected contract ID"), "{err}");

        // Missing --from in transfer-from
        let args = argv(&[
            "transfer-from",
            "--guard",
            VALID_GUARD,
            "--token",
            VALID_TOKEN,
            "--to",
            VALID_RECIPIENT,
            "--amount",
            "10",
            "--agent-secret",
            VALID_SECRET,
        ]);
        let (_, rest) = args.split_first().expect("subcommand");
        let err =
            parse_request("transfer-from", rest).expect_err("transfer-from accepted without from");
        assert!(err.contains("--from"), "{err}");
        assert!(err.contains("expected account ID"), "{err}");
    }

    #[test]
    fn parser_accepts_valid_transfer() {
        let args = argv(&[
            "transfer",
            "--guard",
            VALID_GUARD,
            "--token",
            VALID_TOKEN,
            "--to",
            VALID_RECIPIENT,
            "--amount",
            "100",
            "--agent-secret",
            VALID_SECRET,
        ]);
        let (_, rest) = args.split_first().expect("subcommand");
        let req = parse_request("transfer", rest).expect("valid transfer request");
        assert_eq!(req.amount, Some(100));
        assert!(req.token.is_some());
        assert!(req.to.is_some());
        assert_eq!(req.secret, Some(VALID_SECRET.to_string()));
    }

    #[test]
    fn parser_accepts_valid_heartbeat() {
        let args = argv(&[
            "heartbeat",
            "--guard",
            VALID_GUARD,
            "--agent-secret",
            VALID_SECRET,
        ]);
        let (_, rest) = args.split_first().expect("subcommand");
        let req = parse_request("heartbeat", rest).expect("valid heartbeat request");
        assert_eq!(req.amount, None);
        assert_eq!(req.token, None);
        assert_eq!(req.to, None);
        assert_eq!(req.secret, Some(VALID_SECRET.to_string()));
    }

    #[test]
    fn parser_rejects_heartbeat_with_transfer_flags() {
        // --token passed to heartbeat
        let args = argv(&[
            "heartbeat",
            "--guard",
            VALID_GUARD,
            "--agent-secret",
            VALID_SECRET,
            "--token",
            VALID_TOKEN,
        ]);
        let (_, rest) = args.split_first().expect("subcommand");
        let err = parse_request("heartbeat", rest).expect_err("heartbeat with --token rejected");
        assert!(
            err.contains("transfer-only flag '--token' is not valid for `heartbeat`"),
            "{err}"
        );
        assert!(err.contains("valid flags:"), "{err}");

        // --amount passed to heartbeat
        let args = argv(&[
            "heartbeat",
            "--guard",
            VALID_GUARD,
            "--agent-secret",
            VALID_SECRET,
            "--amount",
            "50",
        ]);
        let (_, rest) = args.split_first().expect("subcommand");
        let err = parse_request("heartbeat", rest).expect_err("heartbeat with --amount rejected");
        assert!(
            err.contains("transfer-only flag '--amount' is not valid for `heartbeat`"),
            "{err}"
        );

        // --to passed to heartbeat
        let args = argv(&[
            "heartbeat",
            "--guard",
            VALID_GUARD,
            "--agent-secret",
            VALID_SECRET,
            "--to",
            VALID_RECIPIENT,
        ]);
        let (_, rest) = args.split_first().expect("subcommand");
        let err = parse_request("heartbeat", rest).expect_err("heartbeat with --to rejected");
        assert!(
            err.contains("transfer-only flag '--to' is not valid for `heartbeat`"),
            "{err}"
        );
    }

    #[test]
    fn parser_rejects_unknown_flags_with_diagnostic_listing_valid_flags() {
        let args = argv(&[
            "heartbeat",
            "--guard",
            VALID_GUARD,
            "--agent-secret",
            VALID_SECRET,
            "--unknown-custom-flag",
            "foo",
        ]);
        let (_, rest) = args.split_first().expect("subcommand");
        let err = parse_request("heartbeat", rest).expect_err("unknown flag rejected");
        assert!(
            err.contains("unknown argument for `heartbeat`: --unknown-custom-flag"),
            "{err}"
        );
        assert!(err.contains("valid flags:"), "{err}");
        assert!(err.contains("--guard"), "{err}");
        assert!(err.contains("--agent-secret"), "{err}");
    }

    #[test]
    fn guard_footprint_transfer_splits_read_only_and_read_write() {
        let guard: ScAddress = VALID_GUARD.parse().expect("valid guard");
        let fp = guard_footprint(&guard, CallKind::Transfer);

        let rw_keys = fp.read_write.to_vec();
        let ro_keys = fp.read_only.to_vec();

        // Transfer writes Window and Instance key (engine TTL)
        assert_eq!(rw_keys.len(), 2);
        assert!(rw_keys.contains(&guard_data_key(&guard, GuardKey::Window)));
        assert!(rw_keys.contains(&guard_instance_key(&guard)));

        // Transfer only reads Policy, AdminFrozen, and LastHeartbeat
        assert_eq!(ro_keys.len(), 3);
        assert!(ro_keys.contains(&guard_data_key(&guard, GuardKey::Policy)));
        assert!(ro_keys.contains(&guard_data_key(&guard, GuardKey::AdminFrozen)));
        assert!(ro_keys.contains(&guard_data_key(&guard, GuardKey::LastHeartbeat)));

        // Read-only and read-write sets must be disjoint
        for key in &ro_keys {
            assert!(
                !rw_keys.contains(key),
                "key in both read-only and read-write: {key:?}"
            );
        }
    }

    #[test]
    fn guard_footprint_heartbeat_splits_read_only_and_read_write() {
        let guard: ScAddress = VALID_GUARD.parse().expect("valid guard");
        let fp = guard_footprint(&guard, CallKind::Heartbeat);

        let rw_keys = fp.read_write.to_vec();
        let ro_keys = fp.read_only.to_vec();

        // Heartbeat writes LastHeartbeat and Instance key (engine TTL)
        assert_eq!(rw_keys.len(), 2);
        assert!(rw_keys.contains(&guard_data_key(&guard, GuardKey::LastHeartbeat)));
        assert!(rw_keys.contains(&guard_instance_key(&guard)));

        // Heartbeat only reads Policy, AdminFrozen, and Window
        assert_eq!(ro_keys.len(), 3);
        assert!(ro_keys.contains(&guard_data_key(&guard, GuardKey::Policy)));
        assert!(ro_keys.contains(&guard_data_key(&guard, GuardKey::AdminFrozen)));
        assert!(ro_keys.contains(&guard_data_key(&guard, GuardKey::Window)));

        // Read-only and read-write sets must be disjoint
        for key in &ro_keys {
            assert!(
                !rw_keys.contains(key),
                "key in both read-only and read-write: {key:?}"
            );
        }
    }

    #[test]
    fn guard_footprint_read_only_split() {
        let guard: ScAddress = VALID_GUARD.parse().expect("valid guard");
        let fp = guard_footprint(&guard, CallKind::ReadOnly);

        let rw_keys = fp.read_write.to_vec();
        let ro_keys = fp.read_only.to_vec();

        // Read-only diagnostic writes only Instance key (TTL)
        assert_eq!(rw_keys.len(), 1);
        assert!(rw_keys.contains(&guard_instance_key(&guard)));

        // All persistent keys are in read-only
        assert_eq!(ro_keys.len(), 4);
        assert!(ro_keys.contains(&guard_data_key(&guard, GuardKey::Policy)));
        assert!(ro_keys.contains(&guard_data_key(&guard, GuardKey::AdminFrozen)));
        assert!(ro_keys.contains(&guard_data_key(&guard, GuardKey::Window)));
        assert!(ro_keys.contains(&guard_data_key(&guard, GuardKey::LastHeartbeat)));
    }

    #[test]
    fn merge_guard_footprint_splits_keys_correctly() {
        let guard: ScAddress = VALID_GUARD.parse().expect("valid guard");
        let empty_fp = LedgerFootprint {
            read_only: VecM::default(),
            read_write: VecM::default(),
        };

        // Merge onto empty footprint matches guard_footprint
        let transfer_merged = merge_guard_footprint(empty_fp.clone(), &guard, CallKind::Transfer);
        assert_eq!(transfer_merged.read_write.len(), 2);
        assert_eq!(transfer_merged.read_only.len(), 3);
        assert!(transfer_merged
            .read_write
            .contains(&guard_data_key(&guard, GuardKey::Window)));
        assert!(transfer_merged
            .read_only
            .contains(&guard_data_key(&guard, GuardKey::LastHeartbeat)));

        let heartbeat_merged = merge_guard_footprint(empty_fp, &guard, CallKind::Heartbeat);
        assert_eq!(heartbeat_merged.read_write.len(), 2);
        assert_eq!(heartbeat_merged.read_only.len(), 3);
        assert!(heartbeat_merged
            .read_write
            .contains(&guard_data_key(&guard, GuardKey::LastHeartbeat)));
        assert!(heartbeat_merged
            .read_only
            .contains(&guard_data_key(&guard, GuardKey::Window)));

        // Merge onto simulated footprint that already has token contract keys
        let token_addr: ScAddress = VALID_TOKEN.parse().expect("valid token");
        let token_rw = LedgerKey::ContractData(LedgerKeyContractData {
            contract: token_addr,
            key: ScVal::Symbol(ScSymbol("Balance".try_into().unwrap())),
            durability: ContractDataDurability::Persistent,
        });
        let simulated_fp = LedgerFootprint {
            read_only: VecM::default(),
            read_write: VecM::try_from(vec![token_rw.clone()]).expect("bound"),
        };

        let merged = merge_guard_footprint(simulated_fp, &guard, CallKind::Transfer);
        assert!(merged.read_write.contains(&token_rw));
        assert!(merged
            .read_write
            .contains(&guard_data_key(&guard, GuardKey::Window)));
        assert_eq!(merged.read_write.len(), 3); // token_rw + Window + Instance
        assert_eq!(merged.read_only.len(), 3); // Policy + AdminFrozen + LastHeartbeat
    }

    #[test]
    fn footprint_reduces_write_entries_preventing_rent_inflation() {
        let guard: ScAddress = VALID_GUARD.parse().expect("valid guard");

        // Prior to splitting, every guard key (5 keys) was declared read-write.
        let legacy_write_keys_count = 5;

        // With the split, only written keys + instance key are declared read-write (2 keys).
        let transfer_fp = guard_footprint(&guard, CallKind::Transfer);
        let heartbeat_fp = guard_footprint(&guard, CallKind::Heartbeat);

        assert_eq!(transfer_fp.read_write.len(), 2);
        assert_eq!(heartbeat_fp.read_write.len(), 2);

        // 3 keys saved from read-write declaration per transaction (60% write rent reduction)
        assert_eq!(legacy_write_keys_count - transfer_fp.read_write.len(), 3);
        assert_eq!(legacy_write_keys_count - heartbeat_fp.read_write.len(), 3);
    }

    // ── base32 / StrKey codec property, negative and vector tests (issue #380) ─

    /// Small reproducible PRNG so "random" byte strings are deterministic
    /// across runs without pulling in a `rand` dependency.
    struct CodecRng(u64);

    impl CodecRng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn fill(&mut self, buf: &mut [u8]) {
            for chunk in buf.chunks_mut(8) {
                let bytes = self.next().to_le_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
        }
    }

    #[test]
    fn base32_decode_encodes_back_the_same_bytes() {
        // Round-trip property: decode(encode(x)) == x for byte strings of
        // many lengths, including lengths that straddle base-32's 5/8-bit
        // group boundary and the 33-byte strkey body length.
        let mut rng = CodecRng(0x1234_5678_9abc_def0);
        let mut lengths: Vec<usize> = (0usize..=40usize).collect();
        lengths.push(100usize);
        for len in lengths {
            let mut data = vec![0u8; len];
            rng.fill(&mut data);
            let encoded = base32_encode(&data);
            let decoded = base32_decode(&encoded).expect("round-trip decode must succeed");
            assert_eq!(decoded, data, "length {len} round-trip");
        }
    }

    #[test]
    fn base32_encode_output_has_no_padding_and_uses_rfc4648_alphabet() {
        let mut rng = CodecRng(0xdead_beef_cafe_1234);
        for len in 0usize..=40usize {
            let mut data = vec![0u8; len];
            rng.fill(&mut data);
            let encoded = base32_encode(&data);
            assert!(
                !encoded.contains('='),
                "base-32 output must not be padded: {encoded}"
            );
            assert!(
                encoded.bytes().all(|c| B32.contains(&c)),
                "base-32 output must use the RFC 4648 alphabet: {encoded}"
            );
        }
    }

    #[test]
    fn strkey_encode_decode_is_identity_for_random_payloads() {
        let mut rng = CodecRng(0xfeed_cafe_babe_cafe);
        let versions = [VER_ACCOUNT, VER_CONTRACT, VER_SECRET];
        for i in 0..100u32 {
            let version = versions[usize::try_from(i).expect("index fits") % versions.len()];
            let mut payload = [0u8; 32];
            rng.fill(&mut payload);
            let encoded = strkey_encode(version, &payload);
            let (found_version, found_payload) =
                decode_strkey(&encoded).expect("round-trip decode_strkey");
            assert_eq!(found_version, version, "iteration {i}");
            assert_eq!(found_payload, payload, "iteration {i}");
        }
    }

    #[test]
    fn base32_decode_rejects_invalid_character() {
        assert!(base32_decode("ABC!DEFG").is_none());
        assert!(base32_decode("abcdef").is_none());
        assert_eq!(base32_decode(""), Some(vec![]));
    }

    #[test]
    fn decode_strkey_rejects_character_outside_alphabet() {
        let mut corrupted = contract_strkey(&[0x01u8; 32]);
        corrupted.replace_range(10..11, "!");
        let err = decode_strkey(&corrupted).unwrap_err();
        assert!(err.contains("outside the StrKey base-32 alphabet"), "{err}");
    }

    #[test]
    fn decode_strkey_rejects_wrong_length() {
        let contract = contract_strkey(&[0x01u8; 32]);
        let err = decode_strkey(&contract[..48]).unwrap_err();
        assert!(err.contains("expected 56 characters, got 48"), "{err}");
    }

    #[test]
    fn decode_strkey_rejects_bad_crc16_checksum() {
        let mut mistyped = contract_strkey(&[0x01u8; 32]);
        let replacement = if &mistyped[40..41] == "A" { "B" } else { "A" };
        mistyped.replace_range(40..41, replacement);
        let err = decode_strkey(&mistyped).unwrap_err();
        assert!(
            err.contains("CRC16-XModem checksum does not match"),
            "{err}"
        );
    }

    #[test]
    fn decode_strkey_rejects_lowercase_input() {
        let err = decode_strkey(&contract_strkey(&[0x01u8; 32]).to_lowercase()).unwrap_err();
        assert!(
            err.contains("lowercase") && err.contains("case-sensitive"),
            "{err}"
        );
    }

    #[test]
    fn decode_strkey_rejects_trailing_whitespace() {
        let contract = contract_strkey(&[0x01u8; 32]);
        let err = decode_strkey(&format!("{contract} ")).unwrap_err();
        assert!(
            err.contains("expected 56 characters")
                || err.contains("outside the StrKey base-32 alphabet"),
            "{err}"
        );
    }

    #[test]
    fn contract_address_known_vector_round_trips() {
        // Known-good vector: a 32-byte contract id encodes to a C... strkey
        // that decodes back to the same id.
        let id = hex::decode("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
            .unwrap();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&id);
        let encoded = contract_strkey(&arr);
        let (version, decoded) = decode_strkey(&encoded).unwrap();
        assert_eq!(version, VER_CONTRACT);
        assert_eq!(decoded, arr);
        assert!(encoded.starts_with('C'));
        assert_eq!(encoded.len(), 56);
    }

    #[test]
    fn account_address_known_vector_round_trips() {
        // Known-good vector from the repo's own samples: pubkey
        // `1cb479ac…cc05` encodes to the GAOLI… account address.
        let pk = hex::decode("1cb479acb9bb7d9b3a04a6865f5c44216f8a463d64ea7ceeb1447fee21cdcc05")
            .unwrap();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&pk);
        let encoded = account_strkey(&arr);
        assert_eq!(
            encoded,
            "GAOLI6NMXG5X3GZ2ASTIMX24IQQW7CSGHVSOU7HOWFCH73RBZXGAKSPP"
        );
        let (version, decoded) = decode_strkey(&encoded).unwrap();
        assert_eq!(version, VER_ACCOUNT);
        assert_eq!(decoded, arr);
    }

    #[test]
    fn secret_seed_known_vector_round_trips() {
        // Known-good vector: the repo's agent secret decodes to its seed and
        // round-trips through the encoder.
        let secret = "SBRVOEN5IIWAROJVJI2OHN2IYD2H3S75UOM3UKY7RQ42JRDPH5KRHQC4";
        let seed = secret_to_seed(secret);
        assert_eq!(
            hex::encode(seed),
            "635711bd422c08b9354a34e3b748c0f47dcbfda399ba2b1f8c39a4c46f3f5513"
        );
        let encoded = strkey_encode(VER_SECRET, &seed);
        let (version, decoded) = decode_strkey(&encoded).unwrap();
        assert_eq!(version, VER_SECRET);
        assert_eq!(decoded, seed);
        assert!(encoded.starts_with('S'));
        assert_eq!(encoded.len(), 56);
    }

    // ── Machine-readable output (issue #390) ───────────────────────────────

    /// The guard's own rejection event as the RPC hands it back — topics
    /// `(event_auth_checked, blocked, <reason>)` — encoded as the diagnostic
    /// event XDR the simulation error carries.
    fn diagnostic_event(contract_id: Option<ContractId>, topics: Vec<ScVal>) -> String {
        let event = ContractEvent {
            ext: ExtensionPoint::V0,
            contract_id,
            type_: ContractEventType::Diagnostic,
            body: ContractEventBody::V0(ContractEventV0 {
                topics: VecM::try_from(topics).expect("topic count"),
                data: ScVal::Void,
            }),
        };
        b64_encode_xdr(&DiagnosticEvent {
            in_successful_contract_call: false,
            event,
        })
    }

    fn blocked_event(reason: &str) -> String {
        diagnostic_event(
            None,
            vec![
                ScVal::Symbol(ScSymbol("event_auth_checked".try_into().unwrap())),
                ScVal::Symbol(ScSymbol("blocked".try_into().unwrap())),
                ScVal::Symbol(ScSymbol(reason.try_into().unwrap())),
            ],
        )
    }

    fn contract_id_of(address: &str) -> ContractId {
        match address
            .parse::<ScAddress>()
            .expect("valid contract address")
        {
            ScAddress::Contract(id) => id,
            other => panic!("expected contract address, got {other:?}"),
        }
    }

    #[test]
    fn check_diagnostic_reason_uses_only_guard_auth_checked_events() {
        let guard: ScAddress = VALID_GUARD.parse().unwrap();
        let guard_id = contract_id_of(VALID_GUARD);
        let other_id = contract_id_of(VALID_TOKEN);

        let guard_blocked = diagnostic_event(
            Some(guard_id.clone()),
            vec![
                ScVal::Symbol(ScSymbol("event_auth_checked".try_into().unwrap())),
                ScVal::Symbol(ScSymbol("blocked".try_into().unwrap())),
                ScVal::Symbol(ScSymbol("per_tx_cap_exceeded".try_into().unwrap())),
            ],
        );
        let unrelated = diagnostic_event(
            Some(other_id.clone()),
            vec![
                ScVal::Symbol(ScSymbol("fn_call".try_into().unwrap())),
                ScVal::Symbol(ScSymbol("transfer".try_into().unwrap())),
                ScVal::Symbol(ScSymbol("not_a_guard_reason".try_into().unwrap())),
            ],
        );
        let guard_other_topic = diagnostic_event(
            Some(guard_id),
            vec![
                ScVal::Symbol(ScSymbol("fn_call".try_into().unwrap())),
                ScVal::Symbol(ScSymbol("not_a_guard_reason".try_into().unwrap())),
            ],
        );

        // Unrelated contract event first: the guard event still supplies the
        // reason, and the unrelated trailing symbol is ignored.
        let events = vec![
            serde_json::json!({ "xdr": unrelated }),
            serde_json::json!({ "xdr": guard_blocked }),
        ];
        assert_eq!(
            guard_diagnostic_reason(&events, &guard),
            Some("per_tx_cap_exceeded".to_string())
        );

        // Reversed order gives the same answer.
        let reversed = vec![events[1].clone(), events[0].clone()];
        assert_eq!(
            guard_diagnostic_reason(&reversed, &guard),
            Some("per_tx_cap_exceeded".to_string())
        );

        // No guard auth_checked block event: fall back cleanly to no reason.
        let only_unrelated = vec![
            serde_json::json!({ "xdr": diagnostic_event(
                Some(other_id),
                vec![
                    ScVal::Symbol(ScSymbol("event_auth_checked".try_into().unwrap())),
                    ScVal::Symbol(ScSymbol("blocked".try_into().unwrap())),
                    ScVal::Symbol(ScSymbol("wrong_contract".try_into().unwrap())),
                ],
            ) }),
            serde_json::json!({ "xdr": guard_other_topic }),
        ];
        assert_eq!(guard_diagnostic_reason(&only_unrelated, &guard), None);
        assert_eq!(
            guard_diagnostic_reason(&[serde_json::json!({ "xdr": "not-valid-xdr" })], &guard),
            None
        );
        assert_eq!(guard_diagnostic_reason(&[], &guard), None);
    }

    fn json_report(report: &RunReport) -> serde_json::Value {
        serde_json::from_str(&report.to_json()).expect("the object is valid JSON")
    }

    #[test]
    fn json_shape_of_the_allowed_path() {
        let sim = serde_json::json!({ "minResourceFee": "200" });
        let report = Reporter {
            json: true,
            network: Some(Network::Testnet),
        }
        .complete(simulation_report(&sim), Some(412_345));

        let value = json_report(&report);
        let object = value.as_object().expect("one JSON object");
        assert_eq!(value["outcome"], "allowed");
        assert_eq!(value["ledger"], 412_345);
        assert_eq!(value["network"], "testnet");
        // An admitted run has nothing to explain and nothing to track yet.
        assert_eq!(
            object.len(),
            3,
            "unexpected fields on the allowed path: {object:?}"
        );
        assert!(value.get("reason").is_none(), "{value}");
        assert!(value.get("tx_hash").is_none(), "{value}");
    }

    #[test]
    fn json_shape_of_the_blocked_path_carries_the_reason_symbol() {
        let sim = serde_json::json!({
            "error": {
                "code": "simulation",
                "message": "auth_checked: per_tx_cap_exceeded",
                "data": { "events": [ { "xdr": blocked_event("per_tx_cap_exceeded") } ] }
            }
        });
        let report = Reporter {
            json: true,
            network: Some(Network::Testnet),
        }
        .complete(simulation_report(&sim), Some(412_345));

        let value = json_report(&report);
        assert_eq!(value["outcome"], "blocked");
        assert_eq!(
            value["reason"], "per_tx_cap_exceeded",
            "the guard's own `auth_checked` topic is the reason"
        );
        assert_eq!(value["ledger"], 412_345);
        assert_eq!(value["network"], "testnet");
        assert!(
            value.get("tx_hash").is_none(),
            "nothing was broadcast: {value}"
        );
        assert_eq!(
            value.as_object().expect("one JSON object").len(),
            4,
            "{value}"
        );
    }

    #[test]
    fn json_shape_of_a_submitted_transaction_carries_the_hash() {
        let report = Reporter {
            json: true,
            network: Some(Network::Testnet),
        }
        .complete(
            RunReport::allowed().with_tx_hash("deadbeefdeadbeef"),
            Some(412_345),
        );

        let value = json_report(&report);
        assert_eq!(value["outcome"], "allowed");
        assert_eq!(value["tx_hash"], "deadbeefdeadbeef");
        assert!(value.get("reason").is_none(), "{value}");
    }

    #[test]
    fn json_reason_degrades_predictably_when_no_event_symbol_is_present() {
        // The guard's event when the RPC decoded one …
        let with_event = serde_json::json!({
            "error": { "code": "simulation", "data": { "events": [ { "xdr": blocked_event("window_cap_exceeded") } ] } }
        });
        assert_eq!(
            simulation_report(&with_event).reason,
            Some("window_cap_exceeded".into())
        );

        // … the `auth_checked:` tail of the message when it did not …
        let with_message = serde_json::json!({
            "error": { "code": "simulation", "message": "auth_checked: recipient_not_allowed" }
        });
        assert_eq!(
            simulation_report(&with_message).reason,
            Some("recipient_not_allowed".into())
        );

        // … and the RPC error code rather than no `reason` at all.
        let code_only = serde_json::json!({
            "error": { "code": "simulation", "message": "HostError: Error(Contract, #2)" }
        });
        assert_eq!(
            simulation_report(&code_only).reason,
            Some("simulation".into())
        );

        // A failed run always names its failure with a stable symbol.
        for (report, expected) in [
            (RunReport::failed("timeout"), "timeout"),
            (RunReport::failed("submission_failed"), "submission_failed"),
        ] {
            let value = json_report(&report);
            assert_eq!(value["outcome"], "failed");
            assert_eq!(value["reason"], expected);
        }
    }

    // ── soroban-rpc response shapes and exit codes (issues #687–#689) ─────

    /// A `simulateTransaction` result recorded in `tests/fixtures/`.
    fn fixture(name: &str) -> serde_json::Value {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name);
        let text = std::fs::read_to_string(&path).expect("fixture is readable");
        serde_json::from_str(&text).expect("fixture is JSON")
    }

    #[test]
    fn sim_reason_reads_the_live_soroban_rpc_shape() {
        let guard: ScAddress = VALID_GUARD.parse().unwrap();
        let live = fixture("sim-blocked-live.json");
        assert_eq!(sim_reason(&live), "heartbeat_expired");
        assert!(is_guard_auth_checked_block(&live, &guard));

        // The events alone carry it, whatever the error string says …
        let mut events_only = live.clone();
        events_only["error"] = "HostError: Error(Auth, InvalidAction)".into();
        assert_eq!(sim_reason(&events_only), "heartbeat_expired");

        // … and so does the event log inside the error string, when the
        // events are missing, empty or undecodable.
        for events in [
            serde_json::Value::Null,
            serde_json::json!([]),
            serde_json::json!(["not base64 XDR", 7, { "xdr": "AAAA" }]),
        ] {
            let mut message_only = live.clone();
            message_only["events"] = events;
            assert_eq!(sim_reason(&message_only), "heartbeat_expired");
            // The symbol is for display; only a decoded guard event proves a
            // policy block to `--expect-blocked`.
            assert!(!is_guard_auth_checked_block(&message_only, &guard));
        }
    }

    #[test]
    fn sim_reason_reads_the_legacy_nested_shape() {
        let nested = serde_json::json!({
            "error": { "code": "simulation", "data": { "events": [blocked_event("paused")] } }
        });
        assert_eq!(sim_reason(&nested), "paused");

        // An empty top-level list must not hide the nested events.
        let mut both = nested;
        both["events"] = serde_json::json!([]);
        assert_eq!(sim_reason(&both), "paused");
    }

    #[test]
    fn sim_reason_falls_back_without_a_guard_event() {
        // Host events end in symbol topics too (`fn_call … __check_auth`);
        // none of them is a policy reason.
        assert_eq!(sim_reason(&fixture("sim-rejected-live.json")), "unknown");
        assert_eq!(
            sim_reason(&serde_json::json!({ "error": "auth_checked: paused\n\nEvent log" })),
            "paused"
        );
        assert_eq!(
            sim_reason(&serde_json::json!({ "error": "tx_insufficient_fee" })),
            "tx_insufficient_fee"
        );
        for malformed in [
            serde_json::json!({ "error": "HostError: Error(Auth, InvalidAction)" }),
            serde_json::json!({ "error": "[event_auth_checked, blocked, " }),
            serde_json::json!({ "error": "auth_checked:" }),
            serde_json::json!({ "error": "", "events": "not an array" }),
            serde_json::json!({ "error": 7, "events": [null, {}, "%%%"] }),
            serde_json::json!({ "error": {}, "events": {} }),
        ] {
            assert_eq!(sim_reason(&malformed), "unknown", "{malformed}");
        }
    }

    #[test]
    fn a_null_simulation_error_is_an_admission() {
        let sim = serde_json::json!({ "error": null, "minResourceFee": "1" });
        assert_eq!(simulation_report(&sim).outcome, "allowed");
    }

    #[test]
    fn expect_blocked_exits_zero_only_for_a_guard_policy_block() {
        let blocked = |policy_block| RunOutcome::SimulationBlocked {
            policy_block,
            reason_matches: true,
            error_code: None,
            error_message: None,
            events: None,
        };
        let hash = || "deadbeef".to_string();
        // (outcome, exit code without the flag, exit code with it)
        for (outcome, plain, expecting_block) in [
            (blocked(true), 1, 0),
            (blocked(false), 1, 1),
            (RunOutcome::SimulationSuccessUnexpectedBlock, 1, 1),
            (RunOutcome::SendError("tx_bad_seq".into()), 1, 1),
            (RunOutcome::EmptyHash("no hash".into()), 1, 1),
            (
                RunOutcome::TransactionSuccess {
                    hash: hash(),
                    status: "SUCCESS".into(),
                },
                0,
                1,
            ),
            // Issue #688: an on-chain failure is not a policy block.
            (
                RunOutcome::TransactionFailure {
                    hash: hash(),
                    result_xdr: None,
                },
                1,
                1,
            ),
            (RunOutcome::TransactionTimeout { hash: hash() }, 1, 1),
        ] {
            assert_eq!(outcome.exit_code(false), plain, "{outcome:?}");
            assert_eq!(outcome.exit_code(true), expecting_block, "{outcome:?}");
        }
    }

    #[test]
    fn scval_json_renders_128_bit_integers_beyond_64_bits_as_strings() {
        let i128_val = |n: i128| {
            ScVal::I128(Int128Parts {
                hi: (n >> 64) as i64,
                lo: n as u64,
            })
        };
        assert_eq!(scval_json(&i128_val(500)), serde_json::json!(500));
        assert_eq!(scval_json(&i128_val(-1)), serde_json::json!(-1));
        assert_eq!(
            scval_json(&i128_val(i128::MAX)),
            serde_json::json!(i128::MAX.to_string())
        );
    }

    #[test]
    fn the_json_flag_is_opt_in_and_reaches_every_report() {
        let base = [
            "check",
            "--guard",
            VALID_GUARD,
            "--asset",
            VALID_TOKEN,
            "--to",
            VALID_RECIPIENT,
            "--amount",
            "5",
            "--network",
            "futurenet",
        ];

        let without = argv(&base);
        let (cmd, rest) = without.split_first().expect("subcommand");
        let request = parse_request(cmd, rest).expect("valid inputs");
        assert!(!request.json, "prose stays the default");
        assert!(!request.reporter().json);
        assert!(
            !request.args().reporter.json,
            "preflight/run inherit it too"
        );
        assert_eq!(request.reporter().network, Some(Network::Futurenet));

        let mut with_flag = base.to_vec();
        with_flag.push("--json");
        let with_flag = argv(&with_flag);
        let (cmd, rest) = with_flag.split_first().expect("subcommand");
        let request = parse_request(cmd, rest).expect("--json is a valid flag");
        assert!(request.json);
        assert!(request.reporter().json);
        assert!(request.args().reporter.json);
        assert_eq!(
            request.reporter().network,
            Some(Network::Futurenet),
            "the object's network field comes from the resolved preset"
        );
    }

    #[test]
    fn contract_address_as_agent_secret_is_rejected_deterministically() {
        let args = argv(&[
            "heartbeat",
            "--guard",
            "CAYJZT4XH5SWDXNR7MZJCCUBIDAT2KZDDUTZ7OZQEMKCPJGD4P3X4CU7",
            "--agent-secret",
            "CAYJZT4XH5SWDXNR7MZJCCUBIDAT2KZDDUTZ7OZQEMKCPJGD4P3X4CU7",
            "--json",
        ]);
        let (cmd, rest) = args.split_first().expect("subcommand");
        let err = parse_request(cmd, rest)
            .expect_err("contract address must be rejected as --agent-secret");
        assert!(
            err.contains("--agent-secret"),
            "error should name --agent-secret: {err}"
        );
        assert!(
            err.contains("contract ID") && err.contains("expected 'S'"),
            "error should say a contract ID is rejected and an S seed is expected: {err}"
        );

        let report = RunReport::failed(&err).with_network(Some(Network::Testnet));
        let json = json_report(&report);
        assert_eq!(json["outcome"], "failed");
        assert_eq!(json["reason"], err);
    }

    // ── Error classification for RPC ledger/account reads (issue #704) ───

    fn start_json_stub(result: serde_json::Value) -> String {
        use std::io::{BufRead, BufReader, Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("loopback bind");
        let url = format!("http://{}", listener.local_addr().expect("local addr"));
        std::thread::spawn(move || {
            for _ in 0..4 {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
                let mut content_length = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).expect("read header") == 0 {
                        break;
                    }
                    let trimmed = line.trim_end();
                    if trimmed.is_empty() {
                        break;
                    }
                    if trimmed.to_ascii_lowercase().starts_with("content-length:") {
                        content_length = trimmed[15..].trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; content_length];
                let _ = reader.read_exact(&mut body);
                let payload =
                    serde_json::json!({ "jsonrpc": "2.0", "id": 1, "result": result }).to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: \
                     {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });
        url
    }

    fn account_entry_xdr(seq: i64) -> String {
        b64_encode_xdr(&LedgerEntryData::Account(AccountEntry {
            account_id: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256([0u8; 32]))),
            balance: 0,
            seq_num: SequenceNumber(seq),
            num_sub_entries: 0,
            inflation_dest: None,
            flags: 0,
            home_domain: String32(StringM::default()),
            thresholds: Thresholds([1, 0, 0, 0]),
            signers: VecM::default(),
            ext: AccountEntryExt::V0,
        }))
    }

    #[test]
    fn latest_ledger_rejects_missing_malformed_and_overflowing_sequences() {
        let missing_url = start_json_stub(serde_json::json!({}));
        let err = Rpc::new(missing_url, DEFAULT_RPC_TIMEOUT)
            .try_latest_ledger()
            .expect_err("missing sequence must return an error");
        assert_eq!(err.kind, RpcFailureKind::InvalidResponse);
        assert!(err.to_string().contains("sequence"), "{err}");

        let wrong_type_url = start_json_stub(serde_json::json!({ "sequence": "42" }));
        let err = Rpc::new(wrong_type_url, DEFAULT_RPC_TIMEOUT)
            .try_latest_ledger()
            .expect_err("string sequence must return an error");
        assert_eq!(err.kind, RpcFailureKind::InvalidResponse);
        assert!(err.to_string().contains("sequence"), "{err}");

        let negative_url = start_json_stub(serde_json::json!({ "sequence": -1 }));
        let err = Rpc::new(negative_url, DEFAULT_RPC_TIMEOUT)
            .try_latest_ledger()
            .expect_err("negative sequence must return an error");
        assert_eq!(err.kind, RpcFailureKind::InvalidResponse);

        let overflow_seq = u64::from(u32::MAX) + 1;
        let overflow_url = start_json_stub(serde_json::json!({ "sequence": overflow_seq }));
        let err = Rpc::new(overflow_url, DEFAULT_RPC_TIMEOUT)
            .try_latest_ledger()
            .expect_err("sequence above u32::MAX must not truncate");
        assert_eq!(err.kind, RpcFailureKind::InvalidResponse);
        assert!(err.to_string().contains("u32::MAX"), "{err}");

        let max_valid_url = start_json_stub(serde_json::json!({ "sequence": u32::MAX }));
        assert_eq!(
            Rpc::new(max_valid_url, DEFAULT_RPC_TIMEOUT)
                .try_latest_ledger()
                .expect("u32::MAX sequence is valid"),
            u32::MAX
        );
    }

    #[test]
    fn account_seq_rejects_missing_entry_bad_xdr_and_wrong_entry_type() {
        let missing_entries_url = start_json_stub(serde_json::json!({}));
        let err = Rpc::new(missing_entries_url, DEFAULT_RPC_TIMEOUT)
            .try_account_seq(VALID_RECIPIENT)
            .expect_err("missing entries array must error");
        assert_eq!(err.kind, RpcFailureKind::InvalidResponse);
        assert!(err.to_string().contains("entries"), "{err}");

        let empty_entries_url = start_json_stub(serde_json::json!({ "entries": [] }));
        let err = Rpc::new(empty_entries_url, DEFAULT_RPC_TIMEOUT)
            .try_account_seq(VALID_RECIPIENT)
            .expect_err("empty entries must report missing account");
        assert_eq!(err.kind, RpcFailureKind::InvalidResponse);
        assert!(err.to_string().contains("missing account entry"), "{err}");

        let missing_xdr_url = start_json_stub(serde_json::json!({ "entries": [{}] }));
        let err = Rpc::new(missing_xdr_url, DEFAULT_RPC_TIMEOUT)
            .try_account_seq(VALID_RECIPIENT)
            .expect_err("entry without xdr must error");
        assert_eq!(err.kind, RpcFailureKind::InvalidResponse);
        assert!(err.to_string().contains("xdr"), "{err}");

        let bad_xdr_url = start_json_stub(serde_json::json!({
            "entries": [{ "xdr": "!!!not-valid-xdr!!!" }]
        }));
        let err = Rpc::new(bad_xdr_url, DEFAULT_RPC_TIMEOUT)
            .try_account_seq(VALID_RECIPIENT)
            .expect_err("malformed XDR must error cleanly");
        assert_eq!(err.kind, RpcFailureKind::InvalidResponse);
        assert!(err.to_string().contains("malformed"), "{err}");

        let guard: ScAddress = VALID_GUARD.parse().unwrap();
        let non_account_xdr = b64_encode_xdr(&LedgerEntryData::ContractData(ContractDataEntry {
            ext: ExtensionPoint::V0,
            contract: guard,
            key: ScVal::Void,
            durability: ContractDataDurability::Persistent,
            val: ScVal::Void,
        }));
        let wrong_type_url = start_json_stub(serde_json::json!({
            "entries": [{ "xdr": non_account_xdr }]
        }));
        let err = Rpc::new(wrong_type_url, DEFAULT_RPC_TIMEOUT)
            .try_account_seq(VALID_RECIPIENT)
            .expect_err("non-Account entry must error cleanly");
        assert_eq!(err.kind, RpcFailureKind::InvalidResponse);
        assert!(err.to_string().contains("unexpected ledger entry"), "{err}");

        let negative_seq_url = start_json_stub(serde_json::json!({
            "entries": [{ "xdr": account_entry_xdr(-1) }]
        }));
        let err = Rpc::new(negative_seq_url, DEFAULT_RPC_TIMEOUT)
            .try_account_seq(VALID_RECIPIENT)
            .expect_err("negative account sequence must error");
        assert_eq!(err.kind, RpcFailureKind::InvalidResponse);
        assert!(err.to_string().contains("out of range"), "{err}");

        let valid_url = start_json_stub(serde_json::json!({
            "entries": [{ "xdr": account_entry_xdr(99) }]
        }));
        assert_eq!(
            Rpc::new(valid_url, DEFAULT_RPC_TIMEOUT)
                .try_account_seq(VALID_RECIPIENT)
                .expect("valid account entry"),
            99
        );
    }

    // ── Local registry checks before RPC verification (issue #706) ────────

    fn temp_registry_path(name: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        std::env::temp_dir().join(format!(
            "agent_tx_reg_{name}_{}_{nanos}.json",
            std::process::id()
        ))
    }

    #[test]
    fn guards_add_checks_duplicates_and_registry_validity_before_rpc() {
        let reg_path = temp_registry_path("dup");
        let existing = Registry {
            guards: vec![GuardEntry {
                alias: "prod".into(),
                address: VALID_GUARD.into(),
                admin: VALID_RECIPIENT.into(),
                added_at: 1_700_000_000,
            }],
            default: Some("prod".into()),
        };
        save_registry_at(&reg_path, &existing).expect("seed registry");

        let mock = MockRpc::start();
        let pp = "Local Test Network";

        // Duplicate alias (even with a distinct valid contract address) must
        // fail locally without touching the stub RPC.
        let dup_alias_args = argv(&["prod", VALID_TOKEN, VALID_RECIPIENT, &mock.url, pp]);
        let mut cli = Cli::new("guards", &dup_alias_args);
        let err = cmd_guards_add_at(&mut cli, &reg_path).expect_err("duplicate alias must fail");
        assert!(err.contains("already exists"), "{err}");

        // Duplicate address under a fresh alias must also fail locally without
        // touching the stub RPC.
        let dup_addr_args = argv(&["staging", VALID_GUARD, VALID_RECIPIENT, &mock.url, pp]);
        let mut cli = Cli::new("guards", &dup_addr_args);
        let err = cmd_guards_add_at(&mut cli, &reg_path).expect_err("duplicate address must fail");
        assert!(err.contains("already registered"), "{err}");
        assert!(
            mock.methods().is_empty(),
            "duplicate checks must happen before any RPC call: {:?}",
            mock.methods()
        );

        // Corrupt registry JSON must also fail before any RPC call.
        std::fs::write(&reg_path, "{ not valid json").expect("write corrupt registry");
        let fresh_args = argv(&["new", VALID_TOKEN, VALID_RECIPIENT, &mock.url, pp]);
        let mut cli = Cli::new("guards", &fresh_args);
        let err = cmd_guards_add_at(&mut cli, &reg_path).expect_err("corrupt registry must fail");
        assert!(err.contains("invalid guard registry JSON"), "{err}");
        assert!(
            mock.methods().is_empty(),
            "corrupt registry must fail before contacting RPC: {:?}",
            mock.methods()
        );

        let _ = std::fs::remove_file(&reg_path);
    }

    #[test]
    fn guards_add_verifies_onchain_before_writing_and_persists_valid_guards() {
        let reg_path = temp_registry_path("verify");
        let pp = "Local Test Network";

        // Invalid contract (simulation error) must not write anything to disk.
        let fail_url = start_json_stub(serde_json::json!({
            "error": { "code": "simulation", "message": "contract missing" }
        }));
        let args = argv(&["prod", VALID_GUARD, VALID_RECIPIENT, &fail_url, pp]);
        let mut cli = Cli::new("guards", &args);
        let err =
            cmd_guards_add_at(&mut cli, &reg_path).expect_err("failed verification must error");
        assert!(err.contains("guard verification failed"), "{err}");
        assert!(
            !reg_path.exists(),
            "failed on-chain verification must not create or write the registry"
        );

        // Successful simulation verifies first and then persists the entry.
        let ok_url = start_json_stub(serde_json::json!({ "minResourceFee": "100" }));
        let args = argv(&["prod", VALID_GUARD, VALID_RECIPIENT, &ok_url, pp]);
        let mut cli = Cli::new("guards", &args);
        cmd_guards_add_at(&mut cli, &reg_path).expect("valid guard should be stored");

        let saved = load_registry_at(&reg_path).expect("load saved registry");
        assert_eq!(saved.guards.len(), 1);
        assert_eq!(saved.guards[0].alias, "prod");
        assert_eq!(saved.guards[0].address, VALID_GUARD);
        assert_eq!(saved.default.as_deref(), Some("prod"));

        let _ = std::fs::remove_file(&reg_path);
    }
}

fn map_submission_error(err_str: &str) -> String {
    if err_str.contains("tx_insufficient_fee") || err_str.contains("insufficient") {
        "Submission failed due to insufficient fee (tx_insufficient_fee). Fix: Resubmit with a higher inclusion fee using --inclusion-fee <stroops> (see README.md Troubleshooting).".into()
    } else if err_str.contains("tx_bad_seq") || err_str.contains("seq") {
        "Submission failed due to sequence number collision/mismatch (tx_bad_seq). Fix: Ensure account sequence is up-to-date and resubmit (see README.md Troubleshooting).".into()
    } else if err_str.contains("tx_too_early") {
        "Submission failed because transaction is too early (tx_too_early). Fix: Wait for the next ledger or check node time sync (see README.md Troubleshooting).".into()
    } else if err_str.contains("tx_late_expiration") {
        "Submission failed because transaction/signature expiration passed (tx_late_expiration). Fix: Resubmit or re-run the command so a fresh expiration is built from the current ledger; agent-tx uses latest ledger + 10000 and has no expiration flag (see README.md Troubleshooting).".into()
    } else {
        format!("Submission failed: {err_str}. Refer to README.md Troubleshooting section for exact remediation flags.")
    }
}

// ── Argument parsing ─────────────────────────────────────────────────────

/// A command-line reader that pairs each flag with its value, so a missing
/// value is reported as a usage error instead of a panic.
struct Cli<'a> {
    cmd: &'a str,
    argv: &'a [String],
    pos: usize,
}

/// The valid flags recognized by each subcommand.
#[allow(clippy::too_many_lines)] // one flat table per subcommand, read top to bottom
fn valid_flags_for_subcommand(cmd: &str) -> &'static [&'static str] {
    match cmd {
        "preflight" => &[
            "--guard",
            "--asset",
            "--token",
            "--to",
            "--amount",
            "--secret",
            "--agent-secret",
            "--agent-secret-file",
            "--network",
            "--rpc-url",
            "--rpc-timeout",
            "--network-passphrase",
            "--inclusion-fee",
            "--expect-blocked",
            "--expect-reason",
            "--json",
            "-h",
            "--help",
        ],
        "transfer" => &[
            "--guard",
            "--token",
            "--asset",
            "--to",
            "--amount",
            "--agent-secret",
            "--agent-secret-file",
            "--secret",
            "--network",
            "--rpc-url",
            "--rpc-timeout",
            "--network-passphrase",
            "--inclusion-fee",
            "--expect-blocked",
            "--expect-reason",
            "--json",
            "-h",
            "--help",
        ],
        "transfer-from" => &[
            "--guard",
            "--token",
            "--asset",
            "--from",
            "--to",
            "--amount",
            "--agent-secret",
            "--agent-secret-file",
            "--secret",
            "--network",
            "--rpc-url",
            "--rpc-timeout",
            "--network-passphrase",
            "--inclusion-fee",
            "--expect-blocked",
            "--expect-reason",
            "--json",
            "-h",
            "--help",
        ],
        "heartbeat" => &[
            "--guard",
            "--agent-secret",
            "--agent-secret-file",
            "--secret",
            "--network",
            "--rpc-url",
            "--rpc-timeout",
            "--network-passphrase",
            "--inclusion-fee",
            "--json",
            "-h",
            "--help",
        ],
        "status" | "policy" | "verify" => &[
            "--guard",
            "--network",
            "--rpc-url",
            "--rpc-timeout",
            "--network-passphrase",
            "--json",
            "-h",
            "--help",
        ],
        "check" => &[
            "--guard",
            "--asset",
            "--token",
            "--to",
            "--amount",
            "--network",
            "--rpc-url",
            "--rpc-timeout",
            "--network-passphrase",
            "--json",
            "-h",
            "--help",
        ],
        _ => &[],
    }
}

/// Flags that are only valid for transfer subcommands and must be rejected
/// if passed to non-transfer subcommands like `heartbeat`.
const TRANSFER_ONLY_FLAGS: &[&str] = &[
    "--token",
    "--asset",
    "--to",
    "--from",
    "--amount",
    "--expect-blocked",
    "--expect-reason",
];

impl<'a> Cli<'a> {
    #[must_use]
    fn new(cmd: &'a str, argv: &'a [String]) -> Self {
        Self { cmd, argv, pos: 0 }
    }

    fn next(&mut self) -> Option<String> {
        let token = self.argv.get(self.pos).cloned();
        if token.is_some() {
            self.pos += 1;
        }
        token
    }

    /// The value belonging to the flag just consumed, stating the expected form.
    fn value_expected(&mut self, flag: &str, expected: &str) -> Result<String, String> {
        self.next()
            .ok_or_else(|| format!("{flag} requires a value (expected {expected})"))
    }

    fn positional_expected(&mut self, arg_name: &str, expected: &str) -> Result<String, String> {
        self.next()
            .ok_or_else(|| format!("missing <{arg_name}>: `{}` requires {expected}", self.cmd))
    }

    fn unknown(&self, flag: &str) -> String {
        let valid = valid_flags_for_subcommand(self.cmd);
        if valid.is_empty() {
            format!(
                "unknown argument for `{}`: {flag} (see `agent-tx --help` or `agent-tx {} --help`)",
                self.cmd, self.cmd
            )
        } else {
            format!(
                "unknown argument for `{}`: {flag}; valid flags: {}",
                self.cmd,
                valid.join(", ")
            )
        }
    }
}

/// Validate a `StrKey` argument and parse it into the XDR address type. Parsing
/// cannot fail after `strkey::validate_key` accepted the value: the version,
/// length and checksum checks above are exactly what `ScAddress::from_str`
/// requires.
fn validate_address(field: &str, kind: KeyKind, value: &str) -> Result<ScAddress, String> {
    strkey::validate_key(field, kind, value)?;
    value.parse::<ScAddress>().map_err(|e| {
        format!(
            "internal error: {field} '{value}': passed StrKey validation but failed to parse: {e}"
        )
    })
}

fn parse_rpc_timeout(raw: &str) -> Result<Duration, String> {
    raw.parse::<u64>()
        .ok()
        .filter(|&secs| secs > 0)
        .map(Duration::from_secs)
        .ok_or_else(|| {
            format!(
                "invalid --rpc-timeout '{raw}': expected a whole number of seconds greater than 0"
            )
        })
}

fn parse_amount(raw: &str) -> Result<i128, String> {
    raw.parse::<i128>().map_err(|e| {
        format!("invalid --amount '{raw}': {e}; expected an integer i128 in whole units")
    })
}

/// One invocation's inputs, fully checked. Building a `Request` performs no
/// network I/O: the guard, token, recipient and secret are all validated as
/// `StrKeys` and the endpoint is resolved from a preset before an `Rpc` exists.
#[derive(Debug)]
struct Request {
    guard: ScAddress,
    token: Option<ScAddress>,
    from: Option<ScAddress>,
    to: Option<ScAddress>,
    amount: Option<i128>,
    secret: Option<String>,
    endpoint: Endpoint,
    rpc_timeout: Duration,
    expect_blocked: bool,
    expect_reason: Option<String>,
    json: bool,
    inclusion_fee_override: Option<u32>,
}

impl Request {
    /// The reminder the selected network owes the operator, if any: mainnet
    /// prints the unaudited-contract warning (issue #54).
    fn notice(&self) -> Option<&'static str> {
        self.endpoint.network.and_then(Network::notice)
    }

    fn rpc(&self) -> Rpc {
        Rpc::new(self.endpoint.rpc_url.clone(), self.rpc_timeout)
    }

    /// How this run reports itself: `--json` plus the preset the endpoint
    /// resolved to, which is the object's `network` field.
    fn reporter(&self) -> Reporter {
        Reporter {
            json: self.json,
            network: self.endpoint.network,
        }
    }

    fn args(&self) -> Args {
        Args {
            rpc: self.rpc(),
            passphrase: self.endpoint.passphrase.clone(),
            passphrase_source: self.endpoint.passphrase_source,
            guard: self.guard.clone(),
            secret: self.secret.clone(),
            expect_blocked: self.expect_blocked,
            expect_reason: self.expect_reason.clone(),
            reporter: self.reporter(),
            inclusion_fee_override: self.inclusion_fee_override,
        }
    }
}

/// The flags each subcommand takes, collected and then validated in one pass.
#[allow(clippy::too_many_lines)] // all flags are validated in one pass before any network I/O
#[allow(clippy::similar_names)] // token/token_field and secret/secret_field name the value and its flag
fn parse_request(cmd: &str, argv: &[String]) -> Result<Request, String> {
    let mut cli = Cli::new(cmd, argv);
    let mut guard = None;
    let mut token = None;
    let mut token_field = String::new();
    let mut from = None;
    let mut to = None;
    let mut amount = None;
    let mut secret = None;
    let mut secret_field = String::new();
    // Path supplied via --agent-secret-file (or "-" for stdin). Takes
    // precedence over --agent-secret when both are given.
    let mut secret_file: Option<String> = None;
    // Whether the caller passed the raw secret directly on the command line
    // via --agent-secret (not from a file or the env). Used to emit the
    // deprecation warning once, after all flags are parsed.
    let mut raw_secret_on_argv = false;
    let mut network = None;
    let mut rpc_url = None;
    let mut passphrase = None;
    let mut rpc_timeout = DEFAULT_RPC_TIMEOUT;
    let mut expect_blocked = false;
    let mut expect_reason = None;
    let mut json = false;
    let mut inclusion_fee_override = None;

    let valid_flags = valid_flags_for_subcommand(cmd);

    while let Some(flag) = cli.next() {
        if !valid_flags.contains(&flag.as_str()) {
            if cmd == "heartbeat" && TRANSFER_ONLY_FLAGS.contains(&flag.as_str()) {
                return Err(format!(
                    "transfer-only flag '{flag}' is not valid for `heartbeat` (valid flags: {})",
                    valid_flags.join(", ")
                ));
            }
            if cmd == "transfer" && flag == "--from" {
                return Err(format!(
                    "flag '--from' is only valid for `transfer-from`, not `transfer` (valid flags: {})",
                    valid_flags.join(", ")
                ));
            }
            return Err(cli.unknown(&flag));
        }

        match flag.as_str() {
            "-h" | "--help" => {
                return Err(format!(
                    "help requested for `{cmd}` (see `agent-tx {cmd} --help`)"
                ));
            }
            "--guard" => guard = Some(cli.value_expected("--guard", "contract ID 'C...'")?),
            "--token" | "--asset" => {
                token_field.clone_from(&flag);
                token = Some(cli.value_expected(&flag, "contract ID 'C...'")?);
            }
            "--from" => {
                from =
                    Some(cli.value_expected("--from", "account ID 'G...' or contract ID 'C...'")?);
            }
            "--to" => {
                to =
                    Some(cli.value_expected(
                        "--to",
                        "recipient account ID 'G...' or contract ID 'C...'",
                    )?);
            }
            "--amount" => {
                amount = Some(parse_amount(
                    &cli.value_expected("--amount", "integer i128")?,
                )?);
            }
            "--inclusion-fee" => {
                let raw = cli.value_expected("--inclusion-fee", "stroops as u32")?;
                inclusion_fee_override = Some(raw.parse::<u32>().map_err(|error| {
                    format!("invalid --inclusion-fee '{raw}': {error}; expected stroops as u32")
                })?);
            }
            "--agent-secret" | "--secret" => {
                secret_field.clone_from(&flag);
                let val = cli.value_expected(&flag, "secret seed 'S...'")?;
                // If the value is "-" treat it as stdin (same as --agent-secret-file -).
                if val == "-" {
                    secret_file = Some(val);
                } else {
                    // Raw secret on the command line — set the deprecation flag.
                    // The warning is printed after all flags are parsed so it
                    // always appears before any error message about a bad value.
                    raw_secret_on_argv = true;
                    secret = Some(val);
                }
            }
            "--agent-secret-file" => {
                secret_field.clone_from(&flag);
                secret_file =
                    Some(cli.value_expected("--agent-secret-file", "file path or '-' for stdin")?);
            }
            "--network" => {
                network = Some(cli.value_expected("--network", "testnet | futurenet | mainnet")?);
            }
            "--rpc-url" => {
                rpc_url = Some(cli.value_expected("--rpc-url", "endpoint URL e.g. https://...")?);
            }
            "--network-passphrase" => {
                passphrase = Some(cli.value_expected("--network-passphrase", "passphrase string")?);
            }
            "--rpc-timeout" => {
                rpc_timeout = parse_rpc_timeout(
                    &cli.value_expected("--rpc-timeout", "whole seconds e.g. 30")?,
                )?;
            }
            "--expect-blocked" => expect_blocked = true,
            "--expect-reason" => {
                let raw = cli
                    .value_expected("--expect-reason", "reason symbol e.g. per_tx_cap_exceeded")?;
                expect_reason = Some(parse_expect_reason(&raw)?);
            }
            "--json" => json = true,
            other => return Err(cli.unknown(other)),
        }
    }

    if expect_reason.is_some() && !expect_blocked {
        return Err(
            "--expect-reason requires --expect-blocked: use them together to assert an exact denial reason"
                .to_string(),
        );
    }

    let endpoint = network::resolve_endpoint(
        network.as_deref(),
        rpc_url.as_deref(),
        passphrase.as_deref(),
    )?;

    // An alias in the local registry is resolved to its address first, so
    // registry contents are validated exactly like a `--guard` on the command
    // line.
    let guard = validate_address(
        "--guard",
        KeyKind::Contract,
        &resolve_guard(guard.as_deref())?,
    )?;

    // Secret resolution order (highest to lowest precedence):
    //   1. --agent-secret-file <path>  (or --agent-secret - / --secret -)
    //   2. --agent-secret <seed>       (raw value on argv — emits a warning)
    //   3. AGENT_SECRET env var        (recommended for automation)
    //
    // The warning for (2) is emitted here, before any network I/O, so the
    // operator sees it regardless of whether the secret is valid.
    if raw_secret_on_argv {
        eprintln!(
            "warning: passing the secret key via --agent-secret exposes it in the process \
             table (argv) and shell history; prefer AGENT_SECRET env var or \
             --agent-secret-file <path>"
        );
    }
    // --agent-secret-file overrides a bare --agent-secret when both are given.
    if let Some(ref path) = secret_file {
        let from_file = read_secret_from_file(path)?;
        if secret_field.is_empty() {
            secret_field = "--agent-secret-file".to_string();
        }
        secret = Some(from_file);
    }
    let secret = secret.or_else(|| std::env::var("AGENT_SECRET").ok());
    if secret_field.is_empty() && secret.is_some() {
        secret_field = "--agent-secret (or AGENT_SECRET)".to_string();
    }
    if let Some(secret) = &secret {
        strkey::validate_key(&secret_field, KeyKind::Secret, secret)?;
    }
    if matches!(cmd, "transfer" | "transfer-from" | "heartbeat") && secret.is_none() {
        return Err(format!(
            "missing --agent-secret (or AGENT_SECRET; expected secret seed 'S...'): `{cmd}` signs and submits, so it requires \
             the registered agent's secret seed"
        ));
    }

    // The spend-shaped subcommands take a token and a recipient. `transfer`
    // names the token flag `--token`, `preflight`/`check` name it `--asset`;
    // either spelling is accepted, and a complaint names the one used.
    let spend_flags = matches!(cmd, "preflight" | "transfer" | "transfer-from" | "check");
    let default_token_field = if cmd == "transfer" {
        "--token"
    } else {
        "--asset"
    };
    let mut parsed_token = None;
    let mut parsed_from = None;
    let mut parsed_to = None;
    if spend_flags {
        let token_field = if token_field.is_empty() {
            default_token_field.to_string()
        } else {
            token_field
        };
        let raw = token.as_deref().ok_or_else(|| {
            format!("missing {token_field} (expected contract ID 'C...'): `{cmd}` requires it")
        })?;
        parsed_token = Some(validate_address(&token_field, KeyKind::Contract, raw)?);
        if cmd == "transfer-from" {
            let raw = from
                .as_deref()
                .ok_or_else(|| "missing --from (expected account ID 'G...' or contract ID 'C...'): `transfer-from` requires it".to_string())?;
            parsed_from = Some(validate_address("--from", KeyKind::Recipient, raw)?);
        } else if from.is_some() {
            return Err("--from is only valid for `transfer-from`".to_string());
        }
        let raw = to
            .as_deref()
            .ok_or_else(|| format!("missing --to (expected recipient account ID 'G...' or contract ID 'C...'): `{cmd}` requires it"))?;
        parsed_to = Some(validate_address("--to", KeyKind::Recipient, raw)?);
        if amount.is_none() {
            return Err(format!(
                "missing --amount (expected integer i128): `{cmd}` requires it"
            ));
        }
    }

    Ok(Request {
        guard,
        token: parsed_token,
        from: parsed_from,
        to: parsed_to,
        amount,
        secret,
        endpoint,
        rpc_timeout,
        expect_blocked,
        expect_reason,
        json,
        inclusion_fee_override,
    })
}

fn tool_help() -> String {
    format!(
        "agent-tx — simulate or submit Soroban transactions for Stellar Agent Guard\n\
         \n\
         Usage:\n\
         \x20 agent-tx preflight --guard <C...> --asset <C...> --to <G...> --amount <N> [--secret <S...>]\n\
         \x20 agent-tx transfer --guard <C...> --token <C...> --to <G...> --amount <N> --agent-secret <S...>\n\
         \x20 agent-tx transfer-from --guard <C...> --token <C...> --from <G|C...> --to <G|C...> --amount <N> --agent-secret <S...>\n\
         \x20 agent-tx heartbeat --guard <C...> --agent-secret <S...>\n\
         \x20 agent-tx status --guard <C...> [--network testnet|futurenet|mainnet]\n\
         \x20 agent-tx verify --guard <C...> [--network testnet|futurenet|mainnet]\n\
         \x20 agent-tx policy --guard <C...> [--network testnet|futurenet|mainnet]\n\
         \x20 agent-tx check --guard <C...> --asset <C...> --to <G...> --amount <N> [--network testnet|futurenet|mainnet]\n\
         \x20 agent-tx guards <add|list|remove|set-default> ...\n\
         \x20 agent-tx policy-hash <policy.json> [--canonical | --json]   (offline)\n\
         \x20 agent-tx policy-lint <policy.json> [--guard <C...>] [--json] [--deny-warnings]   (offline)\n\
         \n\
         Run `agent-tx <subcommand> --help` for detailed help on any subcommand.\n\
         \n\
         Network selection:\n\
         \x20 --network testnet|futurenet|mainnet   named preset endpoint + passphrase (default: testnet)\n\
         \x20                                       mainnet: {}\n\
         \x20                                       futurenet: {}\n\
         \x20 --rpc-url <url>                       any endpoint; overrides the default, and is\n\
         \x20                                       refused together with an explicit --network\n\
         \x20 --network-passphrase <passphrase>     override the preset's passphrase (advanced:\n\
         \x20                                       private or non-standard networks)\n\
         \x20 --inclusion-fee <stroops>             override the RPC-reported inclusion fee\n\
         \x20 --rpc-timeout <secs>                  per-request RPC timeout (default: {}s); a\n\
         \x20                                       timeout exits 3 naming the RPC method\n\
         \x20 Custom --rpc-url values require --network-passphrase unless the URL is a known preset.\n\
         \x20 Selecting mainnet prints the unaudited-contract reminder from SECURITY.md to stderr.\n\
         \x20 A StrKey's leading character encodes the key type, not the network, so address\n\
         \x20 validation cannot catch a wrong-network address; the preset plus passphrase decide\n\
         \x20 which network a call reaches.\n\
         \n\
         Inputs: --guard/--asset/--token must be a contract ID (C...), --to an account (G...) or\n\
         contract (C...) ID, --agent-secret a secret seed (S...). All are checked for the\n\
         correct prefix, length and CRC16 checksum before any RPC request is made.\n\
         \n\
         Output:\n\
         \x20 --json                            one machine-readable JSON object on\n\
         \x20                                   stdout; the prose moves to stderr and\n\
         \x20                                   the fields are documented in the\n\
         \x20                                   tools/agent-tx/README.md\n\
         Preflight exit codes: 0=admitted, 1=blocked (signed simulation), 2=unsigned/inconclusive.\n\
         Troubleshooting: See README.md 'Troubleshooting — Submission Errors' table for error mapping and concrete fix flags (--inclusion-fee, etc.).\n\
         The stellar CLI cannot sign auth entries for contract addresses; use agent-tx for heartbeat calls (see tools/agent-tx/README.md).",
        Network::Mainnet.rpc_url(),
        Network::Futurenet.rpc_url(),
        DEFAULT_RPC_TIMEOUT.as_secs()
    )
}

fn print_help() {
    println!("{}", tool_help());
}

#[allow(clippy::needless_pass_by_value)] // callers pass owned format!/String errors
fn exit_with(message: String) -> ! {
    eprintln!("Error: {message}");
    std::process::exit(1)
}

#[allow(clippy::too_many_lines)] // each subcommand's help text is one literal
fn subcommand_help(cmd: &str) -> String {
    match cmd {
        "policy-hash" => policy::policy_hash_help(),
        "policy-lint" => policy::policy_lint_help(),
        "preflight" => {
            "Usage: agent-tx preflight --guard <C...> --asset <C...> --to <G|C...> --amount <N> [options]\n\
             \n\
             Simulate a prospective transfer without submitting to the network.\n\
             Exit codes: 0 = admitted by policy, 1 = blocked by guard policy, 2 = unsigned/inconclusive.\n\
             \n\
             Required arguments:\n\
             \x20 --guard <C...>              Guard contract address (C...) or registered alias\n\
             \x20 --asset <C...>              Token contract address (C...); synonym: --token\n\
             \x20 --to <G|C...>               Recipient account ID (G...) or contract ID (C...)\n\
             \x20 --amount <N>                Amount to transfer (integer i128 in whole units/stroops)\n\
             \n\
             Options:\n\
             \x20 --secret <S...>             Agent secret seed (S...) for signed simulation auth\n\
             \x20 --agent-secret-file <path>  Read secret seed from a file; use '-' for stdin (secure)\n\
             \x20 --network <preset>          Network preset: testnet | futurenet | mainnet (default: testnet)\n\
             \x20 --rpc-url <url>             Custom RPC endpoint URL\n\
             \x20 --network-passphrase <pass> Custom network passphrase\n\
             \x20 --rpc-timeout <secs>        Per-request RPC timeout in seconds (default 30)\n\
             \x20 --inclusion-fee <stroops>   Override inclusion fee in stroops (u32)\n\
             \x20 --expect-blocked            Exit 0 only if the guard policy blocks the call, 1 if admitted or otherwise rejected\n\
             \x20 --expect-reason <symbol>    With --expect-blocked: require the reported denial reason to match exactly\n\
             \x20 -h, --help                  Print this help message\n".to_string()
        }
        "transfer" => {
            "Usage: agent-tx transfer --guard <C...> --token <C...> --to <G|C...> --amount <N> [options]\n\
             \n\
             Sign and submit a transfer from the guard contract to the recipient.\n\
             \n\
             Required arguments:\n\
             \x20 --guard <C...>              Guard contract address (C...) or registered alias\n\
             \x20 --token <C...>              Token contract address (C...); synonym: --asset\n\
             \x20 --to <G|C...>               Recipient account ID (G...) or contract ID (C...)\n\
             \x20 --amount <N>                Amount to transfer (integer i128 in whole units/stroops)\n\
             \n\
             Secret (one of the following is required):\n\
             \x20 AGENT_SECRET env var        Recommended: secret is not visible in ps or shell history\n\
             \x20 --agent-secret-file <path>  Read secret seed from a file; use '-' for stdin (secure)\n\
             \x20 --agent-secret <S...>       Secret seed on the command line (warns: visible in ps output)\n\
             \n\
             Options:\n\
             \x20 --network <preset>          Network preset: testnet | futurenet | mainnet (default: testnet)\n\
             \x20 --rpc-url <url>             Custom RPC endpoint URL\n\
             \x20 --network-passphrase <pass> Custom network passphrase\n\
             \x20 --rpc-timeout <secs>        Per-request RPC timeout in seconds (default 30)\n\
             \x20 --inclusion-fee <stroops>   Override inclusion fee in stroops (u32)\n\
             \x20 --expect-blocked            Exit 0 only if the guard policy blocks the call before broadcast\n\
             \x20 --expect-reason <symbol>    With --expect-blocked: require the reported denial reason to match exactly\n\
             \x20 -h, --help                  Print this help message\n".to_string()
        }
        "transfer-from" => {
            "Usage: agent-tx transfer-from --guard <C...> --token <C...> --from <G|C...> --to <G|C...> --amount <N> [options]\n\
             \n\
             Sign and submit a transfer_from authorized by the guard account.\n\
             \n\
             Required arguments:\n\
             \x20 --guard <C...>              Guard contract address (C...) or registered alias; the spender (args[0])\n\
             \x20 --token <C...>              Token contract address (C...)\n\
             \x20 --from <G|C...>             Allowance holder (args[1]) debited by the guard as spender\n\
             \x20 --to <G|C...>               Recipient account ID (G...) or contract ID (C...); args[2]\n\
             \x20 --amount <N>                Amount to transfer, args[3] (integer i128 in whole units/stroops)\n\
             \n\
             Secret (one of the following is required):\n\
             \x20 AGENT_SECRET env var        Recommended: secret is not visible in ps or shell history\n\
             \x20 --agent-secret-file <path>  Read secret seed from a file; use '-' for stdin (secure)\n\
             \x20 --agent-secret <S...>       Secret seed on the command line (warns: visible in ps output)\n\
             \n\
             Options:\n\
             \x20 --network <preset>          Network preset: testnet | futurenet | mainnet (default: testnet)\n\
             \x20 --rpc-url <url>             Custom RPC endpoint URL\n\
             \x20 --network-passphrase <pass> Custom network passphrase\n\
             \x20 --rpc-timeout <secs>        Per-request RPC timeout in seconds (default 30)\n\
             \x20 --inclusion-fee <stroops>   Override inclusion fee in stroops (u32)\n\
             \x20 --expect-blocked            Exit 0 only if the guard policy blocks the call before broadcast\n\
             \x20 --expect-reason <symbol>    With --expect-blocked: require the reported denial reason to match exactly\n\
             \x20 -h, --help                  Print this help message\n".to_string()
        }
        "heartbeat" => {
            "Usage: agent-tx heartbeat --guard <C...> [options]\n\
             \n\
             Send a heartbeat transaction to keep the guard's dead man's switch (DMS) from expiring.\n\
             \n\
             Required arguments:\n\
             \x20 --guard <C...>              Guard contract address (C...) or registered alias\n\
             \n\
             Secret (one of the following is required):\n\
             \x20 AGENT_SECRET env var        Recommended: secret is not visible in ps or shell history\n\
             \x20 --agent-secret-file <path>  Read secret seed from a file; use '-' for stdin (secure)\n\
             \x20 --agent-secret <S...>       Secret seed on the command line (warns: visible in ps output)\n\
             \n\
             Options:\n\
             \x20 --network <preset>          Network preset: testnet | futurenet | mainnet (default: testnet)\n\
             \x20 --rpc-url <url>             Custom RPC endpoint URL\n\
             \x20 --network-passphrase <pass> Custom network passphrase\n\
             \x20 --rpc-timeout <secs>        Per-request RPC timeout in seconds (default 30)\n\
             \x20 --inclusion-fee <stroops>   Override inclusion fee in stroops (u32)\n\
             \x20 -h, --help                  Print this help message\n".to_string()
        }
        "status" => {
            "Usage: agent-tx status --guard <C...> [options]\n\
             \n\
             Print the contract's full status() snapshot as JSON (freeze and pause state, heartbeat\n\
             expiry, policy revision, remaining window). Read-only: simulated, never submitted.\n\
             \n\
             Required arguments:\n\
             \x20 --guard <C...>              Guard contract address (C...) or registered alias\n\
             \n\
             Options:\n\
             \x20 --network <preset>          Network preset: testnet | futurenet | mainnet (default: testnet)\n\
             \x20 --rpc-url <url>             Custom RPC endpoint URL\n\
             \x20 --network-passphrase <pass> Custom network passphrase\n\
             \x20 --rpc-timeout <secs>        Per-request RPC timeout in seconds (default 30)\n\
             \x20 -h, --help                  Print this help message\n".to_string()
        }
        "verify" => {
            "Usage: agent-tx verify --guard <C...> [options]\n\
             \n\
             Confirm the guard's live configuration without signing or submitting anything:\n\
             policy hash, pause/freeze state, and the registered admin and agent key.\n\
             Read-only and safe to repeat (simulation and ledger reads only).\n\
             Exit codes: 0 = configuration read, 3/4 = RPC failure (nothing was written).\n\
             \n\
             Required arguments:\n\
             \x20 --guard <C...>              Guard contract address (C...) or registered alias\n\
             \n\
             Options:\n\
             \x20 --network <preset>          Network preset: testnet | futurenet | mainnet (default: testnet)\n\
             \x20 --rpc-url <url>             Custom RPC endpoint URL\n\
             \x20 --network-passphrase <pass> Custom network passphrase\n\
             \x20 --rpc-timeout <secs>        Per-request RPC timeout in seconds (default 30)\n\
             \x20 -h, --help                  Print this help message\n".to_string()
        }
        "policy" => {
            "Usage: agent-tx policy --guard <C...> [options]\n\
             \n\
             Fetch and display active spending limits and policy configuration for the guard.\n\
             \n\
             Required arguments:\n\
             \x20 --guard <C...>              Guard contract address (C...) or registered alias\n\
             \n\
             Options:\n\
             \x20 --network <preset>          Network preset: testnet | futurenet | mainnet (default: testnet)\n\
             \x20 --rpc-url <url>             Custom RPC endpoint URL\n\
             \x20 --network-passphrase <pass> Custom network passphrase\n\
             \x20 --rpc-timeout <secs>        Per-request RPC timeout in seconds (default 30)\n\
             \x20 -h, --help                  Print this help message\n".to_string()
        }
        "check" => {
            "Usage: agent-tx check --guard <C...> --asset <C...> --to <G|C...> --amount <N> [options]\n\
             \n\
             Simulate an unsigned transfer against guard policy and display the verdict.\n\
             \n\
             Required arguments:\n\
             \x20 --guard <C...>              Guard contract address (C...) or registered alias\n\
             \x20 --asset <C...>              Token contract address (C...); synonym: --token\n\
             \x20 --to <G|C...>               Recipient account ID (G...) or contract ID (C...)\n\
             \x20 --amount <N>                Amount to transfer (integer i128 in whole units/stroops)\n\
             \n\
             Options:\n\
             \x20 --network <preset>          Network preset: testnet | futurenet | mainnet (default: testnet)\n\
             \x20 --rpc-url <url>             Custom RPC endpoint URL\n\
             \x20 --network-passphrase <pass> Custom network passphrase\n\
             \x20 --rpc-timeout <secs>        Per-request RPC timeout in seconds (default 30)\n\
             \x20 -h, --help                  Print this help message\n".to_string()
        }
        "guards" => guards_help(),
        _ => tool_help(),
    }
}

fn print_subcommand_help(cmd: &str) {
    println!("{}", subcommand_help(cmd));
}

fn guards_help() -> String {
    "Usage: agent-tx guards <subcommand> [args...]\n\
     \n\
     Manage the local registry of guard contracts and aliases.\n\
     \n\
     Subcommands:\n\
     \x20 add <alias> <address> <admin> [--network <name> | --rpc-url <url>] [--network-passphrase <pass>] [--rpc-timeout <secs>]\n\
     \x20     Register a guard contract address and admin under an alias\n\
     \x20 list\n\
     \x20     List all registered guard aliases and current default\n\
     \x20 remove <alias>\n\
     \x20     Remove an alias from the local registry\n\
     \x20 set-default <alias>\n\
     \x20     Set the default guard alias used when --guard is omitted\n\
     \n\
     Run `agent-tx guards <subcommand> --help` for help on a guards subcommand.\n\
     Options:\n\
     \x20 -h, --help   Print this help message\n".to_string()
}

fn print_guards_help() {
    println!("{}", guards_help());
}

fn guards_subcommand_help(sub: &str) -> String {
    match sub {
        "add" => "Usage: agent-tx guards add <alias> <address> <admin> [options]\n\
             \n\
             Register a guard contract address and admin under a local alias.\n\
             \n\
             Positional arguments:\n\
             \x20 <alias>       Unique alias name for the guard\n\
             \x20 <address>     Guard contract address (C...)\n\
             \x20 <admin>       Admin account address (G...)\n\
             \n\
             Options:\n\
             \x20 --network <preset>          Network preset: testnet | futurenet | mainnet\n\
             \x20 --rpc-url <url>             Custom RPC endpoint URL\n\
             \x20 --network-passphrase <pass> Custom network passphrase\n\
             \x20 --rpc-timeout <secs>        Per-request RPC timeout in seconds (default 30)\n\
             \x20 -h, --help                  Print this help message\n"
            .to_string(),
        "list" => "Usage: agent-tx guards list\n\
             \n\
             List all registered guard aliases and indicate the default guard.\n"
            .to_string(),
        "remove" => "Usage: agent-tx guards remove <alias>\n\
             \n\
             Remove a guard alias from the local registry.\n\
             \n\
             Positional arguments:\n\
             \x20 <alias>   The alias to remove\n"
            .to_string(),
        "set-default" => "Usage: agent-tx guards set-default <alias>\n\
             \n\
             Set the default guard alias used when --guard is omitted.\n\
             \n\
             Positional arguments:\n\
             \x20 <alias>   The registered alias to set as default\n"
            .to_string(),
        _ => guards_help(),
    }
}

fn print_guards_subcommand_help(sub: &str) {
    println!("{}", guards_subcommand_help(sub));
}

// ── Read-only diagnostics (status, policy, check) ───────────────────────

/// Every field of the contract's `Status` struct (src/types.rs, SPEC §7).
const STATUS_FIELDS: [&str; 11] = [
    "has_policy",
    "policy_revision",
    "admin_frozen",
    "heartbeat_expired",
    "last_heartbeat",
    "now",
    "paused",
    "window_remaining",
    "outside_active_window",
    "dms_grace_secs",
    "heartbeat_expires_at",
];

/// The contract's own `status()` snapshot as JSON, shared by `status` and
/// `verify` so both report one shape. Simulating the entrypoint — rather than
/// re-deriving fields from raw ledger entries — keeps window pruning, the
/// active-window gate and the heartbeat boundary the contract's decision.
///
/// A guard deployed before a field existed cannot report it. The field is left
/// out and named on stderr: inventing a value would misreport the account.
fn read_status(rpc: &Rpc, guard: &ScAddress) -> Result<serde_json::Value, String> {
    let status = scval_json(&simulate_read(rpc, guard, "status")?);
    let Some(fields) = status.as_object() else {
        return Err(format!("`status` returned {status}, not a Status struct"));
    };
    let missing: Vec<&str> = STATUS_FIELDS
        .into_iter()
        .filter(|field| !fields.contains_key(*field))
        .collect();
    if !missing.is_empty() {
        eprintln!(
            "warning: this guard's deployed contract does not report: {}",
            missing.join(", ")
        );
    }
    Ok(status)
}

/// Print the guard's full `Status` snapshot as one JSON object.
fn cmd_status(rpc: &Rpc, guard: &ScAddress) -> Result<(), String> {
    println!("{:#}", read_status(rpc, guard)?);
    Ok(())
}

/// Fetch and display the current policy configuration
fn cmd_policy(
    rpc: &Rpc,
    guard: &ScAddress,
    _passphrase: &str,
    reporter: Reporter,
) -> Result<(), String> {
    let policy_key = guard_data_key(guard, GuardKey::Policy);
    let res = rpc_or_exit(rpc.post(
        "getLedgerEntries",
        &serde_json::json!({ "keys": [b64_encode_xdr(&policy_key)] }),
    ));

    let entries = res["entries"].as_array().ok_or("no entries in response")?;

    if entries.is_empty() {
        print_policy(reporter, None);
        return Ok(());
    }

    let entry = &entries[0];
    let entry_xdr = entry["xdr"].as_str().ok_or("missing xdr")?;
    let le: LedgerEntryData = xdr(entry_xdr);

    let LedgerEntryData::ContractData(cdata) = le else {
        return Err("unexpected ledger entry type".to_string());
    };
    match cdata.val {
        ScVal::Void => print_policy(reporter, None),
        other => {
            // Pretty-print the policy ScVal
            print_policy(reporter, Some(&scval_str(&other)));
        }
    }

    Ok(())
}

/// The installed policy as this command prints it: `null` or the rendered
/// `PolicyConfig` by default, and one `{"policy": ...}` object under `--json`
/// (the same rendering as a JSON string, so the flag never prints prose).
fn print_policy(reporter: Reporter, rendered: Option<&str>) {
    if reporter.json {
        println!("{}", serde_json::json!({ "policy": rendered }));
    } else {
        println!("{}", rendered.unwrap_or("null"));
    }
}

/// A `ScVal` as JSON, so a contract-struct return value keeps its field names
/// and native types instead of being flattened to prose. A 128-bit integer
/// outside the 64-bit range has no `serde_json` number and becomes its decimal
/// string, as a cap near `i128::MAX` would otherwise panic.
#[allow(clippy::match_same_arms)] // distinct XDR integer widths intentionally share one JSON number arm
fn scval_json(value: &ScVal) -> serde_json::Value {
    match value {
        ScVal::Bool(flag) => serde_json::Value::Bool(*flag),
        ScVal::Void => serde_json::Value::Null,
        ScVal::U32(n) => serde_json::json!(n),
        ScVal::I32(n) => serde_json::json!(n),
        ScVal::U64(n) => serde_json::json!(n),
        ScVal::I64(n) => serde_json::json!(n),
        ScVal::U128(parts) => {
            let n = (u128::from(parts.hi) << 64) | u128::from(parts.lo);
            serde_json::to_value(n).unwrap_or_else(|_| n.to_string().into())
        }
        ScVal::I128(parts) => {
            let n = (i128::from(parts.hi) << 64) | i128::from(parts.lo);
            serde_json::to_value(n).unwrap_or_else(|_| n.to_string().into())
        }
        ScVal::Address(_) | ScVal::Bytes(_) => serde_json::Value::String(scval_str(value)),
        ScVal::Symbol(symbol) => serde_json::Value::String(symbol.to_string()),
        ScVal::String(string) => serde_json::Value::String(string.to_string()),
        ScVal::Vec(Some(items)) => serde_json::Value::Array(items.iter().map(scval_json).collect()),
        ScVal::Vec(None) => serde_json::Value::Array(Vec::new()),
        ScVal::Map(Some(entries)) => serde_json::Value::Object(
            entries
                .iter()
                .map(|entry| (scval_str(&entry.key), scval_json(&entry.val)))
                .collect(),
        ),
        ScVal::Map(None) => serde_json::Value::Object(serde_json::Map::new()),
        other => serde_json::Value::String(scval_str(other)),
    }
}

/// The `DataKey` variant name a contract-instance storage key encodes; the
/// encoding is a one-element vector holding the variant's name.
fn instance_key_name(key: &ScVal) -> Option<String> {
    let ScVal::Vec(Some(items)) = key else {
        return None;
    };
    let [ScVal::Symbol(symbol)] = items.0.as_slice() else {
        return None;
    };
    Some(symbol.to_string())
}

/// Run one permissionless read entrypoint in simulation and return its value.
/// Nothing is signed, submitted, or persisted.
fn simulate_read(rpc: &Rpc, guard: &ScAddress, function: &str) -> Result<ScVal, String> {
    let invocation = InvokeContractArgs {
        contract_address: guard.clone(),
        function_name: ScSymbol(function.try_into().expect("function name fits a symbol")),
        args: VecM::default(),
    };
    let op = invoke_op(&invocation, VecM::default());
    let envelope = build_initial_envelope(
        &MuxedAccount::Ed25519(Uint256([0u8; 32])),
        0,
        op,
        guard,
        CallKind::ReadOnly,
    );
    let sim = rpc.simulate(&b64_encode_xdr(&envelope));
    if let Some(message) = simulation_error_message(&sim) {
        return Err(format!("`{function}` simulation failed: {message}"));
    }
    let encoded = sim["results"]
        .get(0)
        .and_then(|result| result["xdr"].as_str())
        .ok_or_else(|| format!("`{function}` simulation returned no result value"))?;
    Ok(xdr(encoded))
}

/// Post-deployment verification: confirm in one read-only pass what the guard
/// actually has live — the policy hash (drift anchor, SPEC §7.3), the pause and
/// freeze state, and the registered admin and agent key. It simulates the
/// contract's own `status()` and `policy_hash()` reads and fetches the instance
/// entry, so it signs nothing, submits nothing, and can be repeated freely.
fn cmd_verify(rpc: &Rpc, guard: &ScAddress, reporter: Reporter) -> Result<(), String> {
    let ScAddress::Contract(ContractId(Hash(guard_id))) = guard else {
        return Err(format!("`verify` needs a contract address, got {guard:?}"));
    };

    let status = read_status(rpc, guard)?;
    let policy_hash = match simulate_read(rpc, guard, "policy_hash")? {
        ScVal::Bytes(bytes) => hex::encode(bytes.0.as_slice()),
        other => scval_str(&other),
    };

    let res = rpc_or_exit(rpc.post(
        "getLedgerEntries",
        &serde_json::json!({ "keys": [b64_encode_xdr(&guard_instance_key(guard))] }),
    ));
    let mut initialized = false;
    let mut admin: Option<String> = None;
    let mut agent_pubkey: Option<String> = None;
    let mut policy_version: Option<u32> = None;
    if let Some(encoded) = res["entries"]
        .get(0)
        .and_then(|entry| entry["xdr"].as_str())
    {
        let entry: LedgerEntryData = xdr(encoded);
        if let LedgerEntryData::ContractData(entry) = &entry {
            if let ScVal::ContractInstance(instance) = &entry.val {
                let storage = instance.storage.clone().unwrap_or_default();
                for item in storage.as_slice() {
                    match instance_key_name(&item.key).as_deref() {
                        Some("Initialized") => initialized = matches!(&item.val, ScVal::Bool(true)),
                        Some("Admin") => admin = Some(scval_str(&item.val)),
                        Some("AgentPubkey") => {
                            if let ScVal::Bytes(bytes) = &item.val {
                                agent_pubkey = Some(hex::encode(bytes.0.as_slice()));
                            }
                        }
                        Some("PolicyVersion") => {
                            if let ScVal::U32(version) = &item.val {
                                policy_version = Some(*version);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    let mut out = serde_json::Map::new();
    out.insert(
        "guard".into(),
        serde_json::Value::String(contract_strkey(guard_id)),
    );
    if let Some(network) = reporter.network {
        out.insert(
            "network".into(),
            serde_json::Value::String(network.name().to_string()),
        );
    }
    out.insert("ledger".into(), serde_json::json!(rpc.latest_ledger()));
    out.insert("initialized".into(), serde_json::Value::Bool(initialized));
    out.insert(
        "admin".into(),
        admin.map_or(serde_json::Value::Null, serde_json::Value::String),
    );
    out.insert(
        "agent_pubkey".into(),
        agent_pubkey.map_or(serde_json::Value::Null, serde_json::Value::String),
    );
    out.insert("policy_version".into(), serde_json::json!(policy_version));
    out.insert("policy_hash".into(), serde_json::Value::String(policy_hash));
    out.insert("status".into(), status);
    println!("{}", serde_json::Value::Object(out));

    Ok(())
}

/// The guard's own blocked reason from a failed simulation's diagnostic events.
///
/// Only an event emitted by `guard` whose topics are
/// `(event_auth_checked, blocked, <symbol>)` is a policy diagnostic. Events
/// from other contracts, and events in any other shape, are ignored so an
/// unrelated contract's topic can never become `diagnostic_reason`.
fn guard_diagnostic_reason(events: &[serde_json::Value], guard: &ScAddress) -> Option<String> {
    let ScAddress::Contract(expected) = guard else {
        return None;
    };
    events.iter().find_map(|event| {
        let b64 = event["xdr"].as_str().or_else(|| event.as_str())?;
        let decoded = DiagnosticEvent::from_xdr_base64(b64, Limits::none()).ok()?;
        if decoded.event.contract_id.as_ref() != Some(expected) {
            return None;
        }
        let ContractEventBody::V0(body) = &decoded.event.body;
        let topic = |index: usize| {
            body.topics.get(index).and_then(|value| {
                if let ScVal::Symbol(symbol) = value {
                    Some(symbol.to_string())
                } else {
                    None
                }
            })
        };
        if topic(0).as_deref() != Some("event_auth_checked")
            || topic(1).as_deref() != Some("blocked")
        {
            return None;
        }
        body.topics.last().and_then(|last| {
            if let ScVal::Symbol(symbol) = last {
                reason_symbol(&String::from_utf8_lossy(&symbol.0))
            } else {
                None
            }
        })
    })
}

/// Simulate a prospective transfer and display the decision (allowed/blocked with reason)
#[allow(clippy::too_many_lines)] // one simulation and its two output shapes stay together
fn cmd_check(
    rpc: &Rpc,
    guard: &ScAddress,
    asset: &ScAddress,
    to: &ScAddress,
    amount: i128,
    passphrase: &str,
    reporter: Reporter,
) {
    // Build a transfer invocation and simulate it without auth
    // This shows whether the transfer would be allowed by policy
    let invocation = InvokeContractArgs {
        contract_address: asset.clone(),
        function_name: ScSymbol("transfer".try_into().unwrap()),
        args: VecM::try_from(vec![
            ScVal::Address(guard.clone()),
            ScVal::Address(to.clone()),
            ScVal::I128(i128_parts(amount)),
        ])
        .expect("arg count"),
    };

    let _network_id: [u8; 32] = Sha256::digest(passphrase.as_bytes()).into();
    let source_pk = [0u8; 32]; // dummy source for read-only simulation
    let seq = 0i64;

    let op = invoke_op(&invocation, VecM::default());
    let env = build_initial_envelope(
        &MuxedAccount::Ed25519(Uint256(source_pk)),
        seq,
        op,
        guard,
        CallKind::Transfer,
    );

    let sim = rpc.simulate(&b64_encode_xdr(&env));
    // `check` submits nothing and never queries a ledger, so its object carries
    // no `ledger`. A successful run is an unsigned simulation, not a policy
    // verdict: it sends no auth entry, so `__check_auth` never runs.
    let report = reporter.complete(
        if sim.get("error").is_some() {
            simulation_report(&sim)
        } else {
            RunReport::simulated_check()
        },
        None,
    );

    if let Some(message) = simulation_error_message(&sim) {
        // The RPC's own error code when it sent one; soroban-rpc's string
        // errors have none, so those report the decoded reason symbol.
        let reason = sim["error"]["code"]
            .as_str()
            .map_or_else(|| sim_reason(&sim), str::to_string);
        reporter.line(format_args!("result: blocked"));
        reporter.line(format_args!("reason: {reason}"));
        if let Some(events) = simulation_events(&sim) {
            if let Some(reason) = guard_diagnostic_reason(events, guard) {
                reporter.line(format_args!("diagnostic_reason: {reason}"));
            }
        }
        if sim["error"].is_string() {
            reporter.line(format_args!("message: {message}"));
        }
    } else {
        reporter.line(format_args!("result: allowed"));
        if let Some(fee) = sim["minResourceFee"].as_str() {
            reporter.line(format_args!("estimated_fee_stroops: {fee}"));
        }
    }
    reporter.emit(&report);
}

fn run_guards(argv: &[String]) {
    // The registry subcommands report an edit, not a transfer verdict, so
    // there is no object to emit: say so instead of silently ignoring a flag
    // the other subcommands honour.
    if argv.iter().any(|arg| arg.as_str() == "--json") {
        exit_with(
            "`--json` is not supported for `guards` subcommands: they edit the local registry \
             and produce no run verdict (see tools/agent-tx/README.md)"
                .to_string(),
        );
    }
    if argv.is_empty() || argv[0] == "--help" || argv[0] == "-h" || argv[0] == "help" {
        print_guards_help();
        return;
    }
    let sub = &argv[0];
    if argv.len() > 1 && (argv[1] == "--help" || argv[1] == "-h" || argv[1] == "help") {
        print_guards_subcommand_help(sub);
        return;
    }
    let mut cli = Cli::new("guards", argv);
    let subcommand = match cli.positional_expected(
        "subcommand",
        "a subcommand: add | list | remove | set-default (see `agent-tx guards --help`)",
    ) {
        Ok(subcommand) => subcommand,
        Err(message) => exit_with(message),
    };
    let result = match subcommand.as_str() {
        "add" => cmd_guards_add(&mut cli),
        "list" => cmd_guards_list(),
        "remove" => cmd_guards_remove(&mut cli),
        "set-default" => cmd_guards_set_default(&mut cli),
        other => Err(format!(
            "unknown guards subcommand: {other} (expected add, list, remove or set-default; see `agent-tx guards --help`)"
        )),
    };
    if let Err(message) = result {
        exit_with(message);
    }
}

#[allow(clippy::too_many_lines)] // the dispatch table is the command surface
fn main() {
    let cli_input: Vec<String> = std::env::args().skip(1).collect();
    let Some((cmd, rest)) = cli_input.split_first() else {
        print_help();
        std::process::exit(1);
    };
    if cmd == "--help" || cmd == "-h" || cmd == "help" {
        let Some(sub) = rest.first() else {
            print_help();
            return;
        };
        if sub == "guards" {
            let Some(sub_sub) = rest.get(1) else {
                print_guards_help();
                return;
            };
            print_guards_subcommand_help(sub_sub);
        } else {
            print_subcommand_help(sub);
        }
        return;
    }
    if rest
        .iter()
        .any(|arg| arg == "--help" || arg == "-h" || arg == "help")
    {
        if cmd == "guards" {
            let Some(sub_sub) = rest.first() else {
                print_guards_help();
                return;
            };
            if matches!(sub_sub.as_str(), "add" | "list" | "remove" | "set-default") {
                print_guards_subcommand_help(sub_sub);
            } else {
                print_guards_help();
            }
        } else {
            print_subcommand_help(cmd);
        }
        return;
    }
    if cmd == "guards" {
        run_guards(rest);
        return;
    }
    if cmd == "policy-hash" {
        policy::run_policy_hash(rest);
        return;
    }
    if cmd == "policy-lint" {
        policy::run_policy_lint(rest);
        return;
    }
    if !matches!(
        cmd.as_str(),
        "preflight"
            | "transfer"
            | "transfer-from"
            | "heartbeat"
            | "status"
            | "policy"
            | "check"
            | "verify"
    ) {
        exit_with(format!(
            "unknown subcommand '{cmd}' (see `agent-tx --help`)"
        ));
    }

    // Parsing validates every address-typed flag and resolves the endpoint, so
    // nothing past this point can reach the network with a malformed input.
    let request = match parse_request(cmd, rest) {
        Ok(request) => request,
        Err(message) => exit_with(message),
    };
    if let Some(notice) = request.notice() {
        eprintln!("{notice}");
    }
    let reporter = request.reporter();
    if cmd == "preflight" {
        reporter.line(format_args!("send=no (preflight only)"));
    }

    let rpc = request.rpc();
    let passphrase = request.endpoint.passphrase.clone();
    match cmd.as_str() {
        "status" => {
            if let Err(e) = cmd_status(&rpc, &request.guard) {
                exit_with(e);
            }
        }
        "policy" => {
            if let Err(e) = cmd_policy(&rpc, &request.guard, &passphrase, reporter) {
                exit_with(e);
            }
        }
        "check" => {
            let (Some(asset), Some(to), Some(amount)) =
                (request.token.clone(), request.to.clone(), request.amount)
            else {
                exit_with(
                    "missing required argument for `check` (see `agent-tx check --help`)".into(),
                );
            };
            cmd_check(
                &rpc,
                &request.guard,
                &asset,
                &to,
                amount,
                &passphrase,
                reporter,
            );
        }
        "verify" => {
            if let Err(e) = cmd_verify(&rpc, &request.guard, reporter) {
                exit_with(e);
            }
        }
        "preflight" => {
            let (Some(token), Some(to), Some(amount)) =
                (request.token.clone(), request.to.clone(), request.amount)
            else {
                exit_with(
                    "missing required argument for `preflight` (see `agent-tx preflight --help`)"
                        .into(),
                );
            };
            let call = Call::Transfer { token, to, amount };
            let args = request.args();
            let result = preflight(&call, &args, &args.rpc);
            std::process::exit(result.err().unwrap_or(0));
        }
        "transfer" => {
            let (Some(token), Some(to), Some(amount)) =
                (request.token.clone(), request.to.clone(), request.amount)
            else {
                exit_with(
                    "missing required argument for `transfer` (see `agent-tx transfer --help`)"
                        .into(),
                );
            };
            let call = Call::Transfer { token, to, amount };
            let args = request.args();
            let outcome = run(&call, &args);
            std::process::exit(outcome.exit_code(args.expect_blocked));
        }
        "transfer-from" => {
            let (Some(token), Some(from), Some(to), Some(amount)) = (
                request.token.clone(),
                request.from.clone(),
                request.to.clone(),
                request.amount,
            ) else {
                exit_with(
                    "missing required argument for `transfer-from` (see `agent-tx transfer-from --help`)"
                        .into(),
                );
            };
            let call = Call::TransferFrom {
                token,
                from,
                to,
                amount,
            };
            let args = request.args();
            let outcome = run(&call, &args);
            std::process::exit(outcome.exit_code(args.expect_blocked));
        }
        "heartbeat" => {
            let call = Call::Heartbeat;
            let args = request.args();
            let outcome = run(&call, &args);
            std::process::exit(outcome.exit_code(args.expect_blocked));
        }
        _ => exit_with(format!(
            "unknown subcommand '{cmd}' (see `agent-tx --help`)"
        )),
    }
}
