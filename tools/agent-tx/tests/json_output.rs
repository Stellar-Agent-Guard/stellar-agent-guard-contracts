//! End-to-end shape of the `--json` output mode (issue #390).
//!
//! The unit tests in `src/main.rs` pin what a verdict maps to; these run the
//! built binary against a loopback RPC stub and pin what actually reaches each
//! stream — one JSON object on stdout under `--json` (prose preserved on
//! stderr), and the untouched prose on stdout without it, which is the
//! guarantee the fixtures prose depends on.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use stellar_xdr::{
    AccountEntry, AccountEntryExt, AccountId, Int128Parts, LedgerEntryData, Limits, PublicKey,
    ScMap, ScMapEntry, ScSymbol, ScVal, SequenceNumber, String32, Thresholds, Uint256, VecM,
    WriteXdr,
};

/// The binary under test, built by cargo before this test target runs.
const BIN: &str = env!("CARGO_BIN_EXE_agent-tx");
const VALID_GUARD: &str = "CAYJZT4XH5SWDXNR7MZJCCUBIDAT2KZDDUTZ7OZQEMKCPJGD4P3X4CU7";
const VALID_TOKEN: &str = "CBLQLJAG72M4XQRJMQHSKYIFVHQD7LNTNOQH2GRMCMBWMSLBSLTGTJC7";
const VALID_RECIPIENT: &str = "GDUYLFVFLVISVOM5FK5KTBA446VQQ7NBRRFMLNLKLISKL26LJGKUVRRX";

/// A loopback JSON-RPC stub that answers every request with `result` and
/// records the `method` of each one, so a test can assert both what the binary
/// was told and what it did with it.
fn stub_rpc(result: Value) -> (String, Arc<Mutex<Vec<String>>>) {
    stub_rpc_by_method(move |_| result.clone())
}

/// [`stub_rpc`] for the subcommands that make more than one kind of request:
/// `answer` maps each request's `method` to its `result`.
fn stub_rpc_by_method(
    answer: impl Fn(&str) -> Value + Send + 'static,
) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback bind");
    let url = format!("http://{}", listener.local_addr().expect("local addr"));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let served = Arc::clone(&requests);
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
            let mut method = String::new();
            if header_reader.read_exact(&mut body).is_ok() {
                method = serde_json::from_slice::<Value>(&body)
                    .ok()
                    .and_then(|value| value["method"].as_str().map(str::to_string))
                    .unwrap_or_default();
                served.lock().expect("record lock").push(method.clone());
            }
            let payload =
                json!({ "jsonrpc": "2.0", "id": 1, "result": answer(&method) }).to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: \
                 {}\r\nConnection: close\r\n\r\n{payload}",
                payload.len()
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
    });
    (url, requests)
}

/// Run `agent-tx check` against the stub and return its streams verbatim.
fn run_check(url: &str, json: bool) -> (String, String, Option<i32>) {
    let mut command = Command::new(BIN);
    command.args([
        "check",
        "--guard",
        VALID_GUARD,
        "--asset",
        VALID_TOKEN,
        "--to",
        VALID_RECIPIENT,
        "--amount",
        "10",
        "--rpc-url",
        url,
        // A custom endpoint needs an explicit passphrase; this is the testnet
        // one, but the URL is not a preset so the object carries no `network`.
        "--network-passphrase",
        "Test SDF Network ; September 2015",
    ]);
    if json {
        command.arg("--json");
    }
    let output = command
        // A stale AGENT_SECRET in the caller's environment would be validated
        // as a flag value and fail the run; the test must control its inputs.
        .env_remove("AGENT_SECRET")
        .output()
        .expect("agent-tx runs");
    (
        String::from_utf8(output.stdout).expect("stdout is UTF-8"),
        String::from_utf8(output.stderr).expect("stderr is UTF-8"),
        output.status.code(),
    )
}

#[test]
fn json_mode_writes_exactly_one_simulated_check_object_to_stdout() {
    let (url, requests) = stub_rpc(json!({ "minResourceFee": "100" }));
    let (stdout, stderr, code) = run_check(&url, true);

    assert_eq!(
        code,
        Some(0),
        "check reports a verdict, it does not fail: {stderr}"
    );
    // Parsing the whole of stdout proves nothing else was written to it.
    let value: Value = serde_json::from_str(&stdout).expect("stdout is one JSON object");
    // `check` sends no auth entry, so a successful simulation is not a policy
    // verdict and must not report `outcome: allowed` (issue #691).
    assert_eq!(value["outcome"], "simulated");
    assert_eq!(value["auth_checked"], false, "{value}");
    let note = value["note"].as_str().expect("note explains the caveat");
    assert!(note.contains("no authorization entry"), "{note}");
    assert!(note.contains("__check_auth"), "{note}");
    // The stub is a custom `--rpc-url`, not a named preset, so the endpoint's
    // network is unknown and the field is omitted rather than guessed (the
    // preset case — `network: "testnet"` — is pinned by the unit tests).
    assert!(value.get("network").is_none(), "{value}");
    assert!(value.get("reason").is_none(), "{value}");
    assert!(value.get("tx_hash").is_none(), "{value}");
    assert!(
        value.get("ledger").is_none(),
        "`check` never queries a ledger, so it must not claim one: {value}"
    );
    assert_eq!(
        value.as_object().expect("one JSON object").len(),
        3,
        "unexpected fields: {value}"
    );

    // The human-readable report survives — on stderr, where it cannot break a
    // consumer parsing stdout.
    assert!(stderr.contains("result: allowed"), "prose moved: {stderr}");
    assert!(
        stderr.contains("estimated_fee_stroops: 100"),
        "prose moved: {stderr}"
    );
    assert_eq!(
        requests.lock().expect("record lock").clone(),
        vec!["simulateTransaction".to_string()],
        "`check` is read-only: one simulation, nothing else"
    );
}

#[test]
fn json_mode_writes_the_reason_symbol_when_the_transfer_is_blocked() {
    let (url, _) = stub_rpc(json!({
        "error": {
            "code": "simulation",
            "message": "auth_checked: per_tx_cap_exceeded",
            "data": { "events": [] }
        }
    }));
    let (stdout, stderr, _code) = run_check(&url, true);

    let value: Value = serde_json::from_str(&stdout).expect("stdout is one JSON object");
    assert_eq!(value["outcome"], "blocked");
    assert_eq!(value["reason"], "per_tx_cap_exceeded");
    assert!(
        value.get("network").is_none(),
        "custom stub endpoint: {value}"
    );
    assert!(
        value.get("tx_hash").is_none(),
        "a blocked run submits nothing: {value}"
    );
    assert_eq!(
        value.as_object().expect("one JSON object").len(),
        2,
        "unexpected fields: {value}"
    );
    // The default prose still exists for a debugging operator, on stderr.
    assert!(stderr.contains("result: blocked"), "{stderr}");
    assert!(stderr.contains("reason: simulation"), "{stderr}");
}

#[test]
fn without_the_flag_the_human_readable_output_is_unchanged() {
    let (url, _) = stub_rpc(json!({ "minResourceFee": "100" }));
    let (stdout, stderr, code) = run_check(&url, false);

    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(
        stdout, "result: allowed\nestimated_fee_stroops: 100\n",
        "the default output must be byte-for-byte the prose fixtures record"
    );
    assert!(
        stderr.is_empty(),
        "the default mode keeps stderr free of report prose: {stderr}"
    );
}

#[test]
fn the_registry_subcommands_refuse_the_flag_rather_than_ignoring_it() {
    // `guards` edits a local registry and has no verdict to report, so it
    // errors instead of accepting `--json` and printing prose anyway.
    let output = Command::new(BIN)
        .args(["guards", "list", "--json"])
        .output()
        .expect("agent-tx runs");

    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).expect("stderr is UTF-8");
    assert!(stderr.contains("`--json` is not supported"), "{stderr}");
    assert!(
        String::from_utf8(output.stdout)
            .expect("stdout is UTF-8")
            .is_empty(),
        "a rejected flag prints nothing to stdout"
    );
}

/// Run `agent-tx` with `args` against the stub; `secret` signs the run.
fn run_cli(url: &str, args: &[&str], secret: Option<&str>) -> (String, String, Option<i32>) {
    let mut command = Command::new(BIN);
    command
        .args(args)
        .args(["--guard", VALID_GUARD, "--rpc-url", url])
        .args(["--network-passphrase", "Test SDF Network ; September 2015"])
        .env_remove("AGENT_SECRET");
    if let Some(secret) = secret {
        command.env("AGENT_SECRET", secret);
    }
    let output = command.output().expect("agent-tx runs");
    (
        String::from_utf8(output.stdout).expect("stdout is UTF-8"),
        String::from_utf8(output.stderr).expect("stderr is UTF-8"),
        output.status.code(),
    )
}

// ── `status`: the contract's full snapshot (issue #687) ──────────────────

/// A `status()` simulation result: the contract struct as the `ScVal` map the
/// host returns.
fn status_result(fields: &[(&str, ScVal)]) -> Value {
    let mut entries: Vec<ScMapEntry> = fields
        .iter()
        .map(|(name, val)| ScMapEntry {
            key: ScVal::Symbol(ScSymbol((*name).try_into().expect("symbol"))),
            val: val.clone(),
        })
        .collect();
    entries.sort_by(|a, b| a.key.cmp(&b.key));
    let map = ScVal::Map(Some(ScMap(entries.try_into().expect("entry count"))));
    json!({
        "minResourceFee": "100",
        "results": [{ "auth": [], "xdr": map.to_xdr_base64(Limits::none()).expect("encodes") }]
    })
}

fn full_status(window_remaining: ScVal, heartbeat_expires_at: ScVal) -> Vec<(&'static str, ScVal)> {
    vec![
        ("has_policy", ScVal::Bool(true)),
        ("policy_revision", ScVal::U64(3)),
        ("admin_frozen", ScVal::Bool(false)),
        ("heartbeat_expired", ScVal::Bool(false)),
        ("last_heartbeat", ScVal::U64(1_788_855_212)),
        ("now", ScVal::U64(1_788_855_300)),
        ("paused", ScVal::Bool(true)),
        ("window_remaining", window_remaining),
        ("outside_active_window", ScVal::Bool(true)),
        ("dms_grace_secs", ScVal::U64(3600)),
        ("heartbeat_expires_at", heartbeat_expires_at),
    ]
}

fn i128_val(n: i128) -> ScVal {
    ScVal::I128(Int128Parts {
        hi: (n >> 64) as i64,
        lo: n as u64,
    })
}

#[test]
fn status_prints_the_contracts_full_eleven_field_snapshot() {
    for json_flag in [false, true] {
        let fields = full_status(i128_val(500), ScVal::U64(1_788_858_812));
        let (url, requests) = stub_rpc(status_result(&fields));
        let args: &[&str] = if json_flag {
            &["status", "--json"]
        } else {
            &["status"]
        };
        let (stdout, stderr, code) = run_cli(&url, args, None);

        assert_eq!(code, Some(0), "{stderr}");
        let value: Value = serde_json::from_str(&stdout).expect("stdout is one JSON object");
        assert_eq!(
            value,
            json!({
                "has_policy": true,
                "policy_revision": 3,
                "admin_frozen": false,
                "heartbeat_expired": false,
                "last_heartbeat": 1_788_855_212,
                "now": 1_788_855_300,
                "paused": true,
                "window_remaining": 500,
                "outside_active_window": true,
                "dms_grace_secs": 3600,
                "heartbeat_expires_at": 1_788_858_812,
            })
        );
        assert!(stderr.is_empty(), "nothing to warn about: {stderr}");
        assert_eq!(
            requests.lock().expect("record lock").clone(),
            vec!["simulateTransaction".to_string()],
            "one read-only simulation of the contract's own `status()`"
        );
    }
}

#[test]
fn status_keeps_absent_options_as_null_and_oversized_headroom_exact() {
    let (url, _) = stub_rpc(status_result(&full_status(ScVal::Void, ScVal::Void)));
    let (stdout, stderr, code) = run_cli(&url, &["status"], None);
    assert_eq!(code, Some(0), "{stderr}");
    let value: Value = serde_json::from_str(&stdout).expect("stdout is one JSON object");
    assert_eq!(value.as_object().expect("object").len(), 11, "{value}");
    assert!(value["window_remaining"].is_null(), "{value}");
    assert!(value["heartbeat_expires_at"].is_null(), "{value}");

    let (url, _) = stub_rpc(status_result(&full_status(
        i128_val(i128::MAX),
        ScVal::Void,
    )));
    let (stdout, stderr, code) = run_cli(&url, &["status"], None);
    assert_eq!(code, Some(0), "{stderr}");
    let value: Value = serde_json::from_str(&stdout).expect("stdout is one JSON object");
    assert_eq!(value["window_remaining"], i128::MAX.to_string());
}

#[test]
fn status_names_the_fields_an_older_deployment_cannot_report() {
    let mut fields = full_status(i128_val(500), ScVal::Void);
    fields.retain(|(name, _)| *name != "policy_revision" && *name != "paused");
    let (url, _) = stub_rpc(status_result(&fields));
    let (stdout, stderr, code) = run_cli(&url, &["status"], None);

    assert_eq!(code, Some(0), "{stderr}");
    let value: Value = serde_json::from_str(&stdout).expect("stdout is one JSON object");
    assert!(value.get("paused").is_none(), "never invented: {value}");
    assert!(
        stderr.contains("does not report: policy_revision, paused"),
        "{stderr}"
    );
}

#[test]
fn status_fails_when_the_contract_read_fails() {
    let (url, _) = stub_rpc(json!({ "error": "HostError: Error(Storage, MissingValue)" }));
    let (stdout, stderr, code) = run_cli(&url, &["status"], None);
    assert_eq!(code, Some(1));
    assert!(stdout.is_empty(), "no snapshot to print: {stdout}");
    assert!(stderr.contains("Error(Storage, MissingValue)"), "{stderr}");
}

// ── Live soroban-rpc failures and `--expect-blocked` (issues #688, #689) ──

/// A throwaway seed used across this tool's tests; it controls no real guard.
const VALID_SECRET: &str = "SBRVOEN5IIWAROJVJI2OHN2IYD2H3S75UOM3UKY7RQ42JRDPH5KRHQC4";
const BLOCKED_LIVE: &str = include_str!("fixtures/sim-blocked-live.json");
const REJECTED_LIVE: &str = include_str!("fixtures/sim-rejected-live.json");
const TRANSFER: [&str; 7] = [
    "transfer",
    "--token",
    VALID_TOKEN,
    "--to",
    VALID_RECIPIENT,
    "--amount",
    "10",
];

fn result_fixture(text: &str) -> Value {
    serde_json::from_str(text).expect("fixture is JSON")
}

/// An RPC serving the reads a signed run makes before it simulates.
fn signing_rpc(simulation: Value) -> (String, Arc<Mutex<Vec<String>>>) {
    let account = LedgerEntryData::Account(AccountEntry {
        account_id: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256([0; 32]))),
        balance: 1,
        seq_num: SequenceNumber(1),
        num_sub_entries: 0,
        inflation_dest: None,
        flags: 0,
        home_domain: String32::default(),
        thresholds: Thresholds([1, 0, 0, 0]),
        signers: VecM::default(),
        ext: AccountEntryExt::V0,
    })
    .to_xdr_base64(Limits::none())
    .expect("encodes");
    stub_rpc_by_method(move |method| match method {
        "getLedgerEntries" => json!({ "entries": [{ "xdr": account }] }),
        "getLatestLedger" => json!({ "sequence": 4_566_285 }),
        "simulateTransaction" => simulation.clone(),
        _ => json!({}),
    })
}

#[test]
fn a_live_policy_block_reports_its_reason_and_satisfies_expect_blocked() {
    for (expect_blocked, expected_code) in [(false, 1), (true, 0)] {
        let (url, requests) = signing_rpc(result_fixture(BLOCKED_LIVE));
        let mut args = TRANSFER.to_vec();
        args.push("--json");
        if expect_blocked {
            args.push("--expect-blocked");
        }
        let (stdout, stderr, code) = run_cli(&url, &args, Some(VALID_SECRET));

        assert_eq!(code, Some(expected_code), "{stderr}");
        let value: Value = serde_json::from_str(&stdout).expect("stdout is one JSON object");
        assert_eq!(value["outcome"], "blocked");
        assert_eq!(value["reason"], "heartbeat_expired");
        assert!(
            stderr.contains("topics=(event_auth_checked, blocked, heartbeat_expired)"),
            "{stderr}"
        );
        assert!(
            !requests
                .lock()
                .expect("record lock")
                .contains(&"sendTransaction".to_string()),
            "a blocked run submits nothing"
        );
    }
}

#[test]
fn expect_reason_accepts_a_matching_guard_reason_and_rejects_a_mismatch() {
    // BLOCKED_LIVE is a verified guard block with reason `heartbeat_expired`.
    for (command, expected_code) in [("preflight", 0), ("transfer", 0)] {
        let (url, requests) = signing_rpc(result_fixture(BLOCKED_LIVE));
        let mut args: Vec<&str> = if command == "preflight" {
            vec![
                "preflight",
                "--asset",
                VALID_TOKEN,
                "--to",
                VALID_RECIPIENT,
                "--amount",
                "10",
            ]
        } else {
            TRANSFER.to_vec()
        };
        args.extend([
            "--json",
            "--expect-blocked",
            "--expect-reason",
            "heartbeat_expired",
        ]);
        let (stdout, stderr, code) = run_cli(&url, &args, Some(VALID_SECRET));
        assert_eq!(code, Some(expected_code), "{command}: {stderr}");
        let value: Value = serde_json::from_str(&stdout).expect("one JSON object");
        assert_eq!(value["outcome"], "blocked", "{value}");
        assert_eq!(value["reason"], "heartbeat_expired", "{value}");
        assert!(!requests
            .lock()
            .expect("record lock")
            .contains(&"sendTransaction".to_string()));
    }

    for command in ["preflight", "transfer"] {
        let (url, _) = signing_rpc(result_fixture(BLOCKED_LIVE));
        let mut args: Vec<&str> = if command == "preflight" {
            vec![
                "preflight",
                "--asset",
                VALID_TOKEN,
                "--to",
                VALID_RECIPIENT,
                "--amount",
                "10",
            ]
        } else {
            TRANSFER.to_vec()
        };
        args.extend([
            "--json",
            "--expect-blocked",
            "--expect-reason",
            "per_tx_cap_exceeded",
        ]);
        let (stdout, stderr, code) = run_cli(&url, &args, Some(VALID_SECRET));
        assert_eq!(code, Some(1), "{command}: {stderr}");
        let value: Value = serde_json::from_str(&stdout).expect("one JSON object");
        assert_eq!(value["outcome"], "blocked", "{value}");
        assert_eq!(value["reason"], "heartbeat_expired", "{value}");
        assert!(
            stderr.contains("expected reason 'per_tx_cap_exceeded'"),
            "{stderr}"
        );
        assert!(stderr.contains("heartbeat_expired"), "{stderr}");
    }
}

#[test]
fn expect_reason_requires_expect_blocked_and_a_valid_symbol() {
    // Unsupported combination: a reason assertion without --expect-blocked.
    let (url, requests) = signing_rpc(result_fixture(BLOCKED_LIVE));
    let mut args = TRANSFER.to_vec();
    args.extend(["--expect-reason", "heartbeat_expired"]);
    let (stdout, stderr, code) = run_cli(&url, &args, Some(VALID_SECRET));
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stdout.is_empty(), "a usage error prints no report: {stdout}");
    assert!(
        stderr.contains("--expect-reason requires --expect-blocked"),
        "{stderr}"
    );
    assert!(
        requests.lock().expect("record lock").is_empty(),
        "a usage error must not reach the network"
    );

    // Invalid symbol form is rejected before any RPC request.
    for bad in ["Not-A-Symbol", "Paused", "two words"] {
        let (url, requests) = signing_rpc(result_fixture(BLOCKED_LIVE));
        let mut args = TRANSFER.to_vec();
        args.extend(["--expect-blocked", "--expect-reason", bad]);
        let (stdout, stderr, code) = run_cli(&url, &args, Some(VALID_SECRET));
        assert_eq!(code, Some(1), "{bad}: {stderr}");
        assert!(stdout.is_empty(), "{bad}: {stdout}");
        assert!(stderr.contains("invalid --expect-reason"), "{bad}: {stderr}");
        assert!(requests.lock().expect("record lock").is_empty(), "{bad}");
    }
}

#[test]
fn expect_blocked_rejects_everything_that_is_not_a_policy_block() {
    // An authentication failure that never reached the policy, a response whose
    // events are garbage, and a fee-level rejection.
    for (simulation, reason) in [
        (result_fixture(REJECTED_LIVE), "unknown"),
        (
            json!({ "error": "HostError: Error(Auth, InvalidAction)", "events": ["garbage"] }),
            "unknown",
        ),
        (
            json!({ "error": "tx_insufficient_fee", "events": [] }),
            "tx_insufficient_fee",
        ),
    ] {
        let (url, _) = signing_rpc(simulation);
        let mut args = TRANSFER.to_vec();
        args.extend(["--json", "--expect-blocked"]);
        let (stdout, stderr, code) = run_cli(&url, &args, Some(VALID_SECRET));
        assert_eq!(code, Some(1), "{stderr}");
        let value: Value = serde_json::from_str(&stdout).expect("stdout is one JSON object");
        assert_eq!(value["reason"], reason, "{stderr}");
    }
}

#[test]
fn expect_blocked_fails_without_submitting_when_the_policy_admits() {
    let mut preflight = TRANSFER.to_vec();
    preflight[0] = "preflight";
    for command in [TRANSFER.to_vec(), preflight] {
        let (url, requests) = signing_rpc(json!({ "minResourceFee": "100" }));
        let mut args = command;
        args.extend(["--json", "--expect-blocked"]);
        let (stdout, stderr, code) = run_cli(&url, &args, Some(VALID_SECRET));

        assert_eq!(code, Some(1), "{}: {stderr}", args[0]);
        let value: Value = serde_json::from_str(&stdout).expect("stdout is one JSON object");
        assert_eq!(value["outcome"], "failed", "{value}");
        assert_eq!(value["reason"], "expect_block_unmet", "{value}");
        assert!(!requests
            .lock()
            .expect("record lock")
            .contains(&"sendTransaction".to_string()));
    }
}

#[test]
fn check_decodes_the_live_shape_and_survives_malformed_events() {
    let (url, _) = stub_rpc(result_fixture(BLOCKED_LIVE));
    let (stdout, _, code) = run_check(&url, false);
    assert_eq!(code, Some(0));
    // Not `__check_auth`, the last topic of the first event in the list.
    assert!(
        stdout.starts_with(
            "result: blocked\nreason: heartbeat_expired\ndiagnostic_reason: heartbeat_expired\n\
             message: HostError: Error(Auth, InvalidAction)"
        ),
        "{stdout}"
    );

    let (url, _) = stub_rpc(json!({ "error": "HostError", "events": [{ "xdr": "garbage" }] }));
    let (stdout, stderr, code) = run_check(&url, false);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(
        stdout,
        "result: blocked\nreason: unknown\nmessage: HostError\n"
    );
}
