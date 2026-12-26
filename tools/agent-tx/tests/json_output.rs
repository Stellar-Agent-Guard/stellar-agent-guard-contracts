//! End-to-end shape of the `--json` output mode (issues #390, #687, #688, #689, #705)
//! plus CLI error/offline behavior checks (issues #704, #706).
//!
//! The unit tests in `src/main.rs` pin what a verdict maps to; these run the
//! built binary against a loopback RPC stub and pin what actually reaches each
//! stream — one JSON object on stdout under `--json` (prose preserved on
//! stderr), and the untouched prose on stdout without it, which is the
//! guarantee the fixtures prose depends on.

#![allow(clippy::too_many_lines)] // end-to-end fixtures read top to bottom
#![allow(clippy::similar_names)] // fixture and stub names track their encoded values
#![allow(clippy::wildcard_imports)] // tests use the whole XDR model

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use stellar_xdr::*;

/// The binary under test, built by cargo before this test target runs.
const BIN: &str = env!("CARGO_BIN_EXE_agent-tx");
const VALID_GUARD: &str = "CAYJZT4XH5SWDXNR7MZJCCUBIDAT2KZDDUTZ7OZQEMKCPJGD4P3X4CU7";
const VALID_TOKEN: &str = "CBLQLJAG72M4XQRJMQHSKYIFVHQD7LNTNOQH2GRMCMBWMSLBSLTGTJC7";
const VALID_RECIPIENT: &str = "GDUYLFVFLVISVOM5FK5KTBA446VQQ7NBRRFMLNLKLISKL26LJGKUVRRX";
const PASSPHRASE: &str = "Test SDF Network ; September 2015";
const NO_POLICY_DIGEST_HEX: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn b64_xdr<T: WriteXdr>(value: &T) -> String {
    value.to_xdr_base64(Limits::none()).expect("XDR encode")
}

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
    stub_rpc_with(move |method, _, _| answer(method))
}

/// Stateful [`stub_rpc`] variant that also receives the 0-based request index
/// and JSON-RPC `params`.
fn stub_rpc_with<F>(responder: F) -> (String, Arc<Mutex<Vec<String>>>)
where
    F: Fn(&str, usize, &Value) -> Value + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback bind");
    let url = format!("http://{}", listener.local_addr().expect("local addr"));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let served = Arc::clone(&requests);
    std::thread::spawn(move || {
        // A bounded loop: the server must not outlive the test binary.
        for idx in 0..16 {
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
            let req_json = if header_reader.read_exact(&mut body).is_ok() {
                serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null)
            } else {
                Value::Null
            };
            let method = req_json["method"].as_str().unwrap_or_default().to_string();
            served.lock().expect("record lock").push(method.clone());

            let result = responder(&method, idx, &req_json["params"]);
            let payload = json!({ "jsonrpc": "2.0", "id": 1, "result": result }).to_string();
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

fn account_entry_xdr(seq: i64) -> String {
    let ScAddress::Account(account_id) = VALID_RECIPIENT.parse().expect("valid account") else {
        unreachable!();
    };
    b64_xdr(&LedgerEntryData::Account(AccountEntry {
        account_id,
        balance: 0,
        seq_num: SequenceNumber(seq),
        num_sub_entries: 0,
        inflation_dest: None,
        flags: 0,
        home_domain: String32::default(),
        thresholds: Thresholds([1, 0, 0, 0]),
        signers: VecM::default(),
        ext: AccountEntryExt::V0,
    }))
}

fn sim_tx_data_xdr() -> String {
    b64_xdr(&SorobanTransactionData {
        resources: SorobanResources {
            footprint: LedgerFootprint {
                read_only: VecM::default(),
                read_write: VecM::default(),
            },
            instructions: 1_000,
            disk_read_bytes: 128,
            write_bytes: 64,
        },
        resource_fee: 100,
        ext: SorobanTransactionDataExt::V0,
    })
}

fn blocked_event_xdr(guard: &ScAddress, reason: &str) -> String {
    let ScAddress::Contract(guard_id) = guard else {
        unreachable!("guard must be a contract address");
    };
    let topics = VecM::try_from(vec![
        ScVal::Symbol(ScSymbol("event_auth_checked".try_into().unwrap())),
        ScVal::Symbol(ScSymbol("blocked".try_into().unwrap())),
        ScVal::Symbol(ScSymbol(reason.try_into().unwrap())),
    ])
    .unwrap();
    b64_xdr(&DiagnosticEvent {
        in_successful_contract_call: false,
        event: ContractEvent {
            ext: ExtensionPoint::V0,
            contract_id: Some(guard_id.clone()),
            type_: ContractEventType::Diagnostic,
            body: ContractEventBody::V0(ContractEventV0 {
                topics,
                data: ScVal::Void,
            }),
        },
    })
}

fn data_key_scval(variant: &str) -> ScVal {
    ScVal::Vec(Some(ScVec(
        VecM::try_from(vec![ScVal::Symbol(ScSymbol(variant.try_into().unwrap()))]).unwrap(),
    )))
}

fn contract_data_entry_xdr(guard: &ScAddress, key: ScVal, val: ScVal) -> String {
    b64_xdr(&LedgerEntryData::ContractData(ContractDataEntry {
        ext: ExtensionPoint::V0,
        contract: guard.clone(),
        key,
        durability: ContractDataDurability::Persistent,
        val,
    }))
}

fn instance_entry_xdr(
    guard: &ScAddress,
    initialized: bool,
    admin: Option<&str>,
    agent_pubkey: Option<[u8; 32]>,
    policy_version: Option<u32>,
) -> String {
    let mut map_entries = vec![ScMapEntry {
        key: data_key_scval("Initialized"),
        val: ScVal::Bool(initialized),
    }];
    if let Some(admin_str) = admin {
        let addr: ScAddress = admin_str.parse().expect("admin address");
        map_entries.push(ScMapEntry {
            key: data_key_scval("Admin"),
            val: ScVal::Address(addr),
        });
    }
    if let Some(pk) = agent_pubkey {
        map_entries.push(ScMapEntry {
            key: data_key_scval("AgentPubkey"),
            val: ScVal::Bytes(ScBytes(BytesM::try_from(pk.to_vec()).unwrap())),
        });
    }
    if let Some(ver) = policy_version {
        map_entries.push(ScMapEntry {
            key: data_key_scval("PolicyVersion"),
            val: ScVal::U32(ver),
        });
    }
    contract_data_entry_xdr(
        guard,
        ScVal::LedgerKeyContractInstance,
        ScVal::ContractInstance(ScContractInstance {
            executable: ContractExecutable::Wasm(Hash([0u8; 32])),
            storage: Some(ScMap(VecM::try_from(map_entries).unwrap())),
        }),
    )
}

fn run_bin(args: &[&str]) -> (String, String, Option<i32>) {
    let output = Command::new(BIN)
        .args(args)
        .env_remove("AGENT_SECRET")
        .output()
        .expect("agent-tx runs");
    (
        String::from_utf8(output.stdout).expect("stdout is UTF-8"),
        String::from_utf8(output.stderr).expect("stderr is UTF-8"),
        output.status.code(),
    )
}

/// Run `agent-tx check` against the stub and return its streams verbatim.
fn run_check(url: &str, json: bool) -> (String, String, Option<i32>) {
    let mut args = vec![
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
        PASSPHRASE,
    ];
    if json {
        args.push("--json");
    }
    run_bin(&args)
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
    assert_eq!(value["auth_checked"].as_bool(), Some(false), "{value}");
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
        .args(["--network-passphrase", PASSPHRASE])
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

// ── `status`: the contract's full snapshot (issues #687, #705) ───────────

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
    entries.sort_by_key(|entry| entry.key.clone());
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
    let bytes = n.to_le_bytes();
    ScVal::I128(Int128Parts {
        hi: i64::from_le_bytes(bytes[8..].try_into().expect("high i128 word")),
        lo: u64::from_le_bytes(bytes[..8].try_into().expect("low i128 word")),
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

/// A `status()` result for a heartbeat scenario. The contract uses a strict
/// `now - last_heartbeat > dms_grace_secs` test and treats `last_heartbeat == 0`
/// as never armed, so the caller supplies the contract's own `expired` answer.
fn heartbeat_status(
    last_heartbeat: u64,
    now: u64,
    grace: u64,
    expired: bool,
    heartbeat_expires_at: ScVal,
) -> Vec<(&'static str, ScVal)> {
    vec![
        ("has_policy", ScVal::Bool(true)),
        ("policy_revision", ScVal::U64(1)),
        ("admin_frozen", ScVal::Bool(false)),
        ("heartbeat_expired", ScVal::Bool(expired)),
        ("last_heartbeat", ScVal::U64(last_heartbeat)),
        ("now", ScVal::U64(now)),
        ("paused", ScVal::Bool(false)),
        ("window_remaining", i128_val(500)),
        ("outside_active_window", ScVal::Bool(false)),
        ("dms_grace_secs", ScVal::U64(grace)),
        ("heartbeat_expires_at", heartbeat_expires_at),
    ]
}

#[test]
fn status_treats_zero_last_heartbeat_as_not_armed_like_the_contract() {
    let fields = heartbeat_status(0, 1_788_855_300, 3_600, false, ScVal::Void);
    let (url, _) = stub_rpc(status_result(&fields));
    let (stdout, stderr, code) = run_cli(&url, &["status"], None);

    assert_eq!(code, Some(0), "{stderr}");
    let value: Value = serde_json::from_str(&stdout).expect("stdout is one JSON object");
    assert_eq!(value["heartbeat_expired"].as_bool(), Some(false), "{value}");
    assert_eq!(value["last_heartbeat"], 0, "{value}");
    assert!(value["heartbeat_expires_at"].is_null(), "{value}");
}

#[test]
fn status_keeps_the_heartbeat_boundary_not_expired_like_the_contract() {
    let last_heartbeat = 1_788_855_212;
    let grace = 3_600;
    let boundary = last_heartbeat + grace;
    let fields = heartbeat_status(last_heartbeat, boundary, grace, false, ScVal::U64(boundary));
    let (url, _) = stub_rpc(status_result(&fields));
    let (stdout, stderr, code) = run_cli(&url, &["status"], None);

    assert_eq!(code, Some(0), "{stderr}");
    let value: Value = serde_json::from_str(&stdout).expect("stdout is one JSON object");
    assert_eq!(value["heartbeat_expired"].as_bool(), Some(false), "{value}");
    assert_eq!(value["now"], boundary, "{value}");
    assert_eq!(value["heartbeat_expires_at"], boundary, "{value}");
}

#[test]
fn status_reports_an_expired_heartbeat_past_the_grace_boundary() {
    let last_heartbeat = 1_788_855_212;
    let grace = 3_600;
    let expires_at = last_heartbeat + grace;
    let now = expires_at + 1;
    let fields = heartbeat_status(last_heartbeat, now, grace, true, ScVal::U64(expires_at));
    let (url, _) = stub_rpc(status_result(&fields));
    let (stdout, stderr, code) = run_cli(&url, &["status"], None);

    assert_eq!(code, Some(0), "{stderr}");
    let value: Value = serde_json::from_str(&stdout).expect("stdout is one JSON object");
    assert_eq!(value["heartbeat_expired"].as_bool(), Some(true), "{value}");
    assert_eq!(value["now"], now, "{value}");
    assert_eq!(value["heartbeat_expires_at"], expires_at, "{value}");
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
fn status_json_shape_covers_missing_policy_state() {
    let fields = vec![
        ("has_policy", ScVal::Bool(false)),
        ("policy_revision", ScVal::U32(0)),
        ("admin_frozen", ScVal::Bool(false)),
        ("heartbeat_expired", ScVal::Bool(false)),
        ("last_heartbeat", ScVal::U64(0)),
        ("now", ScVal::U64(1_005)),
        ("paused", ScVal::Bool(false)),
        ("window_remaining", ScVal::Void),
        ("outside_active_window", ScVal::Bool(false)),
        ("dms_grace_secs", ScVal::U64(0)),
        ("heartbeat_expires_at", ScVal::Void),
    ];
    let (url, _) = stub_rpc(status_result(&fields));
    let (stdout, stderr, code) = run_cli(&url, &["status", "--json"], None);

    assert_eq!(code, Some(0), "{stderr}");
    assert!(stderr.is_empty(), "status writes no extra prose: {stderr}");
    let value: Value = serde_json::from_str(&stdout).expect("stdout is one JSON object");
    assert_eq!(value.as_object().expect("object").len(), 11, "{value}");
    assert_eq!(value["has_policy"].as_bool(), Some(false), "{value}");
    assert_eq!(value["policy_revision"], 0);
    assert_eq!(value["now"], 1_005);
    assert!(value["window_remaining"].is_null(), "{value}");
    assert!(value["heartbeat_expires_at"].is_null(), "{value}");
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
    let account = account_entry_xdr(1);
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
    assert!(
        stdout.is_empty(),
        "a usage error prints no report: {stdout}"
    );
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
        assert!(
            stderr.contains("invalid --expect-reason"),
            "{bad}: {stderr}"
        );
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

// ── `preflight --json` coverage (issue #705) ────────────────────────────

#[test]
fn preflight_json_shape_covers_allowed_blocked_and_unsigned_paths() {
    let guard: ScAddress = VALID_GUARD.parse().unwrap();

    // 1. Allowed signed preflight
    let account_xdr = account_entry_xdr(41);
    let (url, _) = stub_rpc_with(move |method, _, _| match method {
        "getLedgerEntries" => json!({ "entries": [{ "xdr": account_xdr }] }),
        "getLatestLedger" => json!({ "sequence": 456 }),
        "simulateTransaction" => json!({ "minResourceFee": "200" }),
        "getFeeStats" => json!({ "inclusionFee": { "mode": "100" } }),
        other => panic!("unexpected RPC method: {other}"),
    });
    let (stdout, stderr, code) = run_bin(&[
        "preflight",
        "--guard",
        VALID_GUARD,
        "--asset",
        VALID_TOKEN,
        "--to",
        VALID_RECIPIENT,
        "--amount",
        "10",
        "--agent-secret",
        VALID_SECRET,
        "--rpc-url",
        &url,
        "--network-passphrase",
        PASSPHRASE,
        "--json",
    ]);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(stdout.lines().count(), 1, "single-line JSON: {stdout}");
    let value: Value = serde_json::from_str(&stdout).expect("stdout is single JSON object");
    assert_eq!(value["outcome"], "allowed");
    assert_eq!(value["ledger"], 456);
    assert!(value.get("reason").is_none(), "{value}");
    assert!(value.get("tx_hash").is_none(), "{value}");
    assert!(value.get("network").is_none(), "{value}");
    assert_eq!(value.as_object().unwrap().len(), 2, "{value}");
    assert!(stderr.contains("send=no (preflight only)"), "{stderr}");
    assert!(
        stderr.contains("RESULT: ALLOWED (preflight only)"),
        "{stderr}"
    );

    // 2. Blocked signed preflight
    let account_xdr = account_entry_xdr(41);
    let blocked_xdr = blocked_event_xdr(&guard, "window_cap_exceeded");
    let (url, _) = stub_rpc_with(move |method, _, _| match method {
        "getLedgerEntries" => json!({ "entries": [{ "xdr": account_xdr }] }),
        "getLatestLedger" => json!({ "sequence": 457 }),
        "simulateTransaction" => json!({
            "error": {
                "code": "simulation",
                "message": "auth_checked: window_cap_exceeded",
                "data": { "events": [{ "xdr": blocked_xdr }] }
            }
        }),
        other => panic!("unexpected RPC method: {other}"),
    });
    let (stdout, stderr, code) = run_bin(&[
        "preflight",
        "--guard",
        VALID_GUARD,
        "--asset",
        VALID_TOKEN,
        "--to",
        VALID_RECIPIENT,
        "--amount",
        "10",
        "--agent-secret",
        VALID_SECRET,
        "--rpc-url",
        &url,
        "--network-passphrase",
        PASSPHRASE,
        "--json",
    ]);
    assert_eq!(code, Some(1), "{stderr}");
    assert_eq!(stdout.lines().count(), 1, "single-line JSON: {stdout}");
    let value: Value = serde_json::from_str(&stdout).expect("stdout is single JSON object");
    assert_eq!(value["outcome"], "blocked");
    assert_eq!(value["reason"], "window_cap_exceeded");
    assert_eq!(value["ledger"], 457);
    assert!(value.get("tx_hash").is_none(), "{value}");
    assert_eq!(value.as_object().unwrap().len(), 3, "{value}");
    assert!(stderr.contains("BLOCKED"), "{stderr}");

    // 3. Unsigned preflight -> failed (`unsigned_simulation`), exit code 2
    let inst_xdr = instance_entry_xdr(
        &guard,
        true,
        Some(VALID_RECIPIENT),
        Some([7u8; 32]),
        Some(1),
    );
    let account_xdr = account_entry_xdr(41);
    let (url, _) = stub_rpc_with(move |method, idx, _| match method {
        "getLedgerEntries" if idx == 0 => json!({ "entries": [{ "xdr": inst_xdr }] }),
        "getLedgerEntries" => json!({ "entries": [{ "xdr": account_xdr }] }),
        "getLatestLedger" => json!({ "sequence": 458 }),
        "simulateTransaction" => json!({ "minResourceFee": "200" }),
        "getFeeStats" => json!({ "inclusionFee": { "mode": "100" } }),
        other => panic!("unexpected RPC method: {other}"),
    });
    let (stdout, stderr, code) = run_bin(&[
        "preflight",
        "--guard",
        VALID_GUARD,
        "--asset",
        VALID_TOKEN,
        "--to",
        VALID_RECIPIENT,
        "--amount",
        "10",
        "--rpc-url",
        &url,
        "--network-passphrase",
        PASSPHRASE,
        "--json",
    ]);
    assert_eq!(code, Some(2), "{stderr}");
    assert_eq!(stdout.lines().count(), 1, "single-line JSON: {stdout}");
    let value: Value = serde_json::from_str(&stdout).expect("stdout is single JSON object");
    assert_eq!(value["outcome"], "failed");
    assert_eq!(value["reason"], "unsigned_simulation");
    assert_eq!(value["ledger"], 458);
    assert!(value.get("tx_hash").is_none(), "{value}");
    assert_eq!(value.as_object().unwrap().len(), 3, "{value}");
    assert!(stderr.contains("RESULT: INDETERMINATE"), "{stderr}");
}

// ── `transfer --json` coverage (issue #705) ─────────────────────────────

#[test]
fn transfer_json_shape_covers_blocked_and_confirmed_paths() {
    let guard: ScAddress = VALID_GUARD.parse().unwrap();

    // 1. Blocked pre-broadcast transfer: no `sendTransaction`, no `tx_hash`, no prose on stdout.
    let account_xdr = account_entry_xdr(10);
    let blocked_xdr = blocked_event_xdr(&guard, "recipient_not_allowed");
    let (url, requests) = stub_rpc_with(move |method, _, _| match method {
        "getLedgerEntries" => json!({ "entries": [{ "xdr": account_xdr }] }),
        "getLatestLedger" => json!({ "sequence": 788 }),
        "simulateTransaction" => json!({
            "error": {
                "code": "simulation",
                "message": "auth_checked: recipient_not_allowed",
                "data": { "events": [{ "xdr": blocked_xdr }] }
            }
        }),
        other => panic!("unexpected RPC method: {other}"),
    });
    let (stdout, stderr, code) = run_bin(&[
        "transfer",
        "--guard",
        VALID_GUARD,
        "--token",
        VALID_TOKEN,
        "--to",
        VALID_RECIPIENT,
        "--amount",
        "25",
        "--agent-secret",
        VALID_SECRET,
        "--rpc-url",
        &url,
        "--network-passphrase",
        PASSPHRASE,
        "--json",
    ]);
    assert_eq!(code, Some(1), "{stderr}");
    assert_eq!(stdout.lines().count(), 1, "single-line JSON: {stdout}");
    let value: Value = serde_json::from_str(&stdout).expect("stdout is single JSON object");
    assert_eq!(value["outcome"], "blocked");
    assert_eq!(value["reason"], "recipient_not_allowed");
    assert_eq!(value["ledger"], 788);
    assert!(value.get("tx_hash").is_none(), "{value}");
    assert_eq!(value.as_object().unwrap().len(), 3, "{value}");
    assert!(stderr.contains("BLOCKED"), "{stderr}");
    assert!(
        !requests
            .lock()
            .unwrap()
            .contains(&"sendTransaction".to_string()),
        "blocked transfer must not submit"
    );

    // 2. Confirmed transfer: submits and returns single JSON object with `tx_hash`,
    //    moving `MACHINE_OUTPUT` and human prose onto stderr.
    let account_xdr = account_entry_xdr(10);
    let tx_data = sim_tx_data_xdr();
    let expected_hash = "4c5759298c0364b01d386a5935b964532b04978ea595d96d904d9011f58d64b8";
    let (url, _) = stub_rpc_with(move |method, _, _| match method {
        "getLedgerEntries" => json!({ "entries": [{ "xdr": account_xdr }] }),
        "getLatestLedger" => json!({ "sequence": 789 }),
        "simulateTransaction" => json!({
            "minResourceFee": "200",
            "transactionData": tx_data
        }),
        "getFeeStats" => json!({ "inclusionFee": { "mode": "100" } }),
        "sendTransaction" => json!({ "hash": expected_hash, "status": "PENDING" }),
        "getTransaction" => json!({ "status": "SUCCESS" }),
        other => panic!("unexpected RPC method: {other}"),
    });
    let (stdout, stderr, code) = run_bin(&[
        "transfer",
        "--guard",
        VALID_GUARD,
        "--token",
        VALID_TOKEN,
        "--to",
        VALID_RECIPIENT,
        "--amount",
        "25",
        "--agent-secret",
        VALID_SECRET,
        "--rpc-url",
        &url,
        "--network-passphrase",
        PASSPHRASE,
        "--json",
    ]);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(stdout.lines().count(), 1, "single-line JSON: {stdout}");
    assert!(!stdout.contains("MACHINE_OUTPUT"), "{stdout}");
    let value: Value = serde_json::from_str(&stdout).expect("stdout is single JSON object");
    assert_eq!(value["outcome"], "allowed");
    assert_eq!(value["tx_hash"], expected_hash);
    assert_eq!(value["ledger"], 789);
    assert!(value.get("reason").is_none(), "{value}");
    assert_eq!(value.as_object().unwrap().len(), 3, "{value}");
    assert!(stderr.contains("MACHINE_OUTPUT:"), "{stderr}");
    assert!(stderr.contains("RESULT: ALLOWED"), "{stderr}");
}

// ── `verify --json` coverage (issue #705) ──────────────────────────────

#[test]
fn verify_json_shape_covers_installed_and_missing_policy() {
    let guard: ScAddress = VALID_GUARD.parse().unwrap();

    // 1. Policy installed
    let fields = full_status(i128_val(500), ScVal::U64(1_788_858_812));
    let sim_status = status_result(&fields);
    let policy_digest = b64_xdr(&ScVal::Bytes(ScBytes(
        BytesM::try_from(vec![0xabu8; 32]).unwrap(),
    )));
    let inst = instance_entry_xdr(
        &guard,
        true,
        Some(VALID_RECIPIENT),
        Some([0xcdu8; 32]),
        Some(2),
    );
    let (url, _) = stub_rpc_with(move |method, idx, _| match method {
        "simulateTransaction" if idx == 0 => sim_status.clone(),
        "simulateTransaction" => json!({ "results": [{ "xdr": policy_digest }] }),
        "getLedgerEntries" => json!({ "entries": [{ "xdr": inst }] }),
        "getLatestLedger" => json!({ "sequence": 1_020 }),
        other => panic!("unexpected RPC method: {other}"),
    });
    let (stdout, stderr, code) = run_bin(&[
        "verify",
        "--guard",
        VALID_GUARD,
        "--rpc-url",
        &url,
        "--network-passphrase",
        PASSPHRASE,
        "--json",
    ]);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(stdout.lines().count(), 1, "single-line JSON: {stdout}");
    assert!(stderr.is_empty(), "verify writes no extra prose: {stderr}");
    let value: Value = serde_json::from_str(&stdout).expect("stdout is single JSON object");
    assert_eq!(value["guard"], VALID_GUARD);
    assert_eq!(value["ledger"], 1_020);
    assert_eq!(value["initialized"].as_bool(), Some(true), "{value}");
    assert_eq!(value["admin"], VALID_RECIPIENT);
    assert_eq!(value["agent_pubkey"], "cd".repeat(32));
    assert_eq!(value["policy_version"], 2);
    assert_eq!(value["policy_hash"], "ab".repeat(32));
    assert!(value.get("network").is_none(), "{value}");
    assert_eq!(
        value["status"]["has_policy"].as_bool(),
        Some(true),
        "{value}"
    );
    assert_eq!(value["status"]["policy_revision"], 3);
    assert_eq!(value["status"]["window_remaining"], 500);
    assert_eq!(value["status"]["paused"].as_bool(), Some(true), "{value}");

    // 2. Missing policy (NO_POLICY_DIGEST, null policy_version, null window_remaining)
    let missing_fields = vec![
        ("has_policy", ScVal::Bool(false)),
        ("policy_revision", ScVal::U32(0)),
        ("admin_frozen", ScVal::Bool(false)),
        ("heartbeat_expired", ScVal::Bool(false)),
        ("last_heartbeat", ScVal::U64(0)),
        ("now", ScVal::U64(1_025)),
        ("paused", ScVal::Bool(false)),
        ("window_remaining", ScVal::Void),
        ("outside_active_window", ScVal::Bool(false)),
        ("dms_grace_secs", ScVal::U64(0)),
        ("heartbeat_expires_at", ScVal::Void),
    ];
    let sim_status = status_result(&missing_fields);
    let no_policy_bytes = (0..32)
        .map(|i| u8::from_str_radix(&NO_POLICY_DIGEST_HEX[i * 2..i * 2 + 2], 16).unwrap())
        .collect::<Vec<u8>>();
    let bytes = ScBytes(BytesM::try_from(no_policy_bytes).unwrap());
    let policy_digest = b64_xdr(&ScVal::Bytes(bytes));
    let inst = instance_entry_xdr(
        &guard,
        true,
        Some(VALID_RECIPIENT),
        Some([0x11u8; 32]),
        None,
    );
    let (url, _) = stub_rpc_with(move |method, idx, _| match method {
        "simulateTransaction" if idx == 0 => sim_status.clone(),
        "simulateTransaction" => json!({ "results": [{ "xdr": policy_digest }] }),
        "getLedgerEntries" => json!({ "entries": [{ "xdr": inst }] }),
        "getLatestLedger" => json!({ "sequence": 1_025 }),
        other => panic!("unexpected RPC method: {other}"),
    });
    let (stdout, stderr, code) = run_bin(&[
        "verify",
        "--guard",
        VALID_GUARD,
        "--rpc-url",
        &url,
        "--network-passphrase",
        PASSPHRASE,
        "--json",
    ]);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(stdout.lines().count(), 1, "single-line JSON: {stdout}");
    let value: Value = serde_json::from_str(&stdout).expect("stdout is single JSON object");
    assert_eq!(value["initialized"].as_bool(), Some(true), "{value}");
    assert!(value["policy_version"].is_null(), "{value}");
    assert_eq!(value["policy_hash"], NO_POLICY_DIGEST_HEX);
    assert_eq!(
        value["status"]["has_policy"].as_bool(),
        Some(false),
        "{value}"
    );
    assert!(value["status"]["window_remaining"].is_null(), "{value}");
    assert_eq!(value["ledger"], 1_025);
}

// ── End-to-end process checks for issues #704 and #706 ───────────────────

#[test]
fn cli_exits_with_classified_error_on_malformed_rpc_responses() {
    // Overflowing ledger sequence (> u32::MAX) in `verify` returns exit code 4, not a panic (101).
    let sim_status = status_result(&full_status(i128_val(500), ScVal::Void));
    let policy_digest = b64_xdr(&ScVal::Bytes(ScBytes(
        BytesM::try_from(vec![0xabu8; 32]).unwrap(),
    )));
    let (url, _) = stub_rpc_with(move |method, idx, _| match method {
        "simulateTransaction" if idx == 0 => sim_status.clone(),
        "simulateTransaction" => json!({ "results": [{ "xdr": policy_digest }] }),
        "getLedgerEntries" => json!({ "entries": [] }),
        "getLatestLedger" => json!({ "sequence": u64::from(u32::MAX) + 1 }),
        other => panic!("unexpected RPC method: {other}"),
    });
    let (stdout, stderr, code) = run_bin(&[
        "verify",
        "--guard",
        VALID_GUARD,
        "--rpc-url",
        &url,
        "--network-passphrase",
        PASSPHRASE,
    ]);
    assert_eq!(code, Some(4), "stdout={stdout} stderr={stderr}");
    assert!(stderr.contains("INVALID RPC RESPONSE"), "{stderr}");
    assert!(stderr.contains("u32::MAX"), "{stderr}");

    // Missing account entry returns exit code 4, not a panic.
    let (url, _) = stub_rpc_with(|method, _, _| match method {
        "getLedgerEntries" => json!({ "entries": [] }),
        other => panic!("unexpected RPC method: {other}"),
    });
    let (_, stderr, code) = run_bin(&[
        "preflight",
        "--guard",
        VALID_GUARD,
        "--asset",
        VALID_TOKEN,
        "--to",
        VALID_RECIPIENT,
        "--amount",
        "10",
        "--agent-secret",
        VALID_SECRET,
        "--rpc-url",
        &url,
        "--network-passphrase",
        PASSPHRASE,
    ]);
    assert_eq!(code, Some(4), "{stderr}");
    assert!(stderr.contains("INVALID RPC RESPONSE"), "{stderr}");
    assert!(stderr.contains("missing account entry"), "{stderr}");
}

#[test]
fn guards_add_cli_rejects_duplicate_before_contacting_rpc() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let reg_path = std::env::temp_dir().join(format!(
        "agent_tx_cli_dup_{}_{nanos}.json",
        std::process::id()
    ));
    std::fs::write(
        &reg_path,
        json!({
            "guards": [{
                "alias": "prod",
                "address": VALID_GUARD,
                "admin": VALID_RECIPIENT,
                "added_at": 1_700_000_000u64
            }],
            "default": "prod"
        })
        .to_string(),
    )
    .expect("seed temp registry");

    let (url, requests) = stub_rpc(json!({ "minResourceFee": "100" }));
    let output = Command::new(BIN)
        .env("AGENT_TX_GUARDS_PATH", &reg_path)
        .args([
            "guards",
            "add",
            "prod",
            VALID_TOKEN,
            VALID_RECIPIENT,
            "--rpc-url",
            &url,
            "--network-passphrase",
            PASSPHRASE,
        ])
        .output()
        .expect("agent-tx runs");
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).expect("utf8");
    assert!(stderr.contains("already exists"), "{stderr}");

    let output = Command::new(BIN)
        .env("AGENT_TX_GUARDS_PATH", &reg_path)
        .args([
            "guards",
            "add",
            "staging",
            VALID_GUARD,
            VALID_RECIPIENT,
            "--rpc-url",
            &url,
            "--network-passphrase",
            PASSPHRASE,
        ])
        .output()
        .expect("agent-tx runs");
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).expect("utf8");
    assert!(stderr.contains("already registered"), "{stderr}");
    assert!(
        requests.lock().unwrap().is_empty(),
        "duplicate guards add must not contact RPC: {:?}",
        requests.lock().unwrap()
    );

    let _ = std::fs::remove_file(&reg_path);
}
