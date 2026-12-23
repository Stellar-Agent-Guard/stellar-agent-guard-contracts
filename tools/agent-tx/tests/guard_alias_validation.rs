//! End-to-end guard alias validation (issue #708).
//!
//! These tests run the built binary against an isolated `AGENT_TX_GUARDS_PATH`
//! and a loopback RPC stub. They pin that invalid aliases fail with an
//! actionable message before any RPC request and without changing (or
//! creating) `guards.json`.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_agent-tx");
const VALID_GUARD: &str = "CAYJZT4XH5SWDXNR7MZJCCUBIDAT2KZDDUTZ7OZQEMKCPJGD4P3X4CU7";
const VALID_TOKEN: &str = "CBLQLJAG72M4XQRJMQHSKYIFVHQD7LNTNOQH2GRMCMBWMSLBSLTGTJC7";
const VALID_ADMIN: &str = "GDUYLFVFLVISVOM5FK5KTBA446VQQ7NBRRFMLNLKLISKL26LJGKUVRRX";

/// A loopback JSON-RPC stub that records each method it serves and answers with
/// a successful simulation result. `verify_guard` only needs the absence of a
/// simulation error.
fn stub_rpc() -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback bind");
    let url = format!("http://{}", listener.local_addr().expect("local addr"));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let served = Arc::clone(&requests);
    std::thread::spawn(move || {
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
                let method = serde_json::from_slice::<Value>(&body)
                    .ok()
                    .and_then(|value| value["method"].as_str().map(str::to_string))
                    .unwrap_or_default();
                served.lock().expect("record lock").push(method);
            }
            let payload = r#"{"jsonrpc":"2.0","id":1,"result":{"sequence":1}}"#.to_string();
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

fn temp_registry_path(name: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "agent-tx-alias-{}-{}-{name}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir).expect("create temp registry dir");
    dir.join("guards.json")
}

fn run_guards(registry: &Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .arg("guards")
        .args(args)
        .env("AGENT_TX_GUARDS_PATH", registry)
        .env_remove("AGENT_SECRET")
        .output()
        .expect("agent-tx runs")
}

fn add_guard(registry: &Path, alias: &str, address: &str, url: &str) -> Output {
    let args = [
        "add",
        alias,
        address,
        VALID_ADMIN,
        "--rpc-url",
        url,
        "--network-passphrase",
        "Local Test Network",
    ];
    run_guards(registry, &args)
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("stderr is UTF-8")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("stdout is UTF-8")
}

#[test]
fn invalid_aliases_are_rejected_before_rpc_or_registry_changes() {
    let (url, requests) = stub_rpc();
    let registry = temp_registry_path("invalid");
    let original = format!(
        "{{\n  \"guards\": [\n    {{\n      \"alias\": \"prod\",\n      \"address\": \"{VALID_GUARD}\",\n      \"admin\": \"{VALID_ADMIN}\",\n      \"added_at\": 1700000000\n    }}\n  ],\n  \"default\": \"prod\"\n}}\n"
    );
    fs::write(&registry, &original).expect("seed registry");

    let too_long = "a".repeat(65);
    let cases: Vec<(&str, String, &str)> = vec![
        ("empty", String::new(), "must not be empty"),
        ("whitespace-only", "   ".to_string(), "whitespace-only"),
        ("tab and newline", "\t\n".to_string(), "whitespace-only"),
        ("overly long", too_long, "maximum is 64"),
        ("disallowed slash", "prod/guard".to_string(), "not allowed"),
        (
            "embedded space",
            "prod guard".to_string(),
            "must not contain whitespace",
        ),
        ("flag-like long", "--prod".to_string(), "flag-like"),
        ("flag-like short", "-prod".to_string(), "flag-like"),
        (
            "leading punctuation",
            ".prod".to_string(),
            "must start with an ASCII letter or digit",
        ),
        ("reserved default", "default".to_string(), "reserved"),
        ("reserved case variant", "DEFAULT".to_string(), "reserved"),
        ("reserved none", "none".to_string(), "reserved"),
    ];

    for (label, alias, expected) in &cases {
        let output = add_guard(&registry, alias, VALID_TOKEN, &url);
        let err = stderr(&output);
        assert_eq!(
            output.status.code(),
            Some(1),
            "{label}: expected a usage error, got stderr: {err}"
        );
        assert!(
            stdout(&output).is_empty(),
            "{label}: error must not print to stdout"
        );
        assert!(
            err.contains("invalid alias") && err.contains(expected),
            "{label}: error should name the alias rule ({expected:?}): {err}"
        );
        assert_eq!(
            fs::read_to_string(&registry).expect("read registry"),
            original,
            "{label}: invalid alias changed guards.json"
        );
    }

    // `help` stays a special value handled by the CLI before alias validation.
    let output = add_guard(&registry, "help", VALID_TOKEN, &url);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(stdout(&output).contains("Usage: agent-tx guards add"));
    assert_eq!(
        fs::read_to_string(&registry).expect("read registry"),
        original,
        "the help keyword must not change guards.json"
    );

    assert!(
        requests.lock().expect("record lock").is_empty(),
        "invalid aliases must be rejected before RPC verification: {:?}",
        requests.lock().expect("record lock")
    );
}

#[test]
fn valid_aliases_are_saved_and_default_is_preserved() {
    let (url, requests) = stub_rpc();
    let registry = temp_registry_path("valid");
    let max_len_alias = "a".repeat(64);

    let output = add_guard(&registry, "ops-prod_1", VALID_GUARD, &url);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(stdout(&output).contains("Added guard 'ops-prod_1'"));

    let output = add_guard(&registry, &max_len_alias, VALID_TOKEN, &url);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));

    let value: Value = serde_json::from_str(&fs::read_to_string(&registry).expect("read registry"))
        .expect("registry is JSON");
    let guards = value["guards"].as_array().expect("guards array");
    assert_eq!(guards.len(), 2);
    assert_eq!(guards[0]["alias"], "ops-prod_1");
    assert_eq!(guards[0]["address"], VALID_GUARD);
    assert_eq!(guards[1]["alias"], max_len_alias);
    assert_eq!(guards[1]["address"], VALID_TOKEN);
    assert_eq!(
        value["default"], "ops-prod_1",
        "the first valid alias remains the default"
    );
    assert_eq!(
        requests.lock().expect("record lock").clone(),
        vec![
            "simulateTransaction".to_string(),
            "simulateTransaction".to_string()
        ],
        "each valid add verifies the guard once"
    );
}

#[test]
fn duplicate_aliases_are_rejected_case_insensitively_without_changes() {
    let (url, requests) = stub_rpc();
    let registry = temp_registry_path("duplicate");

    let output = add_guard(&registry, "prod", VALID_GUARD, &url);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let before = fs::read(&registry).expect("read registry bytes");

    for duplicate in ["prod", "Prod"] {
        let output = add_guard(&registry, duplicate, VALID_GUARD, &url);
        let err = stderr(&output);
        assert_eq!(output.status.code(), Some(1), "{duplicate}: {err}");
        assert!(stdout(&output).is_empty(), "{duplicate}: {err}");
        assert!(
            err.contains("already exists") && err.contains("case-insensitive"),
            "{duplicate}: {err}"
        );
        assert_eq!(
            fs::read(&registry).expect("read registry bytes"),
            before,
            "{duplicate}: rejected duplicate changed guards.json"
        );
    }

    assert_eq!(
        requests.lock().expect("record lock").clone(),
        vec!["simulateTransaction".to_string()],
        "duplicates are rejected before RPC verification"
    );
}

#[test]
fn remove_and_set_default_validate_alias_and_keep_stored_spelling() {
    let (url, requests) = stub_rpc();
    let registry = temp_registry_path("lookup");

    let output = add_guard(&registry, "prod", VALID_GUARD, &url);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));

    let output = run_guards(&registry, &["set-default", "Prod"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(stdout(&output).contains("Default guard set to 'prod'"));
    let value: Value = serde_json::from_str(&fs::read_to_string(&registry).expect("read registry"))
        .expect("registry is JSON");
    assert_eq!(value["default"], "prod");

    let after_set_default = fs::read(&registry).expect("read registry bytes");
    for (args, expected) in [
        (vec!["remove", "   "], "invalid alias"),
        (vec!["set-default", "--bad"], "invalid alias"),
        (vec!["set-default", "missing"], "alias not found"),
    ] {
        let output = run_guards(&registry, &args);
        let err = stderr(&output);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {err}");
        assert!(stdout(&output).is_empty(), "{args:?}: {err}");
        assert!(err.contains(expected), "{args:?}: {err}");
        assert_eq!(
            fs::read(&registry).expect("read registry bytes"),
            after_set_default,
            "{args:?}: rejected command changed guards.json"
        );
    }
    let output = run_guards(&registry, &["remove", "PROD"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(stdout(&output).contains("Removed guard 'prod'"));
    let value: Value = serde_json::from_str(&fs::read_to_string(&registry).expect("read registry"))
        .expect("registry is JSON");
    assert_eq!(value["guards"].as_array().expect("guards array").len(), 0);
    assert!(
        value["default"].is_null(),
        "default cleared with the last guard"
    );

    assert_eq!(
        requests.lock().expect("record lock").len(),
        1,
        "registry lookup commands must not contact the RPC"
    );
}
