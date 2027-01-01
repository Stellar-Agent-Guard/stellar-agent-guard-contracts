//! Offline policy tooling: `policy-hash` (canonical serialization and the
//! on-chain policy hash) and `policy-lint` (operator-mistake checks).
//!
//! Neither command touches the network. Both read a policy JSON file in the
//! shape of `policy.schema.json` (every field present, no unknown keys,
//! 128-bit caps as decimal strings).
//!
//! # Canonical form
//!
//! The canonical JSON has object keys sorted alphabetically at every level,
//! 128-bit caps as decimal strings, optional fields written explicitly
//! (`fns: null`, `paused: false`) and no insignificant whitespace, so any two
//! files that describe the same policy print identical bytes. List order is
//! significant and preserved: the contract stores and hashes lists as given.
//!
//! # Policy hash
//!
//! `policy_hash` is the SHA-256 of the XDR of the policy as the contract
//! stores it: an `ScVal::Map` whose symbol keys are sorted by byte order (the
//! Soroban encoding of a `#[contracttype]` struct), with nested structs
//! encoded the same way. It is the value the guard's `policy_hash()` read
//! returns and that `tests/policy_hash_encoding.rs` pins. The vectors in
//! `tests/fixtures/policy-hash-vectors.json` tie this encoder to the contract
//! for every preset in `examples/policies/`.

use super::{exit_with, strkey, strkey::KeyKind, VER_ACCOUNT, VER_CONTRACT};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use stellar_xdr::{
    AccountId, ContractId, Hash, Int128Parts, Limits, PublicKey, ScAddress, ScMap, ScMapEntry,
    ScSymbol, ScVal, Uint256, VecM, WriteXdr,
};

// Mirrors `src/types.rs`. `tests/policy_tooling_constants.rs` fails if these
// drift from the contract, so a changed bound cannot silently desync the lint.
const MAX_POLICY_ASSETS: usize = 256;
const MAX_POLICY_PROTOCOLS: usize = 256;
const MAX_RECIPIENT_ENTRIES: usize = 256;
const MAX_ASSET_CAP_ENTRIES: usize = 256;
const MAX_WINDOW_SECS: u64 = 315_360_000;
const MAX_DMS_GRACE_SECS: u64 = MAX_WINDOW_SECS;
const MAX_CAP_MAGNITUDE: i128 = 1_000_000_000_000_000_000_000_000;

const FIELDS: [&str; 15] = [
    "per_tx_cap",
    "window_secs",
    "window_cap",
    "assets",
    "protocols",
    "recipients",
    "recipient_window_caps",
    "blocked_recipients",
    "asset_caps",
    "allow_any_recipient",
    "active_from",
    "active_until",
    "paused",
    "dms_grace_secs",
    "protocol_calls_per_window",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Severity {
    /// The contract rejects this policy (`InvalidConfig`).
    Error,
    /// Valid for the contract, but probably not what the operator intended.
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Finding {
    pub severity: Severity,
    pub path: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProtocolRule {
    contract: String,
    fns: Option<Vec<String>>,
    paused: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecipientCap {
    recipient: String,
    cap: i128,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AssetCap {
    asset: String,
    per_tx_cap: i128,
    paused: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Policy {
    per_tx_cap: i128,
    window_secs: u64,
    window_cap: i128,
    assets: Vec<String>,
    protocols: Vec<ProtocolRule>,
    recipients: Vec<String>,
    recipient_window_caps: Vec<RecipientCap>,
    blocked_recipients: Vec<String>,
    asset_caps: Vec<AssetCap>,
    allow_any_recipient: bool,
    active_from: u64,
    active_until: u64,
    paused: bool,
    dms_grace_secs: u64,
    protocol_calls_per_window: u32,
}

// ── Parsing ──────────────────────────────────────────────────────────────

fn parse_error(path: &str, message: impl Into<String>) -> Finding {
    Finding {
        severity: Severity::Error,
        path: path.to_string(),
        message: message.into(),
    }
}

fn get_object<'a>(
    value: &'a Value,
    path: &str,
    allowed: &[&str],
    errors: &mut Vec<Finding>,
) -> Option<&'a Map<String, Value>> {
    let Some(object) = value.as_object() else {
        errors.push(parse_error(path, "expected an object"));
        return None;
    };
    for key in object.keys() {
        if !allowed.contains(&key.as_str()) {
            errors.push(parse_error(
                &format!("{path}/{key}"),
                "unknown field (the schema forbids additional properties)",
            ));
        }
    }
    Some(object)
}

fn parse_u64(value: &Value, path: &str, errors: &mut Vec<Finding>) -> u64 {
    let parsed = match value {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.parse::<u64>().ok(),
        _ => None,
    };
    parsed.unwrap_or_else(|| {
        errors.push(parse_error(path, "expected a non-negative integer (u64)"));
        0
    })
}

fn parse_i128(value: &Value, path: &str, errors: &mut Vec<Finding>) -> i128 {
    let parsed = match value {
        Value::String(s) => s.parse::<i128>().ok(),
        Value::Number(n) => n.as_i64().map(i128::from),
        _ => None,
    };
    if let Some(v) = parsed {
        v
    } else {
        errors.push(parse_error(
            path,
            "expected a decimal integer string (i128), e.g. \"1000\"",
        ));
        0
    }
}

fn parse_bool(value: &Value, path: &str, errors: &mut Vec<Finding>) -> bool {
    value.as_bool().unwrap_or_else(|| {
        errors.push(parse_error(path, "expected true or false"));
        false
    })
}

fn parse_address(value: &Value, path: &str, kind: KeyKind, errors: &mut Vec<Finding>) -> String {
    let Some(text) = value.as_str() else {
        errors.push(parse_error(path, "expected a StrKey string"));
        return String::new();
    };
    if let Err(message) = strkey::validate_key(path, kind, text) {
        errors.push(parse_error(path, message));
    }
    text.to_string()
}

fn parse_list<'a>(
    root: &'a Map<String, Value>,
    field: &str,
    errors: &mut Vec<Finding>,
) -> &'a [Value] {
    match root.get(field) {
        Some(Value::Array(items)) => items,
        Some(_) => {
            errors.push(parse_error(&format!("/{field}"), "expected an array"));
            &[]
        }
        None => &[],
    }
}

/// Parse a policy document. Every problem is reported with a JSON-pointer
/// style field path; nothing is guessed or defaulted, so what is hashed is
/// exactly what the file says.
#[allow(clippy::too_many_lines)] // one linear parse keeps every field path in one place
pub(crate) fn parse_policy(doc: &Value) -> Result<Policy, Vec<Finding>> {
    let mut errors = Vec::new();
    let Some(root) = get_object(doc, "", &FIELDS, &mut errors) else {
        return Err(errors);
    };
    for field in FIELDS {
        if !root.contains_key(field) {
            errors.push(parse_error(
                &format!("/{field}"),
                "required field is missing (the schema requires every policy field)",
            ));
        }
    }

    let null = Value::Null;
    let at = |field: &str| root.get(field).unwrap_or(&null);

    let per_tx_cap = parse_i128(at("per_tx_cap"), "/per_tx_cap", &mut errors);
    let window_cap = parse_i128(at("window_cap"), "/window_cap", &mut errors);
    let window_secs = parse_u64(at("window_secs"), "/window_secs", &mut errors);
    let active_from = parse_u64(at("active_from"), "/active_from", &mut errors);
    let active_until = parse_u64(at("active_until"), "/active_until", &mut errors);
    let dms_grace_secs = parse_u64(at("dms_grace_secs"), "/dms_grace_secs", &mut errors);
    let calls = parse_u64(
        at("protocol_calls_per_window"),
        "/protocol_calls_per_window",
        &mut errors,
    );
    let protocol_calls_per_window = u32::try_from(calls).unwrap_or_else(|_| {
        errors.push(parse_error(
            "/protocol_calls_per_window",
            "exceeds the u32 maximum (4294967295)",
        ));
        0
    });
    let allow_any_recipient = parse_bool(
        at("allow_any_recipient"),
        "/allow_any_recipient",
        &mut errors,
    );
    let paused = parse_bool(at("paused"), "/paused", &mut errors);

    let assets = parse_list(root, "assets", &mut errors)
        .iter()
        .enumerate()
        .map(|(i, v)| parse_address(v, &format!("/assets/{i}"), KeyKind::Contract, &mut errors))
        .collect();
    let recipients = parse_list(root, "recipients", &mut errors)
        .iter()
        .enumerate()
        .map(|(i, v)| {
            parse_address(
                v,
                &format!("/recipients/{i}"),
                KeyKind::Account,
                &mut errors,
            )
        })
        .collect();
    let blocked_recipients = parse_list(root, "blocked_recipients", &mut errors)
        .iter()
        .enumerate()
        .map(|(i, v)| {
            parse_address(
                v,
                &format!("/blocked_recipients/{i}"),
                KeyKind::Account,
                &mut errors,
            )
        })
        .collect();

    let mut protocols = Vec::new();
    for (i, item) in parse_list(root, "protocols", &mut errors)
        .iter()
        .enumerate()
    {
        let base = format!("/protocols/{i}");
        let Some(obj) = get_object(item, &base, &["contract", "fns", "paused"], &mut errors) else {
            continue;
        };
        let contract = if let Some(v) = obj.get("contract") {
            parse_address(
                v,
                &format!("{base}/contract"),
                KeyKind::Contract,
                &mut errors,
            )
        } else {
            errors.push(parse_error(
                &format!("{base}/contract"),
                "required field is missing",
            ));
            String::new()
        };
        let fns = match obj.get("fns") {
            None | Some(Value::Null) => None,
            Some(Value::Array(names)) => {
                let mut out = Vec::new();
                for (j, name) in names.iter().enumerate() {
                    let Some(s) = name.as_str().filter(|s| !s.is_empty()) else {
                        errors.push(parse_error(
                            &format!("{base}/fns/{j}"),
                            "expected a non-empty function name",
                        ));
                        continue;
                    };
                    out.push(s.to_string());
                }
                Some(out)
            }
            Some(_) => {
                errors.push(parse_error(
                    &format!("{base}/fns"),
                    "expected an array or null",
                ));
                None
            }
        };
        let paused = obj
            .get("paused")
            .is_some_and(|v| parse_bool(v, &format!("{base}/paused"), &mut errors));
        protocols.push(ProtocolRule {
            contract,
            fns,
            paused,
        });
    }

    let mut recipient_window_caps = Vec::new();
    for (i, item) in parse_list(root, "recipient_window_caps", &mut errors)
        .iter()
        .enumerate()
    {
        let base = format!("/recipient_window_caps/{i}");
        let Some(obj) = get_object(item, &base, &["recipient", "cap"], &mut errors) else {
            continue;
        };
        let recipient_address = if let Some(v) = obj.get("recipient") {
            parse_address(
                v,
                &format!("{base}/recipient"),
                KeyKind::Account,
                &mut errors,
            )
        } else {
            errors.push(parse_error(
                &format!("{base}/recipient"),
                "required field is missing",
            ));
            String::new()
        };
        let cap = if let Some(v) = obj.get("cap") {
            parse_i128(v, &format!("{base}/cap"), &mut errors)
        } else {
            errors.push(parse_error(
                &format!("{base}/cap"),
                "required field is missing",
            ));
            0
        };
        recipient_window_caps.push(RecipientCap {
            recipient: recipient_address,
            cap,
        });
    }

    let mut asset_caps = Vec::new();
    for (i, item) in parse_list(root, "asset_caps", &mut errors)
        .iter()
        .enumerate()
    {
        let base = format!("/asset_caps/{i}");
        let Some(obj) = get_object(item, &base, &["asset", "per_tx_cap", "paused"], &mut errors)
        else {
            continue;
        };
        let asset_address = if let Some(v) = obj.get("asset") {
            parse_address(v, &format!("{base}/asset"), KeyKind::Contract, &mut errors)
        } else {
            errors.push(parse_error(
                &format!("{base}/asset"),
                "required field is missing",
            ));
            String::new()
        };
        let cap = if let Some(v) = obj.get("per_tx_cap") {
            parse_i128(v, &format!("{base}/per_tx_cap"), &mut errors)
        } else {
            errors.push(parse_error(
                &format!("{base}/per_tx_cap"),
                "required field is missing",
            ));
            0
        };
        let paused = obj
            .get("paused")
            .is_some_and(|v| parse_bool(v, &format!("{base}/paused"), &mut errors));
        asset_caps.push(AssetCap {
            asset: asset_address,
            per_tx_cap: cap,
            paused,
        });
    }

    if !errors.is_empty() {
        return Err(errors);
    }
    Ok(Policy {
        per_tx_cap,
        window_secs,
        window_cap,
        assets,
        protocols,
        recipients,
        recipient_window_caps,
        blocked_recipients,
        asset_caps,
        allow_any_recipient,
        active_from,
        active_until,
        paused,
        dms_grace_secs,
        protocol_calls_per_window,
    })
}

// ── Canonical JSON ───────────────────────────────────────────────────────

/// Canonical JSON of the policy (sorted keys, no whitespace).
pub(crate) fn canonical_json(policy: &Policy) -> String {
    // `serde_json` without `preserve_order` keeps object keys sorted.
    let value = json!({
        "active_from": policy.active_from,
        "active_until": policy.active_until,
        "allow_any_recipient": policy.allow_any_recipient,
        "asset_caps": policy.asset_caps.iter().map(|c| json!({
            "asset": c.asset,
            "paused": c.paused,
            "per_tx_cap": c.per_tx_cap.to_string(),
        })).collect::<Vec<_>>(),
        "assets": policy.assets,
        "blocked_recipients": policy.blocked_recipients,
        "dms_grace_secs": policy.dms_grace_secs,
        "paused": policy.paused,
        "per_tx_cap": policy.per_tx_cap.to_string(),
        "protocol_calls_per_window": policy.protocol_calls_per_window,
        "protocols": policy.protocols.iter().map(|p| json!({
            "contract": p.contract,
            "fns": p.fns,
            "paused": p.paused,
        })).collect::<Vec<_>>(),
        "recipient_window_caps": policy.recipient_window_caps.iter().map(|c| json!({
            "cap": c.cap.to_string(),
            "recipient": c.recipient,
        })).collect::<Vec<_>>(),
        "recipients": policy.recipients,
        "window_cap": policy.window_cap.to_string(),
        "window_secs": policy.window_secs,
    });
    serde_json::to_string(&value).expect("canonical policy serializes")
}

// ── On-chain encoding and hash ───────────────────────────────────────────

fn sym(name: &str) -> ScVal {
    ScVal::Symbol(ScSymbol(name.try_into().expect("ASCII symbol")))
}

fn sc_i128(value: i128) -> ScVal {
    let bytes = value.to_le_bytes();
    ScVal::I128(Int128Parts {
        hi: i64::from_le_bytes(bytes[8..].try_into().expect("high i128 word")),
        lo: u64::from_le_bytes(bytes[..8].try_into().expect("low i128 word")),
    })
}

fn sc_address(strkey_text: &str) -> ScVal {
    let (version, key) = strkey::decode_strkey(strkey_text).expect("validated by parse_policy");
    let address = match version {
        VER_ACCOUNT => ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(key)))),
        VER_CONTRACT => ScAddress::Contract(ContractId(Hash(key))),
        other => unreachable!("validated address version {other:#x}"),
    };
    ScVal::Address(address)
}

fn sc_vec(items: Vec<ScVal>) -> ScVal {
    ScVal::Vec(Some(stellar_xdr::ScVec(
        VecM::try_from(items).expect("list within XDR bounds"),
    )))
}

/// A `#[contracttype]` struct: a map with symbol keys in byte order.
fn sc_struct(fields: Vec<(&str, ScVal)>) -> ScVal {
    let mut sorted: BTreeMap<&str, ScVal> = BTreeMap::new();
    for (name, value) in fields {
        sorted.insert(name, value);
    }
    let entries: Vec<ScMapEntry> = sorted
        .into_iter()
        .map(|(name, val)| ScMapEntry {
            key: sym(name),
            val,
        })
        .collect();
    ScVal::Map(Some(ScMap(
        VecM::try_from(entries).expect("struct within XDR bounds"),
    )))
}

pub(crate) fn policy_scval(policy: &Policy) -> ScVal {
    let protocols = policy
        .protocols
        .iter()
        .map(|p| {
            sc_struct(vec![
                ("contract", sc_address(&p.contract)),
                (
                    "fns",
                    p.fns.as_ref().map_or(ScVal::Void, |names| {
                        sc_vec(names.iter().map(|n| sym(n)).collect())
                    }),
                ),
                ("paused", ScVal::Bool(p.paused)),
            ])
        })
        .collect();
    let recipient_caps = policy
        .recipient_window_caps
        .iter()
        .map(|c| {
            sc_struct(vec![
                ("recipient", sc_address(&c.recipient)),
                ("cap", sc_i128(c.cap)),
            ])
        })
        .collect();
    let asset_caps = policy
        .asset_caps
        .iter()
        .map(|c| {
            sc_struct(vec![
                ("asset", sc_address(&c.asset)),
                ("per_tx_cap", sc_i128(c.per_tx_cap)),
                ("paused", ScVal::Bool(c.paused)),
            ])
        })
        .collect();
    sc_struct(vec![
        ("per_tx_cap", sc_i128(policy.per_tx_cap)),
        ("window_secs", ScVal::U64(policy.window_secs)),
        ("window_cap", sc_i128(policy.window_cap)),
        (
            "assets",
            sc_vec(policy.assets.iter().map(|a| sc_address(a)).collect()),
        ),
        ("protocols", sc_vec(protocols)),
        (
            "recipients",
            sc_vec(policy.recipients.iter().map(|a| sc_address(a)).collect()),
        ),
        ("recipient_window_caps", sc_vec(recipient_caps)),
        (
            "blocked_recipients",
            sc_vec(
                policy
                    .blocked_recipients
                    .iter()
                    .map(|a| sc_address(a))
                    .collect(),
            ),
        ),
        ("asset_caps", sc_vec(asset_caps)),
        (
            "allow_any_recipient",
            ScVal::Bool(policy.allow_any_recipient),
        ),
        ("active_from", ScVal::U64(policy.active_from)),
        ("active_until", ScVal::U64(policy.active_until)),
        ("paused", ScVal::Bool(policy.paused)),
        ("dms_grace_secs", ScVal::U64(policy.dms_grace_secs)),
        (
            "protocol_calls_per_window",
            ScVal::U32(policy.protocol_calls_per_window),
        ),
    ])
}

/// The canonical XDR bytes of the policy.
pub(crate) fn policy_xdr(policy: &Policy) -> Vec<u8> {
    policy_scval(policy)
        .to_xdr(Limits::none())
        .expect("policy ScVal XDR write")
}

/// Lowercase hex SHA-256 of the canonical XDR, i.e. the guard's `policy_hash()`.
pub(crate) fn policy_hash_hex(policy: &Policy) -> String {
    hex::encode(Sha256::digest(policy_xdr(policy)))
}

// ── Lint ─────────────────────────────────────────────────────────────────

fn push(out: &mut Vec<Finding>, severity: Severity, path: &str, message: impl Into<String>) {
    out.push(Finding {
        severity,
        path: path.to_string(),
        message: message.into(),
    });
}

fn duplicates(out: &mut Vec<Finding>, list: &[String], field: &str) {
    for (i, item) in list.iter().enumerate() {
        if let Some(first) = list[..i].iter().position(|earlier| earlier == item) {
            push(
                out,
                Severity::Error,
                &format!("/{field}/{i}"),
                format!("duplicate address (already at /{field}/{first}); the contract rejects duplicates"),
            );
        }
    }
}

/// Lint a parsed policy. `guard` (optional) enables the self-address check,
/// which depends on the guard account the policy will be installed on.
#[allow(clippy::too_many_lines)] // the lint table is the deliverable; splitting hides its order
#[allow(clippy::enum_glob_use)] // Error/Warning are the only two severities and read as values
pub(crate) fn lint_policy(policy: &Policy, guard: Option<&str>) -> Vec<Finding> {
    use Severity::{Error, Warning};
    let mut out = Vec::new();
    let per_tx_on = policy.per_tx_cap > 0;
    let window_on = policy.window_cap > 0;

    // Contract-invalid (mirrors `first_failing_rule`; reports every hit).
    for (field, len, max) in [
        ("assets", policy.assets.len(), MAX_POLICY_ASSETS),
        ("protocols", policy.protocols.len(), MAX_POLICY_PROTOCOLS),
        ("recipients", policy.recipients.len(), MAX_RECIPIENT_ENTRIES),
        (
            "recipient_window_caps",
            policy.recipient_window_caps.len(),
            MAX_RECIPIENT_ENTRIES,
        ),
        (
            "blocked_recipients",
            policy.blocked_recipients.len(),
            MAX_RECIPIENT_ENTRIES,
        ),
        ("asset_caps", policy.asset_caps.len(), MAX_ASSET_CAP_ENTRIES),
    ] {
        if len > max {
            push(
                &mut out,
                Error,
                &format!("/{field}"),
                format!("{len} entries exceeds the contract limit of {max}"),
            );
        }
    }
    if policy.per_tx_cap < 0 {
        push(&mut out, Error, "/per_tx_cap", "must not be negative");
    }
    if policy.window_cap < 0 {
        push(&mut out, Error, "/window_cap", "must not be negative");
    }
    for (path, value) in [
        ("/per_tx_cap", policy.per_tx_cap),
        ("/window_cap", policy.window_cap),
    ] {
        if value > MAX_CAP_MAGNITUDE {
            push(
                &mut out,
                Error,
                path,
                format!("exceeds the maximum cap magnitude {MAX_CAP_MAGNITUDE}"),
            );
        }
    }
    if window_on && policy.window_secs == 0 {
        push(
            &mut out,
            Error,
            "/window_secs",
            "window_cap is set but window_secs is 0; a rolling cap needs a window width",
        );
    }
    if per_tx_on && window_on && policy.per_tx_cap > policy.window_cap {
        push(
            &mut out,
            Error,
            "/per_tx_cap",
            "is larger than window_cap; no single transfer could ever fit the window",
        );
    }
    if policy.active_until != 0 && policy.active_until <= policy.active_from {
        push(
            &mut out,
            Error,
            "/active_until",
            "must be greater than active_from (or 0 for no end)",
        );
    }
    if policy.window_secs > MAX_WINDOW_SECS {
        push(
            &mut out,
            Error,
            "/window_secs",
            format!("exceeds the maximum of {MAX_WINDOW_SECS} seconds"),
        );
    }
    if policy.dms_grace_secs > MAX_DMS_GRACE_SECS {
        push(
            &mut out,
            Error,
            "/dms_grace_secs",
            format!("exceeds the maximum of {MAX_DMS_GRACE_SECS} seconds"),
        );
    }
    duplicates(&mut out, &policy.assets, "assets");
    duplicates(&mut out, &policy.recipients, "recipients");
    duplicates(&mut out, &policy.blocked_recipients, "blocked_recipients");
    if let Some(guard) = guard {
        let in_list = |list: &[String]| list.iter().position(|a| a == guard);
        if let Some(i) = in_list(&policy.assets) {
            push(
                &mut out,
                Error,
                &format!("/assets/{i}"),
                "is the guard's own address",
            );
        }
        if let Some(i) = in_list(&policy.recipients) {
            push(
                &mut out,
                Error,
                &format!("/recipients/{i}"),
                "is the guard's own address",
            );
        }
        if let Some(i) = in_list(&policy.blocked_recipients) {
            push(
                &mut out,
                Error,
                &format!("/blocked_recipients/{i}"),
                "is the guard's own address",
            );
        }
        for (i, p) in policy.protocols.iter().enumerate() {
            if p.contract == guard {
                push(
                    &mut out,
                    Error,
                    &format!("/protocols/{i}/contract"),
                    "is the guard's own address",
                );
            }
        }
        for (i, rc) in policy.recipient_window_caps.iter().enumerate() {
            if rc.recipient == guard {
                push(
                    &mut out,
                    Error,
                    &format!("/recipient_window_caps/{i}/recipient"),
                    "is the guard's own address",
                );
            }
        }
        for (i, ac) in policy.asset_caps.iter().enumerate() {
            if ac.asset == guard {
                push(
                    &mut out,
                    Error,
                    &format!("/asset_caps/{i}/asset"),
                    "is the guard's own address",
                );
            }
        }
    }
    for (i, rc) in policy.recipient_window_caps.iter().enumerate() {
        let path = format!("/recipient_window_caps/{i}");
        if let Some(first) = policy.recipient_window_caps[..i]
            .iter()
            .position(|e| e.recipient == rc.recipient)
        {
            push(
                &mut out,
                Error,
                &format!("{path}/recipient"),
                format!("duplicate recipient (already at /recipient_window_caps/{first})"),
            );
        }
        if rc.cap < 0 {
            push(
                &mut out,
                Error,
                &format!("{path}/cap"),
                "must not be negative",
            );
        }
        if rc.cap > MAX_CAP_MAGNITUDE {
            push(
                &mut out,
                Error,
                &format!("{path}/cap"),
                format!("exceeds the maximum cap magnitude {MAX_CAP_MAGNITUDE}"),
            );
        }
        if rc.cap > 0 && policy.window_secs == 0 {
            push(
                &mut out,
                Error,
                &format!("{path}/cap"),
                "a recipient cap needs window_secs > 0",
            );
        }
    }
    for (i, ac) in policy.asset_caps.iter().enumerate() {
        let path = format!("/asset_caps/{i}");
        if ac.per_tx_cap < 0 {
            push(
                &mut out,
                Error,
                &format!("{path}/per_tx_cap"),
                "must not be negative",
            );
        }
        if ac.per_tx_cap > MAX_CAP_MAGNITUDE {
            push(
                &mut out,
                Error,
                &format!("{path}/per_tx_cap"),
                format!("exceeds the maximum cap magnitude {MAX_CAP_MAGNITUDE}"),
            );
        }
        if !policy.assets.contains(&ac.asset) {
            push(
                &mut out,
                Error,
                &format!("{path}/asset"),
                "is not in assets; the override would never apply (likely a mistyped address)",
            );
        }
        if let Some(first) = policy.asset_caps[..i]
            .iter()
            .position(|e| e.asset == ac.asset)
        {
            push(
                &mut out,
                Error,
                &format!("{path}/asset"),
                format!("duplicate asset (already at /asset_caps/{first})"),
            );
        }
    }
    for (i, r) in policy.recipients.iter().enumerate() {
        if let Some(j) = policy.blocked_recipients.iter().position(|b| b == r) {
            push(&mut out, Error, &format!("/recipients/{i}"), format!("is also in /blocked_recipients/{j}; an address cannot be both allowed and blocked"));
        }
    }
    for (i, p) in policy.protocols.iter().enumerate() {
        let path = format!("/protocols/{i}");
        if let Some(first) = policy.protocols[..i]
            .iter()
            .position(|e| e.contract == p.contract)
        {
            push(
                &mut out,
                Error,
                &format!("{path}/contract"),
                format!("duplicate protocol contract (already at /protocols/{first})"),
            );
        }
        if let Some(fns) = &p.fns {
            if fns.is_empty() {
                push(&mut out, Error, &format!("{path}/fns"), "empty list is rejected; use null for any function, or list the allowed functions");
            }
            for (j, name) in fns.iter().enumerate() {
                if fns[..j].contains(name) {
                    push(
                        &mut out,
                        Error,
                        &format!("{path}/fns/{j}"),
                        format!("duplicate function `{name}`"),
                    );
                }
            }
        }
        if let Some(j) = policy.assets.iter().position(|a| *a == p.contract) {
            push(&mut out, Error, &format!("{path}/contract"), format!("is also listed in /assets/{j}; a contract cannot be both an asset and a protocol"));
        }
    }

    // Valid, but suspicious.
    if policy.paused {
        push(
            &mut out,
            Warning,
            "/paused",
            "policy is paused: every action is denied until it is un-paused",
        );
    }
    if policy.allow_any_recipient && !policy.recipients.is_empty() {
        push(&mut out, Warning, "/recipients", "allow_any_recipient is true, so this allowlist is never consulted; set it to false to enforce the list");
    }
    if policy.allow_any_recipient && !per_tx_on && !window_on {
        push(&mut out, Warning, "/allow_any_recipient", "any recipient is allowed and no spend cap is set; transfers are limited only by the asset allowlist");
    }
    if !policy.allow_any_recipient && policy.recipients.is_empty() {
        push(&mut out, Warning, "/recipients", "empty while allow_any_recipient is false: no recipient can be paid, so every transfer is denied");
    }
    if !per_tx_on
        && !window_on
        && policy.asset_caps.iter().all(|c| c.per_tx_cap == 0)
        && !policy.assets.is_empty()
    {
        push(&mut out, Warning, "/per_tx_cap", "no per-transaction or window cap is set (0 disables a cap); spend is unlimited for allowlisted assets");
    }
    if !policy.allow_any_recipient {
        for (i, b) in policy.blocked_recipients.iter().enumerate() {
            if !policy.recipients.contains(b) {
                push(&mut out, Warning, &format!("/blocked_recipients/{i}"), "is not in the recipient allowlist, so it is already denied; this entry is redundant");
            }
        }
        for (i, rc) in policy.recipient_window_caps.iter().enumerate() {
            if !policy.recipients.contains(&rc.recipient) {
                push(
                    &mut out,
                    Warning,
                    &format!("/recipient_window_caps/{i}/recipient"),
                    "is not in /recipients, so the cap can never apply",
                );
            }
        }
    }
    if window_on {
        for (i, rc) in policy.recipient_window_caps.iter().enumerate() {
            if rc.cap > policy.window_cap {
                push(&mut out, Warning, &format!("/recipient_window_caps/{i}/cap"), "is larger than window_cap, which still bounds this recipient; the override cannot raise the limit");
            }
        }
    }
    if per_tx_on {
        for (i, ac) in policy.asset_caps.iter().enumerate() {
            if ac.per_tx_cap > policy.per_tx_cap {
                push(&mut out, Warning, &format!("/asset_caps/{i}/per_tx_cap"), "is larger than the global per_tx_cap; check that raising the limit for this asset is intended");
            }
        }
    }
    if policy.dms_grace_secs == 0 {
        push(&mut out, Warning, "/dms_grace_secs", "0 disables the dead-man switch: the account stays usable however long the agent is silent");
    }
    for (i, p) in policy.protocols.iter().enumerate() {
        if p.fns.is_none() && !p.paused {
            push(
                &mut out,
                Warning,
                &format!("/protocols/{i}/fns"),
                "null allows every function on this protocol; list the functions the agent needs",
            );
        }
        if p.paused {
            push(
                &mut out,
                Warning,
                &format!("/protocols/{i}/paused"),
                "protocol is paused, so calls to it are denied",
            );
        }
    }
    if !policy.protocols.is_empty() && policy.protocol_calls_per_window == 0 {
        push(
            &mut out,
            Warning,
            "/protocol_calls_per_window",
            "0 disables the protocol call rate limit",
        );
    }
    for (i, ac) in policy.asset_caps.iter().enumerate() {
        if ac.paused {
            push(
                &mut out,
                Warning,
                &format!("/asset_caps/{i}/paused"),
                "asset is paused, so transfers of it are denied",
            );
        }
    }
    out
}

// ── CLI ──────────────────────────────────────────────────────────────────

pub(crate) fn policy_hash_help() -> String {
    "Usage: agent-tx policy-hash <policy.json> [--canonical | --json]\n\
     \n\
     Normalize a policy file and print the hash the guard reports from\n\
     policy_hash() once that policy is installed. Offline: no network access.\n\
     Formatting, key order and optional-field spelling do not change the output.\n\
     List order does (the contract stores lists as given).\n\
     \n\
     Output (default): the canonical JSON on the first line, then\n\
     `policy_hash: <64 hex chars>`.\n\
     \n\
     Options:\n\
     \x20 --canonical   Print only the canonical JSON\n\
     \x20 --json        Print {\"canonical_policy\": ..., \"policy_hash\": \"...\", \"xdr_hex\": \"...\"}\n\
     \x20 -h, --help    Print this help message\n\
     \n\
     Exit codes: 0 = printed, 1 = the file is unreadable or not a valid policy document.\n"
        .to_string()
}

pub(crate) fn policy_lint_help() -> String {
    "Usage: agent-tx policy-lint <policy.json> [--guard <C...>] [--json] [--deny-warnings]\n\
     \n\
     Check a policy file for mistakes before it is installed. Offline: no network access.\n\
     Findings carry a JSON-pointer field path and one of two severities:\n\
     \x20 error    the contract would reject this policy (InvalidConfig)\n\
     \x20 warning  accepted by the contract, but likely not what you meant\n\
     \n\
     Options:\n\
     \x20 --guard <C...>     Also check that no list contains the guard's own address\n\
     \x20 --json             Print findings as JSON\n\
     \x20 --deny-warnings    Exit 2 when there are warnings and no errors\n\
     \x20 -h, --help         Print this help message\n\
     \n\
     Exit codes: 0 = no errors (and no warnings with --deny-warnings), 1 = errors or an\n\
     unreadable file, 2 = warnings with --deny-warnings.\n"
        .to_string()
}

fn load_document(path: &str) -> Value {
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|err| exit_with(format!("cannot read policy file {path}: {err}")));
    serde_json::from_str(&text)
        .unwrap_or_else(|err| exit_with(format!("{path} is not valid JSON: {err}")))
}

fn load_policy(path: &str) -> Policy {
    match parse_policy(&load_document(path)) {
        Ok(policy) => policy,
        Err(findings) => {
            for f in &findings {
                eprintln!("error {}: {}", display_path(&f.path), f.message);
            }
            exit_with(format!(
                "{path} is not a valid policy document ({} problem(s)); run `agent-tx policy-lint {path}` for details",
                findings.len()
            ));
        }
    }
}

fn display_path(path: &str) -> &str {
    if path.is_empty() {
        "/"
    } else {
        path
    }
}

fn split_args(args: &[String]) -> (Option<String>, Vec<String>) {
    let mut file = None;
    let mut flags = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--guard" {
            flags.push(arg.clone());
            if let Some(value) = iter.next() {
                flags.push(value.clone());
            }
        } else if arg.starts_with("--") {
            flags.push(arg.clone());
        } else if file.is_none() {
            file = Some(arg.clone());
        } else {
            exit_with(format!("unexpected extra argument '{arg}'"));
        }
    }
    (file, flags)
}

pub(crate) fn run_policy_hash(args: &[String]) {
    let (file, flags) = split_args(args);
    let Some(file) = file else {
        exit_with("missing <policy.json> (see `agent-tx policy-hash --help`)".to_string());
    };
    for flag in &flags {
        if flag != "--canonical" && flag != "--json" {
            exit_with(format!(
                "unknown option '{flag}' (see `agent-tx policy-hash --help`)"
            ));
        }
    }
    let policy = load_policy(&file);
    let canonical = canonical_json(&policy);
    let hash = policy_hash_hex(&policy);
    if flags.iter().any(|f| f.as_str() == "--json") {
        let report = json!({
            "canonical_policy": serde_json::from_str::<Value>(&canonical).expect("canonical JSON parses"),
            "policy_hash": hash,
            "xdr_hex": hex::encode(policy_xdr(&policy)),
        });
        println!(
            "{}",
            serde_json::to_string(&report).expect("report serializes")
        );
    } else if flags.iter().any(|f| f.as_str() == "--canonical") {
        println!("{canonical}");
    } else {
        println!("{canonical}");
        println!("policy_hash: {hash}");
    }
}

pub(crate) fn run_policy_lint(args: &[String]) {
    let (file, flags) = split_args(args);
    let Some(file) = file else {
        exit_with("missing <policy.json> (see `agent-tx policy-lint --help`)".to_string());
    };
    let mut guard: Option<String> = None;
    let mut as_json = false;
    let mut deny_warnings = false;
    let mut iter = flags.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--json" => as_json = true,
            "--deny-warnings" => deny_warnings = true,
            "--guard" => {
                let value = iter.next().unwrap_or_else(|| {
                    exit_with("--guard needs a contract address (C...)".to_string())
                });
                if let Err(message) = strkey::validate_key("--guard", KeyKind::Contract, value) {
                    exit_with(message);
                }
                guard = Some(value.clone());
            }
            other => exit_with(format!(
                "unknown option '{other}' (see `agent-tx policy-lint --help`)"
            )),
        }
    }

    let document = load_document(&file);
    let findings = match parse_policy(&document) {
        Ok(policy) => lint_policy(&policy, guard.as_deref()),
        Err(parse_findings) => parse_findings,
    };
    let errors = findings
        .iter()
        .filter(|f| f.severity == Severity::Error)
        .count();
    let warnings = findings.len() - errors;

    if as_json {
        let items: Vec<Value> = findings
            .iter()
            .map(|f| {
                json!({
                    "severity": match f.severity { Severity::Error => "error", Severity::Warning => "warning" },
                    "path": display_path(&f.path),
                    "message": f.message,
                })
            })
            .collect();
        let report = json!({ "errors": errors, "warnings": warnings, "findings": items });
        println!(
            "{}",
            serde_json::to_string(&report).expect("report serializes")
        );
    } else {
        for f in &findings {
            let label = match f.severity {
                Severity::Error => "error  ",
                Severity::Warning => "warning",
            };
            println!("{label} {}: {}", display_path(&f.path), f.message);
        }
        println!("{errors} error(s), {warnings} warning(s)");
    }
    if errors > 0 {
        std::process::exit(1);
    }
    if warnings > 0 && deny_warnings {
        std::process::exit(2);
    }
}

#[cfg(test)]
mod tests {
    // Fixture tests name values after policy fields and define local helpers.
    #![allow(
        clippy::similar_names,
        clippy::items_after_statements,
        clippy::wildcard_imports
    )]

    use super::*;
    use crate::{account_strkey, contract_strkey};

    const ASSET: &str = "CBLQLJAG72M4XQRJMQHSKYIFVHQD7LNTNOQH2GRMCMBWMSLBSLTGTJC7";
    const PROTO: &str = "CCYIRHS5OIVHEBKM27BDOPS6N3XKJSBQW2JAAV2F47GJH4C7ESLYGKVM";
    const RECV: &str = "GDUYLFVFLVISVOM5FK5KTBA446VQQ7NBRRFMLNLKLISKL26LJGKUVRRX";
    const BLOCKED: &str = "GCDCESJSIFS2K2MI5OIUWJUJZVEM2WM2PBEAZMFRC5QU7HVJETCXYC3G";

    fn base() -> Value {
        json!({
            "active_from": 0, "active_until": 0, "allow_any_recipient": false,
            "asset_caps": [], "assets": [ASSET], "blocked_recipients": [],
            "dms_grace_secs": 300, "paused": false, "per_tx_cap": "100",
            "protocols": [], "protocol_calls_per_window": 0,
            "recipient_window_caps": [], "recipients": [RECV],
            "window_cap": "500", "window_secs": 300
        })
    }

    fn lint(doc: &Value) -> Vec<Finding> {
        lint_policy(&parse_policy(doc).expect("parses"), None)
    }

    fn has(findings: &[Finding], severity: Severity, path: &str) -> bool {
        findings
            .iter()
            .any(|f| f.severity == severity && f.path == path)
    }

    #[test]
    fn clean_policy_has_no_findings() {
        assert_eq!(lint(&base()), vec![]);
    }

    #[test]
    fn formatting_and_key_order_do_not_change_canonical_output_or_hash() {
        let a = parse_policy(&base()).unwrap();
        // Same policy, different key order, number-vs-string u64s and
        // explicit optional fields.
        let text = format!(
            r#"{{ "window_secs": "300", "window_cap": "500", "recipients": ["{RECV}"],
                 "protocol_calls_per_window": 0, "per_tx_cap": "100", "paused": false,
                 "dms_grace_secs": 300, "blocked_recipients": [], "assets": ["{ASSET}"],
                 "asset_caps": [], "recipient_window_caps": [], "protocols": [],
                 "allow_any_recipient": false, "active_until": 0, "active_from": 0 }}"#
        );
        let b = parse_policy(&serde_json::from_str(&text).unwrap()).unwrap();
        assert_eq!(canonical_json(&a), canonical_json(&b));
        assert_eq!(policy_hash_hex(&a), policy_hash_hex(&b));
    }

    #[test]
    fn any_field_change_changes_the_hash() {
        let a = parse_policy(&base()).unwrap();
        let mut doc = base();
        doc["per_tx_cap"] = json!("101");
        let b = parse_policy(&doc).unwrap();
        assert_ne!(policy_hash_hex(&a), policy_hash_hex(&b));
    }

    #[test]
    fn protocol_defaults_hash_like_their_explicit_form() {
        let mut short = base();
        short["protocols"] = json!([{ "contract": PROTO }]);
        let mut long = base();
        long["protocols"] = json!([{ "contract": PROTO, "fns": null, "paused": false }]);
        let (a, b) = (parse_policy(&short).unwrap(), parse_policy(&long).unwrap());
        assert_eq!(canonical_json(&a), canonical_json(&b));
        assert_eq!(policy_hash_hex(&a), policy_hash_hex(&b));
    }

    #[test]
    fn missing_and_unknown_fields_are_reported_with_paths() {
        let mut doc = base();
        doc.as_object_mut().unwrap().remove("window_cap");
        doc["surprise"] = json!(1);
        let errors = parse_policy(&doc).unwrap_err();
        assert!(has(&errors, Severity::Error, "/window_cap"));
        assert!(has(&errors, Severity::Error, "/surprise"));
    }

    #[test]
    fn wrong_address_kinds_are_rejected_at_their_path() {
        let mut doc = base();
        doc["assets"] = json!([RECV]);
        let errors = parse_policy(&doc).unwrap_err();
        assert!(has(&errors, Severity::Error, "/assets/0"));
    }

    #[test]
    fn contract_invalid_policies_are_errors() {
        let mut doc = base();
        doc["per_tx_cap"] = json!("900");
        doc["recipients"] = json!([RECV, BLOCKED]);
        doc["blocked_recipients"] = json!([BLOCKED]);
        doc["asset_caps"] = json!([{ "asset": PROTO, "per_tx_cap": "5" }]);
        doc["active_from"] = json!(50);
        doc["active_until"] = json!(10);
        let findings = lint(&doc);
        assert!(has(&findings, Severity::Error, "/per_tx_cap"));
        assert!(has(&findings, Severity::Error, "/recipients/1"));
        assert!(has(&findings, Severity::Error, "/asset_caps/0/asset"));
        assert!(has(&findings, Severity::Error, "/active_until"));
    }

    #[test]
    fn window_cap_without_window_is_an_error() {
        let mut doc = base();
        doc["window_secs"] = json!(0);
        assert!(has(&lint(&doc), Severity::Error, "/window_secs"));
    }

    #[test]
    fn suspicious_but_valid_policies_are_warnings_only() {
        let mut doc = base();
        doc["allow_any_recipient"] = json!(true);
        doc["dms_grace_secs"] = json!(0);
        doc["protocols"] = json!([{ "contract": PROTO }]);
        let findings = lint(&doc);
        assert!(findings.iter().all(|f| f.severity == Severity::Warning));
        assert!(has(&findings, Severity::Warning, "/recipients"));
        assert!(has(&findings, Severity::Warning, "/dms_grace_secs"));
        assert!(has(&findings, Severity::Warning, "/protocols/0/fns"));
        assert!(has(
            &findings,
            Severity::Warning,
            "/protocol_calls_per_window"
        ));
    }

    #[test]
    fn unlimited_spend_is_flagged() {
        let mut doc = base();
        doc["per_tx_cap"] = json!("0");
        doc["window_cap"] = json!("0");
        assert!(has(&lint(&doc), Severity::Warning, "/per_tx_cap"));
    }

    #[test]
    fn guard_address_in_a_list_is_an_error_when_guard_is_given() {
        let mut doc = base();
        doc["assets"] = json!([ASSET]);
        let policy = parse_policy(&doc).unwrap();
        let findings = lint_policy(&policy, Some(ASSET));
        assert!(has(&findings, Severity::Error, "/assets/0"));
    }

    fn has_self_address_finding(findings: &[Finding], path: &str) -> bool {
        findings.iter().any(|f| {
            f.severity == Severity::Error
                && f.path == path
                && f.message == "is the guard's own address"
        })
    }

    #[test]
    fn guard_address_in_recipient_window_caps_is_an_error_when_guard_is_given() {
        let mut doc = base();
        doc["recipients"] = json!([]);
        doc["recipient_window_caps"] = json!([{ "recipient": RECV, "cap": "50" }]);
        let policy = parse_policy(&doc).unwrap();
        let findings = lint_policy(&policy, Some(RECV));
        assert!(has_self_address_finding(
            &findings,
            "/recipient_window_caps/0/recipient"
        ));
    }

    #[test]
    fn guard_address_in_asset_caps_is_an_error_when_guard_is_given() {
        let mut doc = base();
        doc["assets"] = json!([ASSET, PROTO]);
        doc["asset_caps"] = json!([{ "asset": PROTO, "per_tx_cap": "5" }]);
        let policy = parse_policy(&doc).unwrap();
        let findings = lint_policy(&policy, Some(PROTO));
        assert!(has_self_address_finding(&findings, "/asset_caps/0/asset"));
    }

    #[test]
    fn guard_address_absent_from_cap_collections_has_no_self_address_error() {
        let mut doc = base();
        doc["recipient_window_caps"] = json!([{ "recipient": RECV, "cap": "50" }]);
        doc["asset_caps"] = json!([{ "asset": ASSET, "per_tx_cap": "5" }]);
        let policy = parse_policy(&doc).unwrap();
        // PROTO is a valid guard address (C...) that appears in neither cap
        // collection.
        let findings = lint_policy(&policy, Some(PROTO));
        assert!(!has_self_address_finding(
            &findings,
            "/recipient_window_caps/0/recipient"
        ));
        assert!(!has_self_address_finding(&findings, "/asset_caps/0/asset"));
    }

    /// The CLI half of the shared-vector pin: for every vector, the file's
    /// hash computed here must equal the value the contract tests assert.
    #[test]
    fn cli_hashes_match_the_shared_vectors() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let vectors: Value = serde_json::from_str(
            &std::fs::read_to_string(root.join("tests/fixtures/policy-hash-vectors.json"))
                .expect("read vectors"),
        )
        .expect("vectors are JSON");
        let list = vectors["vectors"].as_array().expect("vectors array");
        assert!(list.len() >= 5, "expected the full vector and every preset");
        for vector in list {
            let file = vector["policy_file"].as_str().expect("policy_file");
            let doc: Value = serde_json::from_str(
                &std::fs::read_to_string(root.join(file)).expect("read policy file"),
            )
            .expect("policy file is JSON");
            let policy = parse_policy(&doc)
                .unwrap_or_else(|errors| panic!("{file} does not parse: {errors:?}"));
            assert_eq!(
                policy_hash_hex(&policy),
                vector["policy_hash"].as_str().expect("policy_hash"),
                "{file}: CLI hash drifted from the shared vector"
            );
            // Every shipped file must also lint without contract errors.
            let findings = lint_policy(&policy, None);
            assert!(
                findings.iter().all(|f| f.severity != Severity::Error),
                "{file} has lint errors: {findings:?}"
            );
        }
    }

    #[test]
    fn strkey_helpers_round_trip_with_the_encoder() {
        let (version, key) = strkey::decode_strkey(ASSET).unwrap();
        assert_eq!(version, VER_CONTRACT);
        assert_eq!(contract_strkey(&key), ASSET);
        let (version, key) = strkey::decode_strkey(RECV).unwrap();
        assert_eq!(version, VER_ACCOUNT);
        assert_eq!(account_strkey(&key), RECV);
    }
}
