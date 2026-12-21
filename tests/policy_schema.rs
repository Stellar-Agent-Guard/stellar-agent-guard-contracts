//! Keeps the loadable policy preset files and the SPEC parity vector aligned
//! with the machine-readable schema used by tooling.

use jsonschema::Validator;
use serde_json::Value;
use std::{fs, path::PathBuf};

const PRESET_DIR: &str = "examples/policies";
const MIN_PRESETS: usize = 4;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn assert_valid(schema: &Validator, value: &Value, label: &str) {
    if !schema.is_valid(value) {
        let details = schema
            .iter_errors(value)
            .map(|error| error.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        panic!(
            "{label} does not match policy.schema.json:\n{details}\n\
             Remediation: update the preset file and policy.schema.json together so the \
              loadable policy presets stay schema-valid; a PolicyConfig shape change also \
              requires SPEC §3.2 and tests/policyconfig_scval_encoding.rs in the same PR. \
              See CONTRIBUTING.md commit discipline (PolicyConfig changes update \
              policy.schema.json)."
        );
    }
}

#[test]
fn presets_and_scval_parity_vector_match_policy_schema() {
    let root = root();
    let schema_json: Value = serde_json::from_slice(
        &fs::read(root.join("policy.schema.json")).expect("read policy schema"),
    )
    .expect("parse policy schema");
    let schema = jsonschema::validator_for(&schema_json).expect("compile policy schema");

    // Discover presets dynamically: adding a file without schema validation
    // cannot silently pass.
    let preset_dir = root.join(PRESET_DIR);
    let mut preset_paths: Vec<PathBuf> = fs::read_dir(&preset_dir)
        .unwrap_or_else(|error| panic!("read {PRESET_DIR}: {error}"))
        .map(|entry| entry.expect("read preset directory entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    preset_paths.sort();
    assert!(
        preset_paths.len() >= MIN_PRESETS,
        "{PRESET_DIR} contains {} preset file(s); at least {MIN_PRESETS} required",
        preset_paths.len()
    );

    for path in &preset_paths {
        let label = format!("policy preset {}", path.display());
        let value: Value = serde_json::from_slice(
            &fs::read(path).unwrap_or_else(|error| panic!("read {label}: {error}")),
        )
        .unwrap_or_else(|error| panic!("{label} is invalid JSON: {error}"));
        assert_valid(&schema, &value, &label);
    }

    let parity: Value = serde_json::from_slice(
        &fs::read(root.join("tests/fixtures/policy-config-parity.json"))
            .expect("read PolicyConfig parity vector"),
    )
    .expect("parse PolicyConfig parity vector");
    assert_valid(&schema, &parity, "SPEC §3.2 ScVal parity vector");

    let invalid_window: Value = serde_json::from_str(
        r#"{"per_tx_cap":"0","window_secs":0,"window_cap":"1","assets":[],"protocols":[],"recipients":[],"allow_any_recipient":false,"active_from":0,"active_until":0,"paused":false,"dms_grace_secs":0}"#,
    )
    .unwrap();
    assert!(
        !schema.is_valid(&invalid_window),
        "positive window cap requires a window"
    );
}

#[test]
fn modified_schema_produces_clear_example_failure() {
    let root = root();
    let mut schema_json: Value = serde_json::from_slice(
        &fs::read(root.join("policy.schema.json")).expect("read policy schema"),
    )
    .expect("parse policy schema");
    // Tighten schema in a way current presets intentionally do not satisfy.
    schema_json["properties"]["dms_grace_secs"]["minimum"] = serde_json::json!(999_999_999_u64);
    let schema = jsonschema::validator_for(&schema_json).expect("compile modified schema");

    let preset_path = root.join(PRESET_DIR).join("day-trader-agent.json");
    let value: Value = serde_json::from_slice(&fs::read(&preset_path).expect("read preset"))
        .expect("parse preset");
    let err = schema
        .iter_errors(&value)
        .next()
        .expect("modified schema must reject an existing preset");
    let message = err.to_string();
    assert!(
        message.contains("dms_grace_secs") || message.contains("minimum"),
        "failure should identify the schema mismatch clearly, got: {message}"
    );
}

#[test]
fn schema_rejects_duplicate_values_in_policy_lists() {
    let root = root();
    let schema_json: Value = serde_json::from_slice(
        &fs::read(root.join("policy.schema.json")).expect("read policy schema"),
    )
    .expect("parse policy schema");
    let schema = jsonschema::validator_for(&schema_json).expect("compile policy schema");
    let policy: Value = serde_json::from_slice(
        &fs::read(root.join("tests/fixtures/policy-config-parity.json"))
            .expect("read PolicyConfig parity vector"),
    )
    .expect("parse PolicyConfig parity vector");
    let asset = policy["assets"][0].clone();
    let recipient = policy["recipients"][0].clone();

    for field in ["assets", "recipients", "blocked_recipients"] {
        let value = if field == "assets" {
            asset.clone()
        } else {
            recipient.clone()
        };
        let mut candidate = policy.clone();
        candidate[field] = serde_json::json!([value.clone(), value]);
        assert!(
            !schema.is_valid(&candidate),
            "duplicate entries in `{field}` must fail schema validation"
        );
    }

    let protocol = serde_json::json!({"contract": asset, "fns": ["swap"]});
    let mut candidate = policy.clone();
    candidate["protocols"] = serde_json::json!([protocol.clone(), protocol]);
    assert!(
        !schema.is_valid(&candidate),
        "duplicate protocol rules must fail"
    );

    let recipient_cap = serde_json::json!({"recipient": recipient, "cap": "10"});
    let mut candidate = policy.clone();
    candidate["recipient_window_caps"] = serde_json::json!([recipient_cap.clone(), recipient_cap]);
    assert!(
        !schema.is_valid(&candidate),
        "identical recipient cap entries must fail schema validation"
    );

    let asset = policy["assets"][0].clone();
    let asset_cap = serde_json::json!({"asset": asset, "per_tx_cap": "10"});
    let mut candidate = policy.clone();
    candidate["asset_caps"] = serde_json::json!([asset_cap.clone(), asset_cap]);
    assert!(
        !schema.is_valid(&candidate),
        "identical asset cap entries must fail schema validation"
    );

    let protocol = serde_json::json!({"contract": asset, "fns": ["swap", "swap"]});
    let mut candidate = policy.clone();
    candidate["protocols"] = serde_json::json!([protocol]);
    assert!(
        !schema.is_valid(&candidate),
        "duplicate protocol function names must fail schema validation"
    );
}

// ── Schema/type drift check (issue #587) ─────────────────────────────────────
//
// `PolicyConfig` and its nested structs are `#[contracttype]`, which has no
// schema generator, so the schema stays hand-written. The drift check below
// makes that safe: it derives each struct's field list and Rust types
// straight from `src/types.rs` and compares them with `policy.schema.json`,
// so adding, removing or retyping a field on either side fails the build.
//
// The check is deterministic (pure text parse plus ordered maps, no network,
// no clock, no randomness). `tests/fixtures/policy-schema-mismatch.json`
// holds deliberate mismatches; each must be detected, so the check itself
// cannot silently go blind.

use std::collections::BTreeMap;

const TYPES_SOURCE: &str = "src/types.rs";
const MISMATCH_FIXTURE: &str = "tests/fixtures/policy-schema-mismatch.json";

/// Rust struct name, plus the schema location of its definition.
fn schema_struct_location(name: &str) -> &'static str {
    match name {
        "PolicyConfig" => "",
        "ProtocolRule" => "/$defs/protocolRule",
        "AssetCap" => "/$defs/assetCap",
        "RecipientCap" => "/$defs/recipientCap",
        other => panic!("no schema location registered for struct {other}"),
    }
}

const CHECKED_STRUCTS: [&str; 4] = ["PolicyConfig", "ProtocolRule", "AssetCap", "RecipientCap"];

/// Parse `pub struct NAME { pub field: Type, ... }` into an ordered map.
fn rust_struct_fields(source: &str, name: &str) -> BTreeMap<String, String> {
    let header = format!("pub struct {name} {{");
    let start = source
        .find(&header)
        .unwrap_or_else(|| panic!("`{header}` not found in {TYPES_SOURCE}"));
    let mut fields = BTreeMap::new();
    for line in source[start + header.len()..].lines() {
        let line = line.trim();
        if line == "}" {
            break;
        }
        if line.starts_with("//") || line.starts_with("#[") || line.is_empty() {
            continue;
        }
        let decl = line
            .strip_prefix("pub ")
            .unwrap_or_else(|| panic!("unexpected line in struct {name}: {line}"));
        let (field, ty) = decl
            .split_once(':')
            .unwrap_or_else(|| panic!("cannot parse field in struct {name}: {line}"));
        fields.insert(
            field.trim().to_string(),
            ty.trim().trim_end_matches(',').trim().to_string(),
        );
    }
    assert!(!fields.is_empty(), "struct {name} parsed with no fields");
    fields
}

/// Follow a `$ref` (one level at a time) to the concrete definition.
fn resolve<'a>(schema: &'a Value, node: &'a Value) -> &'a Value {
    let mut node = node;
    while let Some(reference) = node.get("$ref").and_then(Value::as_str) {
        let pointer = reference.trim_start_matches('#');
        node = schema
            .pointer(pointer)
            .unwrap_or_else(|| panic!("dangling $ref {reference}"));
    }
    node
}

fn schema_types(node: &Value) -> Vec<String> {
    match node.get("type") {
        Some(Value::String(one)) => vec![one.clone()],
        Some(Value::Array(many)) => many
            .iter()
            .filter_map(|t| t.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

fn lower_camel(name: &str) -> String {
    let mut chars = name.chars();
    chars
        .next()
        .map(|c| c.to_lowercase().collect::<String>() + chars.as_str())
        .unwrap_or_default()
}

/// Compare every checked struct with its schema definition. Returns one
/// human-readable line per drift; empty means the two agree.
#[allow(clippy::too_many_lines)] // one linear pass over the source, split would obscure it
fn schema_drift(types_source: &str, schema: &Value) -> Vec<String> {
    let mut drift = Vec::new();
    for name in CHECKED_STRUCTS {
        let fields = rust_struct_fields(types_source, name);
        let location = schema_struct_location(name);
        let def = if location.is_empty() {
            Some(schema)
        } else {
            schema.pointer(location)
        };
        let Some(def) = def else {
            drift.push(format!("{name}: schema definition {location} is missing"));
            continue;
        };
        let properties = def
            .get("properties")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();

        for field in fields.keys() {
            if !properties.contains_key(field) {
                drift.push(format!(
                    "{name}.{field} is declared in src/types.rs but missing from the schema properties"
                ));
            }
        }
        for field in properties.keys() {
            if !fields.contains_key(field) {
                drift.push(format!(
                    "{name}.{field} is in the schema but not in src/types.rs"
                ));
            }
        }

        let required: Vec<&str> = def
            .get("required")
            .and_then(Value::as_array)
            .map(|items| items.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        for field in &required {
            if !fields.contains_key(*field) {
                drift.push(format!(
                    "{name}.{field} is required by the schema but not in src/types.rs"
                ));
            }
        }
        // The top-level policy is always written in full: every contract field
        // must be required. Nested structs may leave `paused` optional (tooling
        // defaults it to false), so only the top level is held to this rule.
        if name == "PolicyConfig" {
            for field in fields.keys() {
                if !required.contains(&field.as_str()) {
                    drift.push(format!(
                        "{name}.{field} is required by the contract type but not listed in the schema `required`"
                    ));
                }
            }
        }

        for (field, ty) in &fields {
            let Some(prop) = properties.get(field) else {
                continue;
            };
            let node = resolve(schema, prop);
            let kinds = schema_types(node);
            let has = |kind: &str| kinds.iter().any(|k| k == kind);
            let path = format!("{name}.{field}");
            match ty.as_str() {
                "i128" => {
                    let refers_i128 = prop
                        .get("$ref")
                        .and_then(Value::as_str)
                        .is_some_and(|r| r.ends_with("/nonNegativeI128"));
                    if !refers_i128 || !has("string") {
                        drift.push(format!(
                            "{path}: Rust i128 needs the nonNegativeI128 string definition"
                        ));
                    }
                }
                "u64" | "u32" => {
                    if !has("integer") {
                        drift.push(format!("{path}: Rust {ty} needs a schema integer"));
                    }
                }
                "bool" => {
                    if !has("boolean") {
                        drift.push(format!("{path}: Rust bool needs a schema boolean"));
                    }
                }
                "Address" => {
                    if !has("string") {
                        drift.push(format!("{path}: Rust Address needs a schema string"));
                    }
                }
                t if t.starts_with("Vec<") => {
                    if !has("array") {
                        drift.push(format!("{path}: Rust Vec needs a schema array"));
                        continue;
                    }
                    let inner = t.trim_start_matches("Vec<").trim_end_matches('>');
                    if CHECKED_STRUCTS.contains(&inner) {
                        let want = format!("/{}", lower_camel(inner));
                        let items_ref = node
                            .pointer("/items/$ref")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        if !items_ref.ends_with(&want) {
                            drift.push(format!(
                                "{path}: items must reference the {} definition",
                                lower_camel(inner)
                            ));
                        }
                    }
                }
                t if t.starts_with("Option<") => {
                    if !has("null") {
                        drift.push(format!(
                            "{path}: Rust Option needs a schema type that allows null"
                        ));
                    }
                }
                other => drift.push(format!(
                    "{path}: unsupported Rust type `{other}` in drift check"
                )),
            }
        }
    }
    drift
}

fn load_schema() -> Value {
    serde_json::from_slice(
        &fs::read(root().join("policy.schema.json")).expect("read policy schema"),
    )
    .expect("parse policy schema")
}

fn types_source() -> String {
    fs::read_to_string(root().join(TYPES_SOURCE)).expect("read src/types.rs")
}

#[test]
fn schema_matches_rust_policy_types() {
    let drift = schema_drift(&types_source(), &load_schema());
    assert!(
        drift.is_empty(),
        "policy.schema.json has drifted from src/types.rs:\n  {}\n\
         Update both in the same PR (and SPEC §3.2, tests/policyconfig_scval_encoding.rs).",
        drift.join("\n  ")
    );
}

#[test]
fn schema_drift_check_is_deterministic() {
    let source = types_source();
    let schema = load_schema();
    assert_eq!(
        schema_drift(&source, &schema),
        schema_drift(&source, &schema)
    );
    assert_eq!(
        rust_struct_fields(&source, "PolicyConfig"),
        rust_struct_fields(&source, "PolicyConfig")
    );
}

#[test]
fn schema_drift_check_detects_every_deliberate_mismatch() {
    let fixture: Value = serde_json::from_slice(
        &fs::read(root().join(MISMATCH_FIXTURE)).expect("read mismatch fixture"),
    )
    .expect("parse mismatch fixture");
    let mutations = fixture["mutations"].as_array().expect("mutations array");
    assert!(mutations.len() >= 5, "keep a meaningful set of mismatches");

    let source = types_source();
    for mutation in mutations {
        let name = mutation["name"].as_str().expect("mutation name");
        let pointer = mutation["pointer"].as_str().expect("mutation pointer");
        let expect = mutation["expect"].as_str().expect("mutation expect");
        let mut schema = load_schema();

        let (parent_ptr, key) = pointer.rsplit_once('/').expect("pointer has a parent");
        let key = key.replace("~1", "/").replace("~0", "~");
        let parent = if parent_ptr.is_empty() {
            &mut schema
        } else {
            schema
                .pointer_mut(parent_ptr)
                .unwrap_or_else(|| panic!("{name}: pointer parent {parent_ptr} not found"))
        };
        let object = parent
            .as_object_mut()
            .unwrap_or_else(|| panic!("{name}: pointer parent is not an object"));
        match mutation["op"].as_str().expect("mutation op") {
            "remove" => {
                assert!(
                    object.remove(&key).is_some(),
                    "{name}: nothing to remove at {pointer}"
                );
            }
            "set" => {
                object.insert(key, mutation["value"].clone());
            }
            other => panic!("{name}: unknown op {other}"),
        }

        let drift = schema_drift(&source, &schema);
        assert!(
            drift.iter().any(|line| line.contains(expect)),
            "mismatch `{name}` was not detected as `{expect}`; drift check reported: {drift:?}"
        );
    }
}

// ── Per-field examples (issue #588) ──────────────────────────────────────────

const EXAMPLES_FIXTURE: &str = "tests/fixtures/policy-field-examples.json";
const EXAMPLES_DOC: &str = "docs/policy-templates.md";

/// A base policy, with one example substituted in.
fn policy_with_example(base: &Value, key: &str, example: &Value) -> Value {
    let mut candidate = base.clone();
    match key.split_once("[].") {
        None => candidate[key] = example.clone(),
        Some((array, field)) => {
            let mut entry = match array {
                "protocols" => serde_json::json!({
                    "contract": base["assets"][0], "fns": ["swap"], "paused": false
                }),
                "asset_caps" => serde_json::json!({
                    "asset": base["assets"][0], "per_tx_cap": "10", "paused": false
                }),
                "recipient_window_caps" => serde_json::json!({
                    "recipient": base["recipients"][0], "cap": "10"
                }),
                other => panic!("no nested example base for `{other}[]`"),
            };
            entry[field] = example.clone();
            candidate[array] = serde_json::json!([entry]);
        }
    }
    candidate
}

#[test]
fn every_policy_field_has_a_valid_and_a_rejected_example() {
    let root = root();
    let schema_json = load_schema();
    let schema = jsonschema::validator_for(&schema_json).expect("compile policy schema");
    let examples: Value = serde_json::from_slice(
        &fs::read(root.join(EXAMPLES_FIXTURE)).expect("read field examples"),
    )
    .expect("parse field examples");
    let base: Value = serde_json::from_slice(
        &fs::read(root.join("tests/fixtures/policy-config-parity.json"))
            .expect("read PolicyConfig parity vector"),
    )
    .expect("parse PolicyConfig parity vector");
    assert_valid(&schema, &base, "base policy used for examples");

    // Coverage: the example set must equal the schema's field set, so a new
    // schema field without examples fails here.
    let top: std::collections::BTreeSet<String> = examples["fields"]
        .as_object()
        .expect("fields object")
        .keys()
        .cloned()
        .collect();
    let schema_top: std::collections::BTreeSet<String> = schema_json["properties"]
        .as_object()
        .expect("schema properties")
        .keys()
        .cloned()
        .collect();
    assert_eq!(
        top, schema_top,
        "examples must cover exactly the schema's top-level fields"
    );

    let mut schema_nested = std::collections::BTreeSet::new();
    for (array, def) in [
        ("protocols", "protocolRule"),
        ("asset_caps", "assetCap"),
        ("recipient_window_caps", "recipientCap"),
    ] {
        for field in schema_json["$defs"][def]["properties"]
            .as_object()
            .expect("nested properties")
            .keys()
        {
            schema_nested.insert(format!("{array}[].{field}"));
        }
    }
    let nested: std::collections::BTreeSet<String> = examples["nested_fields"]
        .as_object()
        .expect("nested_fields object")
        .keys()
        .cloned()
        .collect();
    assert_eq!(
        nested, schema_nested,
        "examples must cover every nested schema field"
    );

    for group in ["fields", "nested_fields"] {
        for (key, entry) in examples[group].as_object().expect("example group") {
            let valid = policy_with_example(&base, key, &entry["valid"]);
            assert_valid(&schema, &valid, &format!("valid example for `{key}`"));

            let invalid = policy_with_example(&base, key, &entry["invalid"]);
            assert!(
                !schema.is_valid(&invalid),
                "rejected example for `{key}` must fail schema validation: {}",
                entry["invalid"]
            );
            assert!(
                entry["why_rejected"]
                    .as_str()
                    .is_some_and(|why| !why.is_empty()),
                "`{key}` needs a why_rejected explanation"
            );
        }
    }

    // The documentation table renders the same examples.
    let doc = fs::read_to_string(root.join(EXAMPLES_DOC)).expect("read policy templates doc");
    for group in ["fields", "nested_fields"] {
        for key in examples[group].as_object().expect("example group").keys() {
            assert!(
                doc.contains(&format!("| `{key}` |")),
                "{EXAMPLES_DOC} is missing the example row for `{key}`"
            );
        }
    }
}

/// Issue #564: the schema's minimum window duration matches `set_policy` —
/// `1` once a global or per-recipient cap is enabled, `0` only with both off.
#[test]
fn minimum_window_duration_matches_contract_validation() {
    let root = root();
    let read = |path: &str| -> Value {
        serde_json::from_slice(&fs::read(root.join(path)).expect("read JSON")).expect("parse JSON")
    };
    let schema = jsonschema::validator_for(&read("policy.schema.json")).expect("compile schema");
    let base = read("tests/fixtures/policy-config-parity.json");
    let recipient = base["recipients"][0].clone();

    for (window_cap, recipient_cap, window_secs, valid) in [
        ("0", "0", 0, true),
        ("50", "0", 0, false),
        ("50", "0", 1, true),
        ("0", "50", 0, false),
        ("0", "50", 1, true),
    ] {
        let mut policy = base.clone();
        policy["window_cap"] = window_cap.into();
        policy["window_secs"] = window_secs.into();
        policy["recipient_window_caps"] =
            serde_json::json!([{ "recipient": recipient, "cap": recipient_cap }]);
        assert_eq!(
            schema.is_valid(&policy),
            valid,
            "window_cap={window_cap}, recipient_cap={recipient_cap}, window_secs={window_secs}"
        );
    }
}

#[test]
fn schema_max_items_match_contract_constants() {
    let root = root();
    let types_source = fs::read_to_string(root.join("src/types.rs")).expect("read src/types.rs");
    // The caps are not re-exported from the crate root, so read the declared
    // values from source; this keeps the public ABI surface unchanged.
    let constant = |name: &str| -> u64 {
        let prefix = format!("pub const {name}: usize = ");
        types_source
            .lines()
            .find_map(|line| line.trim().strip_prefix(prefix.as_str()))
            .and_then(|rest| rest.trim_end_matches(';').trim().parse().ok())
            .unwrap_or_else(|| panic!("cannot find `{prefix}<number>;` in src/types.rs"))
    };
    let max_policy_assets = constant("MAX_POLICY_ASSETS");
    let max_policy_protocols = constant("MAX_POLICY_PROTOCOLS");
    let max_recipient_entries = constant("MAX_RECIPIENT_ENTRIES");
    let max_asset_cap_entries = constant("MAX_ASSET_CAP_ENTRIES");

    let schema_json: Value = serde_json::from_slice(
        &fs::read(root.join("policy.schema.json")).expect("read policy schema"),
    )
    .expect("parse policy schema");

    assert_eq!(
        schema_json["properties"]["assets"]["maxItems"].as_u64(),
        Some(max_policy_assets),
        "assets maxItems must match MAX_POLICY_ASSETS"
    );
    assert_eq!(
        schema_json["properties"]["protocols"]["maxItems"].as_u64(),
        Some(max_policy_protocols),
        "protocols maxItems must match MAX_POLICY_PROTOCOLS"
    );
    assert_eq!(
        schema_json["$defs"]["recipientList"]["maxItems"].as_u64(),
        Some(max_recipient_entries),
        "recipientList maxItems must match MAX_RECIPIENT_ENTRIES"
    );
    assert_eq!(
        schema_json["properties"]["recipient_window_caps"]["maxItems"].as_u64(),
        Some(max_recipient_entries),
        "recipient_window_caps maxItems must match MAX_RECIPIENT_ENTRIES"
    );
    assert_eq!(
        schema_json["properties"]["asset_caps"]["maxItems"].as_u64(),
        Some(max_asset_cap_entries),
        "asset_caps maxItems must match MAX_ASSET_CAP_ENTRIES"
    );
}

#[test]
fn schema_rejects_legacy_policy_missing_new_fields() {
    let root = root();
    let schema_json: Value = serde_json::from_slice(
        &fs::read(root.join("policy.schema.json")).expect("read policy schema"),
    )
    .expect("parse policy schema");
    let schema = jsonschema::validator_for(&schema_json).expect("compile policy schema");

    let fixture: Value = serde_json::from_slice(
        &fs::read(root.join("tests/fixtures/policy-config-migration.json"))
            .expect("read policy-config-migration fixture"),
    )
    .expect("parse policy-config-migration fixture");
    assert_eq!(fixture["absent_field_behavior"], "reject");
    assert!(
        !schema.is_valid(&fixture["legacy_policy"]),
        "legacy policy missing newly added required fields must be rejected"
    );
}

#[test]
fn schema_rejects_unknown_top_level_and_nested_fields() {
    let root = root();
    let schema_json: Value = serde_json::from_slice(
        &fs::read(root.join("policy.schema.json")).expect("read policy schema"),
    )
    .expect("parse policy schema");
    let schema = jsonschema::validator_for(&schema_json).expect("compile policy schema");
    let policy: Value = serde_json::from_slice(
        &fs::read(root.join("tests/fixtures/policy-config-parity.json"))
            .expect("read PolicyConfig parity vector"),
    )
    .expect("parse PolicyConfig parity vector");

    let mut top_level = policy.clone();
    top_level["unknown_top_level"] = serde_json::json!(true);
    assert!(
        !schema.is_valid(&top_level),
        "unknown top-level field must be rejected"
    );

    let asset = policy["assets"][0].clone();
    let mut nested_protocol = policy.clone();
    nested_protocol["protocols"] = serde_json::json!([
        {"contract": asset, "fns": null, "unknown_nested": true}
    ]);
    assert!(
        !schema.is_valid(&nested_protocol),
        "unknown nested field in protocolRule must be rejected"
    );

    let mut nested_asset_cap = policy.clone();
    nested_asset_cap["asset_caps"] = serde_json::json!([
        {"asset": asset, "per_tx_cap": "10", "unknown_nested": true}
    ]);
    assert!(
        !schema.is_valid(&nested_asset_cap),
        "unknown nested field in assetCap must be rejected"
    );

    let recipient = policy["recipients"][0].clone();
    let mut nested_recipient_cap = policy;
    nested_recipient_cap["recipient_window_caps"] = serde_json::json!([
        {"recipient": recipient, "cap": "10", "unknown_nested": true}
    ]);
    assert!(
        !schema.is_valid(&nested_recipient_cap),
        "unknown nested field in recipientCap must be rejected"
    );
}
