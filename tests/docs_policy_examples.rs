//! Keeps the `set_policy` JSON examples in operator-facing documentation
//! complete and schema-valid (issue #710).
//!
//! The contract's `PolicyConfig` requires every field, so an example that
//! omits fields either fails schema validation when copied or silently hides
//! policy state. These tests extract every `set_policy --config '{...}'` block
//! from the documented files, require each one to be valid JSON carrying the
//! full field set, and validate it against `policy.schema.json`.
//!
//! Operator guides use placeholders such as `<SAC_ID>` where a deployment
//! substitutes its own value. Those are replaced with canonical `StrKeys` before
//! schema validation so the *shape* of the example is checked without forcing
//! the guides to hardcode a deployment.

use jsonschema::Validator;
use serde_json::Value;
use std::{fs, path::PathBuf};

const EXAMPLE_DOCS: [&str; 5] = [
    "README.md",
    "docs/functions/set-policy.md",
    "docs/operations/deployment-runbook.md",
    "docs/operations/migration-guide.md",
    "docs/walkthroughs/guarded-transfer.md",
];

/// Normative `PolicyConfig` field set (src/types.rs, policy.schema.json `required`).
const REQUIRED_FIELDS: [&str; 15] = [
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

/// Documented placeholder → canonical value used only for schema validation.
const PLACEHOLDERS: [(&str, &str); 5] = [
    (
        "<SAC_ID>",
        "CBLQLJAG72M4XQRJMQHSKYIFVHQD7LNTNOQH2GRMCMBWMSLBSLTGTJC7",
    ),
    (
        "<RECIPIENT_G>",
        "GDUYLFVFLVISVOM5FK5KTBA446VQQ7NBRRFMLNLKLISKL26LJGKUVRRX",
    ),
    (
        "<WITHDRAW_G>",
        "GDUYLFVFLVISVOM5FK5KTBA446VQQ7NBRRFMLNLKLISKL26LJGKUVRRX",
    ),
    (
        "<TREASURY_G>",
        "GDUYLFVFLVISVOM5FK5KTBA446VQQ7NBRRFMLNLKLISKL26LJGKUVRRX",
    ),
    ("<BALANCE>", "1000"),
];

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn load_schema() -> Validator {
    let schema_json: Value = serde_json::from_slice(
        &fs::read(root().join("policy.schema.json")).expect("read policy schema"),
    )
    .expect("parse policy schema");
    jsonschema::validator_for(&schema_json).expect("compile policy schema")
}

/// A documented `set_policy` payload plus whether the surrounding block is a
/// deliberate failure case (an `InvalidConfig` example the schema is expected to
/// reject, e.g. `window_cap > 0` with `window_secs == 0`).
struct Example {
    raw: String,
    expects_rejection: bool,
}

/// Fenced code blocks in `markdown`, as `(block, is_failure_example)` pairs.
fn fenced_blocks(markdown: &str) -> Vec<(&str, bool)> {
    markdown
        .split("```")
        .skip(1)
        .step_by(2)
        .map(|block| (block, block.contains("InvalidConfig")))
        .collect()
}

/// Every `--config '{...}'` payload in `markdown`, in file order.
fn extract_examples(markdown: &str) -> Vec<Example> {
    let mut examples = Vec::new();
    for (block, expects_rejection) in fenced_blocks(markdown) {
        for raw in configs_in(block) {
            examples.push(Example {
                raw,
                expects_rejection,
            });
        }
    }
    examples
}

fn configs_in(markdown: &str) -> Vec<String> {
    const MARKER: &str = "--config '";
    let mut configs = Vec::new();
    let mut rest = markdown;

    while let Some(start) = rest.find(MARKER) {
        let body = &rest[start + MARKER.len()..];
        let mut depth = 0_usize;
        let mut in_string = false;
        let mut escaped = false;
        let mut end = None;

        for (index, character) in body.char_indices() {
            if in_string {
                if escaped {
                    escaped = false;
                } else if character == '\\' {
                    escaped = true;
                } else if character == '"' {
                    in_string = false;
                }
                continue;
            }
            match character {
                '"' => in_string = true,
                '{' => depth += 1,
                '}' => depth = depth.saturating_sub(1),
                '\'' if depth == 0 => {
                    end = Some(index);
                    break;
                }
                _ => {}
            }
        }

        let Some(end) = end else {
            break;
        };
        configs.push(body[..end].to_string());
        rest = &body[end..];
    }

    configs
}

fn substitute_placeholders(raw: &str) -> String {
    PLACEHOLDERS
        .iter()
        .fold(raw.to_string(), |text, (placeholder, value)| {
            text.replace(placeholder, value)
        })
}

fn assert_full_field_set(value: &Value, label: &str) {
    let object = value
        .as_object()
        .unwrap_or_else(|| panic!("{label} must be a JSON object"));
    let missing: Vec<&str> = REQUIRED_FIELDS
        .iter()
        .copied()
        .filter(|field| !object.contains_key(*field))
        .collect();
    let unexpected: Vec<&str> = object
        .keys()
        .map(String::as_str)
        .filter(|field| !REQUIRED_FIELDS.contains(field))
        .collect();
    assert!(
        missing.is_empty() && unexpected.is_empty(),
        "{label} must carry exactly the {} PolicyConfig fields; missing: {:?}; \
         not a PolicyConfig field: {:?}. Remediation: keep every documented set_policy \
         example in step with src/types.rs and policy.schema.json (see issue #710).",
        REQUIRED_FIELDS.len(),
        missing,
        unexpected
    );
}

fn assert_schema_valid(schema: &Validator, value: &Value, label: &str) {
    if schema.is_valid(value) {
        return;
    }
    let details = schema
        .iter_errors(value)
        .map(|error| error.to_string())
        .collect::<Vec<_>>()
        .join("\n");
    panic!(
        "{label} does not match policy.schema.json:\n{details}\n\
         Remediation: update the documented example and policy.schema.json together \
         (issue #710)."
    );
}

#[test]
fn documented_set_policy_examples_are_complete_and_schema_valid() {
    let schema = load_schema();
    let mut total = 0_usize;

    for doc in EXAMPLE_DOCS {
        let path = root().join(doc);
        let markdown = fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
        let examples = extract_examples(&markdown);
        assert!(
            !examples.is_empty(),
            "{doc} contains no `set_policy --config '{{...}}'` example; the docs drift \
             check cannot guard a missing example"
        );

        for (index, example) in examples.iter().enumerate() {
            let label = format!("{doc} set_policy example #{}", index + 1);
            let value: Value = serde_json::from_str(&example.raw)
                .unwrap_or_else(|error| panic!("{label} is not valid JSON: {error}"));
            assert_full_field_set(&value, &label);

            // Blocks that document an expected `InvalidConfig` verdict show a
            // config the contract must reject, so schema validity does not apply
            // to them; completeness still does.
            if !example.expects_rejection {
                let resolved: Value = serde_json::from_str(&substitute_placeholders(&example.raw))
                    .unwrap_or_else(|error| panic!("{label} is not valid JSON: {error}"));
                assert_schema_valid(&schema, &resolved, &label);
            }
            total += 1;
        }
    }

    assert!(
        total >= 7,
        "expected at least 7 documented set_policy examples across {EXAMPLE_DOCS:?}, found {total}"
    );
}

#[test]
fn drift_check_rejects_an_example_missing_a_field() {
    let schema = load_schema();
    let markdown = fs::read_to_string(root().join("README.md")).expect("read README.md");
    let example = extract_examples(&markdown)
        .into_iter()
        .next()
        .expect("README.md documents at least one set_policy example");
    let mut value: Value = serde_json::from_str(&substitute_placeholders(&example.raw))
        .expect("README example is valid JSON");
    value
        .as_object_mut()
        .expect("README example is a JSON object")
        .remove("asset_caps");

    assert!(
        !schema.is_valid(&value),
        "the schema must reject an example that omits a PolicyConfig field, otherwise this \
         drift check is blind"
    );
}
