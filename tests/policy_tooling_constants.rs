//! `agent-tx policy-lint` mirrors the contract's policy-size bounds (it is a
//! separate crate and does not link the contract). This test fails if a bound
//! in `src/types.rs` changes without the lint's copy following.

use std::fs;

fn constant_value(source: &str, name: &str) -> String {
    for line in source.lines() {
        let line = line.trim();
        if let Some(rest) = line
            .strip_prefix(&format!("const {name}: "))
            .or_else(|| line.strip_prefix(&format!("pub const {name}: ")))
        {
            let (_, value) = rest.split_once('=').expect("constant has a value");
            let value = value
                .split("//")
                .next()
                .unwrap()
                .trim()
                .trim_end_matches(';');
            // Numeric literals compare without digit separators; an alias to
            // another constant keeps its name as written.
            return if value.starts_with(|c: char| c.is_ascii_digit()) {
                value.replace('_', "")
            } else {
                value.to_string()
            };
        }
    }
    panic!("constant {name} not found");
}

#[test]
fn lint_bounds_match_contract_constants() {
    let contract = fs::read_to_string("src/types.rs").expect("read src/types.rs");
    let lint = fs::read_to_string("tools/agent-tx/src/policy.rs").expect("read policy.rs");
    for name in [
        "MAX_POLICY_ASSETS",
        "MAX_POLICY_PROTOCOLS",
        "MAX_RECIPIENT_ENTRIES",
        "MAX_ASSET_CAP_ENTRIES",
        "MAX_WINDOW_SECS",
        "MAX_CAP_MAGNITUDE",
    ] {
        assert_eq!(
            constant_value(&lint, name),
            constant_value(&contract, name),
            "{name} in tools/agent-tx/src/policy.rs drifted from src/types.rs"
        );
    }
    // The lint defines MAX_DMS_GRACE_SECS as MAX_WINDOW_SECS, like the contract.
    assert_eq!(
        constant_value(&lint, "MAX_DMS_GRACE_SECS"),
        "MAX_WINDOW_SECS"
    );
    assert_eq!(
        constant_value(&contract, "MAX_DMS_GRACE_SECS"),
        "MAX_WINDOW_SECS"
    );
}
