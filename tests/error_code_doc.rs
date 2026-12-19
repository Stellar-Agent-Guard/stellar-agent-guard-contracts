//! Keeps `docs/error-codes.md` aligned with the public `Error` enum.
//!
//! The enum itself is pinned by `tests/abi_snapshot.rs` (the `## Errors`
//! section of `tests/snapshots/abi_snapshot.txt` is generated from
//! `src/types.rs`), so this test compares the document against that
//! snapshot: every public error listed exactly once, with the same code,
//! variant name and reason symbol.

use std::{collections::BTreeMap, fs, path::PathBuf};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn snapshot_errors() -> BTreeMap<u32, (String, String)> {
    let snapshot =
        fs::read_to_string(root().join("tests/snapshots/abi_snapshot.txt")).expect("read snapshot");
    let mut in_errors = false;
    let mut out = BTreeMap::new();
    for line in snapshot.lines() {
        if let Some(heading) = line.strip_prefix("## ") {
            in_errors = heading.trim() == "Errors";
            continue;
        }
        if !in_errors || line.trim().is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let code: u32 = parts.next().and_then(|c| c.parse().ok()).expect("code");
        let name = parts.next().expect("variant").to_string();
        let reason = parts.next().expect("symbol").to_string();
        assert!(
            out.insert(code, (name, reason)).is_none(),
            "duplicate code {code}"
        );
    }
    assert!(!out.is_empty(), "snapshot has no ## Errors section");
    out
}

fn documented_errors() -> Vec<(u32, String, String)> {
    let doc = fs::read_to_string(root().join("docs/error-codes.md")).expect("read error doc");
    let mut rows = Vec::new();
    for line in doc.lines() {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        // `| code | `Variant` | `symbol` | meaning |` splits to 6 cells.
        if cells.len() < 5 {
            continue;
        }
        let Ok(code) = cells[1].parse::<u32>() else {
            continue;
        };
        rows.push((
            code,
            cells[2].trim_matches('`').to_string(),
            cells[3].trim_matches('`').to_string(),
        ));
    }
    rows
}

#[test]
fn error_code_doc_matches_error_enum() {
    let expected = snapshot_errors();
    let documented = documented_errors();

    let mut seen = BTreeMap::new();
    for (code, name, symbol) in &documented {
        assert!(
            seen.insert(*code, (name.clone(), symbol.clone())).is_none(),
            "docs/error-codes.md lists code {code} more than once"
        );
    }
    for (code, (name, symbol)) in &expected {
        let (doc_name, doc_symbol) = seen.get(code).unwrap_or_else(|| {
            panic!("docs/error-codes.md is missing code {code} ({name}); add a row")
        });
        assert_eq!(doc_name, name, "variant name for code {code}");
        assert_eq!(doc_symbol, symbol, "reason symbol for code {code}");
    }
    for code in seen.keys() {
        assert!(
            expected.contains_key(code),
            "docs/error-codes.md lists code {code} which is not in the Error enum"
        );
    }
}
