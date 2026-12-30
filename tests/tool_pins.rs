//! Keeps CI's cargo tools reproducible (issue #760): every `cargo install` in a
//! workflow or in the contributor docs names an exact version, and each tool
//! has one version everywhere. `--locked` alone pins only the tool's own
//! dependencies. The bump procedure is in CONTRIBUTING.md.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const TOOLS: [&str; 3] = ["cargo-cyclonedx", "cargo-deny", "cargo-fuzz"];
const DOCS: [&str; 3] = ["CONTRIBUTING.md", "docs/verification.md", "fuzz/README.md"];

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

fn workflows() -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = fs::read_dir(root().join(".github/workflows"))
        .expect("read workflows directory")
        .map(|entry| entry.expect("read workflow entry").path())
        .filter(|path| {
            path.extension()
                .is_some_and(|ext| ext == "yml" || ext == "yaml")
        })
        .collect();
    paths.sort();
    paths
}

fn is_exact_version(version: &str) -> bool {
    let parts: Vec<&str> = version.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

/// The version variable a workflow uses for `tool`, e.g. `CARGO_FUZZ_VERSION`.
fn version_variable(tool: &str) -> String {
    format!("{}_VERSION", tool.to_uppercase().replace('-', "_"))
}

/// The `(tool, version)` a line installs, or why the line is not pinned.
/// `text` is the whole file, searched for the version variable's value.
fn installed_tool(line: &str, text: &str) -> Option<Result<(String, String), String>> {
    let (_, arguments) = line.split_once("cargo install ")?;
    let spec = arguments
        .split_whitespace()
        .map(|word| word.trim_matches(|c| matches!(c, '"' | '\'' | '`' | ',')))
        .find(|word| word.starts_with("cargo-"))?;
    let Some((tool, version)) = spec.split_once('@') else {
        return Some(Err(format!("`{spec}` has no @version")));
    };
    let variable = version_variable(tool);
    let version = if version == format!("${{{variable}}}") {
        text.lines()
            .find_map(|line| line.trim().strip_prefix(&format!("{variable}:")))
            .map_or("", |value| value.trim().trim_matches('"'))
    } else {
        version
    };
    Some(if is_exact_version(version) {
        Ok((tool.to_owned(), version.to_owned()))
    } else {
        Err(format!("`{spec}` does not resolve to an exact x.y.z"))
    })
}

#[test]
fn cargo_tools_are_pinned_to_one_version_everywhere() {
    let mut versions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut problems = Vec::new();
    let docs = DOCS.iter().map(|path| root().join(path));
    for path in workflows().into_iter().chain(docs) {
        let text = read(&path);
        for (index, line) in text.lines().enumerate() {
            match installed_tool(line, &text) {
                Some(Ok((tool, version))) => {
                    versions.entry(tool).or_default().insert(version);
                }
                Some(Err(problem)) => {
                    problems.push(format!("{}:{}: {problem}", path.display(), index + 1));
                }
                None => {}
            }
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    for tool in TOOLS {
        let found = versions.get(tool).map_or(0, BTreeSet::len);
        assert_eq!(found, 1, "{tool} needs exactly one version: {versions:?}");
    }
}

#[test]
fn cargo_deny_action_is_pinned_to_an_exact_release() {
    // The action's image bundles cargo-deny, so a moving `@v2` moves the tool.
    let mut seen = 0;
    for path in workflows() {
        for line in read(&path).lines() {
            if let Some((_, tag)) = line.split_once("EmbarkStudios/cargo-deny-action@v") {
                seen += 1;
                let version = tag.split_whitespace().next().unwrap_or_default();
                assert!(is_exact_version(version), "{}: {line}", path.display());
            }
        }
    }
    assert!(seen > 0, "no workflow uses cargo-deny-action");
}

#[test]
fn unpinned_installs_are_detected() {
    let unpinned = |line: &str, text: &str| matches!(installed_tool(line, text), Some(Err(_)));
    assert!(unpinned("cargo install cargo-fuzz --locked", ""));
    assert!(unpinned("cargo install --locked cargo-deny", ""));
    assert!(unpinned("cargo install cargo-fuzz@0.13 --locked", ""));
    let line = "run: cargo install \"cargo-fuzz@${CARGO_FUZZ_VERSION}\" --locked";
    assert!(unpinned(line, ""));
    assert_eq!(
        installed_tool(line, "  CARGO_FUZZ_VERSION: \"1.2.3\""),
        Some(Ok(("cargo-fuzz".to_owned(), "1.2.3".to_owned())))
    );
}
