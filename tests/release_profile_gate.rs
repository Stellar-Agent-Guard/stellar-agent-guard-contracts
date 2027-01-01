//! Pins the issue #121 release-profile gate so it cannot regress silently.
//!
//! Issue #121 closed a real drift: debug builds check arithmetic overflow, and
//! release builds do not, so the shipped wasm could trap on an overflow that
//! every debug-profile test passed. The fix has two halves that both have to
//! survive — `[profile.release]` keeps `overflow-checks = true`, and the
//! required `ci` job runs `cargo test --release --locked` so the test binaries are
//! compiled with that profile.
//!
//! Nothing else in the repo notices if one half is dropped: tests stay green in
//! both profiles, `cargo build --release --locked --target wasm32v1-none` still succeeds,
//! and the drift only reappears in production. This test reads the two files and
//! fails, turning a silent regression into a deliberate, reviewed edit.

use std::fs;
use std::path::Path;

const MANIFEST: &str = "Cargo.toml";
const WORKFLOW: &str = ".github/workflows/ci.yml";
const RELEASE_TABLE: &str = "[profile.release]";
const RELEASE_TEST_COMMAND: &str = "cargo test --release --locked";

fn repo_file(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(name);
    fs::read_to_string(&path).unwrap_or_else(|err| panic!("cannot read {}: {err}", path.display()))
}

/// The `key = value` pairs of one TOML table, values stripped of quotes and
/// trailing comments. Only the shape `Cargo.toml` actually uses is handled, so
/// no TOML parser is pulled into the dev-dependency graph.
fn table_values<'a>(manifest: &'a str, header: &str) -> Vec<(&'a str, &'a str)> {
    let mut values = Vec::new();
    let mut inside = false;
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            inside = line == header;
            continue;
        }
        if !inside || line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            let value = match value.split_once('#') {
                Some((value, _comment)) => value,
                None => value,
            };
            values.push((key.trim(), value.trim().trim_matches('"')));
        }
    }
    values
}

fn table_value<'a>(values: &[(&'a str, &'a str)], key: &str) -> &'a str {
    values.iter().find(|(name, _)| *name == key).map_or_else(
        || panic!("{MANIFEST} `{RELEASE_TABLE}` is missing `{key}`"),
        |(_, value)| *value,
    )
}

#[test]
fn release_profile_keeps_overflow_checks_on() {
    let manifest = repo_file(MANIFEST);
    let release = table_values(&manifest, RELEASE_TABLE);
    assert_eq!(
        table_value(&release, "overflow-checks"),
        "true",
        "issue #121: `{RELEASE_TABLE}` must keep `overflow-checks = true`; without it the shipped \
         wasm silently stops checking arithmetic overflow while every test still passes"
    );
    assert_eq!(
        table_value(&release, "panic"),
        "abort",
        "issue #121: the release profile is expected to abort on overflow rather than unwind, so a \
         regression in `panic` must be a reviewed change too"
    );
    assert_eq!(
        table_value(&release, "lto"),
        "true",
        "issue #121: the release profile the tests exercise must stay the one that is shipped"
    );
}

#[test]
fn ci_runs_the_suite_under_the_release_profile() {
    let workflow = repo_file(WORKFLOW);
    let runs_release_suite = workflow.lines().any(|line| {
        line.trim()
            .strip_prefix("run:")
            .is_some_and(|command| command.trim() == RELEASE_TEST_COMMAND)
    });
    assert!(
        runs_release_suite,
        "issue #121: `{WORKFLOW}` must run `{RELEASE_TEST_COMMAND}` as a step; the bare command is \
         what compiles the test binaries with `{RELEASE_TABLE}`, and dropping or narrowing it \
         (`--no-run`, a feature-gated subset) removes the only coverage of release-mode arithmetic"
    );
}
