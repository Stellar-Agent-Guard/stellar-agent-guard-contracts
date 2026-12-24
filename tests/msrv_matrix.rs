//! Pins the issue #759 MSRV matrix so nested crates cannot drop off the floor
//! silently.
//!
//! The repository root is not a cargo workspace: `tools/agent-tx`, `benches`,
//! and `fuzz` each have their own manifest and lockfile, so a root `cargo`
//! command never compiles them. Before issue #759 the `msrv` job therefore
//! proved the floor for the contract only, and a nested crate could adopt a
//! newer language or dependency feature without any CI leg noticing.
//!
//! This test reads the manifests, the workflow, and the compatibility doc. It
//! fails if a nested `rust-version` drifts from the root, if a covered crate
//! loses an `msrv` step, or if the documentation stops recording the one
//! deliberate exclusion.

use std::fs;
use std::path::Path;

const ROOT_MANIFEST: &str = "Cargo.toml";
const WORKFLOW: &str = ".github/workflows/ci.yml";
const COMPATIBILITY_DOC: &str = "docs/upgrade-compatibility.md";
const MSRV_JOB: &str = "msrv";

/// Crates the `msrv` job must check, paired with the exact commands it runs.
const COVERED_CRATES: [(&str, &[&str]); 2] = [
    (
        "tools/agent-tx/Cargo.toml",
        &[
            "cargo clippy --manifest-path tools/agent-tx/Cargo.toml",
            "cargo test --manifest-path tools/agent-tx/Cargo.toml",
            "cargo build --release --manifest-path tools/agent-tx/Cargo.toml",
        ],
    ),
    (
        "benches/Cargo.toml",
        &[
            "cargo clippy --manifest-path benches/Cargo.toml",
            "cargo test --manifest-path benches/Cargo.toml",
        ],
    ),
];

/// Declares the floor so `cargo` rejects an old compiler, but is excluded from
/// the `msrv` job because cargo-fuzz requires nightly.
const NIGHTLY_ONLY_CRATE: &str = "fuzz/Cargo.toml";

fn repo_file(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(name);
    fs::read_to_string(&path).unwrap_or_else(|err| panic!("cannot read {}: {err}", path.display()))
}

fn package_rust_version(manifest: &str, name: &str) -> String {
    let line = manifest
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with("rust-version = "))
        .unwrap_or_else(|| panic!("{name} declares no `rust-version`"));
    line.split('"').nth(1).map_or_else(
        || panic!("{name} `rust-version` is not a quoted string"),
        str::to_owned,
    )
}

/// The lines of one top-level job, from its key to the next two-space line.
fn job_section(workflow: &str, name: &str) -> String {
    let header = format!("  {name}:");
    let mut lines = workflow.lines().skip_while(|line| *line != header);
    lines
        .next()
        .unwrap_or_else(|| panic!("{WORKFLOW} has no `{name}` job"));
    lines
        .take_while(|line| !line.starts_with("  ") || line.starts_with("   "))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn nested_crates_declare_the_root_msrv() {
    let root = package_rust_version(&repo_file(ROOT_MANIFEST), ROOT_MANIFEST);
    let nested = COVERED_CRATES
        .iter()
        .map(|(manifest, _)| *manifest)
        .chain(std::iter::once(NIGHTLY_ONLY_CRATE));
    for manifest in nested {
        let declared = package_rust_version(&repo_file(manifest), manifest);
        assert_eq!(
            declared, root,
            "issue #759: `{manifest}` declares `rust-version = \"{declared}\"` but the root declares \
             `\"{root}\"`; every crate must state the same floor, and a raise is one reviewed change"
        );
    }
}

#[test]
fn msrv_job_checks_every_covered_crate() {
    let workflow = repo_file(WORKFLOW);
    let job = job_section(&workflow, MSRV_JOB);
    for (manifest, commands) in COVERED_CRATES {
        for command in commands {
            assert!(
                job.contains(command),
                "issue #759: the `{MSRV_JOB}` job must run `{command}` so `{manifest}` is proven on \
                 the declared floor, not only the root crate"
            );
        }
    }
    assert!(
        !job.contains(NIGHTLY_ONLY_CRATE),
        "issue #759: `{NIGHTLY_ONLY_CRATE}` needs nightly and must stay out of the `{MSRV_JOB}` \
         job; if that changed, update docs/upgrade-compatibility.md and this test together"
    );
}

#[test]
fn compatibility_doc_records_msrv_coverage() {
    let doc = repo_file(COMPATIBILITY_DOC);
    assert!(
        doc.contains("## MSRV coverage by crate"),
        "issue #759: `{COMPATIBILITY_DOC}` must document which crates the MSRV floor covers"
    );
    for (manifest, _) in COVERED_CRATES {
        assert!(
            doc.contains(manifest),
            "issue #759: `{COMPATIBILITY_DOC}` must name `{manifest}` in the MSRV coverage table"
        );
    }
    let fuzz_row = doc
        .lines()
        .find(|line| line.starts_with("| `fuzz`"))
        .unwrap_or_else(|| {
            panic!("issue #759: `{COMPATIBILITY_DOC}` must record `{NIGHTLY_ONLY_CRATE}` as outside the floor")
        });
    assert!(
        fuzz_row.contains("nightly"),
        "issue #759: the `{NIGHTLY_ONLY_CRATE}` row must state that it is excluded because it is \
         nightly-only, not leave the exclusion unexplained"
    );
}
