//! Smoke tests for how `scripts/check-spec-coverage.sh` resolves its inputs
//! (issue #764): defaults are anchored to the repository that holds the script,
//! never to the caller's directory, while explicit arguments keep working.
//!
//! The real script is copied into a one-variant synthetic repository, so the
//! tests pin path resolution without depending on the size of SPEC.md.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const SCRIPT: &str = "scripts/check-spec-coverage.sh";

struct SyntheticRepo {
    root: PathBuf,
}

impl SyntheticRepo {
    fn new(name: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("guard-spec-coverage-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for dir in ["scripts", "src", "docs/nested"] {
            fs::create_dir_all(root.join(dir)).expect("create synthetic directory");
        }
        let script = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(SCRIPT))
            .expect("read coverage script");
        // A Windows checkout may hold CRLF line endings, which bash rejects.
        fs::write(root.join(SCRIPT), script.replace("\r\n", "\n")).expect("copy coverage script");

        let repo = Self { root };
        repo.write("SPEC.md", &spec("Variant"));
        repo.write("src/types.rs", &types("Variant"));
        repo
    }

    fn write(&self, relative: &str, contents: &str) {
        fs::write(self.root.join(relative), contents).expect("write synthetic file");
    }

    /// Runs the script by relative path from `docs/nested`.
    fn run_from_subdirectory(&self, args: &[&str]) -> Output {
        Command::new("bash")
            .arg(format!("../../{SCRIPT}"))
            .args(args)
            .current_dir(self.root.join("docs/nested"))
            .output()
            .expect("run coverage script")
    }
}

impl Drop for SyntheticRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn types(variant: &str) -> String {
    format!(
        "pub enum Error {{\n    {variant} = 1,\n}}\n\
         impl Error {{\n        Self::{variant} => \"some_reason\",\n}}\n"
    )
}

fn spec(variant: &str) -> String {
    format!(
        "## 4. Decision table\n\n`{variant}`\n\n## 5. Other\n\n## 6. Rules\n\n`{variant}`\n\n\
         ## 7. Surface\n\npub enum Error {{\n    {variant} = 1,\n}}\n\n\
         ### 7.1 Mapping\n\n| 1 | `{variant}` | `some_reason` |\n\n### 7.2 Next\n"
    )
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn defaults_resolve_from_repository_root_in_a_subdirectory() {
    let repo = SyntheticRepo::new("defaults");
    // Decoys at the caller-relative default paths: reading them would fail.
    fs::create_dir_all(repo.root.join("docs/nested/src")).expect("create decoy directory");
    repo.write("docs/nested/SPEC.md", "decoy\n");
    repo.write("docs/nested/src/types.rs", "decoy\n");

    let output = repo.run_from_subdirectory(&[]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output));
    assert!(text(&output).contains("All Error variants covered"));
}

#[test]
fn explicit_arguments_stay_relative_to_the_caller() {
    let repo = SyntheticRepo::new("overrides");
    repo.write("docs/nested/spec.md", &spec("Overridden"));
    repo.write("docs/nested/types.rs", &types("Overridden"));

    let output = repo.run_from_subdirectory(&["spec.md", "types.rs"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output));
    assert!(text(&output).contains("OK:   Overridden"));

    let missing = repo.run_from_subdirectory(&["missing.md"]);
    assert_eq!(missing.status.code(), Some(2), "{}", text(&missing));
    assert!(text(&missing).contains("SPEC file not found: missing.md"));
}
