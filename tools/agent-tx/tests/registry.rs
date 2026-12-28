//! Registry loading and corruption safety (issue #702).
//!
//! Each test points `AGENT_TX_GUARDS_PATH` at an isolated temporary directory,
//! so no test reads or writes the developer's real `guards.json`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

const BIN: &str = env!("CARGO_BIN_EXE_agent-tx");
const GUARD_A: &str = "CAYJZT4XH5SWDXNR7MZJCCUBIDAT2KZDDUTZ7OZQEMKCPJGD4P3X4CU7";
const GUARD_B: &str = "CBLQLJAG72M4XQRJMQHSKYIFVHQD7LNTNOQH2GRMCMBWMSLBSLTGTJC7";
const ADMIN: &str = "GDUYLFVFLVISVOM5FK5KTBA446VQQ7NBRRFMLNLKLISKL26LJGKUVRRX";

struct TempRegistry {
    dir: PathBuf,
}

impl TempRegistry {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "agent-tx-registry-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create isolated registry directory");
        Self { dir }
    }

    fn path(&self) -> PathBuf {
        self.dir.join("guards.json")
    }
}

impl Drop for TempRegistry {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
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

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("stdout is UTF-8")
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("stderr is UTF-8")
}

fn path_text(path: &Path) -> String {
    path.display().to_string()
}

fn valid_registry_json() -> String {
    format!(
        r#"{{"guards":[{{"alias":"prod","address":"{GUARD_A}","admin":"{ADMIN}","added_at":1}},{{"alias":"staging","address":"{GUARD_B}","admin":"{ADMIN}","added_at":2}}],"default":"prod"}}"#
    )
}

#[test]
fn corrupt_json_is_reported_and_left_unchanged() {
    let temp = TempRegistry::new("corrupt-json");
    let path = temp.path();
    let original = r#"{"guards": ["#;
    fs::write(&path, original).expect("write corrupt registry");

    let output = run_guards(&path, &["list"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let err = stderr(&output);
    assert!(err.contains(&path_text(&path)), "{err}");
    assert!(err.contains("not valid JSON"), "{err}");
    assert_eq!(
        fs::read_to_string(&path).expect("read registry back"),
        original,
        "listing must not overwrite the corrupt registry"
    );
}

#[test]
fn valid_json_with_wrong_schema_is_reported_as_a_schema_error() {
    let temp = TempRegistry::new("wrong-schema");
    let path = temp.path();
    let original = r#"{"guards":"not-an-array","default":null}"#;
    fs::write(&path, original).expect("write schema-invalid registry");

    let output = run_guards(&path, &["list"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let err = stderr(&output);
    assert!(err.contains(&path_text(&path)), "{err}");
    assert!(err.contains("invalid schema"), "{err}");
    assert_eq!(
        fs::read_to_string(&path).expect("read registry back"),
        original,
        "listing must not overwrite the invalid registry"
    );
}

#[test]
fn unreadable_registry_file_reports_the_read_error() {
    let temp = TempRegistry::new("unreadable");
    let path = temp.path();
    // A directory at the registry path exists but cannot be read as a file,
    // regardless of the user the test runs as.
    fs::create_dir(&path).expect("create directory at registry path");

    let output = run_guards(&path, &["list"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let err = stderr(&output);
    assert!(err.contains(&path_text(&path)), "{err}");
    assert!(err.contains("cannot read guard registry"), "{err}");
    assert!(path.is_dir(), "the failed load must not replace the path");
}

#[test]
fn missing_registry_file_is_an_empty_first_run_state() {
    let temp = TempRegistry::new("first-run");
    let path = temp.path();
    assert!(!path.exists());

    let output = run_guards(&path, &["list"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(
        stdout(&output).contains("No guards registered"),
        "{}",
        stdout(&output)
    );
    assert!(
        !path.exists(),
        "reading a missing registry must not create the file"
    );

    let output = run_guards(&path, &["remove", "prod"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("alias not found"),
        "{}",
        stderr(&output)
    );
    assert!(
        !path.exists(),
        "a rejected mutation must not create the missing registry"
    );
}

#[test]
fn failed_load_blocks_mutations_and_preserves_the_original_file() {
    let temp = TempRegistry::new("no-overwrite");
    let path = temp.path();
    let original = r#"{"guards":[{"alias":"prod""#;
    fs::write(&path, original).expect("write corrupt registry");

    for args in [&["remove", "prod"][..], &["set-default", "prod"][..]] {
        let output = run_guards(&path, args);
        assert_eq!(
            output.status.code(),
            Some(1),
            "{args:?}: {}",
            stderr(&output)
        );
        let err = stderr(&output);
        assert!(err.contains(&path_text(&path)), "{args:?}: {err}");
        assert!(err.contains("not valid JSON"), "{args:?}: {err}");
        assert_eq!(
            fs::read_to_string(&path).expect("read registry back"),
            original,
            "{args:?} must not overwrite the corrupt registry"
        );
    }
}

#[test]
fn valid_registry_loads_and_saves_correctly() {
    let temp = TempRegistry::new("valid");
    let path = temp.path();
    fs::write(&path, valid_registry_json()).expect("write valid registry");

    let output = run_guards(&path, &["list"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let listed = stdout(&output);
    assert!(
        listed.contains(&format!("prod -> {GUARD_A} [admin: {ADMIN}] (default)")),
        "{listed}"
    );
    assert!(
        listed.contains(&format!("staging -> {GUARD_B} [admin: {ADMIN}]")),
        "{listed}"
    );

    let output = run_guards(&path, &["set-default", "staging"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));

    let output = run_guards(&path, &["remove", "prod"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));

    let saved: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&path).expect("read saved registry"))
            .expect("saved registry is valid JSON");
    assert_eq!(saved["default"], "staging");
    let guards = saved["guards"].as_array().expect("guards array");
    assert_eq!(guards.len(), 1);
    assert_eq!(guards[0]["alias"], "staging");
    assert_eq!(guards[0]["address"], GUARD_B);
    assert_eq!(guards[0]["admin"], ADMIN);
    assert_eq!(guards[0]["added_at"], 2);
}
