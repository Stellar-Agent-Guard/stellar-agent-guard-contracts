//! Validates the `PolicyConfig` JSON shown in Markdown against
//! `policy.schema.json` (issue #763).
//!
//! A fenced block that shows a policy must carry a label on the line above it:
//!
//! - `<!-- policy-json: valid -->`: every policy in the block must validate.
//! - `<!-- policy-json: invalid: TEXT -->`: every policy must be rejected, with
//!   TEXT in the validation errors.
//! - `<!-- policy-json: skip: REASON -->`: not checked (historical captures and
//!   deliberate fragments).
//!
//! An unlabeled policy block fails, so a new example cannot dodge the check.
//! Authoring conventions are in docs/contributing.md.

use jsonschema::Validator;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

const LABEL_PREFIX: &str = "<!-- policy-json:";
const CONFIG_FLAG: &str = "--config '";
const DOC_DIRS: [&str; 6] = ["docs", "examples", "tools", "tests", "fuzz", "benches"];

#[derive(Debug, PartialEq)]
enum Label {
    Valid,
    Invalid(String),
    Skip,
}

fn parse_label(line: &str) -> Option<Result<Label, String>> {
    let rest = line.trim().strip_prefix(LABEL_PREFIX)?;
    let body = rest.strip_suffix("-->").unwrap_or_default().trim();
    let (mode, detail) = body.split_once(':').unwrap_or((body, ""));
    Some(match (mode.trim(), detail.trim()) {
        ("valid", "") => Ok(Label::Valid),
        ("invalid", text) if !text.is_empty() => Ok(Label::Invalid(text.to_owned())),
        ("skip", reason) if !reason.is_empty() => Ok(Label::Skip),
        _ => Err(format!(
            "malformed label `{}`: use `valid`, `invalid: TEXT` or `skip: REASON`",
            line.trim()
        )),
    })
}

/// Length and character of a code fence, with the info string after it.
fn fence(line: &str) -> Option<(char, usize, &str)> {
    let line = line.trim();
    let marker = line.chars().next().filter(|c| matches!(c, '`' | '~'))?;
    let rest = line.trim_start_matches(marker);
    let length = line.len() - rest.len();
    (length >= 3).then_some((marker, length, rest.trim()))
}

/// Whether a block shows a policy: an inline `--config` object, or a key that
/// only `PolicyConfig` has. Two keys are tried, so that an example missing one
/// of them is still found.
fn shows_policy(block: &str) -> bool {
    let has_key = |key: &str| {
        block
            .split(key)
            .skip(1)
            .any(|rest| rest.trim_start().starts_with(':'))
    };
    has_key("\"window_secs\"")
        || has_key("\"allow_any_recipient\"")
        || block
            .split(CONFIG_FLAG)
            .skip(1)
            .any(|rest| rest.trim_start().starts_with('{'))
}

/// The policies in a block: all of a `json` block, or each `--config '...'`.
fn policies<'a>(language: &str, block: &'a str) -> Vec<&'a str> {
    if language == "json" {
        return vec![block];
    }
    block
        .split(CONFIG_FLAG)
        .skip(1)
        .filter_map(|rest| rest.split_once('\'').map(|(policy, _)| policy))
        .filter(|policy| policy.trim_start().starts_with('{'))
        .collect()
}

/// Replaces documentation placeholders with values of the documented type.
/// Different names give different addresses, so uniqueness is still checked.
fn fill_placeholders(policy: &str) -> Result<String, String> {
    let mut filled = String::new();
    let mut rest = policy;
    while let Some((before, after)) = rest.split_once('<') {
        let (name, tail) = after.split_once('>').ok_or("unterminated placeholder")?;
        let value = if name.ends_with("_ID") {
            placeholder_address('C', name)
        } else if name.ends_with("_G") {
            placeholder_address('G', name)
        } else if matches!(name, "AMOUNT" | "BALANCE") {
            "1".to_owned()
        } else {
            return Err(format!(
                "unknown placeholder <{name}>: use <NAME_ID> for a contract, \
                 <NAME_G> for an account, <AMOUNT> or <BALANCE> for an amount"
            ));
        };
        filled.push_str(before);
        filled.push_str(&value);
        rest = tail;
    }
    filled.push_str(rest);
    Ok(filled)
}

fn placeholder_address(kind: char, name: &str) -> String {
    let body: String = name
        .chars()
        .filter(|c| matches!(c, 'A'..='Z' | '2'..='7'))
        .chain(std::iter::repeat('A'))
        .take(55)
        .collect();
    format!("{kind}{body}")
}

/// Every reason the schema rejects `policy`; empty when it is valid.
fn schema_errors(schema: &Validator, policy: &str) -> Result<Vec<String>, String> {
    let value: Value = serde_json::from_str(&fill_placeholders(policy)?)
        .map_err(|error| format!("not valid JSON: {error}"))?;
    Ok(schema
        .iter_errors(&value)
        .map(|error| format!("{}: {error}", error.instance_path()))
        .collect())
}

fn check_block(
    schema: &Validator,
    label: Option<&Label>,
    language: &str,
    block: &str,
) -> Vec<String> {
    let label = match label {
        Some(Label::Skip) => return Vec::new(),
        Some(label) => label,
        None if shows_policy(block) => {
            return vec![format!(
                "policy example has no `{LABEL_PREFIX} ... -->` label above it"
            )];
        }
        None => return Vec::new(),
    };
    let policies = policies(language, block);
    if policies.is_empty() {
        return vec!["labeled block contains no policy JSON".to_owned()];
    }
    let mut problems = Vec::new();
    for policy in policies {
        match (label, schema_errors(schema, policy)) {
            (_, Err(problem)) => problems.push(problem),
            (Label::Valid, Ok(errors)) => problems.extend(errors),
            (Label::Invalid(expected), Ok(errors)) => {
                if !errors.iter().any(|error| error.contains(expected)) {
                    problems.push(format!(
                        "expected a schema error containing `{expected}`, got {errors:?}"
                    ));
                }
            }
            (Label::Skip, Ok(_)) => {}
        }
    }
    problems
}

/// Checks one Markdown document; returns the problems and how many labeled
/// blocks were validated (skipped ones excluded).
fn check_markdown(schema: &Validator, name: &str, markdown: &str) -> (Vec<String>, usize) {
    let mut problems = Vec::new();
    let mut checked = 0;
    let mut label: Option<(usize, Label)> = None;
    let mut lines = markdown.lines().enumerate();
    while let Some((index, line)) = lines.next() {
        if let Some((marker, length, info)) = fence(line) {
            let mut block = String::new();
            for (_, line) in lines.by_ref() {
                if fence(line)
                    .is_some_and(|(m, l, info)| m == marker && l >= length && info.is_empty())
                {
                    break;
                }
                block.push_str(line);
                block.push('\n');
            }
            let label = label.take().map(|(_, label)| label);
            if matches!(label, Some(Label::Valid | Label::Invalid(_))) {
                checked += 1;
            }
            problems.extend(
                check_block(schema, label.as_ref(), info, &block)
                    .into_iter()
                    .map(|problem| format!("{name}:{}: {problem}", index + 1)),
            );
            continue;
        }
        if line.trim().is_empty() {
            continue;
        }
        if let Some((at, _)) = label.take() {
            problems.push(format!(
                "{name}:{at}: label is not followed by a code block"
            ));
        }
        match parse_label(line) {
            Some(Ok(parsed)) => label = Some((index + 1, parsed)),
            Some(Err(problem)) => problems.push(format!("{name}:{}: {problem}", index + 1)),
            None => {}
        }
    }
    if let Some((at, _)) = label {
        problems.push(format!(
            "{name}:{at}: label is not followed by a code block"
        ));
    }
    (problems, checked)
}

fn collect_markdown(dir: &Path, recurse: bool, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap_or_else(|error| panic!("{}: {error}", dir.display())) {
        let path = entry.expect("read directory entry").path();
        if path.is_dir() {
            if recurse && path.file_name().is_some_and(|name| name != "target") {
                collect_markdown(&path, true, found);
            }
        } else if path.extension().is_some_and(|ext| ext == "md") {
            found.push(path);
        }
    }
}

fn policy_schema() -> Validator {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("policy.schema.json");
    let schema: Value = serde_json::from_slice(&fs::read(path).expect("read policy schema"))
        .expect("parse policy schema");
    jsonschema::validator_for(&schema).expect("compile policy schema")
}

#[test]
fn documented_policies_match_policy_schema() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut documents = Vec::new();
    collect_markdown(root, false, &mut documents);
    for dir in DOC_DIRS {
        collect_markdown(&root.join(dir), true, &mut documents);
    }
    documents.sort();

    let schema = policy_schema();
    let mut problems = Vec::new();
    let mut checked = 0;
    for path in documents {
        let name = path.strip_prefix(root).unwrap_or(&path).display();
        let markdown = fs::read_to_string(&path).unwrap_or_else(|error| panic!("{name}: {error}"));
        let (found, count) = check_markdown(&schema, &name.to_string(), &markdown);
        problems.extend(found);
        checked += count;
    }
    assert!(
        problems.is_empty(),
        "policy examples in the docs do not match policy.schema.json:\n{}\n\
         Remediation: fix the example or its label; see \"Policy JSON examples\" in \
         docs/contributing.md.",
        problems.join("\n")
    );
    assert!(checked > 0, "no labeled policy example was found");
}

const COMPLETE: &str = r#"{"per_tx_cap":"1","window_secs":60,"window_cap":"1","assets":["<SAC_ID>"],
"protocols":[],"recipients":["<A_G>","<B_G>"],"recipient_window_caps":[],"blocked_recipients":[],
"asset_caps":[],"allow_any_recipient":false,"active_from":0,"active_until":0,"paused":false,
"dms_grace_secs":0,"protocol_calls_per_window":0}"#;

fn problems(markdown: &str) -> Vec<String> {
    check_markdown(&policy_schema(), "doc.md", markdown).0
}

#[test]
fn valid_label_checks_json_blocks_and_config_arguments() {
    let label = "<!-- policy-json: valid -->";
    let json = format!("{label}\n\n```json\n{COMPLETE}\n```\n");
    let shell = format!("{label}\n```bash\nset_policy --config '{COMPLETE}'\n# done\n```\n");
    assert_eq!(problems(&json), Vec::<String>::new());
    assert_eq!(problems(&shell), Vec::<String>::new());

    for markdown in [json, shell] {
        let missing = problems(&markdown.replace("\"asset_caps\":[],", ""));
        assert_eq!(missing.len(), 1, "{missing:?}");
        assert!(missing[0].contains("asset_caps"), "{missing:?}");
        assert_eq!(
            problems(&markdown.replace("\"paused\":false", "...")).len(),
            1
        );
        assert!(problems(&markdown.replace("<A_G>", "<WHO>"))[0].contains("unknown placeholder"));
        assert_eq!(problems(&markdown.replace("<A_G>", "<B_G>")).len(), 1);
    }
}

#[test]
fn invalid_label_requires_the_expected_schema_error() {
    let broken = COMPLETE.replace("\"window_secs\":60", "\"window_secs\":0");
    let markdown = |expected: &str, policy: &str| {
        format!("<!-- policy-json: invalid: {expected} -->\n```json\n{policy}\n```\n")
    };
    assert_eq!(
        problems(&markdown("/window_secs", &broken)),
        Vec::<String>::new()
    );
    assert_eq!(problems(&markdown("/per_tx_cap", &broken)).len(), 1);
    assert_eq!(problems(&markdown("/window_secs", COMPLETE)).len(), 1);
}

#[test]
fn labels_are_required_and_well_formed() {
    let block = format!("```json\n{COMPLETE}\n```\n");
    assert!(problems(&block)[0].contains("no `<!-- policy-json:"));
    assert_eq!(
        problems("```bash\nset_policy --config '{ ... }'\n```\n").len(),
        1
    );
    let incomplete = "```json\n{\"allow_any_recipient\":false}\n```\n";
    assert_eq!(problems(incomplete).len(), 1);
    assert_eq!(problems("```json\n{\"ok\":true}\n```\n").len(), 0);

    let skipped = format!("<!-- policy-json: skip: old capture -->\n{block}");
    assert_eq!(problems(&skipped), Vec::<String>::new());
    for label in ["skip", "invalid", "vaild", "valid: extra"] {
        let markdown = format!("<!-- policy-json: {label} -->\n{block}");
        assert!(problems(&markdown)[0].contains("malformed label"));
    }
    let orphan = "<!-- policy-json: valid -->\n\nprose\n";
    assert!(problems(orphan)[0].contains("not followed by a code block"));
}
