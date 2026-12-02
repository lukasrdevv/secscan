//! Tests for init / rules / explain.

use assert_cmd::Command;
use predicates::prelude::*;
use std::fs;
use std::process::Command as StdCommand;
use tempfile::tempdir;

fn bin() -> Command {
    Command::cargo_bin("secscan").unwrap()
}

#[test]
fn rules_lists_secrets_and_web() {
    bin()
        .arg("rules")
        .assert()
        .success()
        .stdout(predicate::str::contains("aws-access-key"))
        .stdout(predicate::str::contains("web-security-headers"));
}

#[test]
fn explain_known_rule() {
    bin()
        .args(["explain", "aws-access-key"])
        .assert()
        .success()
        .stdout(predicate::str::contains("severity"))
        .stdout(predicate::str::contains("fix"));
}

#[test]
fn explain_unknown_rule_fails() {
    bin()
        .args(["explain", "no-such-rule-xyz"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("unknown rule"));
}

#[test]
fn init_writes_hook_in_git_repo() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    assert!(StdCommand::new("git")
        .args(["init"])
        .current_dir(root)
        .status()
        .unwrap()
        .success());

    bin()
        .args(["init", root.to_str().unwrap(), "--hook"])
        .assert()
        .success()
        .stdout(predicate::str::contains(".secscan.toml"))
        .stdout(predicate::str::contains("pre-commit"));

    let hook = fs::read_to_string(root.join(".git/hooks/pre-commit")).unwrap();
    assert!(hook.contains("secscan secrets --staged"));
}
