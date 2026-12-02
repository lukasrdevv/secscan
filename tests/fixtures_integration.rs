//! Integration tests against fixture projects.

use assert_cmd::Command;
use predicates::prelude::*;
use std::path::PathBuf;

fn bin() -> Command {
    Command::cargo_bin("secscan").unwrap()
}

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
}

#[test]
fn vulnerable_fixture_fails_secrets_and_web() {
    let root = fixture("vulnerable-next");

    bin()
        .args([
            "secrets",
            root.to_str().unwrap(),
            "--format",
            "json",
            "--fail-on",
            "high",
        ])
        .assert()
        .failure()
        .stdout(
            predicate::str::contains("aws-access-key")
                .or(predicate::str::contains("openai-api-key")),
        );

    bin()
        .args([
            "web",
            root.to_str().unwrap(),
            "--format",
            "json",
            "--fail-on",
            "high",
        ])
        .assert()
        .failure()
        .stdout(predicate::str::contains("grade"))
        .stdout(
            predicate::str::contains("web-cors-wildcard")
                .or(predicate::str::contains("web-csp-unsafe"))
                .or(predicate::str::contains("web-public-env-secret")),
        );
}

#[test]
fn clean_fixture_secrets_pass() {
    let root = fixture("clean-next");
    bin()
        .args(["secrets", root.to_str().unwrap(), "--format", "table"])
        .assert()
        .success()
        .stdout(predicate::str::contains("No secrets found"));
}

#[test]
fn clean_fixture_web_has_no_high_findings() {
    let root = fixture("clean-next");
    // May still emit low audit reminder — fail-on high should pass.
    bin()
        .args([
            "web",
            root.to_str().unwrap(),
            "--format",
            "json",
            "--fail-on",
            "high",
        ])
        .assert()
        .success();
}
