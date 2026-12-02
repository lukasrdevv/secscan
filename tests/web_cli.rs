//! CLI tests for `secscan web`.

use assert_cmd::Command;
use predicates::prelude::*;
use std::fs;
use tempfile::tempdir;

fn bin() -> Command {
    Command::cargo_bin("secscan").unwrap()
}

#[test]
fn grades_clean_project_a() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("readme.md"), "# app\n").unwrap();

    bin()
        .args(["web", dir.path().to_str().unwrap(), "--format", "table"])
        .assert()
        .success()
        .stdout(predicate::str::contains("grade"))
        .stdout(predicate::str::contains("No web-security issues found"));
}

#[test]
fn detects_cors_wildcard() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join("package.json"),
        r#"{"dependencies":{"express":"4.18.0"}}"#,
    )
    .unwrap();
    fs::write(
        dir.path().join("server.js"),
        "const cors = require('cors');\napp.use(cors({ origin: '*', credentials: true }));\n",
    )
    .unwrap();

    bin()
        .args([
            "web",
            dir.path().to_str().unwrap(),
            "--format",
            "json",
            "--fail-on",
            "high",
        ])
        .assert()
        .failure()
        .stdout(predicate::str::contains("web-cors-wildcard-credentials"))
        .stdout(predicate::str::contains("grade"));
}
