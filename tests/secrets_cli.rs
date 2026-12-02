//! End-to-end tests for `secscan secrets`.

use assert_cmd::Command;
use predicates::prelude::*;
use std::fs;
use tempfile::tempdir;

fn bin() -> Command {
    Command::cargo_bin("secscan").unwrap()
}

#[test]
fn detects_planted_secret_and_fails() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join("leak.env"),
        "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n",
    )
    .unwrap();

    bin()
        .args([
            "secrets",
            dir.path().to_str().unwrap(),
            "--format",
            "json",
            "--fail-on",
            "high",
        ])
        .assert()
        .failure()
        .stdout(predicate::str::contains("aws-access-key"))
        .stdout(predicate::str::contains("AKIA"))
        .stdout(predicate::str::contains("finding_count"));
}

#[test]
fn clean_project_passes() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("readme.md"), "# hello\n").unwrap();
    fs::write(dir.path().join("app.js"), "console.log('ok');\n").unwrap();

    bin()
        .args(["secrets", dir.path().to_str().unwrap(), "--format", "table"])
        .assert()
        .success()
        .stdout(predicate::str::contains("No secrets found"));
}

#[test]
fn baseline_suppresses_finding() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join("leak.env"),
        "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n",
    )
    .unwrap();

    // Capture JSON findings (exit code may be non-zero due to --fail-on).
    let output = bin()
        .args([
            "secrets",
            dir.path().to_str().unwrap(),
            "--format",
            "json",
            "--fail-on",
            "high",
        ])
        .output()
        .unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let findings = parsed["findings"].as_array().unwrap();
    assert!(!findings.is_empty());

    let baseline = serde_json::json!({
        "version": 1,
        "findings": findings.iter().map(|f| serde_json::json!({
            "rule_id": f["rule_id"],
            "file": f["file"].as_str().unwrap().replace('\\', "/"),
            "line": f["line"],
            "masked": f["masked"],
        })).collect::<Vec<_>>()
    });
    let baseline_path = dir.path().join("baseline.json");
    fs::write(
        &baseline_path,
        serde_json::to_string_pretty(&baseline).unwrap(),
    )
    .unwrap();

    bin()
        .args([
            "secrets",
            dir.path().to_str().unwrap(),
            "--format",
            "table",
            "--baseline",
            baseline_path.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("No secrets found"));
}

#[test]
fn sarif_output_is_valid_json() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join("leak.env"),
        "OPENAI_API_KEY=sk-abcdefghijklmnopqrstuvwxyz12\n",
    )
    .unwrap();

    let output = bin()
        .args([
            "secrets",
            dir.path().to_str().unwrap(),
            "--format",
            "sarif",
            "--fail-on",
            "low",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    let v: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["version"], "2.1.0");
    assert!(!v["runs"][0]["results"].as_array().unwrap().is_empty());
}

#[test]
fn allowlist_skips_fixtures() {
    let dir = tempdir().unwrap();
    fs::create_dir_all(dir.path().join("fixtures")).unwrap();
    fs::write(
        dir.path().join("fixtures/aws.env"),
        "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n",
    )
    .unwrap();
    fs::write(
        dir.path().join(".secscan.toml"),
        "[allowlist]\npaths = [\"**/fixtures/**\"]\n",
    )
    .unwrap();

    bin()
        .args(["secrets", dir.path().to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("No secrets found"));
}

#[test]
fn never_prints_full_secret_in_table() {
    let dir = tempdir().unwrap();
    let secret = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef1234";
    fs::write(dir.path().join("t.env"), format!("TOKEN={secret}\n")).unwrap();

    let output = bin()
        .args(["secrets", dir.path().to_str().unwrap(), "--format", "table"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stdout.contains(secret), "stdout leaked secret:\n{stdout}");
    assert!(!stderr.contains(secret), "stderr leaked secret:\n{stderr}");
    assert!(stdout.contains("ghp_"));
}
