//! Integration tests for path validation and URL rejection.

use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::tempdir;

fn bin() -> Command {
    Command::cargo_bin("secscan").unwrap()
}

#[test]
fn help_works() {
    bin()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("secscan"))
        .stdout(predicate::str::contains("secrets"));
}

#[test]
fn version_works() {
    bin()
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::str::contains("secscan"));
}

#[test]
fn rejects_https_url_for_secrets() {
    bin()
        .args(["secrets", "https://github.com/org/repo"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("secscan scans folders only"));
}

#[test]
fn rejects_http_url_for_web() {
    bin()
        .args(["web", "http://example.com/app"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("secscan scans folders only"));
}

#[test]
fn rejects_git_scheme() {
    bin()
        .args(["secrets", "git://github.com/org/repo.git"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("secscan scans folders only"));
}

#[test]
fn accepts_local_directory() {
    let dir = tempdir().unwrap();
    bin()
        .args(["secrets", dir.path().to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("No secrets found"));
}

#[test]
fn rejects_missing_path() {
    bin()
        .args(["secrets", "/tmp/secscan-does-not-exist-xyz"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("does not exist"));
}

#[test]
fn secrets_defaults_to_cwd() {
    let dir = tempdir().unwrap();
    bin()
        .current_dir(dir.path())
        .arg("secrets")
        .assert()
        .success();
}
