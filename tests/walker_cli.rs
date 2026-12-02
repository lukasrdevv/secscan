//! CLI-level tests for walking and init.

use assert_cmd::Command;
use predicates::prelude::*;
use std::fs;
use tempfile::tempdir;

fn bin() -> Command {
    Command::cargo_bin("secscan").unwrap()
}

#[test]
fn secrets_counts_files() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("a.txt"), "hello").unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(dir.path().join("src/b.rs"), "fn main(){}").unwrap();
    fs::write(dir.path().join("blob.bin"), [0u8, 1, 2, 0]).unwrap();

    bin()
        .args(["secrets", dir.path().to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("No secrets found"));
}

#[test]
fn init_writes_config() {
    let dir = tempdir().unwrap();
    bin()
        .args(["init", dir.path().to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains(".secscan.toml"));

    let cfg = fs::read_to_string(dir.path().join(".secscan.toml")).unwrap();
    assert!(cfg.contains("[scan]"));
    assert!(cfg.contains("max_file_bytes"));
}

#[test]
fn init_refuses_overwrite() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join(".secscan.toml"), "[scan]\n").unwrap();
    bin()
        .args(["init", dir.path().to_str().unwrap()])
        .assert()
        .failure()
        .stderr(predicate::str::contains("already exists"));
}
