//! CLI tests for --history and --staged.

use assert_cmd::Command;
use predicates::prelude::*;
use std::fs;
use std::process::Command as StdCommand;
use tempfile::tempdir;

fn bin() -> Command {
    Command::cargo_bin("secscan").unwrap()
}

fn git(cwd: &std::path::Path, args: &[&str]) {
    let status = StdCommand::new("git")
        .args(args)
        .current_dir(cwd)
        .env("GIT_AUTHOR_NAME", "Secscan Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Secscan Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .status()
        .unwrap();
    assert!(status.success(), "git {args:?} failed");
}

#[test]
fn history_finds_removed_secret() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    git(root, &["init"]);
    git(root, &["config", "user.email", "test@example.com"]);
    git(root, &["config", "user.name", "Secscan Test"]);
    fs::write(root.join("ok.txt"), "hello\n").unwrap();
    git(root, &["add", "ok.txt"]);
    git(root, &["commit", "-m", "init"]);
    fs::write(
        root.join("leak.env"),
        "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n",
    )
    .unwrap();
    git(root, &["add", "leak.env"]);
    git(root, &["commit", "-m", "leak"]);
    git(root, &["rm", "leak.env"]);
    git(root, &["commit", "-m", "clean"]);

    bin()
        .args([
            "secrets",
            root.to_str().unwrap(),
            "--history",
            "--format",
            "json",
        ])
        .assert()
        .failure()
        .stdout(predicate::str::contains("aws-access-key"))
        .stdout(predicate::str::contains("commit"));
}

#[test]
fn staged_finds_index_secret() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    git(root, &["init"]);
    git(root, &["config", "user.email", "test@example.com"]);
    git(root, &["config", "user.name", "Secscan Test"]);
    fs::write(root.join("ok.txt"), "hello\n").unwrap();
    git(root, &["add", "ok.txt"]);
    git(root, &["commit", "-m", "init"]);
    fs::write(
        root.join("staged.env"),
        "OPENAI_API_KEY=sk-abcdefghijklmnopqrstuvwxyz12\n",
    )
    .unwrap();
    git(root, &["add", "staged.env"]);

    bin()
        .args([
            "secrets",
            root.to_str().unwrap(),
            "--staged",
            "--format",
            "json",
        ])
        .assert()
        .failure()
        .stdout(predicate::str::contains("openai-api-key"));
}
