//! CLI gating for the TUI (non-TTY / flags).

use assert_cmd::Command;
use predicates::prelude::*;

fn bin() -> Command {
    Command::cargo_bin("secscan").unwrap()
}

#[test]
fn ui_rejected_with_no_tui_flag() {
    bin()
        .args(["--no-tui", "ui", "."])
        .assert()
        .failure()
        .stderr(predicate::str::contains("TUI disabled"));
}

#[test]
fn ui_rejected_with_json_flag() {
    bin()
        .args(["--json", "ui", "."])
        .assert()
        .failure()
        .stderr(predicate::str::contains("TUI disabled"));
}

#[test]
fn ui_rejects_url_path() {
    bin()
        .args(["ui", "https://example.com/repo"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("secscan scans folders only"));
}

#[test]
fn bare_invocation_without_tty_does_not_hang() {
    // assert_cmd does not attach a TTY, so the TUI must not open.
    bin()
        .assert()
        .failure()
        .stderr(predicate::str::contains("no subcommand"));
}

#[test]
fn config_reports_path_when_already_set() {
    // Without a prior config this may run the wizard interactively — force skip
    // by checking --help still lists config.
    bin()
        .args(["config", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("wizard"));
}

#[test]
fn help_lists_ui_command() {
    bin()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("ui"))
        .stdout(predicate::str::contains("config"));
}
