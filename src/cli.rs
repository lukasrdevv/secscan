//! Command-line interface definitions.

use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

/// Offline secret and web-security scanner for local project folders.
///
/// secscan never makes network requests. Pass a local folder path — URLs are rejected.
#[derive(Debug, Parser)]
#[command(
    name = "secscan",
    version,
    about = "Scan local folders for leaked secrets and web-security misconfigurations",
    long_about = "secscan is an offline, read-only security scanner.\n\
                  It accepts local filesystem paths only — never URLs — and never \
                  contacts the network."
)]
pub struct Cli {
    /// Increase logging verbosity (-v, -vv).
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    pub verbose: u8,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Scan a folder for leaked secrets and risky committed files.
    Secrets(SecretsArgs),

    /// Run static web-security checks against a project's source and config.
    Web(WebArgs),

    /// Write a starter `.secscan.toml` and an optional pre-commit hook.
    Init(InitArgs),

    /// List every built-in rule.
    Rules(RulesArgs),

    /// Explain a rule by id (description, severity, fix hint).
    Explain(ExplainArgs),
}

#[derive(Debug, Clone, Parser)]
pub struct SecretsArgs {
    /// Local folder to scan (default: current directory). URLs are rejected.
    #[arg(default_value = ".")]
    pub path: String,

    /// Also scan every commit diff in git history.
    #[arg(long)]
    pub history: bool,

    /// Scan only staged changes (for pre-commit hooks).
    #[arg(long)]
    pub staged: bool,

    /// Baseline file of previously accepted findings to suppress.
    #[arg(long, value_name = "FILE")]
    pub baseline: Option<PathBuf>,

    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
    pub format: OutputFormat,

    /// Exit non-zero when findings at or above this severity are present.
    #[arg(long, value_enum, default_value_t = FailOn::High)]
    pub fail_on: FailOn,
}

#[derive(Debug, Clone, Parser)]
pub struct WebArgs {
    /// Local folder to scan (default: current directory). URLs are rejected.
    #[arg(default_value = ".")]
    pub path: String,

    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
    pub format: OutputFormat,

    /// Exit non-zero when findings at or above this severity are present.
    #[arg(long, value_enum, default_value_t = FailOn::High)]
    pub fail_on: FailOn,
}

#[derive(Debug, Clone, Parser)]
pub struct InitArgs {
    /// Directory to initialize (default: current directory).
    #[arg(default_value = ".")]
    pub path: String,

    /// Also install a pre-commit hook under `.git/hooks/pre-commit`.
    #[arg(long)]
    pub hook: bool,
}

#[derive(Debug, Clone, Parser)]
pub struct RulesArgs {
    /// Filter by category: secrets or web.
    #[arg(long, value_enum)]
    pub category: Option<RuleCategory>,
}

#[derive(Debug, Clone, Parser)]
pub struct ExplainArgs {
    /// Rule identifier, e.g. `aws-access-key` or `web-missing-csp`.
    pub rule_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum OutputFormat {
    #[default]
    Table,
    Json,
    Sarif,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, ValueEnum, Default)]
pub enum FailOn {
    Low,
    Medium,
    #[default]
    High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RuleCategory {
    Secrets,
    Web,
}
