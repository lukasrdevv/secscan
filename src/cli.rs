//! Command-line interface definitions.

use crate::fixprompt::AiTool;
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

    /// Never open the interactive TUI (for scripts).
    #[arg(long, global = true)]
    pub no_tui: bool,

    /// Prefer machine-readable JSON (disables the TUI when no subcommand).
    #[arg(long, global = true)]
    pub json: bool,

    /// Prefer SARIF (disables the TUI when no subcommand).
    #[arg(long, global = true)]
    pub sarif: bool,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Open the interactive terminal UI (default when stdout is a TTY).
    Ui(UiArgs),

    /// First-run / preferences wizard (theme, default folder, fix-prompt tool).
    Config(ConfigArgs),

    /// Scan a folder for leaked secrets and risky committed files.
    Secrets(SecretsArgs),

    /// Run static web-security checks against a project's source and config.
    Web(WebArgs),

    /// Print an offline AI fix prompt for a finding (or all findings).
    Fix(FixArgs),

    /// Write a starter `.secscan.toml` and an optional pre-commit hook.
    Init(InitArgs),

    /// List every built-in rule.
    Rules(RulesArgs),

    /// Explain a rule by id (description, severity, fix hint).
    Explain(ExplainArgs),
}

#[derive(Debug, Clone, Parser)]
pub struct UiArgs {
    /// Local folder to scan (default: current directory, or config default).
    #[arg(default_value = ".")]
    pub path: String,
}

#[derive(Debug, Clone, Parser)]
pub struct ConfigArgs {
    /// Re-run the setup wizard even if config already exists.
    #[arg(long)]
    pub force: bool,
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

    /// Print each finding followed by a copyable AI fix prompt.
    #[arg(long)]
    pub fix_prompts: bool,

    /// Prefixed opening line style for fix prompts.
    #[arg(long, value_enum, default_value_t = AiTool::Generic)]
    pub tool: AiTool,

    /// Copy the last printed fix prompt to the clipboard (local only).
    #[arg(long)]
    pub copy: bool,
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

    /// Print each finding followed by a copyable AI fix prompt.
    #[arg(long)]
    pub fix_prompts: bool,

    /// Prefixed opening line style for fix prompts.
    #[arg(long, value_enum, default_value_t = AiTool::Generic)]
    pub tool: AiTool,

    /// Copy the last printed fix prompt to the clipboard (local only).
    #[arg(long)]
    pub copy: bool,
}

#[derive(Debug, Clone, Parser)]
pub struct FixArgs {
    /// Finding id from the scan table (stable short hash). Omit with `--all`.
    pub finding_id: Option<String>,

    /// Local folder to scan (default: current directory).
    #[arg(long, default_value = ".")]
    pub path: String,

    /// Print prompts for every finding.
    #[arg(long)]
    pub all: bool,

    /// Write prompts to this Markdown file (implies `--all` when no id is given).
    #[arg(long, value_name = "FILE")]
    pub out: Option<PathBuf>,

    /// Combine findings of the same rule into one prompt with a location list.
    #[arg(long)]
    pub group: bool,

    /// Prefixed opening line style for fix prompts.
    #[arg(long, value_enum, default_value_t = AiTool::Generic)]
    pub tool: AiTool,

    /// Copy the printed prompt to the clipboard (local only).
    #[arg(long)]
    pub copy: bool,

    /// Include web findings (default: secrets + web).
    #[arg(long, value_enum, default_value_t = FixSource::All)]
    pub source: FixSource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum FixSource {
    #[default]
    All,
    Secrets,
    Web,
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
