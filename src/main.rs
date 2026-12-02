//! secscan binary entry point.

use anyhow::Context;
use clap::Parser;
use owo_colors::OwoColorize;
use secscan::cli::{Cli, Commands};
use secscan::commands;
use secscan::tui;
use secscan::validate_scan_path;
use tracing_subscriber::EnvFilter;

fn main() {
    match run() {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            eprintln!("{} {err:#}", "error:".red().bold());
            std::process::exit(1);
        }
    }
}

fn run() -> anyhow::Result<i32> {
    let cli = Cli::parse();
    init_tracing(cli.verbose);

    match cli.command {
        None => {
            if tui::should_open_tui(cli.no_tui, cli.json, cli.sarif) {
                let path = validate_scan_path(".")
                    .with_context(|| "invalid scan path '.'")?;
                commands::ui::run(&secscan::cli::UiArgs { path: ".".into() }, &path)
            } else {
                anyhow::bail!(
                    "no subcommand given. Use `secscan ui` in a terminal, or \
                     `secscan secrets|web|fix|…` for scripts (add --no-tui to force)."
                );
            }
        }
        Some(Commands::Ui(args)) => {
            let path = validate_scan_path(&args.path)
                .with_context(|| format!("invalid scan path '{}'", args.path))?;
            if !tui::should_open_tui(cli.no_tui, cli.json, cli.sarif) {
                anyhow::bail!(
                    "TUI disabled (non-TTY stdout, --no-tui, --json, or --sarif). \
                     Use `secscan secrets` / `secscan web` instead."
                );
            }
            commands::ui::run(&args, &path)
        }
        Some(Commands::Config(args)) => commands::config_cmd::run(&args),
        Some(Commands::Secrets(args)) => {
            let path = validate_scan_path(&args.path)
                .with_context(|| format!("invalid scan path '{}'", args.path))?;
            commands::secrets::run(&args, &path)
        }
        Some(Commands::Web(args)) => {
            let path = validate_scan_path(&args.path)
                .with_context(|| format!("invalid scan path '{}'", args.path))?;
            commands::web::run(&args, &path)
        }
        Some(Commands::Init(args)) => {
            let path = validate_scan_path(&args.path)
                .with_context(|| format!("invalid init path '{}'", args.path))?;
            commands::init::run(&args, &path)
        }
        Some(Commands::Fix(args)) => {
            let path = validate_scan_path(&args.path)
                .with_context(|| format!("invalid scan path '{}'", args.path))?;
            commands::fix::run(&args, &path)
        }
        Some(Commands::Rules(args)) => commands::rules::run(&args),
        Some(Commands::Explain(args)) => commands::explain::run(&args),
    }
}

fn init_tracing(verbose: u8) {
    let level = match verbose {
        0 => "warn",
        1 => "info",
        2 => "debug",
        _ => "trace",
    };
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}
