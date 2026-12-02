//! `secscan config` — TUI preferences wizard.

use crate::cli::ConfigArgs;
use crate::tui::{run_wizard, UserConfig};

pub fn run(args: &ConfigArgs) -> anyhow::Result<i32> {
    let existing = UserConfig::load_or_default();
    if existing.initialized && !args.force {
        println!(
            "config already set (theme={:?}, tool={:?}). Pass --force to re-run the wizard.",
            existing.theme, existing.default_tool
        );
        if let Some(path) = UserConfig::config_path() {
            println!("file: {}", path.display());
        }
        return Ok(0);
    }
    let _ = run_wizard(existing.default_folder.as_deref())?;
    Ok(0)
}
