//! `secscan ui` — full-screen terminal UI.

use crate::cli::UiArgs;
use crate::tui;
use std::path::Path;

pub fn run(args: &UiArgs, root: &Path) -> anyhow::Result<i32> {
    let _ = args;
    tui::run(root)
}
