//! `secscan init` — write config and optional pre-commit hook.

use crate::cli::InitArgs;
use crate::config::Config;
use std::path::Path;

const HOOK: &str = r#"#!/usr/bin/env bash
# secscan pre-commit hook — scans staged changes for secrets
set -euo pipefail
if ! command -v secscan >/dev/null 2>&1; then
  echo "secscan not found on PATH; skip or install: cargo install --path ." >&2
  exit 0
fi
secscan secrets --staged --fail-on high
"#;

pub fn run(args: &InitArgs, root: &Path) -> anyhow::Result<i32> {
    let dest = root.join(".secscan.toml");
    if dest.exists() {
        anyhow::bail!("{} already exists", dest.display());
    }
    Config::write_starter(&dest)?;
    println!("wrote {}", dest.display());

    if args.hook {
        install_hook(root)?;
    }
    Ok(0)
}

fn install_hook(root: &Path) -> anyhow::Result<()> {
    let hooks = root.join(".git").join("hooks");
    if !hooks.is_dir() {
        anyhow::bail!(
            "no .git/hooks directory at {} — init a git repo first or omit --hook",
            hooks.display()
        );
    }
    let path = hooks.join("pre-commit");
    if path.exists() {
        let existing = std::fs::read_to_string(&path)?;
        if existing.contains("secscan secrets --staged") {
            println!(
                "pre-commit hook already installs secscan ({})",
                path.display()
            );
            return Ok(());
        }
        anyhow::bail!(
            "{} already exists; merge the secscan call manually:\n  secscan secrets --staged --fail-on high",
            path.display()
        );
    }
    std::fs::write(&path, HOOK)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&path)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&path, perms)?;
    }
    println!("wrote {}", path.display());
    Ok(())
}
