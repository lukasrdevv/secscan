//! Platform user config for the TUI (no secrets).

use crate::fixprompt::AiTool;
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ThemeMode {
    #[default]
    Auto,
    Dark,
    Light,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UserConfig {
    /// Set true after the first-run wizard completes.
    pub initialized: bool,
    pub default_folder: Option<PathBuf>,
    pub theme: ThemeMode,
    pub default_tool: AiTool,
}

impl Default for UserConfig {
    fn default() -> Self {
        Self {
            initialized: false,
            default_folder: None,
            theme: ThemeMode::Auto,
            default_tool: AiTool::Generic,
        }
    }
}

impl UserConfig {
    pub fn config_path() -> Option<PathBuf> {
        ProjectDirs::from("dev", "secscan", "secscan").map(|d| d.config_dir().join("config.toml"))
    }

    pub fn load_or_default() -> Self {
        let Some(path) = Self::config_path() else {
            return Self::default();
        };
        match fs::read_to_string(&path) {
            Ok(text) => toml::from_str(&text).unwrap_or_default(),
            Err(_) => Self::default(),
        }
    }

    pub fn save(&self) -> anyhow::Result<PathBuf> {
        let path = Self::config_path()
            .ok_or_else(|| anyhow::anyhow!("could not resolve config directory"))?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let text = toml::to_string_pretty(self)?;
        fs::write(&path, text)?;
        Ok(path)
    }
}

/// Short first-run / `secscan config` wizard (inquire).
pub fn run_wizard(suggested_root: Option<&Path>) -> anyhow::Result<UserConfig> {
    use inquire::{Confirm, Select, Text};

    println!("secscan setup\n");

    let default_path = suggested_root
        .map(|p| p.display().to_string())
        .or_else(|| {
            std::env::current_dir()
                .ok()
                .map(|p| p.display().to_string())
        })
        .unwrap_or_else(|| ".".into());

    let folder = Text::new("Default folder to scan:")
        .with_default(&default_path)
        .prompt()?;

    let theme_label = Select::new("Theme:", vec!["dark", "light", "auto"])
        .with_starting_cursor(2)
        .prompt()?;
    let theme = match theme_label {
        "dark" => ThemeMode::Dark,
        "light" => ThemeMode::Light,
        _ => ThemeMode::Auto,
    };

    let tool_label = Select::new(
        "Default fix-prompt tool:",
        vec!["cursor", "claude", "generic"],
    )
    .with_starting_cursor(2)
    .prompt()?;
    let default_tool = match tool_label {
        "cursor" => AiTool::Cursor,
        "claude" => AiTool::Claude,
        _ => AiTool::Generic,
    };

    let folder_path = PathBuf::from(folder.trim());
    let default_folder = if folder_path.is_dir() {
        Some(folder_path.canonicalize().unwrap_or(folder_path))
    } else {
        eprintln!("note: folder does not exist yet; keeping path as typed");
        Some(folder_path)
    };

    let cfg = UserConfig {
        initialized: true,
        default_folder,
        theme,
        default_tool,
    };

    if Confirm::new("Save config?").with_default(true).prompt()? {
        let path = cfg.save()?;
        println!("saved {}", path.display());
    }

    Ok(cfg)
}

// AiTool needs Serialize/Deserialize — check if it has them.
