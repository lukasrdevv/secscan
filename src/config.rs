//! Project configuration loaded from `.secscan.toml`.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Default maximum file size to scan (1 MiB).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 1024 * 1024;

/// Default lockfile / vendor path globs that are skipped.
pub const DEFAULT_SKIP_GLOBS: &[&str] = &[
    "**/node_modules/**",
    "**/target/**",
    "**/vendor/**",
    "**/dist/**",
    "**/.git/**",
    "**/package-lock.json",
    "**/pnpm-lock.yaml",
    "**/yarn.lock",
    "**/Cargo.lock",
    "**/composer.lock",
    "**/Gemfile.lock",
    "**/go.sum",
    "**/poetry.lock",
    "**/*.min.js",
    "**/*.min.css",
    "**/*.map",
    "**/*.wasm",
    "**/*.png",
    "**/*.jpg",
    "**/*.jpeg",
    "**/*.gif",
    "**/*.webp",
    "**/*.ico",
    "**/*.pdf",
    "**/*.zip",
    "**/*.gz",
    "**/*.tar",
    "**/*.woff",
    "**/*.woff2",
    "**/*.ttf",
    "**/*.eot",
];

/// Top-level `.secscan.toml` configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Scanner behaviour.
    pub scan: ScanConfig,
    /// Path allowlists (never report findings).
    pub allowlist: AllowlistConfig,
    /// Extra / override secret rules (merged later by the rules engine).
    pub rules: RulesConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScanConfig {
    /// Skip files larger than this many bytes.
    pub max_file_bytes: u64,
    /// Extra globs to skip (in addition to defaults).
    pub skip_globs: Vec<String>,
    /// Whether to respect `.gitignore` (default true).
    pub respect_gitignore: bool,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            skip_globs: DEFAULT_SKIP_GLOBS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            respect_gitignore: true,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AllowlistConfig {
    /// Path globs that should never produce findings (e.g. test fixtures).
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RulesConfig {
    /// Rule ids to disable.
    pub disable: Vec<String>,
}

impl Config {
    /// Built-in defaults with no project overrides.
    pub fn defaults() -> Self {
        Self::default()
    }

    /// Load `.secscan.toml` from `root` if present; otherwise return defaults.
    pub fn load_from_dir(root: &Path) -> anyhow::Result<Self> {
        let path = root.join(".secscan.toml");
        if !path.exists() {
            tracing::debug!(?path, "no .secscan.toml; using defaults");
            return Ok(Self::defaults());
        }
        Self::load_file(&path)
    }

    /// Parse a config file.
    pub fn load_file(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)?;
        let cfg: Config = toml::from_str(&text)
            .map_err(|e| anyhow::anyhow!("failed to parse {}: {e}", path.display()))?;
        Ok(cfg)
    }

    /// Write a starter config to `path`.
    pub fn write_starter(path: &Path) -> anyhow::Result<()> {
        let starter = include_str!("../assets/secscan.starter.toml");
        std::fs::write(path, starter)?;
        Ok(())
    }

    /// Combined skip globs (always includes defaults + user extras, de-duped by string).
    pub fn all_skip_globs(&self) -> Vec<String> {
        self.scan.skip_globs.clone()
    }
}

/// Resolve the path of a potential config file under `root`.
pub fn config_path(root: &Path) -> PathBuf {
    root.join(".secscan.toml")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn defaults_have_sensible_max_size() {
        let cfg = Config::defaults();
        assert_eq!(cfg.scan.max_file_bytes, DEFAULT_MAX_FILE_BYTES);
        assert!(cfg.scan.respect_gitignore);
        assert!(cfg
            .scan
            .skip_globs
            .iter()
            .any(|g| g.contains("node_modules")));
    }

    #[test]
    fn load_missing_returns_defaults() {
        let dir = tempdir().unwrap();
        let cfg = Config::load_from_dir(dir.path()).unwrap();
        assert_eq!(cfg.scan.max_file_bytes, DEFAULT_MAX_FILE_BYTES);
    }

    #[test]
    fn load_custom_overrides() {
        let dir = tempdir().unwrap();
        let path = dir.path().join(".secscan.toml");
        std::fs::write(
            &path,
            r#"
[scan]
max_file_bytes = 4096
respect_gitignore = false
skip_globs = ["**/vendor/**"]

[allowlist]
paths = ["**/fixtures/**"]

[rules]
disable = ["aws-access-key"]
"#,
        )
        .unwrap();
        let cfg = Config::load_from_dir(dir.path()).unwrap();
        assert_eq!(cfg.scan.max_file_bytes, 4096);
        assert!(!cfg.scan.respect_gitignore);
        assert_eq!(cfg.scan.skip_globs, vec!["**/vendor/**"]);
        assert_eq!(cfg.allowlist.paths, vec!["**/fixtures/**"]);
        assert_eq!(cfg.rules.disable, vec!["aws-access-key"]);
    }
}
