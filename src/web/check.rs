//! Shared check trait and finding types for web rules.

use crate::severity::Severity;
use crate::web::stack::Stack;
use serde::Serialize;
use std::path::{Path, PathBuf};

/// One web-security finding.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct WebFinding {
    pub rule_id: String,
    pub severity: Severity,
    pub file: PathBuf,
    pub line: usize,
    pub title: String,
    pub why: String,
    pub fix: String,
}

impl WebFinding {
    pub fn new(
        rule_id: impl Into<String>,
        severity: Severity,
        file: impl Into<PathBuf>,
        line: usize,
        title: impl Into<String>,
        why: impl Into<String>,
        fix: impl Into<String>,
    ) -> Self {
        Self {
            rule_id: rule_id.into(),
            severity,
            file: file.into(),
            line: line.max(1),
            title: title.into(),
            why: why.into(),
            fix: fix.into(),
        }
    }
}

/// Read-only context passed to each check.
pub struct CheckContext<'a> {
    pub root: &'a Path,
    pub stack: &'a Stack,
    /// Relative paths of text files already discovered by the walker.
    pub files: &'a [PathBuf],
}

impl CheckContext<'_> {
    pub fn read_relative(&self, rel: &Path) -> anyhow::Result<String> {
        let path = self.root.join(rel);
        Ok(std::fs::read_to_string(path)?)
    }

    pub fn files_with_suffixes<'b>(
        &'b self,
        suffixes: &'b [&str],
    ) -> impl Iterator<Item = &'b PathBuf> + 'b {
        self.files.iter().filter(move |p| {
            let s = p.to_string_lossy().to_ascii_lowercase();
            suffixes.iter().any(|suf| s.ends_with(suf))
        })
    }

    pub fn find_first(&self, names: &[&str]) -> Option<PathBuf> {
        for name in names {
            let p = self.root.join(name);
            if p.exists() {
                return Some(PathBuf::from(*name));
            }
        }
        // Also search discovered relative paths for basename matches.
        for f in self.files {
            if let Some(base) = f.file_name().and_then(|s| s.to_str()) {
                if names.contains(&base) {
                    return Some(f.clone());
                }
            }
        }
        None
    }
}

/// A single web security check. Contributors add a new rule as one file
/// implementing this trait and register it in `checks::all_checks()`.
pub trait Check: Send + Sync {
    fn id(&self) -> &'static str;
    fn name(&self) -> &'static str;
    fn description(&self) -> &'static str;
    fn run(&self, ctx: &CheckContext<'_>) -> anyhow::Result<Vec<WebFinding>>;
}
