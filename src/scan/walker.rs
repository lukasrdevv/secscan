//! Directory walker that respects `.gitignore` and skip globs.

use crate::config::Config;
use crate::scan::binary::looks_binary;
use ignore::WalkBuilder;
use std::path::{Path, PathBuf};

/// A text file discovered for scanning.
#[derive(Debug, Clone)]
pub struct ScanFile {
    /// Absolute path to the file.
    pub path: PathBuf,
    /// Path relative to the scan root (for reporting).
    pub relative: PathBuf,
    /// File size in bytes.
    pub size: u64,
}

/// Options controlling how the tree is walked.
#[derive(Debug, Clone)]
pub struct WalkOptions {
    pub max_file_bytes: u64,
    pub respect_gitignore: bool,
    pub skip_globs: Vec<String>,
}

impl WalkOptions {
    pub fn from_config(cfg: &Config) -> Self {
        Self {
            max_file_bytes: cfg.scan.max_file_bytes,
            respect_gitignore: cfg.scan.respect_gitignore,
            skip_globs: cfg.all_skip_globs(),
        }
    }
}

/// Collect scannable text files under `root`.
///
/// Skips binaries, oversized files, and paths matching skip globs.
/// Never modifies any file — read-only metadata + a small content sample for binary detection.
pub fn collect_files(root: &Path, opts: &WalkOptions) -> anyhow::Result<Vec<ScanFile>> {
    let mut builder = WalkBuilder::new(root);
    builder.hidden(false);
    builder.git_ignore(opts.respect_gitignore);
    builder.git_global(opts.respect_gitignore);
    builder.git_exclude(opts.respect_gitignore);
    builder.follow_links(false);
    // Honour .gitignore even when the scan root is not itself a git repo.
    builder.require_git(false);

    // Apply skip globs via ignore overrides (negated patterns = exclude).
    let mut overrides = ignore::overrides::OverrideBuilder::new(root);
    for glob in &opts.skip_globs {
        // Leading '!' excludes matching paths from the walk results.
        let pattern = if glob.starts_with('!') {
            glob.clone()
        } else {
            format!("!{glob}")
        };
        if let Err(err) = overrides.add(&pattern) {
            tracing::warn!(glob = %glob, %err, "skipping invalid skip glob");
        }
    }
    if let Ok(ov) = overrides.build() {
        builder.overrides(ov);
    }

    let mut files = Vec::new();
    for entry in builder.build() {
        let entry = match entry {
            Ok(e) => e,
            Err(err) => {
                tracing::warn!(%err, "walk error");
                continue;
            }
        };
        if !entry.file_type().map(|ft| ft.is_file()).unwrap_or(false) {
            continue;
        }
        let path = entry.path().to_path_buf();
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(err) => {
                tracing::warn!(path = %path.display(), %err, "stat failed");
                continue;
            }
        };
        let size = meta.len();
        if size > opts.max_file_bytes {
            tracing::debug!(path = %path.display(), size, "skip oversized file");
            continue;
        }
        match looks_binary(&path) {
            Ok(true) => {
                tracing::debug!(path = %path.display(), "skip binary file");
                continue;
            }
            Ok(false) => {}
            Err(err) => {
                tracing::warn!(path = %path.display(), %err, "binary check failed");
                continue;
            }
        }
        let relative = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
        files.push(ScanFile {
            path,
            relative,
            size,
        });
    }

    files.sort_by(|a, b| a.relative.cmp(&b.relative));
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    fn write(root: &Path, rel: &str, body: &str) {
        let p = root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, body).unwrap();
    }

    #[test]
    fn collects_text_skips_binary_and_huge() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write(root, "src/main.rs", "fn main() {}");
        write(root, "readme.md", "# hi");
        // binary
        fs::write(root.join("blob.bin"), [0u8, 1, 2, 3, 0, 5]).unwrap();
        // oversized
        let big = vec![b'a'; 2048];
        fs::write(root.join("big.txt"), &big).unwrap();

        let opts = WalkOptions {
            max_file_bytes: 1024,
            respect_gitignore: false,
            skip_globs: vec![],
        };
        let files = collect_files(root, &opts).unwrap();
        let names: Vec<_> = files
            .iter()
            .map(|f| f.relative.to_string_lossy().replace('\\', "/"))
            .collect();
        assert!(names.contains(&"src/main.rs".to_string()));
        assert!(names.contains(&"readme.md".to_string()));
        assert!(!names.iter().any(|n| n.contains("blob.bin")));
        assert!(!names.iter().any(|n| n.contains("big.txt")));
    }

    #[test]
    fn respects_skip_globs() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write(root, "src/app.js", "console.log(1)");
        write(root, "node_modules/pkg/index.js", "module.exports=1");
        write(root, "package-lock.json", "{}");

        let opts = WalkOptions {
            max_file_bytes: 1_000_000,
            respect_gitignore: false,
            skip_globs: vec!["**/node_modules/**".into(), "**/package-lock.json".into()],
        };
        let files = collect_files(root, &opts).unwrap();
        let names: Vec<_> = files
            .iter()
            .map(|f| f.relative.to_string_lossy().replace('\\', "/"))
            .collect();
        assert_eq!(names, vec!["src/app.js"]);
    }

    #[test]
    fn respects_gitignore_when_enabled() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        // ignore requires a git repo or .gitignore at root; WalkBuilder still
        // reads .gitignore files even without a repo when git_ignore is true.
        write(root, ".gitignore", "secret.env\n");
        write(root, "secret.env", "KEY=value");
        write(root, "ok.txt", "hello");

        let opts = WalkOptions {
            max_file_bytes: 1_000_000,
            respect_gitignore: true,
            skip_globs: vec![],
        };
        let files = collect_files(root, &opts).unwrap();
        let names: Vec<_> = files
            .iter()
            .map(|f| f.relative.to_string_lossy().replace('\\', "/"))
            .collect();
        assert!(names.contains(&"ok.txt".to_string()));
        assert!(!names.contains(&"secret.env".to_string()));
    }
}
