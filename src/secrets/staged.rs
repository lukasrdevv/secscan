//! Scan git index (staged) changes for pre-commit hooks.

use crate::secrets::engine::scan_content;
use crate::secrets::rules::RuleSet;
use crate::secrets::SecretHit;
use git2::{DiffOptions, Repository};
use std::path::Path;

/// Scan blobs currently staged in the index versus HEAD (or empty tree).
pub fn scan_staged(repo_path: &Path, rules: &RuleSet) -> anyhow::Result<Vec<SecretHit>> {
    let repo = Repository::open(repo_path)
        .map_err(|e| anyhow::anyhow!("--staged requires a git repository: {e}"))?;

    let head_tree = match repo.head() {
        Ok(head) => Some(head.peel_to_tree()?),
        Err(_) => None, // unborn branch
    };

    let mut opts = DiffOptions::new();
    opts.ignore_submodules(true);
    let diff = repo.diff_tree_to_index(head_tree.as_ref(), None, Some(&mut opts))?;

    let mut hits = Vec::new();
    let deltas: Vec<_> = diff.deltas().collect();
    for (idx, delta) in deltas.iter().enumerate() {
        let path = delta
            .new_file()
            .path()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| Path::new("<unknown>").to_path_buf());

        // Prefer reading the staged blob from the index.
        let index = repo.index()?;
        let path_str = path.to_string_lossy();
        let content = if let Some(entry) = index.get_path(Path::new(path_str.as_ref()), 0) {
            match repo.find_blob(entry.id) {
                Ok(blob) if !blob.is_binary() => {
                    String::from_utf8_lossy(blob.content()).into_owned()
                }
                _ => continue,
            }
        } else {
            // Fall back to patch additions
            let patch = match git2::Patch::from_diff(&diff, idx) {
                Ok(Some(p)) => p,
                _ => continue,
            };
            let mut added = String::new();
            for h in 0..patch.num_hunks() {
                let lines = patch.num_lines_in_hunk(h)?;
                for l in 0..lines {
                    let line = patch.line_in_hunk(h, l)?;
                    if line.origin() == '+' {
                        added.push_str(std::str::from_utf8(line.content()).unwrap_or(""));
                    }
                }
            }
            added
        };

        if content.is_empty() {
            continue;
        }
        hits.extend(scan_content(rules, &path, &content));
    }

    Ok(hits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::load_builtin_rules;
    use std::fs;
    use std::process::Command;
    use tempfile::tempdir;

    fn git(cwd: &Path, args: &[&str]) {
        let status = Command::new("git")
            .args(args)
            .current_dir(cwd)
            .env("GIT_AUTHOR_NAME", "Secscan Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Secscan Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?} failed");
    }

    #[test]
    fn finds_secret_in_staged_file() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        git(root, &["init"]);
        git(root, &["config", "user.email", "test@example.com"]);
        git(root, &["config", "user.name", "Secscan Test"]);
        fs::write(root.join("ok.txt"), "hello\n").unwrap();
        git(root, &["add", "ok.txt"]);
        git(root, &["commit", "-m", "init"]);

        fs::write(
            root.join("staged.env"),
            "OPENAI_API_KEY=sk-abcdefghijklmnopqrstuvwxyz12\n",
        )
        .unwrap();
        git(root, &["add", "staged.env"]);
        // Not committed — only staged

        let rules = load_builtin_rules().unwrap();
        let hits = scan_staged(root, &rules).unwrap();
        assert!(
            hits.iter().any(|h| h.rule_id == "openai-api-key"),
            "staged hits: {hits:?}"
        );
    }
}
