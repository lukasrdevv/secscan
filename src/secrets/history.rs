//! Scan every commit diff in a local git repository (offline).

use crate::secrets::engine::scan_content;
use crate::secrets::rules::RuleSet;
use crate::secrets::SecretHit;
use git2::{DiffFindOptions, DiffOptions, Oid, Repository};
use std::path::{Path, PathBuf};

/// Scan added lines across all commits reachable from HEAD.
pub fn scan_history(repo_path: &Path, rules: &RuleSet) -> anyhow::Result<Vec<SecretHit>> {
    let repo = Repository::open(repo_path)
        .map_err(|e| anyhow::anyhow!("--history requires a git repository: {e}"))?;

    let mut revwalk = repo.revwalk()?;
    revwalk.push_head()?;
    revwalk.set_sorting(git2::Sort::TIME)?;

    let mut hits = Vec::new();
    for oid in revwalk {
        let oid = oid?;
        match scan_commit(&repo, oid, rules) {
            Ok(mut commit_hits) => hits.append(&mut commit_hits),
            Err(err) => {
                tracing::warn!(commit = %oid, %err, "skipping commit");
            }
        }
    }
    Ok(hits)
}

fn scan_commit(repo: &Repository, oid: Oid, rules: &RuleSet) -> anyhow::Result<Vec<SecretHit>> {
    let commit = repo.find_commit(oid)?;
    let commit_tree = commit.tree()?;
    let parent_tree = if commit.parent_count() > 0 {
        Some(commit.parent(0)?.tree()?)
    } else {
        None
    };

    let mut opts = DiffOptions::new();
    opts.ignore_submodules(true);
    let mut diff =
        repo.diff_tree_to_tree(parent_tree.as_ref(), Some(&commit_tree), Some(&mut opts))?;
    let mut find_opts = DiffFindOptions::new();
    find_opts.renames(true);
    let _ = diff.find_similar(Some(&mut find_opts));

    let author = commit.author();
    let author_name = author.name().unwrap_or("unknown").to_string();
    let date = format_git_time(commit.time().seconds());
    let commit_id = oid.to_string();
    let short = commit_id[..commit_id.len().min(12)].to_string();

    let mut hits = Vec::new();
    let n = diff.deltas().len();
    for idx in 0..n {
        let delta = diff.get_delta(idx).expect("delta index in range");
        let path = delta
            .new_file()
            .path()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("<unknown>"));

        let patch = match git2::Patch::from_diff(&diff, idx) {
            Ok(Some(p)) => p,
            _ => continue,
        };

        let mut added = String::new();
        let hunks = patch.num_hunks();
        for h in 0..hunks {
            let lines = patch.num_lines_in_hunk(h)?;
            for l in 0..lines {
                let line = patch.line_in_hunk(h, l)?;
                if line.origin() == '+' {
                    added.push_str(std::str::from_utf8(line.content()).unwrap_or(""));
                }
            }
        }
        if added.is_empty() {
            continue;
        }

        let mut found = scan_content(rules, &path, &added);
        for hit in &mut found {
            hit.commit = Some(short.clone());
            hit.author = Some(author_name.clone());
            hit.date = Some(date.clone());
        }
        hits.extend(found);
    }

    Ok(hits)
}

/// Format git author/committer time as UTC `YYYY-MM-DD HH:MM:SS`.
fn format_git_time(seconds: i64) -> String {
    // Civil date from Unix timestamp without pulling in chrono.
    // Algorithm from civil_from_days (Howard Hinnant).
    let z = seconds.div_euclid(86400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    let tod = seconds.rem_euclid(86400) as u32;
    let hh = tod / 3600;
    let mm = (tod % 3600) / 60;
    let ss = tod % 60;
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02} UTC")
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
    fn finds_secret_in_commit_history() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        git(root, &["init"]);
        git(root, &["config", "user.email", "test@example.com"]);
        git(root, &["config", "user.name", "Secscan Test"]);
        fs::write(root.join("ok.txt"), "hello\n").unwrap();
        git(root, &["add", "ok.txt"]);
        git(root, &["commit", "-m", "init"]);

        fs::write(
            root.join("leak.env"),
            "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n",
        )
        .unwrap();
        git(root, &["add", "leak.env"]);
        git(root, &["commit", "-m", "add leak"]);

        // Remove from working tree but keep in history
        git(root, &["rm", "leak.env"]);
        git(root, &["commit", "-m", "remove leak"]);

        let rules = load_builtin_rules().unwrap();
        let hits = scan_history(root, &rules).unwrap();
        assert!(
            hits.iter().any(|h| h.rule_id == "aws-access-key"),
            "history hits: {hits:?}"
        );
        assert!(hits.iter().any(|h| h.commit.is_some()));
        assert!(hits
            .iter()
            .any(|h| h.author.as_deref() == Some("Secscan Test")));
        assert!(hits
            .iter()
            .any(|h| h.date.as_ref().is_some_and(|d| d.contains("UTC"))));
    }

    #[test]
    fn format_known_epoch() {
        // 2020-01-01 00:00:00 UTC
        assert_eq!(format_git_time(1_577_836_800), "2020-01-01 00:00:00 UTC");
    }
}
