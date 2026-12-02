//! Flag risky filenames that should not be committed.

use crate::fixprompt::{finding_id, secret_rule_meta};
use crate::secrets::SecretHit;
use crate::severity::Severity;
use ignore::WalkBuilder;
use std::path::{Path, PathBuf};

/// Patterns that are always suspicious when present in the scanned tree
/// (relative path, forward-slash normalised).
fn is_risky_name(rel: &str) -> Option<(&'static str, Severity, &'static str)> {
    let name = Path::new(rel)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let rel_lower = rel.to_ascii_lowercase();

    // Secret-looking files inside public build folders (most specific first)
    let in_public = rel_lower.contains("/public/")
        || rel_lower.starts_with("public/")
        || rel_lower.contains("/dist/")
        || rel_lower.starts_with("dist/")
        || rel_lower.contains("/.next/static/")
        || rel_lower.starts_with(".next/static/");
    if in_public {
        let secretish = name.contains("secret")
            || name.contains("credential")
            || name.contains("private")
            || name.ends_with(".env")
            || name.ends_with(".pem")
            || name.ends_with(".key")
            || name == "id_rsa"
            || name.ends_with(".p12");
        if secretish {
            return Some((
                "risky-public-secret-file",
                Severity::Critical,
                "Secret-looking files must not ship in public/dist/.next static output.",
            ));
        }
    }

    if name == "id_rsa"
        || name == "id_dsa"
        || name == "id_ecdsa"
        || name == "id_ed25519"
        || name.starts_with("id_rsa")
    {
        return Some((
            "risky-ssh-key",
            Severity::Critical,
            "Private SSH keys must never be committed. Remove the file, rotate the key, and add it to .gitignore.",
        ));
    }
    if name.ends_with(".pem")
        || name.ends_with(".p12")
        || name.ends_with(".pfx")
        || name.ends_with(".key")
    {
        return Some((
            "risky-key-material",
            Severity::Critical,
            "Certificate/key material belongs in a secret store, not the repository.",
        ));
    }
    if name == "credentials.json"
        || name == "service-account.json"
        || name == "gcloud-service-account.json"
    {
        return Some((
            "risky-credentials-json",
            Severity::Critical,
            "Cloud credential JSON files should not be committed. Revoke and store outside git.",
        ));
    }
    // .env* files (but not .env.example / .env.sample which are templates)
    if (name == ".env" || name.starts_with(".env."))
        && !name.contains("example")
        && !name.contains("sample")
        && !name.contains("template")
        && name != ".env.dist"
    {
        // Placeholder: severity/id refined by caller based on git tracking.
        return Some((
            "risky-dotenv",
            Severity::Medium,
            "Commit only `.env.example` with placeholders. Real `.env` files should be gitignored.",
        ));
    }

    None
}

/// True when `relative` is present in the repository index.
fn is_tracked_in_git(root: &Path, relative: &Path) -> bool {
    let Ok(repo) = git2::Repository::open(root) else {
        return false;
    };
    let Ok(index) = repo.index() else {
        return false;
    };
    let rel = relative.to_string_lossy().replace('\\', "/");
    index.get_path(Path::new(&rel), 0).is_some()
}

fn resolve_dotenv_rule(tracked: bool) -> (&'static str, Severity, &'static str) {
    if tracked {
        (
            "risky-dotenv-tracked",
            Severity::High,
            "Remove the tracked `.env` from git (`git rm --cached`), add it to `.gitignore`, and keep only `.env.example`.",
        )
    } else {
        (
            "risky-dotenv",
            Severity::Medium,
            "Add `.env` to `.gitignore` and commit only `.env.example` with empty placeholders.",
        )
    }
}

/// Inspect a relative path and optionally emit a risky-file finding.
///
/// When `tracked_unignored` is `Some(false)`, `.env*` findings are skipped
/// (file is gitignored). Other risky names are always reported if present on disk.
///
/// `tracked` selects between the medium (unignored) and high (git-tracked) `.env` rules.
pub fn check_path(relative: &Path, tracked_unignored: Option<bool>) -> Option<SecretHit> {
    check_path_inner(relative, tracked_unignored, false)
}

fn check_path_inner(
    relative: &Path,
    tracked_unignored: Option<bool>,
    tracked: bool,
) -> Option<SecretHit> {
    let rel = relative.to_string_lossy().replace('\\', "/");
    let (mut rule_id, mut severity, mut fix) = is_risky_name(&rel)?;

    if rule_id == "risky-dotenv" {
        if tracked_unignored == Some(false) {
            return None;
        }
        let (id, sev, f) = resolve_dotenv_rule(tracked);
        rule_id = id;
        severity = sev;
        fix = f;
    }

    let name = Path::new(&rel)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&rel);

    let meta = secret_rule_meta(rule_id);
    let (what_is_wrong, why_it_matters, fix_prompt_template) = match meta {
        Some(m) => (
            m.what_is_wrong.to_string(),
            m.why_it_matters.to_string(),
            m.fix_prompt_template.to_string(),
        ),
        None => (
            format!("Risky file present: {rel}"),
            "Sensitive files in a repo are easy to leak.".into(),
            "There is a risky file (`{rule_id}`) at `{file}`. Remove it from the repository and keep secrets out of git. Change nothing else.".into(),
        ),
    };

    Some(SecretHit {
        id: finding_id(rule_id, &rel, 1),
        rule_id: rule_id.into(),
        description: format!("Risky file present: {rel}"),
        severity,
        file: PathBuf::from(&rel),
        line: 1,
        masked: format!("file:{}", crate::secrets::mask_secret(name)),
        fix: fix.into(),
        what_is_wrong,
        why_it_matters,
        fix_prompt_template,
        commit: None,
        author: None,
        date: None,
    })
}

/// Discover risky files under `root`.
///
/// Uses an ignore-aware walk so `.env` files that are properly gitignored are
/// not flagged, while key material is still reported even if binary.
/// Tracked `.env` files get the high-severity rule; unignored-but-untracked get medium.
pub fn scan_risky_tree(root: &Path, respect_gitignore: bool) -> anyhow::Result<Vec<SecretHit>> {
    let mut builder = WalkBuilder::new(root);
    builder.hidden(false);
    builder.git_ignore(respect_gitignore);
    builder.git_global(respect_gitignore);
    builder.git_exclude(respect_gitignore);
    builder.require_git(false);
    builder.follow_links(false);

    let mut hits = Vec::new();
    for entry in builder.build() {
        let entry = match entry {
            Ok(e) => e,
            Err(err) => {
                tracing::warn!(%err, "risky-file walk error");
                continue;
            }
        };
        if !entry.file_type().map(|ft| ft.is_file()).unwrap_or(false) {
            continue;
        }
        let path = entry.path();
        let relative = path.strip_prefix(root).unwrap_or(path);
        let tracked = is_tracked_in_git(root, relative);
        // If we got here with gitignore on, the path is not ignored.
        if let Some(hit) = check_path_inner(relative, Some(true), tracked) {
            hits.push(hit);
        }
    }
    Ok(hits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::process::Command;
    use tempfile::tempdir;

    fn git(root: &Path, args: &[&str]) {
        let status = Command::new("git")
            .args(args)
            .current_dir(root)
            .env("GIT_AUTHOR_NAME", "Secscan Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Secscan Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .status()
            .expect("git");
        assert!(status.success(), "git {args:?} failed");
    }

    #[test]
    fn flags_env_when_not_ignored() {
        let hit = check_path(Path::new(".env"), Some(true)).unwrap();
        assert_eq!(hit.rule_id, "risky-dotenv");
        assert_eq!(hit.severity, Severity::Medium);
    }

    #[test]
    fn flags_tracked_env_as_high() {
        let hit = check_path_inner(Path::new(".env"), Some(true), true).unwrap();
        assert_eq!(hit.rule_id, "risky-dotenv-tracked");
        assert_eq!(hit.severity, Severity::High);
    }

    #[test]
    fn skips_env_when_ignored() {
        assert!(check_path(Path::new(".env.local"), Some(false)).is_none());
    }

    #[test]
    fn allows_env_example() {
        assert!(check_path(Path::new(".env.example"), Some(true)).is_none());
    }

    #[test]
    fn flags_pem_and_id_rsa() {
        assert_eq!(
            check_path(Path::new("certs/server.pem"), None)
                .unwrap()
                .rule_id,
            "risky-key-material"
        );
        assert_eq!(
            check_path(Path::new(".ssh/id_rsa"), None).unwrap().rule_id,
            "risky-ssh-key"
        );
    }

    #[test]
    fn flags_secret_in_public() {
        let hit = check_path(Path::new("public/secret.key"), None).unwrap();
        assert_eq!(hit.rule_id, "risky-public-secret-file");
    }

    #[test]
    fn ignores_normal_public_asset() {
        assert!(check_path(Path::new("public/logo.svg"), None).is_none());
    }

    #[test]
    fn tree_scan_respects_gitignore_for_env() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join(".gitignore"), ".env\n").unwrap();
        fs::write(root.join(".env"), "SECRET=1\n").unwrap();
        fs::write(root.join("server.pem"), "-----BEGIN CERTIFICATE-----\n").unwrap();

        let hits = scan_risky_tree(root, true).unwrap();
        assert!(
            !hits
                .iter()
                .any(|h| h.rule_id == "risky-dotenv" || h.rule_id == "risky-dotenv-tracked"),
            "gitignored .env should not be flagged: {hits:?}"
        );
        assert!(
            hits.iter().any(|h| h.rule_id == "risky-key-material"),
            "pem should be flagged: {hits:?}"
        );
    }

    #[test]
    fn tree_scan_flags_tracked_env() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        git(root, &["init"]);
        fs::write(root.join(".env"), "SECRET=supersecret\n").unwrap();
        git(root, &["add", ".env"]);

        let hits = scan_risky_tree(root, true).unwrap();
        let hit = hits
            .iter()
            .find(|h| h.rule_id == "risky-dotenv-tracked")
            .expect("tracked .env");
        assert_eq!(hit.severity, Severity::High);
        assert!(!hits.iter().any(|h| h.rule_id == "risky-dotenv"));
    }
}
