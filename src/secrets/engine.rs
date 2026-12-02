//! Core secret-scanning engine.

use crate::fixprompt::finding_id;
use crate::secrets::entropy::shannon_entropy;
use crate::secrets::mask::mask_line_snippet;
use crate::secrets::placeholder::is_placeholder;
use crate::secrets::rules::{RuleSet, SecretRule};
use crate::severity::Severity;
use serde::Serialize;
use std::path::{Path, PathBuf};

/// Inline ignore marker recognised on the same line or the previous line.
pub const IGNORE_MARKER: &str = "secscan:ignore";

/// A single secret finding.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SecretHit {
    /// Stable short id (rule + file + line) for `secscan fix <id>`.
    pub id: String,
    pub rule_id: String,
    pub description: String,
    pub severity: Severity,
    pub file: PathBuf,
    pub line: usize,
    /// Masked secret snippet (first 4 + last 2).
    pub masked: String,
    pub fix: String,
    /// Plain-language explanation of the problem.
    pub what_is_wrong: String,
    /// One sentence on impact.
    pub why_it_matters: String,
    /// Offline AI fix-prompt template.
    pub fix_prompt_template: String,
    /// Optional git metadata (filled by history/staged scanners).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<String>,
}

impl SecretHit {
    pub fn fingerprint(&self) -> String {
        format!(
            "{}:{}:{}:{}",
            self.file.to_string_lossy(),
            self.line,
            self.rule_id,
            self.masked
        )
    }

    /// Rebuild the stable finding id after the file path is finalised.
    pub fn refresh_id(&mut self) {
        let file = self.file.to_string_lossy().replace('\\', "/");
        self.id = finding_id(&self.rule_id, &file, self.line.max(1));
    }
}

/// Scan a single file's text content.
pub fn scan_file(rules: &RuleSet, file: &Path, relative: &Path, content: &str) -> Vec<SecretHit> {
    scan_content(rules, relative, content)
        .into_iter()
        .map(|mut h| {
            // Prefer relative path for reporting; keep absolute unused for now.
            let _ = file;
            h.file = relative.to_path_buf();
            h.refresh_id();
            h
        })
        .collect()
}

/// Scan arbitrary text (used for files, diffs, staged blobs).
pub fn scan_content(rules: &RuleSet, file: &Path, content: &str) -> Vec<SecretHit> {
    let lines: Vec<&str> = content.lines().collect();
    let candidates = rules.candidate_rules(content);
    if candidates.is_empty() {
        return Vec::new();
    }

    let mut hits = Vec::new();
    for (line_idx, line) in lines.iter().enumerate() {
        if line_ignored(line, line_idx, &lines) {
            continue;
        }
        for &ri in &candidates {
            let rule = &rules.rules[ri];
            collect_line_hits(rule, file, line_idx + 1, line, &mut hits);
        }
    }
    hits
}

fn line_ignored(line: &str, idx: usize, lines: &[&str]) -> bool {
    if line.contains(IGNORE_MARKER) {
        return true;
    }
    if idx > 0 && lines[idx - 1].contains(IGNORE_MARKER) {
        return true;
    }
    false
}

fn collect_line_hits(
    rule: &SecretRule,
    file: &Path,
    line_no: usize,
    line: &str,
    hits: &mut Vec<SecretHit>,
) {
    for caps in rule.regex.captures_iter(line) {
        let full = caps.get(0).map(|m| m.as_str()).unwrap_or("");
        // Prefer capture group 1 (the secret value) when present.
        let secret = caps.get(1).map(|m| m.as_str()).unwrap_or(full);

        if should_skip(rule, secret, full) {
            continue;
        }

        let file_str = file.to_string_lossy().replace('\\', "/");
        hits.push(SecretHit {
            id: finding_id(&rule.id, &file_str, line_no),
            rule_id: rule.id.clone(),
            description: rule.description.clone(),
            severity: rule.severity,
            file: file.to_path_buf(),
            line: line_no,
            masked: mask_line_snippet(line, secret),
            fix: rule.fix.clone(),
            what_is_wrong: rule.what_is_wrong.clone(),
            why_it_matters: rule.why_it_matters.clone(),
            fix_prompt_template: rule.fix_prompt_template.clone(),
            commit: None,
            author: None,
            date: None,
        });
    }
}

fn should_skip(rule: &SecretRule, secret: &str, full_match: &str) -> bool {
    if is_placeholder(secret) || is_placeholder(full_match) {
        return true;
    }
    // Database URLs often appear in `.env.example` with obvious dummy passwords.
    if rule.id == "database-url" {
        let lower = full_match.to_ascii_lowercase();
        if lower.contains(":password@")
            || lower.contains(":your_password")
            || lower.contains(":changeme@")
            || lower.contains(":secret@")
            || lower.contains(":example@")
        {
            return true;
        }
    }
    // OpenAI's `sk-` pattern also matches Anthropic / project keys; let those
    // dedicated rules own the finding (regex crate has no look-ahead).
    if rule.id == "openai-api-key" {
        let s = full_match.to_ascii_lowercase();
        if s.starts_with("sk-ant-") || s.starts_with("sk-proj-") {
            return true;
        }
    }
    // Entropy gate: when threshold > 0, require the secret (or full match) to meet it.
    if rule.entropy > 0.0 {
        let e = shannon_entropy(secret).max(shannon_entropy(full_match));
        if e < rule.entropy {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::rules::load_builtin_rules;
    use std::path::Path;

    fn hits_for(content: &str) -> Vec<SecretHit> {
        let rules = load_builtin_rules().unwrap();
        scan_content(&rules, Path::new("test.env"), content)
    }

    #[test]
    fn finds_aws_key() {
        let h = hits_for("AWS_KEY=AKIAIOSFODNN7EXAMPLE");
        assert!(
            h.iter().any(|x| x.rule_id == "aws-access-key"),
            "hits: {h:?}"
        );
        let hit = h.iter().find(|x| x.rule_id == "aws-access-key").unwrap();
        assert!(!hit.masked.contains("IOSFODNN7EXAMP"));
        assert!(
            hit.masked.contains("AKIA…LE") || hit.masked.ends_with("AKIA…LE"),
            "masked={}",
            hit.masked
        );
        assert!(hit.masked.starts_with("AWS_KEY=") || hit.masked.starts_with("AKIA"));
    }

    #[test]
    fn finds_github_pat() {
        let token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
        let h = hits_for(&format!("GITHUB_TOKEN={token}"));
        assert!(h.iter().any(|x| x.rule_id == "github-pat"), "hits: {h:?}");
    }

    #[test]
    fn finds_openai_key() {
        let h = hits_for("OPENAI_API_KEY=sk-abcdefghijklmnopqrstuvwxyz12");
        assert!(
            h.iter().any(|x| x.rule_id == "openai-api-key"),
            "hits: {h:?}"
        );
    }

    #[test]
    fn finds_stripe_key() {
        let h = hits_for(concat!("STRIPE=", "sk_test_", "AbCdEfGhIjKlMnOpQrStUvWxYz"));
        assert!(
            h.iter().any(|x| x.rule_id == "stripe-secret-key"),
            "hits: {h:?}"
        );
    }

    #[test]
    fn finds_pem_key() {
        let h = hits_for("-----BEGIN RSA PRIVATE KEY-----\nMIIE...");
        assert!(
            h.iter().any(|x| x.rule_id == "pem-private-key"),
            "hits: {h:?}"
        );
    }

    #[test]
    fn finds_database_url() {
        let h = hits_for("DATABASE_URL=postgres://user:s3cretPass@db.example.com:5432/app");
        assert!(h.iter().any(|x| x.rule_id == "database-url"), "hits: {h:?}");
    }

    #[test]
    fn skips_placeholder() {
        let h = hits_for("API_KEY=your_key_here\nAWS_KEY=AKIAXXXXXXXXXXXXXXXX");
        assert!(
            !h.iter().any(|x| x.masked.contains("your_")),
            "placeholder should be skipped: {h:?}"
        );
    }

    #[test]
    fn respects_inline_ignore() {
        let h = hits_for("AWS_KEY=AKIAIOSFODNN7EXAMPLE // secscan:ignore");
        assert!(
            !h.iter().any(|x| x.rule_id == "aws-access-key"),
            "ignore marker failed: {h:?}"
        );
    }

    #[test]
    fn respects_previous_line_ignore() {
        let h = hits_for("# secscan:ignore\nAWS_KEY=AKIAIOSFODNN7EXAMPLE");
        assert!(
            !h.iter().any(|x| x.rule_id == "aws-access-key"),
            "prev-line ignore failed: {h:?}"
        );
    }

    #[test]
    fn false_positive_low_entropy_assignment() {
        let h = hits_for("api_key = \"aaaaaaaaaaaaaaaa\"");
        assert!(
            !h.iter().any(|x| x.rule_id == "generic-api-key-assignment"),
            "low entropy should be skipped: {h:?}"
        );
    }

    #[test]
    fn finds_anthropic_key() {
        let sample = "ANTHROPIC_API_KEY=sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz012345";
        let rules = load_builtin_rules().unwrap();
        let rule = rules.get("anthropic-api-key").expect("rule missing");
        assert!(
            rule.regex.is_match(sample),
            "regex {} did not match",
            rule.regex
        );
        let cands = rules.candidate_rules(sample);
        assert!(
            cands
                .iter()
                .any(|&i| rules.rules[i].id == "anthropic-api-key"),
            "prefilter missed anthropic; cands={:?}",
            cands
                .iter()
                .map(|&i| rules.rules[i].id.as_str())
                .collect::<Vec<_>>()
        );
        let h = hits_for(sample);
        assert!(
            h.iter().any(|x| x.rule_id == "anthropic-api-key"),
            "hits: {h:?}"
        );
    }
}
