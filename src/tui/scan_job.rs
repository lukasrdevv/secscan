//! Background scan job (rayon) with progress channel.

use crate::allowlist::PathAllowlist;
use crate::config::Config;
use crate::fixprompt::FixPromptFinding;
use crate::scan::{collect_files, WalkOptions};
use crate::secrets::{scan_file, scan_risky_tree, RuleSet, SecretHit};
use crate::web::run_web_scan;
use rayon::prelude::*;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanKind {
    Secrets,
    Web,
    Full,
}

#[derive(Debug)]
pub struct ScanResult {
    pub findings: Vec<FixPromptFinding>,
    pub grade: Option<char>,
    pub files_scanned: usize,
    pub duration: std::time::Duration,
}

#[derive(Debug)]
pub enum ScanMessage {
    Progress {
        done: usize,
        total: usize,
        message: String,
    },
    Finished(ScanResult),
    Failed(String),
}

pub fn run_scan(root: PathBuf, kind: ScanKind, tx: Sender<ScanMessage>) {
    let started = Instant::now();
    let send = |msg| {
        let _ = tx.send(msg);
    };

    let result = (|| -> anyhow::Result<ScanResult> {
        let mut findings = Vec::new();
        let mut grade = None;
        let mut files_scanned = 0usize;

        if matches!(kind, ScanKind::Secrets | ScanKind::Full) {
            let (hits, n) = scan_secrets_with_progress(&root, &tx)?;
            files_scanned = files_scanned.max(n);
            let framework = framework_label(&root);
            for h in &hits {
                findings.push(FixPromptFinding::from_secret(h, &framework));
            }
        }

        if matches!(kind, ScanKind::Web | ScanKind::Full) {
            let _ = tx.send(ScanMessage::Progress {
                done: files_scanned,
                total: files_scanned.max(1),
                message: "web checks…".into(),
            });
            let report = run_web_scan(&root)?;
            grade = Some(report.grade);
            let framework = {
                let labels = report.stack.labels();
                if labels.is_empty() {
                    "unknown".to_string()
                } else {
                    labels.join(", ")
                }
            };
            for f in &report.findings {
                findings.push(FixPromptFinding::from_web(f, &framework));
            }
        }

        findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then(a.file.cmp(&b.file))
                .then(a.line.cmp(&b.line))
                .then(a.rule_id.cmp(&b.rule_id))
        });

        Ok(ScanResult {
            findings,
            grade,
            files_scanned,
            duration: started.elapsed(),
        })
    })();

    match result {
        Ok(r) => send(ScanMessage::Finished(r)),
        Err(e) => send(ScanMessage::Failed(e.to_string())),
    }
}

fn framework_label(root: &std::path::Path) -> String {
    let labels = crate::web::detect_stack(root).labels();
    if labels.is_empty() {
        "unknown".into()
    } else {
        labels.join(", ")
    }
}

fn scan_secrets_with_progress(
    root: &std::path::Path,
    tx: &Sender<ScanMessage>,
) -> anyhow::Result<(Vec<SecretHit>, usize)> {
    let cfg = Config::load_from_dir(root)?;
    let rules = RuleSet::builtin(&cfg.rules.disable)?;
    let allowlist = PathAllowlist::from_globs(&cfg.allowlist.paths)?;
    let opts = WalkOptions::from_config(&cfg);
    let files = collect_files(root, &opts)?;
    let total = files.len();
    let done = AtomicUsize::new(0);

    let _ = tx.send(ScanMessage::Progress {
        done: 0,
        total,
        message: "scanning secrets…".into(),
    });

    let mut hits: Vec<SecretHit> = files
        .par_iter()
        .flat_map_iter(|f| {
            let n = done.fetch_add(1, Ordering::Relaxed) + 1;
            if n == 1 || n == total || n.is_multiple_of(8) {
                let _ = tx.send(ScanMessage::Progress {
                    done: n,
                    total,
                    message: f.relative.display().to_string(),
                });
            }
            if allowlist.is_allowed(&f.relative) {
                return Vec::new();
            }
            match std::fs::read_to_string(&f.path) {
                Ok(content) => scan_file(&rules, &f.path, &f.relative, &content),
                Err(_) => Vec::new(),
            }
        })
        .collect();

    hits.retain(|h| !allowlist.is_allowed(&h.file));

    let mut risky = scan_risky_tree(root, cfg.scan.respect_gitignore)?;
    risky.retain(|h| !allowlist.is_allowed(&h.file));
    hits.extend(risky);

    hits.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.file.cmp(&b.file))
            .then(a.line.cmp(&b.line))
            .then(a.rule_id.cmp(&b.rule_id))
    });

    Ok((hits, total))
}
