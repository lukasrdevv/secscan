//! Orchestrate web checks and produce graded output data.

use crate::config::Config;
use crate::scan::{collect_files, WalkOptions};
use crate::web::checks::all_checks;
use crate::web::grade::grade_findings;
use crate::web::stack::detect_stack;
use crate::web::{CheckContext, Stack, WebFinding};
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub struct WebReport {
    pub stack: Stack,
    pub grade: char,
    pub findings: Vec<WebFinding>,
}

pub fn run_web_scan(root: &Path) -> anyhow::Result<WebReport> {
    let cfg = Config::load_from_dir(root)?;
    let opts = WalkOptions::from_config(&cfg);
    let files = collect_files(root, &opts)?;
    let relatives: Vec<PathBuf> = files.into_iter().map(|f| f.relative).collect();
    let stack = detect_stack(root);

    let ctx = CheckContext {
        root,
        stack: &stack,
        files: &relatives,
    };

    let mut findings = Vec::new();
    for check in all_checks() {
        match check.run(&ctx) {
            Ok(mut f) => findings.append(&mut f),
            Err(err) => {
                tracing::warn!(check = check.id(), %err, "web check failed");
            }
        }
    }

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.file.cmp(&b.file))
            .then(a.line.cmp(&b.line))
            .then(a.rule_id.cmp(&b.rule_id))
    });

    let grade = grade_findings(&findings);
    Ok(WebReport {
        stack,
        grade,
        findings,
    })
}
