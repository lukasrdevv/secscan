//! Confirmed exports and baseline updates from the TUI.

use crate::baseline::{Baseline, BaselineEntry};
use crate::fixprompt::write_fix_prompts_markdown;
use crate::tui::app::App;
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};

/// Write `fix-prompts.md`, `secscan-report.json`, and `secscan-report.sarif` under the export dir.
pub fn export_reports(app: &App) -> anyhow::Result<PathBuf> {
    let dir = PathBuf::from(&app.export_dir);
    if !dir.is_dir() {
        fs::create_dir_all(&dir)?;
    }

    let md_path = dir.join("fix-prompts.md");
    let mut md = fs::File::create(&md_path)?;
    write_fix_prompts_markdown(&mut md, &app.findings, app.tool, true)?;

    let json_path = dir.join("secscan-report.json");
    let payload = json!({
        "tool": "secscan",
        "command": "ui",
        "path": app.root.display().to_string(),
        "grade": app.grade.map(|c| c.to_string()),
        "finding_count": app.findings.len(),
        "findings": app.findings,
    });
    fs::write(&json_path, serde_json::to_string_pretty(&payload)?)?;

    let sarif_path = dir.join("secscan-report.sarif");
    write_findings_sarif(&sarif_path, &app.findings)?;

    Ok(dir)
}

fn write_findings_sarif(
    path: &Path,
    findings: &[crate::fixprompt::FixPromptFinding],
) -> anyhow::Result<()> {
    use serde_json::{json, Value};
    use std::collections::HashSet;

    let mut rules = Vec::new();
    let mut seen = HashSet::new();
    for f in findings {
        if seen.insert(f.rule_id.clone()) {
            rules.push(json!({
                "id": f.rule_id,
                "name": f.rule_id,
                "shortDescription": { "text": f.what_is_wrong },
                "fullDescription": { "text": f.why_it_matters },
                "defaultConfiguration": {
                    "level": match f.severity {
                        crate::severity::Severity::Critical | crate::severity::Severity::High => "error",
                        crate::severity::Severity::Medium => "warning",
                        crate::severity::Severity::Low => "note",
                    }
                },
                "properties": {
                    "security-severity": f.severity.to_string(),
                }
            }));
        }
    }

    let results: Vec<Value> = findings
        .iter()
        .map(|f| {
            let masked = f.masked_snippet.as_deref().unwrap_or("");
            json!({
                "ruleId": f.rule_id,
                "level": match f.severity {
                    crate::severity::Severity::Critical | crate::severity::Severity::High => "error",
                    crate::severity::Severity::Medium => "warning",
                    crate::severity::Severity::Low => "note",
                },
                "message": {
                    "text": format!("{} {}", f.what_is_wrong, masked)
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": f.file.replace('\\', "/"),
                            "uriBaseId": "%SRCROOT%"
                        },
                        "region": { "startLine": f.line.max(1) }
                    }
                }]
            })
        })
        .collect();

    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "secscan",
                    "informationUri": "https://github.com/lukasrdevv/secscan",
                    "rules": rules
                }
            },
            "results": results
        }]
    });
    fs::write(path, serde_json::to_string_pretty(&sarif)?)?;
    Ok(())
}

/// Append the selected secret finding to `.secscan-baseline.json` in the scan root.
pub fn add_selected_to_baseline(app: &mut App) -> anyhow::Result<()> {
    let Some(finding) = app.selected_finding().cloned() else {
        return Err(anyhow::anyhow!("no finding selected"));
    };
    if !finding.is_secret {
        return Err(anyhow::anyhow!(
            "baseline ignore is for secret findings; use allowlists for web rules"
        ));
    }

    let path = app.root.join(".secscan-baseline.json");
    let mut baseline = if path.exists() {
        Baseline::load(&path)?
    } else {
        Baseline {
            version: 1,
            findings: Vec::new(),
        }
    };

    let entry = BaselineEntry {
        rule_id: finding.rule_id.clone(),
        file: finding.file.clone(),
        line: finding.line,
        masked: finding.masked_snippet.clone().unwrap_or_default(),
    };
    if !baseline.findings.contains(&entry) {
        baseline.findings.push(entry);
        baseline.write(&path)?;
    }

    // Remove from current view.
    app.findings.retain(|f| f.id != finding.id);
    app.rebuild_visible();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixprompt::AiTool;
    use crate::severity::Severity;
    use crate::tui::config::UserConfig;
    use crate::tui::App;

    #[test]
    fn export_writes_three_files_masked() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = UserConfig::default();
        let mut app = App::new(dir.path().to_path_buf(), &cfg);
        app.export_dir = dir.path().display().to_string();
        app.tool = AiTool::Generic;
        app.findings = vec![crate::fixprompt::FixPromptFinding::new(
            "aws-access-key",
            Severity::Critical,
            "leak.env",
            1,
            Some("AKIA**************LE".into()),
            "hardcoded key",
            "theft",
            "Fix `{masked_snippet}`. Change nothing else.",
            "dotenv",
            "unknown",
            true,
            None,
        )];
        export_reports(&app).unwrap();
        let md = std::fs::read_to_string(dir.path().join("fix-prompts.md")).unwrap();
        let json = std::fs::read_to_string(dir.path().join("secscan-report.json")).unwrap();
        let sarif = std::fs::read_to_string(dir.path().join("secscan-report.sarif")).unwrap();
        assert!(!md.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(md.contains("AKIA**************LE"));
        assert!(!json.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(sarif.contains("aws-access-key"));
    }
}
