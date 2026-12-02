//! Table/JSON/SARIF rendering for web findings.

use crate::cli::OutputFormat;
use crate::severity::Severity;
use crate::web::{Stack, WebFinding};
use comfy_table::{presets::UTF8_FULL, Attribute, Cell, Color, ContentArrangement, Table};
use owo_colors::OwoColorize;
use serde_json::json;
use std::io::Write;

pub fn write_web_report(
    out: &mut dyn Write,
    format: OutputFormat,
    stack: &Stack,
    grade: char,
    findings: &[WebFinding],
) -> anyhow::Result<()> {
    match format {
        OutputFormat::Table => write_table(out, stack, grade, findings),
        OutputFormat::Json => write_json(out, stack, grade, findings),
        OutputFormat::Sarif => write_sarif(out, findings),
    }
}

fn write_table(
    out: &mut dyn Write,
    stack: &Stack,
    grade: char,
    findings: &[WebFinding],
) -> anyhow::Result<()> {
    let labels = stack.labels();
    let stack_txt = if labels.is_empty() {
        "unknown".to_string()
    } else {
        labels.join(", ")
    };
    writeln!(
        out,
        "{} grade {}  stack: {}",
        "secscan web:".bold(),
        grade_color(grade),
        stack_txt
    )?;

    if findings.is_empty() {
        writeln!(out, "{}", "No web-security issues found.".green())?;
        return Ok(());
    }

    let mut table = Table::new();
    table
        .load_style(UTF8_FULL)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(vec![
            Cell::new("Id").add_attribute(Attribute::Bold),
            Cell::new("Severity").add_attribute(Attribute::Bold),
            Cell::new("Rule").add_attribute(Attribute::Bold),
            Cell::new("File").add_attribute(Attribute::Bold),
            Cell::new("Line").add_attribute(Attribute::Bold),
            Cell::new("Issue").add_attribute(Attribute::Bold),
        ]);

    for f in findings {
        let sev = match f.severity {
            Severity::Critical => Cell::new(f.severity.to_string()).fg(Color::Red),
            Severity::High => Cell::new(f.severity.to_string()).fg(Color::DarkRed),
            Severity::Medium => Cell::new(f.severity.to_string()).fg(Color::Yellow),
            Severity::Low => Cell::new(f.severity.to_string()).fg(Color::Blue),
        };
        table.add_row(vec![
            Cell::new(&f.id),
            sev,
            Cell::new(&f.rule_id),
            Cell::new(f.file.display().to_string()),
            Cell::new(f.line.to_string()),
            Cell::new(&f.title),
        ]);
    }
    writeln!(out, "{table}")?;

    writeln!(out, "\n{}", "Details:".bold())?;
    for f in findings {
        writeln!(
            out,
            "  • [{}] {} {}:{}",
            f.id,
            f.rule_id.cyan(),
            f.file.display(),
            f.line
        )?;
        writeln!(out, "    what: {}", f.what_is_wrong)?;
        writeln!(out, "    why:  {}", f.why_it_matters)?;
        writeln!(out, "    fix:  {}", f.fix)?;
    }
    writeln!(
        out,
        "\n{}",
        "Run `secscan fix <id>` for a fix prompt".dimmed()
    )?;
    Ok(())
}

fn grade_color(grade: char) -> String {
    let s = grade.to_string();
    match grade {
        'A' => s.green().bold().to_string(),
        'B' => s.green().to_string(),
        'C' => s.yellow().to_string(),
        'D' => s.yellow().bold().to_string(),
        _ => s.red().bold().to_string(),
    }
}

fn write_json(
    out: &mut dyn Write,
    stack: &Stack,
    grade: char,
    findings: &[WebFinding],
) -> anyhow::Result<()> {
    let payload = json!({
        "tool": "secscan",
        "command": "web",
        "grade": grade.to_string(),
        "stack": stack,
        "finding_count": findings.len(),
        "findings": findings,
    });
    serde_json::to_writer_pretty(&mut *out, &payload)?;
    writeln!(out)?;
    Ok(())
}

fn write_sarif(out: &mut dyn Write, findings: &[WebFinding]) -> anyhow::Result<()> {
    let mut rules = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for f in findings {
        if seen.insert(f.rule_id.clone()) {
            let help_md = format!(
                "**What's wrong:** {}\n\n**Why it matters:** {}\n\n**Fix:** {}\n\n**AI fix prompt template:**\n```\n{}\n```",
                f.what_is_wrong, f.why_it_matters, f.fix, f.fix_prompt_template
            );
            rules.push(json!({
                "id": f.rule_id,
                "name": f.rule_id,
                "shortDescription": { "text": f.title },
                "fullDescription": { "text": f.why },
                "help": {
                    "text": f.fix,
                    "markdown": help_md
                },
                "defaultConfiguration": {
                    "level": match f.severity {
                        Severity::Critical | Severity::High => "error",
                        Severity::Medium => "warning",
                        Severity::Low => "note",
                    }
                },
                "properties": {
                    "what_is_wrong": f.what_is_wrong,
                    "why_it_matters": f.why_it_matters,
                    "fix_prompt_template": f.fix_prompt_template
                }
            }));
        }
    }
    let results: Vec<_> = findings
        .iter()
        .map(|f| {
            json!({
                "ruleId": f.rule_id,
                "level": match f.severity {
                    Severity::Critical | Severity::High => "error",
                    Severity::Medium => "warning",
                    Severity::Low => "note",
                },
                "message": {
                    "text": format!("{} — {}", f.what_is_wrong, f.why),
                    "markdown": format!("**{}**\n\n{}", f.what_is_wrong, f.why_it_matters)
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": f.file.to_string_lossy().replace('\\', "/"),
                            "uriBaseId": "%SRCROOT%"
                        },
                        "region": { "startLine": f.line.max(1) }
                    }
                }],
                "properties": {
                    "findingId": f.id,
                    "what_is_wrong": f.what_is_wrong,
                    "why_it_matters": f.why_it_matters,
                    "fix_prompt_template": f.fix_prompt_template
                }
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
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": rules
                }
            },
            "results": results
        }]
    });
    serde_json::to_writer_pretty(&mut *out, &sarif)?;
    writeln!(out)?;
    Ok(())
}
