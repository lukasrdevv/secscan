//! SARIF 2.1.0 output for GitHub code scanning.

use crate::secrets::SecretHit;
use crate::severity::Severity;
use serde_json::{json, Value};
use std::io::Write;

pub fn write_sarif(out: &mut dyn Write, hits: &[SecretHit]) -> anyhow::Result<()> {
    let mut rules = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for h in hits {
        if seen.insert(h.rule_id.clone()) {
            let help_md = format!(
                "**What's wrong:** {}\n\n**Why it matters:** {}\n\n**Fix:** {}\n\n**AI fix prompt template:**\n```\n{}\n```",
                h.what_is_wrong, h.why_it_matters, h.fix, h.fix_prompt_template
            );
            rules.push(json!({
                "id": h.rule_id,
                "name": h.rule_id,
                "shortDescription": { "text": h.description },
                "fullDescription": { "text": h.description },
                "help": {
                    "text": h.fix,
                    "markdown": help_md
                },
                "defaultConfiguration": {
                    "level": sarif_level(h.severity)
                },
                "properties": {
                    "security-severity": h.severity.to_string(),
                    "what_is_wrong": h.what_is_wrong,
                    "why_it_matters": h.why_it_matters,
                    "fix_prompt_template": h.fix_prompt_template
                }
            }));
        }
    }

    let results: Vec<Value> = hits
        .iter()
        .map(|h| {
            json!({
                "ruleId": h.rule_id,
                "level": sarif_level(h.severity),
                "message": {
                    "text": format!("{} — {} ({})", h.what_is_wrong, h.description, h.masked),
                    "markdown": format!(
                        "**{}**\n\n{}\n\nMasked: `{}`",
                        h.what_is_wrong, h.why_it_matters, h.masked
                    )
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": h.file.to_string_lossy().replace('\\', "/"),
                            "uriBaseId": "%SRCROOT%"
                        },
                        "region": {
                            "startLine": h.line.max(1)
                        }
                    }
                }],
                "partialFingerprints": {
                    "primaryLocationLineHash": h.fingerprint()
                },
                "properties": {
                    "findingId": h.id,
                    "what_is_wrong": h.what_is_wrong,
                    "why_it_matters": h.why_it_matters,
                    "fix_prompt_template": h.fix_prompt_template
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

fn sarif_level(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "note",
    }
}
