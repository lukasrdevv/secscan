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
            rules.push(json!({
                "id": h.rule_id,
                "name": h.rule_id,
                "shortDescription": { "text": h.description },
                "fullDescription": { "text": h.description },
                "help": { "text": h.fix },
                "defaultConfiguration": {
                    "level": sarif_level(h.severity)
                },
                "properties": {
                    "security-severity": h.severity.to_string()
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
                    "text": format!("{} ({})", h.description, h.masked)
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
