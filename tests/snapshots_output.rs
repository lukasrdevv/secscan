//! Snapshot tests for stable JSON output shapes.

use secscan::secrets::{load_builtin_rules, scan_content};
use std::path::Path;

#[test]
fn secrets_json_shape_snapshot() {
    let rules = load_builtin_rules().unwrap();
    let hits = scan_content(
        &rules,
        Path::new("leak.env"),
        "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n",
    );
    assert!(!hits.is_empty());
    // Normalize volatile fields for the snapshot.
    let slim: Vec<_> = hits
        .iter()
        .map(|h| {
            serde_json::json!({
                "rule_id": h.rule_id,
                "severity": h.severity,
                "file": h.file,
                "line": h.line,
                "masked": h.masked,
            })
        })
        .collect();
    insta::assert_json_snapshot!("aws_key_hit", slim);
}
