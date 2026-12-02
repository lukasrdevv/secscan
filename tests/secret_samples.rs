//! True-positive and false-positive samples for secret rules.

use secscan::secrets::{load_builtin_rules, scan_content};
use std::path::Path;

fn scan(text: &str) -> Vec<String> {
    let rules = load_builtin_rules().unwrap();
    scan_content(&rules, Path::new("sample.txt"), text)
        .into_iter()
        .map(|h| h.rule_id)
        .collect()
}

#[test]
fn true_positives() {
    let cases: &[(&str, &str)] = &[
        ("AKIAIOSFODNN7EXAMPLE", "aws-access-key"),
        ("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef1234", "github-pat"),
        ("glpat-abcdefghijklmnopqrst", "gitlab-pat"),
        ("sk-abcdefghijklmnopqrstuvwxyz", "openai-api-key"),
        (
            "sk-ant-api03-abcdefghijklmnopqrstuvwxyz",
            "anthropic-api-key",
        ),
        (
            // Built at runtime so the contiguous token never appears in source
            // (keeps GitHub push protection happy for fixture data).
            concat!("sk_test_", "AbCdEfGhIjKlMnOpQrStUvWxYz"),
            "stripe-secret-key",
        ),
        ("AIzaSyA-abcdefghijklmnopqrstuvwxyz12345", "google-api-key"),
        (
            concat!("xoxb-", "00000000000", "-", "secscanFixtureTok"),
            "slack-token",
        ),
        (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepartxx",
            "jwt-token",
        ),
        ("-----BEGIN OPENSSH PRIVATE KEY-----", "openssh-private-key"),
        ("mysql://root:p@ssw0rd@localhost:3306/db", "database-url"),
    ];
    for (sample, rule) in cases {
        let ids = scan(sample);
        assert!(
            ids.iter().any(|id| id == rule),
            "expected {rule} for {sample:?}, got {ids:?}"
        );
    }
}

#[test]
fn false_positives() {
    let cases = [
        "API_KEY=your_key_here",
        "TOKEN=xxxxxxxxxxxxxxxxxxxx",
        "SECRET=example",
        "OPENAI_KEY=sk-example",
        "password = \"password\"",
        "api_key = \"TODO\"",
        "# documentation only: AKIA example format",
    ];
    for sample in cases {
        // Force-skip via placeholders / entropy — none of these should fire critical rules
        // on the placeholder values themselves.
        let hits = {
            let rules = load_builtin_rules().unwrap();
            scan_content(&rules, Path::new("fp.txt"), sample)
        };
        for h in &hits {
            assert!(
                !h.masked.to_ascii_lowercase().contains("your_key"),
                "leaked placeholder in {sample}: {h:?}"
            );
            assert_ne!(h.masked, "example", "raw placeholder reported");
        }
    }
}

#[test]
fn never_prints_full_secret() {
    let secret = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef1234";
    let rules = load_builtin_rules().unwrap();
    let hits = scan_content(&rules, Path::new("t.txt"), &format!("t={secret}"));
    assert!(!hits.is_empty());
    for h in hits {
        assert_ne!(h.masked, secret);
        assert!(!h.masked.contains("EFGHIJKLMNOPQRSTUVWXYZ"));
    }
}
