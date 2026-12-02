//! Weighted A–F grade from web findings.

use crate::severity::Severity;
use crate::web::WebFinding;

/// Compute a letter grade from weighted findings.
pub fn grade_findings(findings: &[WebFinding]) -> char {
    let mut score: i32 = 100;
    for f in findings {
        score -= match f.severity {
            Severity::Critical => 25,
            Severity::High => 15,
            Severity::Medium => 8,
            Severity::Low => 3,
        };
    }
    match score {
        90..=i32::MAX => 'A',
        80..=89 => 'B',
        70..=79 => 'C',
        60..=69 => 'D',
        _ => 'F',
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn finding(sev: Severity) -> WebFinding {
        WebFinding::new("t", sev, PathBuf::from("a"), 1, "t", "w", "f")
    }

    #[test]
    fn clean_is_a() {
        assert_eq!(grade_findings(&[]), 'A');
    }

    #[test]
    fn critical_drops_hard() {
        assert_eq!(grade_findings(&[finding(Severity::Critical)]), 'C');
        assert_eq!(
            grade_findings(&[
                finding(Severity::Critical),
                finding(Severity::Critical),
                finding(Severity::Critical),
                finding(Severity::Critical),
            ]),
            'F'
        );
    }
}
