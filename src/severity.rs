//! Finding severity levels shared by secrets and web checks.

use crate::cli::FailOn;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Severity of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Parse from a case-insensitive string.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "low" => Some(Self::Low),
            "medium" | "med" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" | "crit" => Some(Self::Critical),
            _ => None,
        }
    }

    /// Whether this severity should fail the scan given a `--fail-on` threshold.
    pub fn fails_on(self, threshold: FailOn) -> bool {
        let rank = match self {
            Self::Low => 0,
            Self::Medium => 1,
            Self::High | Self::Critical => 2,
        };
        let need = match threshold {
            FailOn::Low => 0,
            FailOn::Medium => 1,
            FailOn::High => 2,
        };
        rank >= need
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Low => write!(f, "low"),
            Self::Medium => write!(f, "medium"),
            Self::High => write!(f, "high"),
            Self::Critical => write!(f, "critical"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordering() {
        assert!(Severity::Low < Severity::Medium);
        assert!(Severity::Medium < Severity::High);
        assert!(Severity::High < Severity::Critical);
    }

    #[test]
    fn fail_on_threshold() {
        assert!(Severity::High.fails_on(FailOn::High));
        assert!(Severity::Critical.fails_on(FailOn::High));
        assert!(!Severity::Medium.fails_on(FailOn::High));
        assert!(Severity::Medium.fails_on(FailOn::Medium));
        assert!(Severity::Low.fails_on(FailOn::Low));
        assert!(!Severity::Low.fails_on(FailOn::Medium));
    }
}
