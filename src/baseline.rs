//! Baseline file support — suppress previously accepted findings.

use crate::secrets::SecretHit;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Baseline {
    pub version: u32,
    pub findings: Vec<BaselineEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct BaselineEntry {
    pub rule_id: String,
    pub file: String,
    pub line: usize,
    pub masked: String,
}

impl Baseline {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)?;
        let b: Baseline = serde_json::from_str(&text)
            .map_err(|e| anyhow::anyhow!("invalid baseline {}: {e}", path.display()))?;
        Ok(b)
    }

    pub fn from_hits(hits: &[SecretHit]) -> Self {
        Self {
            version: 1,
            findings: hits.iter().map(BaselineEntry::from).collect(),
        }
    }

    pub fn write(&self, path: &Path) -> anyhow::Result<()> {
        let text = serde_json::to_string_pretty(self)?;
        std::fs::write(path, text)?;
        Ok(())
    }

    pub fn filter(&self, hits: Vec<SecretHit>) -> Vec<SecretHit> {
        let set: HashSet<BaselineEntry> = self.findings.iter().cloned().collect();
        hits.into_iter()
            .filter(|h| !set.contains(&BaselineEntry::from(h)))
            .collect()
    }
}

impl From<&SecretHit> for BaselineEntry {
    fn from(h: &SecretHit) -> Self {
        Self {
            rule_id: h.rule_id.clone(),
            file: h.file.to_string_lossy().replace('\\', "/"),
            line: h.line,
            masked: h.masked.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::severity::Severity;
    use std::path::PathBuf;
    use tempfile::tempdir;

    fn hit(rule: &str, file: &str, line: usize, masked: &str) -> SecretHit {
        SecretHit {
            id: crate::fixprompt::finding_id(rule, file, line),
            rule_id: rule.into(),
            description: "t".into(),
            severity: Severity::High,
            file: PathBuf::from(file),
            line,
            masked: masked.into(),
            fix: String::new(),
            what_is_wrong: "t".into(),
            why_it_matters: "t".into(),
            fix_prompt_template: "In `{file}` line {line} fix `{rule_id}`. Change nothing else."
                .into(),
            commit: None,
            author: None,
            date: None,
        }
    }

    #[test]
    fn filters_known_findings() {
        let hits = vec![
            hit("aws-access-key", "a.env", 1, "AKIA****LE"),
            hit("github-pat", "b.env", 2, "ghp_****34"),
        ];
        let baseline = Baseline::from_hits(&hits[..1]);
        let remaining = baseline.filter(hits);
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].rule_id, "github-pat");
    }

    #[test]
    fn roundtrip_json() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("baseline.json");
        let b = Baseline::from_hits(&[hit("aws-access-key", "a.env", 1, "AKIA****LE")]);
        b.write(&path).unwrap();
        let loaded = Baseline::load(&path).unwrap();
        assert_eq!(loaded.findings.len(), 1);
    }
}
