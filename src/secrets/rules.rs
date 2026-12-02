//! Secret rule definitions loaded from embedded / project TOML.

use crate::severity::Severity;
use aho_corasick::AhoCorasick;
use regex::Regex;
use serde::Deserialize;
use std::collections::HashSet;

const BUILTIN_TOML: &str = include_str!("../../assets/secrets.rules.toml");

/// A single secret-detection rule.
#[derive(Debug, Clone)]
pub struct SecretRule {
    pub id: String,
    pub description: String,
    pub severity: Severity,
    pub regex: Regex,
    pub keywords: Vec<String>,
    pub entropy: f64,
    pub fix: String,
    /// Plain-language explanation of the problem (no jargon).
    pub what_is_wrong: String,
    /// One sentence on impact.
    pub why_it_matters: String,
    /// Offline AI fix-prompt template with `{file}` / `{line}` / … placeholders.
    pub fix_prompt_template: String,
}

#[derive(Debug, Deserialize)]
struct RulesFile {
    rules: Vec<RawRule>,
}

#[derive(Debug, Deserialize)]
struct RawRule {
    id: String,
    description: String,
    severity: String,
    regex: String,
    #[serde(default)]
    keywords: Vec<String>,
    #[serde(default)]
    entropy: f64,
    #[serde(default)]
    fix: String,
    #[serde(default)]
    what_is_wrong: String,
    #[serde(default)]
    why_it_matters: String,
    #[serde(default)]
    fix_prompt_template: String,
}

/// Compiled rule set with an Aho-Corasick keyword prefilter.
#[derive(Debug)]
pub struct RuleSet {
    pub rules: Vec<SecretRule>,
    /// Maps keyword-match index → rule indices that use that keyword.
    prefilter: Option<AhoCorasick>,
    keyword_to_rules: Vec<Vec<usize>>,
}

impl RuleSet {
    /// Load the embedded built-in rules, honouring a disable list.
    pub fn builtin(disable: &[String]) -> anyhow::Result<Self> {
        Self::from_toml(BUILTIN_TOML, disable)
    }

    pub fn from_toml(toml_text: &str, disable: &[String]) -> anyhow::Result<Self> {
        let file: RulesFile = toml::from_str(toml_text)?;
        let disabled: HashSet<&str> = disable.iter().map(String::as_str).collect();
        let mut rules = Vec::new();
        for raw in file.rules {
            if disabled.contains(raw.id.as_str()) {
                continue;
            }
            let severity = Severity::parse(&raw.severity).ok_or_else(|| {
                anyhow::anyhow!("rule '{}': unknown severity '{}'", raw.id, raw.severity)
            })?;
            let regex = Regex::new(&raw.regex)
                .map_err(|e| anyhow::anyhow!("rule '{}': invalid regex: {e}", raw.id))?;
            if raw.what_is_wrong.trim().is_empty() {
                anyhow::bail!("rule '{}': what_is_wrong must be non-empty", raw.id);
            }
            if raw.fix_prompt_template.trim().is_empty() {
                anyhow::bail!("rule '{}': fix_prompt_template must be non-empty", raw.id);
            }
            crate::fixprompt::validate_placeholders(&raw.fix_prompt_template)
                .map_err(|e| anyhow::anyhow!("rule '{}': fix_prompt_template: {e}", raw.id))?;
            rules.push(SecretRule {
                id: raw.id,
                description: raw.description,
                severity,
                regex,
                keywords: raw.keywords,
                entropy: raw.entropy,
                fix: raw.fix,
                what_is_wrong: raw.what_is_wrong,
                why_it_matters: raw.why_it_matters,
                fix_prompt_template: raw.fix_prompt_template,
            });
        }
        Ok(Self::compile(rules))
    }

    fn compile(rules: Vec<SecretRule>) -> Self {
        let mut patterns = Vec::new();
        let mut keyword_to_rules: Vec<Vec<usize>> = Vec::new();
        for (ri, rule) in rules.iter().enumerate() {
            for kw in &rule.keywords {
                patterns.push(kw.clone());
                keyword_to_rules.push(vec![ri]);
            }
        }
        // Merge duplicate keywords
        let mut merged_patterns = Vec::new();
        let mut merged_map: Vec<Vec<usize>> = Vec::new();
        for (pat, ris) in patterns.into_iter().zip(keyword_to_rules) {
            if let Some(idx) = merged_patterns.iter().position(|p| p == &pat) {
                for r in ris {
                    if !merged_map[idx].contains(&r) {
                        merged_map[idx].push(r);
                    }
                }
            } else {
                merged_patterns.push(pat);
                merged_map.push(ris);
            }
        }

        let prefilter = if merged_patterns.is_empty() {
            None
        } else {
            Some(
                AhoCorasick::builder()
                    .ascii_case_insensitive(true)
                    .build(&merged_patterns)
                    .expect("aho-corasick build"),
            )
        };

        Self {
            rules,
            prefilter,
            keyword_to_rules: merged_map,
        }
    }

    /// Rule indices whose keywords appear in `text`. If a rule has no keywords,
    /// it is always considered a candidate.
    pub fn candidate_rules(&self, text: &str) -> Vec<usize> {
        let mut set = HashSet::new();
        for (i, rule) in self.rules.iter().enumerate() {
            if rule.keywords.is_empty() {
                set.insert(i);
            }
        }
        if let Some(ac) = &self.prefilter {
            // Overlapping matches matter: "sk-" must not hide "sk-ant-".
            for m in ac.find_overlapping_iter(text) {
                for &ri in &self.keyword_to_rules[m.pattern()] {
                    set.insert(ri);
                }
            }
        }
        let mut v: Vec<_> = set.into_iter().collect();
        v.sort_unstable();
        v
    }

    pub fn get(&self, id: &str) -> Option<&SecretRule> {
        self.rules.iter().find(|r| r.id == id)
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

/// Convenience: load builtins with no disables.
pub fn load_builtin_rules() -> anyhow::Result<RuleSet> {
    RuleSet::builtin(&[])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_builtins() {
        let set = load_builtin_rules().unwrap();
        assert!(set.len() >= 15);
        assert!(set.get("aws-access-key").is_some());
        assert!(set.get("openai-api-key").is_some());
        assert!(set.get("pem-private-key").is_some());
    }

    #[test]
    fn disable_removes_rule() {
        let set = RuleSet::builtin(&["aws-access-key".into()]).unwrap();
        assert!(set.get("aws-access-key").is_none());
        assert!(set.get("github-pat").is_some());
    }

    #[test]
    fn prefilter_finds_candidates() {
        let set = load_builtin_rules().unwrap();
        let text = "export OPENAI_KEY=sk-abcdefghijklmnopqrstuvwxyz";
        let cands = set.candidate_rules(text);
        assert!(!cands.is_empty());
        assert!(cands.iter().any(|&i| set.rules[i].id == "openai-api-key"));
    }
}
