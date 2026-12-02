//! Render fix prompts for individual or grouped findings.

use crate::fixprompt::finding_id;
use crate::secrets::SecretHit;
use crate::severity::Severity;
use crate::web::WebFinding;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

/// Which AI tool the prompt is aimed at (only changes the opening line).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AiTool {
    #[default]
    Generic,
    Cursor,
    Claude,
}

/// Normalized finding used by the fix-prompt renderer.
#[derive(Debug, Clone, Serialize)]
pub struct FixPromptFinding {
    pub id: String,
    pub rule_id: String,
    pub severity: Severity,
    pub file: String,
    pub line: usize,
    pub masked_snippet: Option<String>,
    pub what_is_wrong: String,
    pub why_it_matters: String,
    pub fix_prompt_template: String,
    pub language: String,
    pub framework: String,
    pub is_secret: bool,
    pub commit: Option<String>,
}

impl FixPromptFinding {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        rule_id: impl Into<String>,
        severity: Severity,
        file: impl AsRef<Path>,
        line: usize,
        masked_snippet: Option<String>,
        what_is_wrong: impl Into<String>,
        why_it_matters: impl Into<String>,
        fix_prompt_template: impl Into<String>,
        language: impl Into<String>,
        framework: impl Into<String>,
        is_secret: bool,
        commit: Option<String>,
    ) -> Self {
        let file = file.as_ref().to_string_lossy().replace('\\', "/");
        let rule_id = rule_id.into();
        let line = line.max(1);
        let id = finding_id(&rule_id, &file, line);
        Self {
            id,
            rule_id,
            severity,
            file,
            line,
            masked_snippet,
            what_is_wrong: what_is_wrong.into(),
            why_it_matters: why_it_matters.into(),
            fix_prompt_template: fix_prompt_template.into(),
            language: language.into(),
            framework: framework.into(),
            is_secret,
            commit,
        }
    }

    pub fn from_secret(hit: &SecretHit, framework: &str) -> Self {
        // Rotate warning for leaked secret values, tracked `.env`, or history hits.
        let is_secret = !hit.rule_id.starts_with("risky-")
            || hit.rule_id == "risky-dotenv-tracked"
            || hit.commit.is_some();
        Self::new(
            hit.rule_id.clone(),
            hit.severity,
            &hit.file,
            hit.line,
            Some(hit.masked.clone()),
            hit.what_is_wrong.clone(),
            hit.why_it_matters.clone(),
            hit.fix_prompt_template.clone(),
            detect_language(&hit.file),
            framework,
            is_secret,
            hit.commit.clone(),
        )
    }

    pub fn from_web(finding: &WebFinding, framework: &str) -> Self {
        Self::new(
            finding.rule_id.clone(),
            finding.severity,
            &finding.file,
            finding.line,
            None,
            finding.what_is_wrong.clone(),
            finding.why_it_matters.clone(),
            finding.fix_prompt_template.clone(),
            detect_language(&finding.file),
            framework,
            false,
            None,
        )
    }
}

/// Detect a language label from a file path.
pub fn detect_language(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "ts" | "tsx" => "TypeScript",
        "js" | "jsx" | "mjs" | "cjs" => "JavaScript",
        "rs" => "Rust",
        "py" => "Python",
        "go" => "Go",
        "java" => "Java",
        "rb" => "Ruby",
        "php" => "PHP",
        "env" => "dotenv",
        "toml" => "TOML",
        "json" => "JSON",
        "yml" | "yaml" => "YAML",
        "md" => "Markdown",
        _ => {
            let name = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if name.starts_with(".env") {
                "dotenv"
            } else if name == "dockerfile" {
                "Dockerfile"
            } else {
                "unknown"
            }
        }
    }
}

fn apply_template(template: &str, finding: &FixPromptFinding, tool: AiTool) -> String {
    let masked = finding.masked_snippet.as_deref().unwrap_or("");
    // Cursor already pins the path via `@file`; avoid repeating it in the body.
    let file_ref = match tool {
        AiTool::Cursor => "this file",
        AiTool::Generic | AiTool::Claude => finding.file.as_str(),
    };
    template
        .replace("{file}", file_ref)
        .replace("{line}", &finding.line.to_string())
        .replace("{rule_id}", &finding.rule_id)
        .replace("{masked_snippet}", masked)
        .replace("{language}", &finding.language)
        .replace("{framework}", &finding.framework)
}

fn tool_prefix(tool: AiTool, finding: &FixPromptFinding) -> String {
    match tool {
        AiTool::Generic | AiTool::Claude => String::new(),
        AiTool::Cursor => format!("@{} ", finding.file),
    }
}

/// Render a single-finding fix prompt.
pub fn render_fix_prompt(finding: &FixPromptFinding, tool: AiTool) -> String {
    let body = apply_template(&finding.fix_prompt_template, finding, tool);
    let mut out = String::new();
    out.push_str(&tool_prefix(tool, finding));
    out.push_str(body.trim());
    if !out.ends_with("Change nothing else.") {
        if !out.ends_with('.') {
            out.push('.');
        }
        out.push(' ');
        out.push_str("Change nothing else.");
    }
    out
}

/// Combine findings of the same rule into one prompt with a location list.
pub fn render_grouped_prompt(
    rule_id: &str,
    findings: &[&FixPromptFinding],
    tool: AiTool,
) -> String {
    assert!(!findings.is_empty());
    if findings.len() == 1 {
        return render_fix_prompt(findings[0], tool);
    }
    let first = findings[0];
    let mut locations = String::new();
    for f in findings {
        locations.push_str(&format!("- `{}` line {}\n", f.file, f.line));
    }
    let opener = match tool {
        AiTool::Generic | AiTool::Claude => String::new(),
        AiTool::Cursor => format!("@{} ", first.file),
    };
    format!(
        "{opener}Fix every `{rule_id}` finding listed below the same way. {what} {why}\nLocations:\n{locations}Apply the same minimal fix at each location. Change nothing else.",
        what = first.what_is_wrong,
        why = first.why_it_matters,
    )
}

pub fn group_findings(findings: &[FixPromptFinding]) -> BTreeMap<String, Vec<&FixPromptFinding>> {
    let mut map: BTreeMap<String, Vec<&FixPromptFinding>> = BTreeMap::new();
    for f in findings {
        map.entry(f.rule_id.clone()).or_default().push(f);
    }
    map
}

/// Pretty copyable block for CLI output.
pub fn format_fix_prompt_block(finding: &FixPromptFinding, tool: AiTool) -> String {
    let prompt = render_fix_prompt(finding, tool);
    let mut out = String::new();
    out.push_str(&format!(
        "[{}] {}  {}:{}  {}\n",
        finding.id, finding.severity, finding.file, finding.line, finding.rule_id
    ));
    out.push_str(&format!("what: {}\n", finding.what_is_wrong));
    out.push_str(&format!("why:  {}\n", finding.why_it_matters));
    if finding.is_secret {
        out.push_str("warning: Rotate this key now. Removing it from the code doesn't make it safe, because it's in your git history.");
        if let Some(commit) = &finding.commit {
            out.push_str(&format!(" (commit {commit})"));
        }
        out.push('\n');
    }
    out.push_str("----- fix prompt -----\n");
    out.push_str(&prompt);
    out.push('\n');
    out.push_str("----------------------\n");
    out
}

/// Write a Markdown checklist of prompts grouped by severity.
pub fn write_fix_prompts_markdown(
    out: &mut dyn Write,
    findings: &[FixPromptFinding],
    tool: AiTool,
    grouped: bool,
) -> anyhow::Result<()> {
    writeln!(out, "# secscan fix prompts\n")?;
    writeln!(
        out,
        "_Generated offline by secscan. Work through one checkbox at a time._\n"
    )?;

    let mut by_sev: BTreeMap<Severity, Vec<&FixPromptFinding>> = BTreeMap::new();
    for f in findings {
        // BTreeMap needs Ord — Severity already has Ord descending via PartialOrd
        by_sev.entry(f.severity).or_default().push(f);
    }

    // Print critical → low
    for sev in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
    ] {
        let Some(list) = by_sev.get(&sev) else {
            continue;
        };
        writeln!(out, "## {}\n", sev)?;
        if grouped {
            let mut groups: BTreeMap<String, Vec<&FixPromptFinding>> = BTreeMap::new();
            for f in list {
                groups.entry(f.rule_id.clone()).or_default().push(*f);
            }
            for (rule, fs) in groups {
                let prompt = render_grouped_prompt(&rule, &fs, tool);
                let ids: Vec<_> = fs.iter().map(|f| f.id.as_str()).collect();
                writeln!(out, "- [ ] **{rule}** (`{}`)", ids.join(", "))?;
                if fs.iter().any(|f| f.is_secret) {
                    writeln!(
                        out,
                        "  > Rotate affected keys now. Removing them from code does not make them safe if they are in git history."
                    )?;
                }
                writeln!(out, "\n```text\n{prompt}\n```\n")?;
            }
        } else {
            for f in list {
                let prompt = render_fix_prompt(f, tool);
                writeln!(
                    out,
                    "- [ ] **{}** `{}` — `{}:{}`",
                    f.id, f.rule_id, f.file, f.line
                )?;
                writeln!(out, "  - {}", f.what_is_wrong)?;
                if f.is_secret {
                    write!(
                        out,
                        "  > Rotate this key now. Removing it from the code doesn't make it safe, because it's in your git history."
                    )?;
                    if let Some(c) = &f.commit {
                        write!(out, " (commit {c})")?;
                    }
                    writeln!(out)?;
                }
                writeln!(out, "\n```text\n{prompt}\n```\n")?;
            }
        }
    }
    Ok(())
}

/// Copy text to the system clipboard (offline, local only).
pub fn copy_to_clipboard(text: &str) -> anyhow::Result<()> {
    let mut clipboard =
        arboard::Clipboard::new().map_err(|e| anyhow::anyhow!("clipboard unavailable: {e}"))?;
    clipboard
        .set_text(text.to_string())
        .map_err(|e| anyhow::anyhow!("failed to set clipboard: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn sample() -> FixPromptFinding {
        FixPromptFinding::new(
            "openai-api-key",
            Severity::Critical,
            "src/lib/openai.ts",
            12,
            Some("OPENAI_API_KEY=sk-p…Zq".into()),
            "There is a hardcoded OpenAI API key.",
            "Leaked API keys can be abused by anyone who finds them.",
            "In `{file}` line {line} there is a hardcoded OpenAI API key (`{masked_snippet}`). Move it to an environment variable read on the server only, add it to `.env.example` without a value, and make sure `.env` is in `.gitignore`. Change nothing else.",
            "TypeScript",
            "Next.js",
            true,
            None,
        )
    }

    #[test]
    fn renders_masked_not_full() {
        let p = render_fix_prompt(&sample(), AiTool::Generic);
        assert!(p.contains("OPENAI_API_KEY=sk-p…Zq"));
        assert!(p.contains("Change nothing else."));
        assert!(p.contains("src/lib/openai.ts"));
        assert!(!p.contains("sk-proj-FULLSECRET"));
    }

    #[test]
    fn cursor_prefix_mentions_file_once() {
        let p = render_fix_prompt(&sample(), AiTool::Cursor);
        assert!(p.starts_with("@src/lib/openai.ts "));
        assert_eq!(p.matches("src/lib/openai.ts").count(), 1);
        assert!(!p.starts_with("Edit "));
    }

    #[test]
    fn claude_has_no_edit_opener() {
        let p = render_fix_prompt(&sample(), AiTool::Claude);
        assert!(!p.starts_with("Edit "));
        assert_eq!(p.matches("src/lib/openai.ts").count(), 1);
    }

    #[test]
    fn detect_language_works() {
        assert_eq!(detect_language(Path::new("a.ts")), "TypeScript");
        assert_eq!(detect_language(Path::new(".env")), "dotenv");
        assert_eq!(detect_language(Path::new("Dockerfile")), "Dockerfile");
    }
}
