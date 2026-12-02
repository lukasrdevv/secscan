//! Build output hygiene: source maps, .git, .env, backups in public dirs, robots.txt.

use crate::severity::Severity;
use crate::web::{Check, CheckContext, WebFinding};
use std::path::PathBuf;

pub struct BuildHygieneCheck;

impl Check for BuildHygieneCheck {
    fn id(&self) -> &'static str {
        "web-build-hygiene"
    }
    fn name(&self) -> &'static str {
        "Build output hygiene"
    }
    fn description(&self) -> &'static str {
        "Flags source maps, .git/.env/backups in public output, and robots.txt leaking sensitive paths"
    }

    fn run(&self, ctx: &CheckContext<'_>) -> anyhow::Result<Vec<WebFinding>> {
        let mut findings = Vec::new();

        // Source maps are often skipped by the text walker — probe public dirs directly.
        for dir in ["public", "dist", "out"] {
            let root = ctx.root.join(dir);
            if !root.is_dir() {
                continue;
            }
            if let Ok(entries) = std::fs::read_dir(&root) {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                    if name.ends_with(".map") {
                        findings.push(WebFinding::new(
                            "web-public-sourcemap",
                            Severity::Medium,
                            PathBuf::from(format!("{dir}/{name}")),
                            1,
                            "Source map in public output",
                            "Public source maps expose original source, easing vulnerability discovery.",
                            "Disable production source maps or keep them private to your error tracker.",
                        ));
                    }
                }
            }
        }

        for file in ctx.files {
            let rel = file.to_string_lossy().replace('\\', "/");
            let lower = rel.to_ascii_lowercase();
            let in_public = lower.starts_with("public/")
                || lower.contains("/public/")
                || lower.starts_with("dist/")
                || lower.contains("/dist/")
                || lower.starts_with("out/")
                || lower.contains("/.next/static/");

            if in_public && lower.ends_with(".map") {
                findings.push(WebFinding::new(
                    "web-public-sourcemap",
                    Severity::Medium,
                    file.clone(),
                    1,
                    "Source map in public output",
                    "Public source maps expose original source, easing vulnerability discovery.",
                    "Disable production source maps or keep them private to your error tracker.",
                ));
            }

            if in_public {
                let name = file
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if name == ".git"
                    || name == ".env"
                    || name.starts_with(".env.")
                    || name.ends_with(".bak")
                    || name.ends_with(".old")
                    || name.ends_with("~")
                    || name.ends_with(".swp")
                {
                    findings.push(WebFinding::new(
                        "web-public-sensitive-file",
                        Severity::Critical,
                        file.clone(),
                        1,
                        format!("Sensitive file in public output: {name}"),
                        "Files under public/dist are served to the internet.",
                        "Remove the file from the public directory and ensure build pipelines exclude it.",
                    ));
                }
            }

            if file.file_name().and_then(|s| s.to_str()) == Some("robots.txt") {
                if let Ok(text) = ctx.read_relative(file) {
                    for (idx, line) in text.lines().enumerate() {
                        let lower = line.to_ascii_lowercase();
                        if lower.contains("disallow:")
                            && (lower.contains("/admin")
                                || lower.contains("/.env")
                                || lower.contains("/internal")
                                || lower.contains("/debug")
                                || lower.contains("/backup")
                                || lower.contains("/config"))
                        {
                            findings.push(WebFinding::new(
                                "web-robots-sensitive-path",
                                Severity::Low,
                                file.clone(),
                                idx + 1,
                                "robots.txt lists a sensitive path",
                                "Disallow entries advertise the existence of sensitive locations to attackers.",
                                "Avoid listing secret/admin paths in robots.txt; protect them with auth instead.",
                            ));
                        }
                    }
                }
            }
        }

        // Also check for a nested .git directory path existing under public/dist even if not in walker
        for candidate in ["public/.git", "dist/.git", "out/.git"] {
            if ctx.root.join(candidate).exists() {
                findings.push(WebFinding::new(
                    "web-public-sensitive-file",
                    Severity::Critical,
                    PathBuf::from(candidate),
                    1,
                    "`.git` directory present under public output",
                    "Exposing `.git` can leak full source history.",
                    "Ensure `.git` is never copied into deployable static directories.",
                ));
            }
        }

        Ok(findings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::stack::Stack;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn flags_public_map_and_robots() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("public")).unwrap();
        fs::write(dir.path().join("public/app.js.map"), "{}").unwrap();
        fs::write(
            dir.path().join("public/robots.txt"),
            "User-agent: *\nDisallow: /admin\n",
        )
        .unwrap();
        let stack = Stack::default();
        let files = vec![
            PathBuf::from("public/app.js.map"),
            PathBuf::from("public/robots.txt"),
        ];
        let ctx = CheckContext {
            root: dir.path(),
            stack: &stack,
            files: &files,
        };
        let findings = BuildHygieneCheck.run(&ctx).unwrap();
        assert!(findings.iter().any(|f| f.rule_id == "web-public-sourcemap"));
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "web-robots-sensitive-path"));
    }
}
