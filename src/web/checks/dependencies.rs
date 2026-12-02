//! Offline dependency hygiene (no CVE database — defer to npm/cargo audit).

use crate::severity::Severity;
use crate::web::{Check, CheckContext, WebFinding};
use std::path::PathBuf;

pub struct DependenciesCheck;

impl Check for DependenciesCheck {
    fn id(&self) -> &'static str {
        "web-dependencies"
    }
    fn name(&self) -> &'static str {
        "Dependency hygiene (offline)"
    }
    fn description(&self) -> &'static str {
        "Flags unpinned/latest versions, git/URL deps, and install scripts without claiming CVE data"
    }

    fn run(&self, ctx: &CheckContext<'_>) -> anyhow::Result<Vec<WebFinding>> {
        let mut findings = Vec::new();

        // package.json
        if let Ok(text) = std::fs::read_to_string(ctx.root.join("package.json")) {
            findings.extend(scan_package_json(&text));
        }

        // Note about audits — always emit a low informational finding once if lockfiles exist
        let has_npm = ctx.root.join("package-lock.json").exists()
            || ctx.root.join("pnpm-lock.yaml").exists()
            || ctx.root.join("yarn.lock").exists();
        let has_cargo = ctx.root.join("Cargo.lock").exists();
        if has_npm || has_cargo {
            findings.push(WebFinding::new(
                "web-deps-audit-reminder",
                Severity::Low,
                if has_npm {
                    PathBuf::from("package.json")
                } else {
                    PathBuf::from("Cargo.toml")
                },
                1,
                "Run a dedicated advisory scanner for CVEs",
                "secscan does not ship a CVE database and will not claim vulnerability matches.",
                "Use `npm audit` / `pnpm audit` and `cargo audit` (or Dependabot/Snyk) for advisory data.",
            ));
        }

        if let Ok(text) = std::fs::read_to_string(ctx.root.join("Cargo.toml")) {
            findings.extend(scan_cargo_toml(&text));
        }

        Ok(findings)
    }
}

fn scan_package_json(text: &str) -> Vec<WebFinding> {
    let mut findings = Vec::new();
    // Naive line scan to avoid pulling a full JSON path library for comments-free package.json
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if !trimmed.contains(':') {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();

        if lower.contains("\"latest\"") || lower.contains(": \"*\"") || lower.contains(":\"*\"") {
            findings.push(WebFinding::new(
                "web-deps-unpinned",
                Severity::Medium,
                PathBuf::from("package.json"),
                idx + 1,
                "Unpinned or 'latest' dependency",
                "Floating versions make builds non-reproducible and can pull breaking or compromised releases.",
                "Pin exact versions (and commit a lockfile).",
            ));
        }

        if lower.contains("github:")
            || lower.contains("git+")
            || lower.contains("http://")
            || lower.contains("https://github.com")
            || lower.contains("https://gitlab.com")
        {
            // Only when it looks like a dependency value, not repository field alone —
            // still useful as a signal.
            if !lower.contains("\"repository\"") {
                findings.push(WebFinding::new(
                    "web-deps-git-url",
                    Severity::Medium,
                    PathBuf::from("package.json"),
                    idx + 1,
                    "Git/URL dependency",
                    "Remote git/URL dependencies bypass the registry and may track a moving branch.",
                    "Prefer registry packages with pinned versions, or pin git deps to a full commit SHA.",
                ));
            }
        }

        if lower.contains("\"preinstall\"")
            || lower.contains("\"postinstall\"")
            || lower.contains("\"install\"")
        {
            // Avoid matching dependency name "install"
            if lower.contains("scripts") || idx > 0 {
                // Check we're inside scripts by searching nearby
            }
            if (lower.contains("preinstall")
                || lower.contains("postinstall")
                || lower.contains("\"install\""))
                && (lower.contains("curl ")
                    || lower.contains("wget ")
                    || lower.contains("node ")
                    || lower.contains("bash ")
                    || lower.contains("sh "))
            {
                findings.push(WebFinding::new(
                    "web-deps-install-script",
                    Severity::High,
                    PathBuf::from("package.json"),
                    idx + 1,
                    "Potentially risky install script",
                    "Install scripts run on npm/pnpm install and are a common malware foothold.",
                    "Review install scripts carefully; avoid downloading remote payloads during install.",
                ));
            }
        }
    }

    // Detect scripts.preinstall/postinstall blocks more carefully
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(text) {
        if let Some(scripts) = v.get("scripts").and_then(|s| s.as_object()) {
            for key in ["preinstall", "postinstall", "install"] {
                if let Some(cmd) = scripts.get(key).and_then(|c| c.as_str()) {
                    findings.push(WebFinding::new(
                        "web-deps-install-script",
                        Severity::Medium,
                        PathBuf::from("package.json"),
                        1,
                        format!("package.json defines an `{key}` script"),
                        "Lifecycle install scripts execute automatically and expand the supply-chain attack surface.",
                        format!("Review `{key}` (`{cmd}`); remove it if unnecessary."),
                    ));
                }
            }
        }
        for section in ["dependencies", "devDependencies", "optionalDependencies"] {
            if let Some(deps) = v.get(section).and_then(|d| d.as_object()) {
                for (name, ver) in deps {
                    let ver_s = ver.as_str().unwrap_or("");
                    if ver_s == "latest" || ver_s == "*" {
                        findings.push(WebFinding::new(
                            "web-deps-unpinned",
                            Severity::Medium,
                            PathBuf::from("package.json"),
                            1,
                            format!("Dependency `{name}` is unpinned ({ver_s})"),
                            "Floating versions make builds non-reproducible.",
                            "Pin an exact version and commit the lockfile.",
                        ));
                    }
                    if ver_s.starts_with("git+")
                        || ver_s.starts_with("github:")
                        || ver_s.starts_with("http://")
                        || ver_s.starts_with("https://")
                    {
                        findings.push(WebFinding::new(
                            "web-deps-git-url",
                            Severity::Medium,
                            PathBuf::from("package.json"),
                            1,
                            format!("Dependency `{name}` comes from git/URL"),
                            "Remote VCS dependencies may track mutable refs.",
                            "Pin to a registry release or a full commit SHA.",
                        ));
                    }
                }
            }
        }
    }

    findings
}

fn scan_cargo_toml(text: &str) -> Vec<WebFinding> {
    let mut findings = Vec::new();
    let mut in_deps = false;
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_deps = trimmed.contains("dependencies");
            continue;
        }
        if !in_deps || trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("git =") || lower.contains("git=") {
            findings.push(WebFinding::new(
                "web-deps-git-url",
                Severity::Medium,
                PathBuf::from("Cargo.toml"),
                idx + 1,
                "Cargo dependency from git",
                "Git crates may track a branch tip rather than a reviewed revision.",
                "Pin `rev = \"…\"` to a full commit hash, or use crates.io versions.",
            ));
        }
        if lower.contains("version = \"*\"") || lower.contains("version=\"*\"") {
            findings.push(WebFinding::new(
                "web-deps-unpinned",
                Severity::Medium,
                PathBuf::from("Cargo.toml"),
                idx + 1,
                "Unpinned Cargo dependency",
                "Wildcard versions reduce reproducibility.",
                "Pin a compatible version and commit Cargo.lock for binaries.",
            ));
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::stack::Stack;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn flags_latest_and_reminds_audit() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"dependencies":{"leftpad":"latest"},"scripts":{"postinstall":"node setup.js"}}"#,
        )
        .unwrap();
        fs::write(dir.path().join("package-lock.json"), "{}").unwrap();
        let stack = Stack::default();
        let files = vec![PathBuf::from("package.json")];
        let ctx = CheckContext {
            root: dir.path(),
            stack: &stack,
            files: &files,
        };
        let findings = DependenciesCheck.run(&ctx).unwrap();
        assert!(findings.iter().any(|f| f.rule_id == "web-deps-unpinned"));
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "web-deps-audit-reminder"));
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "web-deps-install-script"));
    }
}
