//! Dockerfile and related config checks.

use crate::severity::Severity;
use crate::web::{Check, CheckContext, WebFinding};
use std::path::PathBuf;

pub struct DockerCheck;

impl Check for DockerCheck {
    fn id(&self) -> &'static str {
        "web-docker"
    }
    fn name(&self) -> &'static str {
        "Docker and deploy config"
    }
    fn description(&self) -> &'static str {
        "Flags running as root, latest tags, secrets in ENV/ARG, and missing .dockerignore entries"
    }

    fn run(&self, ctx: &CheckContext<'_>) -> anyhow::Result<Vec<WebFinding>> {
        let mut findings = Vec::new();

        for name in ["Dockerfile", "dockerfile", "Containerfile"] {
            let path = ctx.root.join(name);
            if !path.exists() {
                continue;
            }
            let text = std::fs::read_to_string(&path)?;
            findings.extend(scan_dockerfile(name, &text));
        }

        // .dockerignore missing .env
        if ctx.root.join("Dockerfile").exists() || ctx.root.join("dockerfile").exists() {
            let dockerignore = ctx.root.join(".dockerignore");
            if !dockerignore.exists() {
                findings.push(WebFinding::new(
                    "web-docker-missing-dockerignore",
                    Severity::Medium,
                    PathBuf::from("Dockerfile"),
                    1,
                    "No .dockerignore file",
                    "Without .dockerignore, secrets like `.env` may be copied into the build context.",
                    "Add a `.dockerignore` that excludes `.env`, `.git`, and other secrets.",
                ));
            } else {
                let text = std::fs::read_to_string(&dockerignore).unwrap_or_default();
                if !text.lines().any(|l| {
                    let t = l.trim();
                    t == ".env" || t == "**/.env" || t.ends_with(".env")
                }) {
                    findings.push(WebFinding::new(
                        "web-docker-dockerignore-env",
                        Severity::High,
                        PathBuf::from(".dockerignore"),
                        1,
                        ".dockerignore does not exclude .env",
                        "`.env` in the build context can leak into image layers.",
                        "Add `.env` (and `.env.*` if appropriate) to `.dockerignore`.",
                    ));
                }
            }
        }

        Ok(findings)
    }
}

fn scan_dockerfile(name: &str, text: &str) -> Vec<WebFinding> {
    let mut findings = Vec::new();
    let mut has_user = false;
    let mut user_is_root = false;

    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let upper = trimmed.to_ascii_uppercase();
        let lower = trimmed.to_ascii_lowercase();

        if upper.starts_with("USER ") {
            has_user = true;
            let user = trimmed[5..].trim();
            if user == "0" || user.eq_ignore_ascii_case("root") {
                user_is_root = true;
                findings.push(WebFinding::new(
                    "web-docker-user-root",
                    Severity::High,
                    PathBuf::from(name),
                    idx + 1,
                    "Container runs as root",
                    "Root containers increase the blast radius of a compromise.",
                    "Add a non-root `USER` (and matching useradd) before the final entrypoint.",
                ));
            }
        }

        if upper.starts_with("FROM ") && (lower.ends_with(":latest") || !lower.contains(':')) {
            // scratch/base without tag
            if lower.ends_with(":latest") {
                findings.push(WebFinding::new(
                    "web-docker-latest-tag",
                    Severity::Medium,
                    PathBuf::from(name),
                    idx + 1,
                    "Image tag is `latest`",
                    "`latest` moves under you and breaks reproducible, reviewable builds.",
                    "Pin images to a digest (`@sha256:…`) or an immutable version tag.",
                ));
            }
        }

        if upper.starts_with("ENV ") || upper.starts_with("ARG ") {
            let rest = &lower[4..];
            if rest.contains("secret")
                || rest.contains("password")
                || rest.contains("token")
                || rest.contains("api_key")
                || rest.contains("private_key")
                || rest.contains("access_key")
            {
                // Ignore empty declarations without values when possible
                if rest.contains('=') {
                    findings.push(WebFinding::new(
                        "web-docker-secret-env",
                        Severity::Critical,
                        PathBuf::from(name),
                        idx + 1,
                        "Secret-like value in ENV/ARG",
                        "Dockerfile ENV/ARG values end up in image history and build logs.",
                        "Pass secrets at runtime via an orchestrator/secret store — never bake them into the image.",
                    ));
                }
            }
        }
    }

    if !has_user && !user_is_root {
        findings.push(WebFinding::new(
            "web-docker-no-user",
            Severity::Medium,
            PathBuf::from(name),
            1,
            "Dockerfile never sets USER",
            "Default images often run as root unless USER is set.",
            "Create a non-root user and add a final `USER` directive.",
        ));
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
    fn flags_latest_root_and_env_secret() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("Dockerfile"),
            "FROM node:latest\nENV API_SECRET=supersecret\nCMD [\"node\",\"app.js\"]\n",
        )
        .unwrap();
        let stack = Stack {
            docker: true,
            ..Stack::default()
        };
        let files = vec![PathBuf::from("Dockerfile")];
        let ctx = CheckContext {
            root: dir.path(),
            stack: &stack,
            files: &files,
        };
        let findings = DockerCheck.run(&ctx).unwrap();
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "web-docker-latest-tag"));
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "web-docker-secret-env"));
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "web-docker-missing-dockerignore"));
    }
}
