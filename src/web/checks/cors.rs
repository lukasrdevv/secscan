//! CORS misconfiguration checks.

use crate::severity::Severity;
use crate::web::{Check, CheckContext, WebFinding};

pub struct CorsCheck;

impl Check for CorsCheck {
    fn id(&self) -> &'static str {
        "web-cors"
    }
    fn name(&self) -> &'static str {
        "CORS configuration"
    }
    fn description(&self) -> &'static str {
        "Detects wildcard origins, credentials+wildcard, and reflected Origin without allowlist"
    }

    fn run(&self, ctx: &CheckContext<'_>) -> anyhow::Result<Vec<WebFinding>> {
        let mut findings = Vec::new();
        let suffixes = [".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"];

        for file in ctx.files_with_suffixes(&suffixes) {
            let text = match ctx.read_relative(file) {
                Ok(t) => t,
                Err(_) => continue,
            };
            let lines: Vec<&str> = text.lines().collect();
            for (idx, line) in lines.iter().enumerate() {
                let lower = line.to_ascii_lowercase();

                // origin: '*' or Access-Control-Allow-Origin: *
                let wildcard = (lower.contains("origin")
                    && (lower.contains("'*'")
                        || lower.contains("\"*\"")
                        || lower.contains("origin: *")
                        || lower.contains("origin:*")))
                    || lower.contains("access-control-allow-origin") && lower.contains("*");

                if wildcard {
                    let window = lines
                        .iter()
                        .skip(idx.saturating_sub(3))
                        .take(10)
                        .copied()
                        .collect::<Vec<_>>()
                        .join("\n")
                        .to_ascii_lowercase();
                    let with_creds = window.contains("credentials")
                        && (window.contains("true")
                            || window.contains("'include'")
                            || window.contains("\"include\""));

                    if with_creds {
                        findings.push(WebFinding::new(
                            "web-cors-wildcard-credentials",
                            Severity::Critical,
                            file.clone(),
                            idx + 1,
                            "CORS wildcard origin with credentials",
                            "Browsers forbid *, but reflecting * with credentials misconfig is a common auth bypass pattern when Origin is echoed.",
                            "Use an explicit origin allowlist and never combine `*` with `Access-Control-Allow-Credentials: true`.",
                        ));
                    } else {
                        findings.push(WebFinding::new(
                            "web-cors-wildcard",
                            Severity::High,
                            file.clone(),
                            idx + 1,
                            "CORS allows any origin (*)",
                            "A wildcard origin lets any website read authenticated-or-sensitive API responses if credentials/cookies aren't needed.",
                            "Replace `*` with a strict allowlist of trusted front-end origins.",
                        ));
                    }
                }

                // Reflecting request Origin without an allowlist check nearby
                if (lower.contains("req.headers.origin")
                    || lower.contains("request.headers.get('origin')")
                    || lower.contains("request.headers.get(\"origin\")"))
                    && (lower.contains("access-control-allow-origin")
                        || lower.contains("setheader")
                        || lower.contains("headers.set")
                        || lower.contains("origin:"))
                {
                    let window = lines
                        .iter()
                        .skip(idx.saturating_sub(5))
                        .take(15)
                        .copied()
                        .collect::<Vec<_>>()
                        .join("\n")
                        .to_ascii_lowercase();
                    let has_allowlist = window.contains("allowlist")
                        || window.contains("whitelist")
                        || window.contains("allowedorigins")
                        || window.contains("allowed_origins")
                        || window.contains(".includes(")
                        || window.contains(".has(");
                    if !has_allowlist {
                        findings.push(WebFinding::new(
                            "web-cors-reflect-origin",
                            Severity::High,
                            file.clone(),
                            idx + 1,
                            "Reflecting request Origin without allowlist",
                            "Echoing any Origin effectively disables CORS protections.",
                            "Check the request Origin against an explicit allowlist before setting Access-Control-Allow-Origin.",
                        ));
                    }
                }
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
    use std::path::PathBuf;
    use tempfile::tempdir;

    #[test]
    fn flags_wildcard() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("app.js"),
            "app.use(cors({ origin: '*' }));\n",
        )
        .unwrap();
        let stack = Stack::default();
        let files = vec![PathBuf::from("app.js")];
        let ctx = CheckContext {
            root: dir.path(),
            stack: &stack,
            files: &files,
        };
        let findings = CorsCheck.run(&ctx).unwrap();
        assert!(findings.iter().any(|f| f.rule_id == "web-cors-wildcard"));
    }

    #[test]
    fn flags_wildcard_with_credentials() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("app.js"),
            "app.use(cors({ origin: '*', credentials: true }));\n",
        )
        .unwrap();
        let stack = Stack::default();
        let files = vec![PathBuf::from("app.js")];
        let ctx = CheckContext {
            root: dir.path(),
            stack: &stack,
            files: &files,
        };
        let findings = CorsCheck.run(&ctx).unwrap();
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "web-cors-wildcard-credentials"),
            "{findings:?}"
        );
    }
}
