//! Browser-exposed secrets (NEXT_PUBLIC_*, VITE_*, REACT_APP_*).

use crate::severity::Severity;
use crate::web::{Check, CheckContext, WebFinding};
use regex::Regex;
use std::sync::OnceLock;

pub struct ClientSecretsCheck;

fn public_env_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\b((?:NEXT_PUBLIC_|VITE_|REACT_APP_)[A-Z0-9_]*(?:SECRET|PRIVATE|TOKEN|SERVICE_ROLE|PASSWORD|KEY)[A-Z0-9_]*)\s*="#).unwrap()
    })
}

fn import_server_in_client_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:from\s+['\"][^'\"]*(?:secret|server-only|private)[^'\"]*['\"]|process\.env\.(?:[A-Z0-9_]*SECRET[A-Z0-9_]*|[A-Z0-9_]*SERVICE_ROLE[A-Z0-9_]*))"#,
        )
        .unwrap()
    })
}

impl Check for ClientSecretsCheck {
    fn id(&self) -> &'static str {
        "web-client-secrets"
    }
    fn name(&self) -> &'static str {
        "Client-exposed secrets"
    }
    fn description(&self) -> &'static str {
        "Flags NEXT_PUBLIC_/VITE_/REACT_APP_ vars that look like secrets and server keys in client components"
    }

    fn run(&self, ctx: &CheckContext<'_>) -> anyhow::Result<Vec<WebFinding>> {
        let mut findings = Vec::new();
        let suffixes = [
            ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".env", ".local",
        ];

        for file in ctx.files.iter() {
            let s = file.to_string_lossy().to_ascii_lowercase();
            if !(suffixes.iter().any(|suf| s.ends_with(suf))
                || s.contains(".env")
                || s.ends_with("env.local"))
            {
                continue;
            }
            let text = match ctx.read_relative(file) {
                Ok(t) => t,
                Err(_) => continue,
            };

            let is_client = text.contains("\"use client\"") || text.contains("'use client'");

            for (idx, line) in text.lines().enumerate() {
                if let Some(caps) = public_env_re().captures(line) {
                    let name = caps.get(1).map(|m| m.as_str()).unwrap_or("VAR");
                    findings.push(WebFinding::new(
                        "web-public-env-secret",
                        Severity::Critical,
                        file.clone(),
                        idx + 1,
                        format!("Public env var looks like a secret: {name}"),
                        "NEXT_PUBLIC_/VITE_/REACT_APP_ values are embedded in the browser bundle.",
                        "Rename to a server-only variable (no NEXT_PUBLIC_/VITE_/REACT_APP_ prefix) and keep the secret on the server.",
                    ));
                }

                if is_client && import_server_in_client_re().is_match(line) {
                    // Avoid double-flagging the public env pattern above.
                    if public_env_re().is_match(line) {
                        continue;
                    }
                    findings.push(WebFinding::new(
                        "web-server-secret-in-client",
                        Severity::Critical,
                        file.clone(),
                        idx + 1,
                        "Server secret referenced from a client component",
                        "Client components ship to the browser; importing server secrets leaks them.",
                        "Move the secret usage into a Server Component, Route Handler, or backend API.",
                    ));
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
    fn flags_next_public_service_role() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join(".env"),
            "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE=eyJhbGciOiJIUzI1NiJ9.e30.sig\n",
        )
        .unwrap();
        let stack = Stack::default();
        let files = vec![PathBuf::from(".env")];
        let ctx = CheckContext {
            root: dir.path(),
            stack: &stack,
            files: &files,
        };
        let findings = ClientSecretsCheck.run(&ctx).unwrap();
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "web-public-env-secret"));
    }
}
