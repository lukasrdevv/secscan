//! Cookie / session flag checks.

use crate::severity::Severity;
use crate::web::{Check, CheckContext, WebFinding};
use regex::Regex;
use std::sync::OnceLock;

pub struct CookieFlagsCheck;

fn cookie_call_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:res\.cookie\s*\(|cookies\s*\(\s*\)\s*\.set\s*\(|Set-Cookie\s*:|cookie\s*:\s*\{)"#,
        )
        .unwrap()
    })
}

impl Check for CookieFlagsCheck {
    fn id(&self) -> &'static str {
        "web-cookie-flags"
    }
    fn name(&self) -> &'static str {
        "Cookie security flags"
    }
    fn description(&self) -> &'static str {
        "Flags cookies/sessions missing httpOnly, secure, or sameSite"
    }

    fn run(&self, ctx: &CheckContext<'_>) -> anyhow::Result<Vec<WebFinding>> {
        let mut findings = Vec::new();
        let suffixes = [".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"];

        for file in ctx.files_with_suffixes(&suffixes) {
            let text = match ctx.read_relative(file) {
                Ok(t) => t,
                Err(_) => continue,
            };
            for (idx, line) in text.lines().enumerate() {
                if !cookie_call_re().is_match(line) {
                    continue;
                }
                // Gather a small window for option objects on following lines.
                let window = text
                    .lines()
                    .skip(idx)
                    .take(8)
                    .collect::<Vec<_>>()
                    .join("\n")
                    .to_ascii_lowercase();

                let missing_http_only =
                    !window.contains("httponly") && !window.contains("http_only");
                let missing_secure = !window.contains("secure");
                let missing_same_site =
                    !window.contains("samesite") && !window.contains("same_site");

                if missing_http_only {
                    findings.push(WebFinding::new(
                        "web-cookie-missing-httponly",
                        Severity::High,
                        file.clone(),
                        idx + 1,
                        "Cookie missing httpOnly",
                        "Without httpOnly, XSS can steal session cookies via document.cookie.",
                        "Set `httpOnly: true` (or the `HttpOnly` flag) on auth/session cookies.",
                    ));
                }
                if missing_secure {
                    findings.push(WebFinding::new(
                        "web-cookie-missing-secure",
                        Severity::High,
                        file.clone(),
                        idx + 1,
                        "Cookie missing Secure",
                        "Cookies without Secure may be sent over plaintext HTTP.",
                        "Set `secure: true` / the `Secure` flag for cookies carrying credentials.",
                    ));
                }
                if missing_same_site {
                    findings.push(WebFinding::new(
                        "web-cookie-missing-samesite",
                        Severity::Medium,
                        file.clone(),
                        idx + 1,
                        "Cookie missing SameSite",
                        "Missing SameSite increases CSRF risk for session cookies.",
                        "Set `sameSite: 'lax'` or `'strict'` (or `SameSite=Lax/Strict`).",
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
    fn flags_insecure_res_cookie() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("server.js"),
            "res.cookie('sid', token, { path: '/' });\n",
        )
        .unwrap();
        let stack = Stack::default();
        let files = vec![PathBuf::from("server.js")];
        let ctx = CheckContext {
            root: dir.path(),
            stack: &stack,
            files: &files,
        };
        let findings = CookieFlagsCheck.run(&ctx).unwrap();
        assert!(findings.iter().any(|f| f.rule_id.contains("httponly")));
        assert!(findings.iter().any(|f| f.rule_id.contains("secure")));
    }

    #[test]
    fn accepts_secure_cookie() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("server.js"),
            "res.cookie('sid', token, { httpOnly: true, secure: true, sameSite: 'lax' });\n",
        )
        .unwrap();
        let stack = Stack::default();
        let files = vec![PathBuf::from("server.js")];
        let ctx = CheckContext {
            root: dir.path(),
            stack: &stack,
            files: &files,
        };
        let findings = CookieFlagsCheck.run(&ctx).unwrap();
        assert!(findings.is_empty(), "{findings:?}");
    }
}
