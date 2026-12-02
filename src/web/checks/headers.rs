//! Security headers configuration checks.

use crate::severity::Severity;
use crate::web::{Check, CheckContext, WebFinding};
use std::path::PathBuf;

pub struct SecurityHeadersCheck;

const REQUIRED: &[(&str, &str)] = &[
    ("content-security-policy", "CSP"),
    ("strict-transport-security", "HSTS"),
    ("x-content-type-options", "X-Content-Type-Options"),
    ("referrer-policy", "Referrer-Policy"),
    ("permissions-policy", "Permissions-Policy"),
];

impl Check for SecurityHeadersCheck {
    fn id(&self) -> &'static str {
        "web-security-headers"
    }
    fn name(&self) -> &'static str {
        "Security headers"
    }
    fn description(&self) -> &'static str {
        "Checks Next.js/Vercel/Netlify/nginx/helmet configs for missing or weak security headers"
    }

    fn run(&self, ctx: &CheckContext<'_>) -> anyhow::Result<Vec<WebFinding>> {
        let mut findings = Vec::new();
        let mut configs: Vec<(PathBuf, String)> = Vec::new();

        for name in [
            "next.config.js",
            "next.config.mjs",
            "next.config.ts",
            "next.config.cjs",
            "vercel.json",
            "netlify.toml",
            "_headers",
            "public/_headers",
            "nginx.conf",
        ] {
            let path = ctx.root.join(name);
            if path.exists() {
                if let Ok(text) = std::fs::read_to_string(&path) {
                    configs.push((PathBuf::from(name), text));
                }
            }
        }

        // Helmet usage in server files
        let mut helmet_seen = false;
        for f in ctx.files_with_suffixes(&[".js", ".ts", ".mjs", ".cjs"]) {
            if let Ok(text) = ctx.read_relative(f) {
                if text.contains("helmet(")
                    || text.contains("from 'helmet'")
                    || text.contains("from \"helmet\"")
                {
                    helmet_seen = true;
                    configs.push((f.clone(), text));
                }
            }
        }

        if configs.is_empty() && !ctx.stack.nextjs && !ctx.stack.vercel && !ctx.stack.netlify {
            // No web config to judge — soft skip unless it's clearly a Node web app.
            if ctx.stack.express || ctx.stack.hono || ctx.stack.fastify {
                findings.push(WebFinding::new(
                    "web-missing-headers-config",
                    Severity::Medium,
                    "package.json",
                    1,
                    "No security headers configuration found",
                    "Express/Hono/Fastify apps should set CSP, HSTS, and related headers (e.g. via helmet).",
                    "Add helmet middleware or explicit header middleware covering CSP, HSTS, X-Content-Type-Options, frame controls, Referrer-Policy, and Permissions-Policy.",
                ));
            }
            return Ok(findings);
        }

        let combined = configs
            .iter()
            .map(|(_, t)| t.to_ascii_lowercase())
            .collect::<Vec<_>>()
            .join("\n");

        let has_frame = combined.contains("x-frame-options")
            || combined.contains("frame-ancestors")
            || combined.contains("frameancestors");

        for (header, label) in REQUIRED {
            if !combined.contains(header) {
                let file = configs
                    .first()
                    .map(|(p, _)| p.clone())
                    .unwrap_or_else(|| PathBuf::from("."));
                findings.push(WebFinding::new(
                    format!("web-missing-{}", header.replace('-', "_")),
                    Severity::High,
                    file,
                    1,
                    format!("Missing {label} header"),
                    format!(
                        "Without {label}, browsers lack an important defense-in-depth control."
                    ),
                    format!(
                        "Set the `{header}` header in your Next.js headers(), vercel.json, netlify.toml/_headers, nginx config, or helmet."
                    ),
                ));
            }
        }

        if !has_frame {
            let file = configs
                .first()
                .map(|(p, _)| p.clone())
                .unwrap_or_else(|| PathBuf::from("."));
            findings.push(WebFinding::new(
                "web-missing-frame_ancestors",
                Severity::High,
                file,
                1,
                "Missing frame-ancestors / X-Frame-Options",
                "Clickjacking protections are absent.",
                "Set CSP `frame-ancestors 'none'` (preferred) or `X-Frame-Options: DENY`.",
            ));
        }

        // Weak CSP
        if let Some((file, text)) = configs
            .iter()
            .find(|(_, t)| t.to_ascii_lowercase().contains("content-security-policy"))
        {
            let lower = text.to_ascii_lowercase();
            if lower.contains("unsafe-inline") || lower.contains("unsafe-eval") {
                let line = line_with(text, &["unsafe-inline", "unsafe-eval"]);
                findings.push(WebFinding::new(
                    "web-csp-unsafe",
                    Severity::High,
                    file.clone(),
                    line,
                    "CSP allows unsafe-inline or unsafe-eval",
                    "unsafe-inline/unsafe-eval largely defeat XSS protections CSP is meant to provide.",
                    "Remove 'unsafe-inline'/'unsafe-eval'; use nonces or hashes for scripts/styles.",
                ));
            }
            if lower.contains("*")
                && (lower.contains("script-src") || lower.contains("default-src"))
            {
                let line = line_with(text, &["script-src", "default-src"]);
                findings.push(WebFinding::new(
                    "web-csp-wildcard",
                    Severity::Medium,
                    file.clone(),
                    line,
                    "CSP uses wildcard sources",
                    "Wildcard script/default sources let attackers host malicious code on any origin.",
                    "Replace * with an explicit allowlist of script origins.",
                ));
            }
        }

        let _ = helmet_seen;
        Ok(findings)
    }
}

fn line_with(text: &str, needles: &[&str]) -> usize {
    for (i, line) in text.lines().enumerate() {
        let lower = line.to_ascii_lowercase();
        if needles.iter().any(|n| lower.contains(n)) {
            return i + 1;
        }
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::stack::Stack;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn flags_missing_headers_in_vercel_json() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("vercel.json"), r#"{"headers":[]}"#).unwrap();
        let stack = Stack {
            vercel: true,
            ..Stack::default()
        };
        let files = vec![PathBuf::from("vercel.json")];
        let ctx = CheckContext {
            root: dir.path(),
            stack: &stack,
            files: &files,
        };
        let findings = SecurityHeadersCheck.run(&ctx).unwrap();
        assert!(findings.iter().any(|f| f.rule_id.contains("missing")));
    }

    #[test]
    fn flags_unsafe_csp() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("vercel.json"),
            r#"{
  "headers": [{"source":"/(.*)","headers":[
    {"key":"Content-Security-Policy","value":"default-src 'self'; script-src 'unsafe-inline'"},
    {"key":"Strict-Transport-Security","value":"max-age=63072000"},
    {"key":"X-Content-Type-Options","value":"nosniff"},
    {"key":"Referrer-Policy","value":"no-referrer"},
    {"key":"Permissions-Policy","value":"geolocation=()"},
    {"key":"X-Frame-Options","value":"DENY"}
  ]}]
}"#,
        )
        .unwrap();
        let stack = Stack {
            vercel: true,
            ..Stack::default()
        };
        let files = vec![PathBuf::from("vercel.json")];
        let ctx = CheckContext {
            root: dir.path(),
            stack: &stack,
            files: &files,
        };
        let findings = SecurityHeadersCheck.run(&ctx).unwrap();
        assert!(
            findings.iter().any(|f| f.rule_id == "web-csp-unsafe"),
            "{findings:?}"
        );
    }
}
