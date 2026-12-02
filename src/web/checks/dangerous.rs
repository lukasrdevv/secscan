//! Dangerous coding patterns (XSS, injection, weak crypto, etc.).

use crate::severity::Severity;
use crate::web::{Check, CheckContext, WebFinding};

pub struct DangerousPatternsCheck;

struct Pattern {
    id: &'static str,
    severity: Severity,
    needles: &'static [&'static str],
    title: &'static str,
    why: &'static str,
    fix: &'static str,
    /// If set, require that the line also looks non-constant (has `$` `{` `+` or a variable).
    require_dynamic: bool,
}

const PATTERNS: &[Pattern] = &[
    Pattern {
        id: "web-dangerously-set-inner-html",
        severity: Severity::High,
        needles: &["dangerouslysetinnerhtml"],
        title: "dangerouslySetInnerHTML usage",
        why: "Untrusted HTML injected into the DOM is a classic XSS vector.",
        fix: "Avoid dangerouslySetInnerHTML; sanitize with a vetted library or render text nodes.",
        require_dynamic: false,
    },
    Pattern {
        id: "web-innerhtml",
        severity: Severity::High,
        needles: &[".innerhtml"],
        title: "innerHTML assignment",
        why: "Assigning innerHTML with attacker-controlled data enables XSS.",
        fix: "Use textContent/innerText or a safe templating approach instead of innerHTML.",
        require_dynamic: true,
    },
    Pattern {
        id: "web-eval",
        severity: Severity::Critical,
        needles: &["eval(", "new function("],
        title: "eval / new Function",
        why: "Dynamic code execution turns any injection into remote code execution.",
        fix: "Remove eval/new Function; use JSON.parse or explicit parsers instead.",
        require_dynamic: false,
    },
    Pattern {
        id: "web-sql-concat",
        severity: Severity::Critical,
        needles: &["select ", "insert ", "update ", "delete "],
        title: "Possible SQL string concatenation",
        why: "Building SQL with string concat/templates enables SQL injection.",
        fix: "Use parameterized queries / prepared statements — never concatenate user input into SQL.",
        require_dynamic: true,
    },
    Pattern {
        id: "web-child-process-exec",
        severity: Severity::Critical,
        needles: &["child_process.exec", "exec(", "execsync("],
        title: "child_process.exec with possible interpolation",
        why: "Shelling out with interpolated input enables command injection.",
        fix: "Prefer execFile/spawn with argument arrays; never pass unsanitized strings to a shell.",
        require_dynamic: true,
    },
    Pattern {
        id: "web-tls-reject-unauthorized",
        severity: Severity::Critical,
        needles: &[
            "rejectunauthorized: false",
            "rejectunauthorized:false",
            "node_tls_reject_unauthorized=0",
        ],
        title: "TLS verification disabled",
        why: "Disabling TLS verification enables man-in-the-middle attacks.",
        fix: "Remove rejectUnauthorized:false / NODE_TLS_REJECT_UNAUTHORIZED=0 and fix certificate trust properly.",
        require_dynamic: false,
    },
    Pattern {
        id: "web-math-random-token",
        severity: Severity::High,
        needles: &["math.random("],
        title: "Math.random used near token/secret generation",
        why: "Math.random is not cryptographically secure.",
        fix: "Use crypto.randomBytes / crypto.getRandomValues for tokens and secrets.",
        require_dynamic: false,
    },
    Pattern {
        id: "web-weak-password-hash",
        severity: Severity::High,
        needles: &["md5(", "createhash('md5')", "createhash(\"md5\")", "createhash('sha1')", "createhash(\"sha1\")", "sha1("],
        title: "Weak hash used (md5/sha1)",
        why: "MD5/SHA-1 are unsuitable for password hashing.",
        fix: "Use a password KDF such as argon2id, scrypt, or bcrypt.",
        require_dynamic: false,
    },
    Pattern {
        id: "web-hardcoded-jwt-secret",
        severity: Severity::Critical,
        needles: &["jwt.sign(", "jsonwebtoken"],
        title: "Possible hardcoded JWT secret",
        why: "Hardcoded JWT secrets in source are trivial to extract from the repo or bundle.",
        fix: "Load JWT secrets from environment variables or a secret manager.",
        require_dynamic: false,
    },
];

impl Check for DangerousPatternsCheck {
    fn id(&self) -> &'static str {
        "web-dangerous-patterns"
    }
    fn name(&self) -> &'static str {
        "Dangerous patterns"
    }
    fn description(&self) -> &'static str {
        "Detects XSS sinks, eval, SQL/command injection patterns, disabled TLS, weak crypto, hardcoded JWT secrets"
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
                let lower = line.to_ascii_lowercase();
                let dynamic = looks_dynamic(line);

                for pat in PATTERNS {
                    if !pat.needles.iter().any(|n| lower.contains(n)) {
                        continue;
                    }
                    if pat.require_dynamic && !dynamic {
                        continue;
                    }
                    // Special-case filters
                    if pat.id == "web-sql-concat"
                        && !(lower.contains('+')
                            || lower.contains("${")
                            || lower.contains("`select")
                            || lower.contains("`insert")
                            || lower.contains("`update")
                            || lower.contains("`delete"))
                    {
                        continue;
                    }
                    if pat.id == "web-child-process-exec"
                        && !(lower.contains("child_process")
                            || lower.contains("require('child_process')")
                            || lower.contains("require(\"child_process\")"))
                    {
                        // bare exec( is too noisy
                        if !lower.contains("child_process") {
                            continue;
                        }
                    }
                    if pat.id == "web-math-random-token" {
                        let window = nearby_window(&text, idx, 3).to_ascii_lowercase();
                        if !(window.contains("token")
                            || window.contains("secret")
                            || window.contains("password")
                            || window.contains("nonce")
                            || window.contains("session"))
                        {
                            continue;
                        }
                    }
                    if pat.id == "web-hardcoded-jwt-secret" {
                        let window = nearby_window(&text, idx, 5);
                        if !looks_hardcoded_secret(&window) {
                            continue;
                        }
                    }
                    if pat.id == "web-weak-password-hash" {
                        let window = nearby_window(&text, idx, 4).to_ascii_lowercase();
                        if !(window.contains("password")
                            || window.contains("passwd")
                            || window.contains("credential"))
                        {
                            continue;
                        }
                    }

                    findings.push(WebFinding::new(
                        pat.id,
                        pat.severity,
                        file.clone(),
                        idx + 1,
                        pat.title,
                        pat.why,
                        pat.fix,
                    ));
                }
            }
        }
        Ok(findings)
    }
}

fn looks_dynamic(line: &str) -> bool {
    line.contains("${")
        || line.contains(" + ")
        || line.contains("+=")
        || line.contains("concat(")
        || line.contains('`')
}

fn nearby_window(text: &str, idx: usize, radius: usize) -> String {
    text.lines()
        .skip(idx.saturating_sub(radius))
        .take(radius * 2 + 1)
        .collect::<Vec<_>>()
        .join("\n")
}

fn looks_hardcoded_secret(window: &str) -> bool {
    let lower = window.to_ascii_lowercase();
    // jwt.sign(payload, 'hardcoded') or secret: '...'
    (lower.contains("jwt.sign") || lower.contains("jsonwebtoken"))
        && (lower.contains("'") || lower.contains('"'))
        && !lower.contains("process.env")
        && !lower.contains("secretmanager")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::stack::Stack;
    use std::fs;
    use std::path::PathBuf;
    use tempfile::tempdir;

    #[test]
    fn flags_eval_and_tls() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("bad.js"),
            "eval(userInput);\nconst agent = { rejectUnauthorized: false };\n",
        )
        .unwrap();
        let stack = Stack::default();
        let files = vec![PathBuf::from("bad.js")];
        let ctx = CheckContext {
            root: dir.path(),
            stack: &stack,
            files: &files,
        };
        let findings = DangerousPatternsCheck.run(&ctx).unwrap();
        assert!(findings.iter().any(|f| f.rule_id == "web-eval"));
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "web-tls-reject-unauthorized"));
    }
}
