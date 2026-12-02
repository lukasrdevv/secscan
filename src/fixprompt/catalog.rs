//! Fix-prompt metadata for secret and web rules.

/// Plain-language fix metadata attached to a rule.
#[derive(Debug, Clone, Copy)]
pub struct RuleFixMeta {
    pub what_is_wrong: &'static str,
    pub why_it_matters: &'static str,
    pub fix_prompt_template: &'static str,
}

const KNOWN_PLACEHOLDERS: &[&str] = &[
    "{file}",
    "{line}",
    "{rule_id}",
    "{masked_snippet}",
    "{language}",
    "{framework}",
];

/// Validate that a template is non-empty, ends correctly, and only uses known placeholders.
///
/// `{file}` may appear at most once (natural language). Templates must not start with `Edit`.
pub fn validate_placeholders(template: &str) -> Result<(), String> {
    if template.trim().is_empty() {
        return Err("empty template".into());
    }
    let trimmed = template.trim_start();
    if trimmed.starts_with("Edit ") || trimmed.starts_with("Edit `") {
        return Err("template must not start with \"Edit\"".into());
    }
    let trimmed_end = template.trim_end();
    if !trimmed_end.ends_with("Change nothing else.") {
        return Err("template must end with \"Change nothing else.\"".into());
    }
    let file_count = template.matches("{file}").count();
    if file_count > 1 {
        return Err(format!(
            "{{file}} appears {file_count} times; at most once allowed"
        ));
    }
    // Reject unknown `{...}` tokens so typos fail the build.
    let bytes = template.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            if let Some(end) = template[i..].find('}') {
                let token = &template[i..i + end + 1];
                if !KNOWN_PLACEHOLDERS.contains(&token) {
                    return Err(format!("unknown placeholder {token}"));
                }
                i += end + 1;
                continue;
            }
            return Err("unclosed `{` in template".into());
        }
        i += 1;
    }
    Ok(())
}

/// Metadata for risky-file / secret rule ids that are not in the TOML set,
/// and helpers to look up by id after TOML load.
pub fn secret_rule_meta(rule_id: &str) -> Option<RuleFixMeta> {
    RISKY_META
        .iter()
        .find(|(id, _)| *id == rule_id)
        .map(|(_, m)| *m)
}

/// Look up web finding metadata by exact rule id, then by prefix.
pub fn web_rule_meta(rule_id: &str) -> Option<RuleFixMeta> {
    if let Some((_, m)) = WEB_META.iter().find(|(id, _)| *id == rule_id) {
        return Some(*m);
    }
    // Prefix / contains fallbacks for dynamically composed ids.
    for (id, meta) in WEB_META {
        if rule_id.starts_with(id) || rule_id.contains(id.trim_start_matches("web-")) {
            return Some(*meta);
        }
    }
    Some(GENERIC_WEB)
}

const GENERIC_WEB: RuleFixMeta = RuleFixMeta {
    what_is_wrong: "This file has a web security misconfiguration.",
    why_it_matters: "Misconfigured web apps are easier to attack.",
    fix_prompt_template: "In `{file}` line {line} there is a web security issue (`{rule_id}`). Fix that single problem using the project's existing patterns. Change nothing else.",
};

const RISKY_META: &[(&str, RuleFixMeta)] = &[
    (
        "risky-dotenv",
        RuleFixMeta {
            what_is_wrong: "A `.env` file exists and isn't listed in `.gitignore`.",
            why_it_matters: "Environment files often hold live secrets that get committed by accident.",
            fix_prompt_template: "The `.env` file in this project isn't listed in `.gitignore`, so it could be committed by accident. Add `.env` to `.gitignore`, and if it's already tracked, remove it from git with `git rm --cached .env`. Create a `.env.example` with the same variable names and empty values. Change nothing else.",
        },
    ),
    (
        "risky-dotenv-tracked",
        RuleFixMeta {
            what_is_wrong: "A `.env` file is tracked by git.",
            why_it_matters: "Tracked env files mean secrets are already in the repository.",
            fix_prompt_template: "The `.env` file in this project is tracked by git. Add `.env` to `.gitignore`, remove it from the index with `git rm --cached .env`, and create a `.env.example` with the same variable names and empty values. Change nothing else.",
        },
    ),
    (
        "risky-ssh-key",
        RuleFixMeta {
            what_is_wrong: "A private SSH key file is in the project tree.",
            why_it_matters: "Anyone with the repo can impersonate that key.",
            fix_prompt_template: "There is a private SSH key at `{file}`. Remove it from the repository, rotate the key, and keep keys out of the project. Change nothing else.",
        },
    ),
    (
        "risky-key-material",
        RuleFixMeta {
            what_is_wrong: "Certificate or private key material is stored in the repo.",
            why_it_matters: "Key files in source control are easy to steal and reuse.",
            fix_prompt_template: "There is key or certificate material at `{file}`. Remove it from the repo and load keys from a secret store instead. Change nothing else.",
        },
    ),
    (
        "risky-credentials-json",
        RuleFixMeta {
            what_is_wrong: "A cloud credentials JSON file is present in the project.",
            why_it_matters: "These files grant full access to cloud accounts.",
            fix_prompt_template: "There is a cloud credentials JSON file at `{file}`. Remove it, revoke the credential, and keep credentials outside git. Change nothing else.",
        },
    ),
    (
        "risky-public-secret-file",
        RuleFixMeta {
            what_is_wrong: "A secret-looking file sits in a publicly served build folder.",
            why_it_matters: "Anything under public/dist is shipped to the internet.",
            fix_prompt_template: "A secret-looking file at `{file}` is under a public output directory. Remove it from that folder and make sure the build never copies secrets there. Change nothing else.",
        },
    ),
];

const WEB_META: &[(&str, RuleFixMeta)] = &[
    (
        "web-missing-content_security_policy",
        RuleFixMeta {
            what_is_wrong: "The app does not send a Content-Security-Policy header.",
            why_it_matters: "Without CSP, browsers cannot block many XSS payloads.",
            fix_prompt_template: "In `{file}`, the app doesn't send a Content-Security-Policy header. Add a strict CSP via the project's headers config. Change nothing else.",
        },
    ),
    (
        "web-missing-strict_transport_security",
        RuleFixMeta {
            what_is_wrong: "The app does not send an HSTS header.",
            why_it_matters: "Without HSTS, browsers may keep using plain HTTP.",
            fix_prompt_template: "In `{file}`, the app doesn't send Strict-Transport-Security. Add a long-lived HSTS header. Change nothing else.",
        },
    ),
    (
        "web-missing-x_content_type_options",
        RuleFixMeta {
            what_is_wrong: "The app does not send X-Content-Type-Options.",
            why_it_matters: "Browsers may MIME-sniff responses and execute unexpected content.",
            fix_prompt_template: "In `{file}`, add `X-Content-Type-Options: nosniff`. Change nothing else.",
        },
    ),
    (
        "web-missing-referrer_policy",
        RuleFixMeta {
            what_is_wrong: "The app does not send a Referrer-Policy header.",
            why_it_matters: "Referrers can leak path and query data to third parties.",
            fix_prompt_template: "In `{file}`, add a strict Referrer-Policy header (for example `no-referrer` or `strict-origin-when-cross-origin`). Change nothing else.",
        },
    ),
    (
        "web-missing-permissions_policy",
        RuleFixMeta {
            what_is_wrong: "The app does not send a Permissions-Policy header.",
            why_it_matters: "Browser features like camera/mic stay available unless restricted.",
            fix_prompt_template: "In `{file}`, add a Permissions-Policy that disables unused browser features. Change nothing else.",
        },
    ),
    (
        "web-missing-frame_ancestors",
        RuleFixMeta {
            what_is_wrong: "The app has no frame-ancestors / X-Frame-Options protection.",
            why_it_matters: "Missing frame controls enable clickjacking.",
            fix_prompt_template: "In `{file}`, set CSP `frame-ancestors 'none'` or `X-Frame-Options: DENY`. Change nothing else.",
        },
    ),
    (
        "web-missing-headers-config",
        RuleFixMeta {
            what_is_wrong: "No security headers configuration was found for this server app.",
            why_it_matters: "APIs and servers still need CSP/HSTS-style defenses.",
            fix_prompt_template: "In `{file}`, add security headers middleware (for example helmet) covering CSP, HSTS, and related headers. Change nothing else.",
        },
    ),
    (
        "web-csp-unsafe",
        RuleFixMeta {
            what_is_wrong: "The Content-Security-Policy allows unsafe-inline or unsafe-eval.",
            why_it_matters: "Those directives largely defeat XSS protections CSP is meant to provide.",
            fix_prompt_template: "In `{file}` line {line}, the CSP allows unsafe-inline or unsafe-eval. Remove those directives and use nonces or hashes instead. Change nothing else.",
        },
    ),
    (
        "web-csp-wildcard",
        RuleFixMeta {
            what_is_wrong: "The Content-Security-Policy uses wildcard script/default sources.",
            why_it_matters: "Wildcards let attackers host scripts on any origin.",
            fix_prompt_template: "In `{file}` line {line}, the CSP uses a wildcard source. Replace `*` with an explicit allowlist. Change nothing else.",
        },
    ),
    (
        "web-cookie-missing-httponly",
        RuleFixMeta {
            what_is_wrong: "A cookie is set without the httpOnly flag.",
            why_it_matters: "JavaScript can steal session cookies if httpOnly is missing.",
            fix_prompt_template: "In `{file}` line {line}, a cookie is missing `httpOnly`. Set `httpOnly: true` for that cookie. Change nothing else.",
        },
    ),
    (
        "web-cookie-missing-secure",
        RuleFixMeta {
            what_is_wrong: "A cookie is set without the Secure flag.",
            why_it_matters: "Cookies without Secure may be sent over plain HTTP.",
            fix_prompt_template: "In `{file}` line {line}, a cookie is missing `secure`. Set `secure: true` for that cookie. Change nothing else.",
        },
    ),
    (
        "web-cookie-missing-samesite",
        RuleFixMeta {
            what_is_wrong: "A cookie is set without a SameSite attribute.",
            why_it_matters: "Missing SameSite increases CSRF risk for session cookies.",
            fix_prompt_template: "In `{file}` line {line}, a cookie is missing SameSite. Set `sameSite: 'lax'` or `'strict'`. Change nothing else.",
        },
    ),
    (
        "web-cors-wildcard-credentials",
        RuleFixMeta {
            what_is_wrong: "CORS allows any origin together with credentials.",
            why_it_matters: "That combination is a common authentication bypass pattern.",
            fix_prompt_template: "In `{file}` line {line}, CORS uses a wildcard origin with credentials. Replace `*` with an explicit origin allowlist and keep credentials only for those origins. Change nothing else.",
        },
    ),
    (
        "web-cors-wildcard",
        RuleFixMeta {
            what_is_wrong: "CORS allows every website via a `*` origin.",
            why_it_matters: "Any site can read the API responses when credentials are not required.",
            fix_prompt_template: "In `{file}` line {line}, CORS allows `*`. Replace it with a strict allowlist of trusted front-end origins. Change nothing else.",
        },
    ),
    (
        "web-cors-reflect-origin",
        RuleFixMeta {
            what_is_wrong: "The server reflects the request Origin without an allowlist check.",
            why_it_matters: "Echoing any Origin effectively disables CORS protections.",
            fix_prompt_template: "In `{file}` line {line}, the code reflects the request Origin. Check it against an explicit allowlist before setting Access-Control-Allow-Origin. Change nothing else.",
        },
    ),
    (
        "web-public-env-secret",
        RuleFixMeta {
            what_is_wrong: "A browser-exposed env var name looks like a secret.",
            why_it_matters: "NEXT_PUBLIC_/VITE_/REACT_APP_ values are embedded in the client bundle.",
            fix_prompt_template: "In `{file}` line {line}, a public env var looks like a secret (`{rule_id}`). Rename it to a server-only variable (no public prefix) and keep the value off the client. Change nothing else.",
        },
    ),
    (
        "web-server-secret-in-client",
        RuleFixMeta {
            what_is_wrong: "A client component references a server-only secret.",
            why_it_matters: "Client components ship to the browser, so the secret leaks.",
            fix_prompt_template: "In `{file}` line {line}, a client component uses a server secret. Move that usage into a server component or API route. Change nothing else.",
        },
    ),
    (
        "web-dangerously-set-inner-html",
        RuleFixMeta {
            what_is_wrong: "The code uses dangerouslySetInnerHTML.",
            why_it_matters: "Untrusted HTML in the DOM is a classic XSS vector.",
            fix_prompt_template: "In `{file}` line {line}, remove `dangerouslySetInnerHTML` or sanitize the input with a vetted library. Change nothing else.",
        },
    ),
    (
        "web-innerhtml",
        RuleFixMeta {
            what_is_wrong: "The code assigns to innerHTML with dynamic data.",
            why_it_matters: "Dynamic innerHTML enables XSS.",
            fix_prompt_template: "In `{file}` line {line}, replace `innerHTML` with `textContent` or a safe templating approach. Change nothing else.",
        },
    ),
    (
        "web-eval",
        RuleFixMeta {
            what_is_wrong: "The code uses eval or new Function.",
            why_it_matters: "Dynamic code execution turns injection into remote code execution.",
            fix_prompt_template: "In `{file}` line {line}, remove `eval` / `new Function` and use a safe parser instead. Change nothing else.",
        },
    ),
    (
        "web-sql-concat",
        RuleFixMeta {
            what_is_wrong: "SQL appears to be built with string concatenation.",
            why_it_matters: "That pattern enables SQL injection.",
            fix_prompt_template: "In `{file}` line {line}, replace concatenated SQL with a parameterized query. Change nothing else.",
        },
    ),
    (
        "web-child-process-exec",
        RuleFixMeta {
            what_is_wrong: "The code shells out with child_process.exec and possible interpolation.",
            why_it_matters: "Interpolated shell commands enable command injection.",
            fix_prompt_template: "In `{file}` line {line}, replace `exec` with `execFile`/`spawn` and an argument array. Change nothing else.",
        },
    ),
    (
        "web-tls-reject-unauthorized",
        RuleFixMeta {
            what_is_wrong: "TLS certificate verification is disabled.",
            why_it_matters: "Disabled TLS verification enables man-in-the-middle attacks.",
            fix_prompt_template: "In `{file}` line {line}, remove `rejectUnauthorized: false` / `NODE_TLS_REJECT_UNAUTHORIZED=0` and fix trust properly. Change nothing else.",
        },
    ),
    (
        "web-math-random-token",
        RuleFixMeta {
            what_is_wrong: "Math.random is used near token/secret generation.",
            why_it_matters: "Math.random is not cryptographically secure.",
            fix_prompt_template: "In `{file}` line {line}, replace `Math.random` with `crypto.randomBytes` or `crypto.getRandomValues` for tokens. Change nothing else.",
        },
    ),
    (
        "web-weak-password-hash",
        RuleFixMeta {
            what_is_wrong: "A weak hash (md5/sha1) is used around password handling.",
            why_it_matters: "MD5/SHA-1 are unsuitable for password storage.",
            fix_prompt_template: "In `{file}` line {line}, replace md5/sha1 password hashing with argon2id, scrypt, or bcrypt. Change nothing else.",
        },
    ),
    (
        "web-hardcoded-jwt-secret",
        RuleFixMeta {
            what_is_wrong: "A JWT secret appears to be hardcoded.",
            why_it_matters: "Hardcoded JWT secrets are trivial to extract from the repo.",
            fix_prompt_template: "In `{file}` line {line}, load the JWT secret from an environment variable instead of hardcoding it. Change nothing else.",
        },
    ),
    (
        "web-public-sourcemap",
        RuleFixMeta {
            what_is_wrong: "A source map is published in a public output folder.",
            why_it_matters: "Public source maps expose original source to attackers.",
            fix_prompt_template: "In `{file}`, stop publishing production source maps publicly (disable them or keep them private to your error tracker). Change nothing else.",
        },
    ),
    (
        "web-public-sensitive-file",
        RuleFixMeta {
            what_is_wrong: "A sensitive file is inside a publicly served directory.",
            why_it_matters: "Public folders are shipped to the internet as-is.",
            fix_prompt_template: "In `{file}`, remove the sensitive file from the public/dist output and ensure the build excludes it. Change nothing else.",
        },
    ),
    (
        "web-robots-sensitive-path",
        RuleFixMeta {
            what_is_wrong: "robots.txt lists a sensitive path.",
            why_it_matters: "Disallow entries advertise hidden admin/debug locations.",
            fix_prompt_template: "In `{file}` line {line}, remove sensitive paths from robots.txt and protect them with auth instead. Change nothing else.",
        },
    ),
    (
        "web-deps-unpinned",
        RuleFixMeta {
            what_is_wrong: "A dependency version is unpinned (`latest` or `*`).",
            why_it_matters: "Floating versions make builds non-reproducible.",
            fix_prompt_template: "In `{file}` line {line}, pin the dependency to an exact version and keep the lockfile committed. Change nothing else.",
        },
    ),
    (
        "web-deps-git-url",
        RuleFixMeta {
            what_is_wrong: "A dependency comes from git or a raw URL.",
            why_it_matters: "Remote VCS deps may track a moving branch.",
            fix_prompt_template: "In `{file}` line {line}, replace the git/URL dependency with a registry package or pin it to a full commit SHA. Change nothing else.",
        },
    ),
    (
        "web-deps-install-script",
        RuleFixMeta {
            what_is_wrong: "The project defines an npm install lifecycle script.",
            why_it_matters: "Install scripts run automatically and expand supply-chain risk.",
            fix_prompt_template: "In `{file}`, review and remove unnecessary install/preinstall/postinstall scripts. Change nothing else.",
        },
    ),
    (
        "web-deps-audit-reminder",
        RuleFixMeta {
            what_is_wrong: "secscan does not ship CVE data for dependencies.",
            why_it_matters: "Advisory scanners are still needed for known vulnerabilities.",
            fix_prompt_template: "In `{file}`, keep using `npm audit` / `cargo audit` for CVE data; secscan only reports hygiene issues. Change nothing else.",
        },
    ),
    (
        "web-docker-latest-tag",
        RuleFixMeta {
            what_is_wrong: "A Dockerfile uses the `latest` image tag.",
            why_it_matters: "`latest` moves under you and breaks reproducible builds.",
            fix_prompt_template: "In `{file}` line {line}, pin the base image to a digest or immutable version tag instead of `latest`. Change nothing else.",
        },
    ),
    (
        "web-docker-user-root",
        RuleFixMeta {
            what_is_wrong: "The container is configured to run as root.",
            why_it_matters: "Root containers increase the blast radius of a compromise.",
            fix_prompt_template: "In `{file}` line {line}, switch the final USER to a non-root account. Change nothing else.",
        },
    ),
    (
        "web-docker-no-user",
        RuleFixMeta {
            what_is_wrong: "The Dockerfile never sets USER.",
            why_it_matters: "Default images often run as root unless USER is set.",
            fix_prompt_template: "In `{file}`, add a non-root USER before the entrypoint. Change nothing else.",
        },
    ),
    (
        "web-docker-secret-env",
        RuleFixMeta {
            what_is_wrong: "A secret-like value is baked into Dockerfile ENV/ARG.",
            why_it_matters: "Image layers and build logs retain those values.",
            fix_prompt_template: "In `{file}` line {line}, remove the secret from ENV/ARG and inject it at runtime instead. Change nothing else.",
        },
    ),
    (
        "web-docker-missing-dockerignore",
        RuleFixMeta {
            what_is_wrong: "There is no .dockerignore next to the Dockerfile.",
            why_it_matters: "Without it, secrets like `.env` may enter the build context.",
            fix_prompt_template: "Next to `{file}`, add a `.dockerignore` that excludes `.env`, `.git`, and other secrets. Change nothing else.",
        },
    ),
    (
        "web-docker-dockerignore-env",
        RuleFixMeta {
            what_is_wrong: ".dockerignore does not exclude `.env`.",
            why_it_matters: "`.env` in the build context can leak into image layers.",
            fix_prompt_template: "In `{file}`, add `.env` (and `.env.*` if appropriate) to `.dockerignore`. Change nothing else.",
        },
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn web_templates_are_valid() {
        for (id, meta) in WEB_META {
            validate_placeholders(meta.fix_prompt_template).unwrap_or_else(|e| panic!("{id}: {e}"));
            assert!(!meta.what_is_wrong.is_empty(), "{id}");
            assert!(!meta.why_it_matters.is_empty(), "{id}");
        }
    }

    #[test]
    fn risky_templates_are_valid() {
        for (id, meta) in RISKY_META {
            validate_placeholders(meta.fix_prompt_template).unwrap_or_else(|e| panic!("{id}: {e}"));
            // Ignore dots inside `backticks` (e.g. `.env`).
            let mut plain = String::new();
            let mut in_bt = false;
            for c in meta.what_is_wrong.chars() {
                if c == '`' {
                    in_bt = !in_bt;
                    continue;
                }
                if !in_bt {
                    plain.push(c);
                }
            }
            let n = plain
                .split(['.', '!', '?'])
                .filter(|s| !s.trim().is_empty())
                .count();
            assert!(
                n <= 2,
                "{id}: what_is_wrong too long ({n}): {}",
                meta.what_is_wrong
            );
        }
    }
}
