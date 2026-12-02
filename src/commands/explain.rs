//! `secscan explain <rule-id>` — show details and a fix.

use crate::cli::ExplainArgs;
use crate::secrets::load_builtin_rules;
use crate::web::checks::all_checks;
use owo_colors::OwoColorize;

pub fn run(args: &ExplainArgs) -> anyhow::Result<i32> {
    let id = args.rule_id.as_str();

    let secrets = load_builtin_rules()?;
    if let Some(rule) = secrets.get(id) {
        println!("{}", rule.id.bold().cyan());
        println!("  category : secrets");
        println!("  severity : {}", rule.severity);
        println!("  summary  : {}", rule.description);
        println!("  entropy  : {}", rule.entropy);
        println!("  keywords : {}", rule.keywords.join(", "));
        println!("  regex    : {}", rule.regex);
        println!("  what     : {}", rule.what_is_wrong);
        println!("  why      : {}", rule.why_it_matters);
        println!("  fix      : {}", rule.fix);
        println!("  prompt   : {}", rule.fix_prompt_template);
        return Ok(0);
    }

    for (rid, sev, desc, fix) in risky_docs() {
        if rid == id {
            println!("{}", rid.bold().cyan());
            println!("  category : secrets/risky-files");
            println!("  severity : {sev}");
            println!("  summary  : {desc}");
            println!("  fix      : {fix}");
            return Ok(0);
        }
    }

    for check in all_checks() {
        if check.id() == id || id.starts_with(check.id()) {
            println!("{}", check.id().bold().cyan());
            println!("  category : web");
            println!("  name     : {}", check.name());
            println!("  summary  : {}", check.description());
            println!("  fix      : See findings from `secscan web` for file-specific remediation.");
            return Ok(0);
        }
    }

    // Prefix match against known web finding ids
    if let Some(doc) = web_finding_docs().into_iter().find(|(rid, ..)| *rid == id) {
        let (rid, sev, desc, fix) = doc;
        println!("{}", rid.bold().cyan());
        println!("  category : web");
        println!("  severity : {sev}");
        println!("  summary  : {desc}");
        println!("  fix      : {fix}");
        return Ok(0);
    }

    anyhow::bail!("unknown rule id '{id}'. Run `secscan rules` to list built-in rules.");
}

fn risky_docs() -> [(&'static str, &'static str, &'static str, &'static str); 6] {
    [
        (
            "risky-dotenv",
            "medium",
            ".env* exists and isn't listed in .gitignore",
            "Add .env to .gitignore; commit only .env.example with empty placeholders.",
        ),
        (
            "risky-dotenv-tracked",
            "high",
            ".env* is tracked in the git index",
            "git rm --cached the file, add it to .gitignore, keep only .env.example.",
        ),
        (
            "risky-ssh-key",
            "critical",
            "Private SSH key file (id_rsa, …)",
            "Remove and rotate the key; load keys from an agent or secret store.",
        ),
        (
            "risky-key-material",
            "critical",
            "PEM/P12/key material on disk",
            "Store certificates/keys outside the repository.",
        ),
        (
            "risky-credentials-json",
            "critical",
            "Cloud credentials JSON file",
            "Revoke the key and keep credentials out of git.",
        ),
        (
            "risky-public-secret-file",
            "critical",
            "Secret-looking file under public/dist/.next/static",
            "Remove it from publicly served directories.",
        ),
    ]
}

fn web_finding_docs() -> Vec<(&'static str, &'static str, &'static str, &'static str)> {
    vec![
        (
            "web-cors-wildcard",
            "high",
            "CORS allows any origin (*)",
            "Replace * with an explicit allowlist.",
        ),
        (
            "web-cors-wildcard-credentials",
            "critical",
            "CORS wildcard combined with credentials",
            "Never combine * with Access-Control-Allow-Credentials.",
        ),
        (
            "web-public-env-secret",
            "critical",
            "NEXT_PUBLIC_/VITE_/REACT_APP_ var looks like a secret",
            "Use a server-only env var without the public prefix.",
        ),
        (
            "web-docker-secret-env",
            "critical",
            "Secret-like ENV/ARG in Dockerfile",
            "Inject secrets at runtime; never bake them into images.",
        ),
        (
            "web-deps-audit-reminder",
            "low",
            "Reminder to run npm/cargo audit for CVEs",
            "secscan is offline and does not claim CVE matches.",
        ),
    ]
}
