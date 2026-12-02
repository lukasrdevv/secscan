//! `secscan rules` — list every built-in rule.

use crate::cli::{RuleCategory, RulesArgs};
use crate::secrets::load_builtin_rules;
use crate::web::checks::all_checks;
use owo_colors::OwoColorize;

pub fn run(args: &RulesArgs) -> anyhow::Result<i32> {
    let show_secrets = matches!(args.category, None | Some(RuleCategory::Secrets));
    let show_web = matches!(args.category, None | Some(RuleCategory::Web));

    if show_secrets {
        println!("{}", "Secret rules".bold());
        let set = load_builtin_rules()?;
        for rule in &set.rules {
            println!(
                "  {}  [{:>8}]  {}",
                rule.id.cyan(),
                rule.severity.to_string(),
                rule.description
            );
        }
        // Risky-file pseudo-rules
        for (id, sev, desc) in [
            (
                "risky-dotenv",
                "medium",
                ".env* exists and is not gitignored",
            ),
            (
                "risky-dotenv-tracked",
                "high",
                ".env* is tracked in the git index",
            ),
            ("risky-ssh-key", "critical", "Private SSH key file"),
            (
                "risky-key-material",
                "critical",
                "PEM/P12/key material file",
            ),
            (
                "risky-credentials-json",
                "critical",
                "Cloud credentials JSON",
            ),
            (
                "risky-public-secret-file",
                "critical",
                "Secret-looking file in public/dist",
            ),
        ] {
            println!("  {}  [{:>8}]  {}", id.cyan(), sev, desc);
        }
        println!();
    }

    if show_web {
        println!("{}", "Web checks".bold());
        for check in all_checks() {
            println!("  {}  {}", check.id().cyan(), check.description());
        }
    }

    Ok(0)
}
