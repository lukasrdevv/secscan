//! `secscan fix` — print offline AI fix prompts for findings.

use crate::allowlist::PathAllowlist;
use crate::cli::{FixArgs, FixSource};
use crate::config::Config;
use crate::fixprompt::{
    copy_to_clipboard, format_fix_prompt_block, group_findings, render_fix_prompt,
    render_grouped_prompt, write_fix_prompts_markdown, FixPromptFinding,
};
use crate::scan::{collect_files, WalkOptions};
use crate::secrets::{scan_file, scan_risky_tree, RuleSet};
use crate::web::run_web_scan;
use owo_colors::OwoColorize;
use std::io::Write;
use std::path::Path;

/// Collect secret + web findings as fix-prompt records.
pub fn collect_fix_findings(
    root: &Path,
    source: FixSource,
) -> anyhow::Result<Vec<FixPromptFinding>> {
    let mut out = Vec::new();

    let framework = {
        let stack = crate::web::detect_stack(root);
        let labels = stack.labels();
        if labels.is_empty() {
            "unknown".into()
        } else {
            labels.join(", ")
        }
    };

    if matches!(source, FixSource::All | FixSource::Secrets) {
        let cfg = Config::load_from_dir(root)?;
        let rules = RuleSet::builtin(&cfg.rules.disable)?;
        let allowlist = PathAllowlist::from_globs(&cfg.allowlist.paths)?;
        let opts = WalkOptions::from_config(&cfg);
        let files = collect_files(root, &opts)?;
        for f in &files {
            if allowlist.is_allowed(&f.relative) {
                continue;
            }
            let Ok(content) = std::fs::read_to_string(&f.path) else {
                continue;
            };
            for hit in scan_file(&rules, &f.path, &f.relative, &content) {
                out.push(FixPromptFinding::from_secret(&hit, &framework));
            }
        }
        let mut risky = scan_risky_tree(root, cfg.scan.respect_gitignore)?;
        risky.retain(|h| !allowlist.is_allowed(&h.file));
        for hit in risky {
            out.push(FixPromptFinding::from_secret(&hit, &framework));
        }
    }

    if matches!(source, FixSource::All | FixSource::Web) {
        let report = run_web_scan(root)?;
        for f in report.findings {
            out.push(FixPromptFinding::from_web(&f, &framework));
        }
    }

    out.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.file.cmp(&b.file))
            .then(a.line.cmp(&b.line))
            .then(a.rule_id.cmp(&b.rule_id))
    });
    Ok(out)
}

pub fn run(args: &FixArgs, root: &Path) -> anyhow::Result<i32> {
    let findings = collect_fix_findings(root, args.source)?;

    if let Some(out_path) = &args.out {
        let mut file = std::fs::File::create(out_path)?;
        write_fix_prompts_markdown(&mut file, &findings, args.tool, args.group)?;
        eprintln!(
            "{} wrote {} prompt(s) to {}",
            "ok:".green().bold(),
            findings.len(),
            out_path.display()
        );
        return Ok(0);
    }

    if args.all {
        let mut stdout = std::io::stdout().lock();
        if args.group {
            let groups = group_findings(&findings);
            for (rule, fs) in groups {
                let prompt = render_grouped_prompt(&rule, &fs, args.tool);
                writeln!(stdout, "===== {rule} ({} finding(s)) =====", fs.len())?;
                if fs.iter().any(|f| f.is_secret) {
                    writeln!(
                        stdout,
                        "warning: Rotate affected keys now. Removing them from the code doesn't make them safe, because they're in your git history."
                    )?;
                }
                writeln!(stdout, "----- fix prompt -----")?;
                writeln!(stdout, "{prompt}")?;
                writeln!(stdout, "----------------------\n")?;
            }
        } else {
            for f in &findings {
                write!(stdout, "{}", format_fix_prompt_block(f, args.tool))?;
                writeln!(stdout)?;
            }
        }
        if args.copy {
            if let Some(last) = findings.last() {
                let prompt = render_fix_prompt(last, args.tool);
                match copy_to_clipboard(&prompt) {
                    Ok(()) => eprintln!("{}", "copied last prompt to clipboard".dimmed()),
                    Err(err) => eprintln!("{} {err}", "clipboard:".yellow()),
                }
            }
        }
        return Ok(0);
    }

    let Some(id) = args.finding_id.as_deref() else {
        anyhow::bail!(
            "provide a finding id, or use --all / --out. Tip: run `secscan secrets` or `secscan web` to see ids."
        );
    };

    let Some(finding) = findings.iter().find(|f| f.id == id) else {
        anyhow::bail!(
            "no finding with id '{id}'. Re-run `secscan secrets` / `secscan web` and copy an id from the table."
        );
    };

    let prompt = if args.group {
        let same: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id == finding.rule_id)
            .collect();
        render_grouped_prompt(&finding.rule_id, &same, args.tool)
    } else {
        print!("{}", format_fix_prompt_block(finding, args.tool));
        let prompt = render_fix_prompt(finding, args.tool);
        if args.copy {
            match copy_to_clipboard(&prompt) {
                Ok(()) => eprintln!("{}", "copied to clipboard".dimmed()),
                Err(err) => eprintln!("{} {err}", "clipboard:".yellow()),
            }
        }
        return Ok(0);
    };

    // Grouped single-rule path
    println!("----- fix prompt -----");
    println!("{prompt}");
    println!("----------------------");
    if args.copy {
        match copy_to_clipboard(&prompt) {
            Ok(()) => eprintln!("{}", "copied to clipboard".dimmed()),
            Err(err) => eprintln!("{} {err}", "clipboard:".yellow()),
        }
    }
    Ok(0)
}
