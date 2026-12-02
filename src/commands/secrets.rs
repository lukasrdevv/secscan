//! `secscan secrets` command.

use crate::allowlist::PathAllowlist;
use crate::baseline::Baseline;
use crate::cli::SecretsArgs;
use crate::config::Config;
use crate::fixprompt::{
    copy_to_clipboard, format_fix_prompt_block, render_fix_prompt, FixPromptFinding,
};
use crate::output::{count_failing, write_secrets};
use crate::scan::{collect_files, WalkOptions};
use crate::secrets::{scan_file, scan_history, scan_risky_tree, scan_staged, RuleSet, SecretHit};
use indicatif::{ProgressBar, ProgressStyle};
use owo_colors::OwoColorize;
use rayon::prelude::*;
use std::io::Write;
use std::path::Path;

/// Run a secrets scan. Returns process exit code.
pub fn run(args: &SecretsArgs, root: &Path) -> anyhow::Result<i32> {
    let cfg = Config::load_from_dir(root)?;
    let rules = RuleSet::builtin(&cfg.rules.disable)?;
    let allowlist = PathAllowlist::from_globs(&cfg.allowlist.paths)?;

    let mut hits = if args.staged {
        scan_staged(root, &rules)?
    } else if args.history {
        let pb = ProgressBar::new_spinner();
        pb.set_style(ProgressStyle::with_template("{spinner:.green} {msg}").unwrap());
        pb.set_message("scanning git history…");
        pb.enable_steady_tick(std::time::Duration::from_millis(80));
        let result = scan_history(root, &rules);
        pb.finish_and_clear();
        result?
    } else {
        scan_workdir(root, &cfg, &rules, &allowlist)?
    };

    // Allowlist applies to relative paths for all modes.
    hits.retain(|h| !allowlist.is_allowed(&h.file));

    hits.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.file.cmp(&b.file))
            .then(a.line.cmp(&b.line))
            .then(a.rule_id.cmp(&b.rule_id))
    });

    if let Some(baseline_path) = &args.baseline {
        let baseline = Baseline::load(baseline_path)?;
        hits = baseline.filter(hits);
    }

    let mut stdout = std::io::stdout().lock();
    write_secrets(&mut stdout, args.format, &hits)?;

    if args.fix_prompts && !hits.is_empty() {
        writeln!(stdout)?;
        let framework = crate::web::detect_stack(root).labels().join(", ");
        let framework = if framework.is_empty() {
            "unknown"
        } else {
            framework.as_str()
        };
        let mut last_prompt = None;
        for h in &hits {
            let finding = FixPromptFinding::from_secret(h, framework);
            write!(stdout, "{}", format_fix_prompt_block(&finding, args.tool))?;
            writeln!(stdout)?;
            last_prompt = Some(render_fix_prompt(&finding, args.tool));
        }
        if args.copy {
            if let Some(prompt) = last_prompt {
                match copy_to_clipboard(&prompt) {
                    Ok(()) => eprintln!("{}", "copied last prompt to clipboard".dimmed()),
                    Err(err) => eprintln!("{} {err}", "clipboard:".yellow()),
                }
            }
        }
    } else if args.copy {
        eprintln!(
            "{}",
            "hint: --copy with secrets requires --fix-prompts (or use `secscan fix <id> --copy`)"
                .yellow()
        );
    }

    stdout.flush()?;

    let failing = count_failing(&hits, args.fail_on);
    if failing > 0 {
        eprintln!(
            "{} {failing} finding(s) at or above --fail-on {:?}",
            "fail:".red().bold(),
            args.fail_on
        );
        return Ok(1);
    }
    Ok(0)
}

fn scan_workdir(
    root: &Path,
    cfg: &Config,
    rules: &RuleSet,
    allowlist: &PathAllowlist,
) -> anyhow::Result<Vec<SecretHit>> {
    let opts = WalkOptions::from_config(cfg);
    let files = collect_files(root, &opts)?;
    let pb = ProgressBar::new(files.len() as u64);
    pb.set_style(
        ProgressStyle::with_template(
            "{spinner:.green} [{elapsed_precise}] {bar:40.cyan/blue} {pos}/{len} {msg}",
        )
        .unwrap()
        .progress_chars("##-"),
    );
    pb.set_message("scanning");

    let mut hits: Vec<SecretHit> = files
        .par_iter()
        .flat_map_iter(|f| {
            pb.inc(1);
            if allowlist.is_allowed(&f.relative) {
                return Vec::new();
            }
            match std::fs::read_to_string(&f.path) {
                Ok(content) => scan_file(rules, &f.path, &f.relative, &content),
                Err(err) => {
                    tracing::warn!(path = %f.path.display(), %err, "read failed");
                    Vec::new()
                }
            }
        })
        .collect();

    pb.finish_and_clear();

    // Risky filenames (keys, .env, public secret-looking files).
    let mut risky = scan_risky_tree(root, cfg.scan.respect_gitignore)?;
    risky.retain(|h| !allowlist.is_allowed(&h.file));
    hits.extend(risky);

    Ok(hits)
}
