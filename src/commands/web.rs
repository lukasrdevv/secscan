//! `secscan web` command.

use crate::cli::WebArgs;
use crate::fixprompt::{
    copy_to_clipboard, format_fix_prompt_block, render_fix_prompt, FixPromptFinding,
};
use crate::output::write_web_report;
use crate::web::run_web_scan;
use owo_colors::OwoColorize;
use std::io::Write;
use std::path::Path;

pub fn run(args: &WebArgs, root: &Path) -> anyhow::Result<i32> {
    let report = run_web_scan(root)?;
    let mut stdout = std::io::stdout().lock();
    write_web_report(
        &mut stdout,
        args.format,
        &report.stack,
        report.grade,
        &report.findings,
    )?;

    if args.fix_prompts && !report.findings.is_empty() {
        writeln!(stdout)?;
        let framework = {
            let labels = report.stack.labels();
            if labels.is_empty() {
                "unknown".to_string()
            } else {
                labels.join(", ")
            }
        };
        let mut last_prompt = None;
        for f in &report.findings {
            let finding = FixPromptFinding::from_web(f, &framework);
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
            "hint: --copy with web requires --fix-prompts (or use `secscan fix <id> --copy`)"
                .yellow()
        );
    }

    stdout.flush()?;

    let failing = report
        .findings
        .iter()
        .filter(|f| f.severity.fails_on(args.fail_on))
        .count();
    if failing > 0 {
        eprintln!(
            "{} {failing} finding(s) at or above --fail-on {:?} (grade {})",
            "fail:".red().bold(),
            args.fail_on,
            report.grade
        );
        return Ok(1);
    }
    Ok(0)
}
