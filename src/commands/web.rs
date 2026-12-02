//! `secscan web` command.

use crate::cli::WebArgs;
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
