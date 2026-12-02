//! Human-readable table output.

use crate::secrets::SecretHit;
use comfy_table::{presets::UTF8_FULL, Attribute, Cell, Color, ContentArrangement, Table};
use owo_colors::OwoColorize;
use std::io::Write;

pub fn write_table(out: &mut dyn Write, hits: &[SecretHit]) -> anyhow::Result<()> {
    if hits.is_empty() {
        writeln!(out, "{}", "No secrets found.".green())?;
        return Ok(());
    }

    writeln!(
        out,
        "{} {} finding(s)",
        "secscan secrets:".bold(),
        hits.len()
    )?;

    let mut table = Table::new();
    table
        .load_style(UTF8_FULL)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(vec![
            Cell::new("Id").add_attribute(Attribute::Bold),
            Cell::new("Severity").add_attribute(Attribute::Bold),
            Cell::new("Rule").add_attribute(Attribute::Bold),
            Cell::new("File").add_attribute(Attribute::Bold),
            Cell::new("Line").add_attribute(Attribute::Bold),
            Cell::new("Snippet").add_attribute(Attribute::Bold),
            Cell::new("Commit").add_attribute(Attribute::Bold),
        ]);

    for h in hits {
        let sev = match h.severity {
            crate::severity::Severity::Critical => Cell::new(h.severity.to_string()).fg(Color::Red),
            crate::severity::Severity::High => Cell::new(h.severity.to_string()).fg(Color::DarkRed),
            crate::severity::Severity::Medium => {
                Cell::new(h.severity.to_string()).fg(Color::Yellow)
            }
            crate::severity::Severity::Low => Cell::new(h.severity.to_string()).fg(Color::Blue),
        };
        table.add_row(vec![
            Cell::new(&h.id),
            sev,
            Cell::new(&h.rule_id),
            Cell::new(h.file.display().to_string()),
            Cell::new(h.line.to_string()),
            Cell::new(&h.masked),
            Cell::new(h.commit.as_deref().unwrap_or("-")),
        ]);
    }

    writeln!(out, "{table}")?;

    // Fix hints for unique rules
    let mut seen = std::collections::HashSet::new();
    writeln!(out, "\n{}", "Fix hints:".bold())?;
    for h in hits {
        if seen.insert(h.rule_id.clone()) {
            writeln!(out, "  • {}: {}", h.rule_id.cyan(), h.fix)?;
        }
    }
    writeln!(
        out,
        "\n{}",
        "Run `secscan fix <id>` for a fix prompt".dimmed()
    )?;
    Ok(())
}
