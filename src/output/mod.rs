//! Finding output formats: table, JSON, SARIF.

mod json;
mod sarif;
mod table;
mod web_table;

pub use json::write_json;
pub use sarif::write_sarif;
pub use table::write_table;
pub use web_table::write_web_report;

use crate::cli::OutputFormat;
use crate::secrets::SecretHit;
use crate::severity::Severity;
use std::io::Write;

/// Render secret findings in the requested format.
pub fn write_secrets(
    out: &mut dyn Write,
    format: OutputFormat,
    hits: &[SecretHit],
) -> anyhow::Result<()> {
    match format {
        OutputFormat::Table => write_table(out, hits),
        OutputFormat::Json => write_json(out, hits),
        OutputFormat::Sarif => write_sarif(out, hits),
    }
}

/// Summarise counts by severity for exit-code decisions.
pub fn count_failing(hits: &[SecretHit], threshold: crate::cli::FailOn) -> usize {
    hits.iter()
        .filter(|h| h.severity.fails_on(threshold))
        .count()
}

/// Highest severity present, if any.
pub fn max_severity(hits: &[SecretHit]) -> Option<Severity> {
    hits.iter().map(|h| h.severity).max()
}
