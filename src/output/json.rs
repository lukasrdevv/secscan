//! JSON output.

use crate::secrets::SecretHit;
use std::io::Write;

pub fn write_json(out: &mut dyn Write, hits: &[SecretHit]) -> anyhow::Result<()> {
    let payload = serde_json::json!({
        "tool": "secscan",
        "command": "secrets",
        "finding_count": hits.len(),
        "findings": hits,
    });
    serde_json::to_writer_pretty(&mut *out, &payload)?;
    writeln!(out)?;
    Ok(())
}
