//! File-system walking and content filtering for offline scans.

mod binary;
mod walker;

pub use binary::{is_probably_binary, looks_binary};
pub use walker::{collect_files, ScanFile, WalkOptions};
