//! Secret detection: rules, engine, entropy, and masking.

mod engine;
mod entropy;
mod history;
mod mask;
mod placeholder;
mod risky_files;
mod rules;
mod staged;

pub use engine::{scan_content, scan_file, SecretHit};
pub use entropy::shannon_entropy;
pub use history::scan_history;
pub use mask::{mask_line_snippet, mask_secret};
pub use placeholder::is_placeholder;
pub use risky_files::{check_path as check_risky_path, scan_risky_tree};
pub use rules::{load_builtin_rules, RuleSet, SecretRule};
pub use staged::scan_staged;
