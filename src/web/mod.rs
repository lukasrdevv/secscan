//! Static web-security checks for local project source and config.

pub mod check;
pub mod checks;
pub mod grade;
pub mod runner;
pub mod stack;

pub use check::{Check, CheckContext, WebFinding};
pub use grade::grade_findings;
pub use runner::run_web_scan;
pub use stack::{detect_stack, Stack};
