//! secscan — offline secret and web-security scanner for local project folders.
//!
//! This crate never makes network requests. Input must be a local filesystem path;
//! anything that looks like a URL is rejected.

pub mod allowlist;
pub mod baseline;
pub mod cli;
pub mod commands;
pub mod config;
pub mod error;
pub mod fixprompt;
pub mod output;
pub mod path;
pub mod scan;
pub mod secrets;
pub mod severity;
pub mod tui;
pub mod web;

pub use error::{Error, Result};
pub use path::validate_scan_path;
pub use severity::Severity;
