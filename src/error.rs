//! Error types for secscan.

use std::path::PathBuf;

/// Result alias used throughout the crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors produced by secscan.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Input looked like a URL. secscan only accepts local folders.
    #[error("secscan scans folders only (got URL-like input: {0})")]
    UrlNotAllowed(String),

    /// The given path does not exist.
    #[error("path does not exist: {0}")]
    PathNotFound(PathBuf),

    /// The given path exists but is not a directory.
    #[error("path is not a directory: {0}")]
    NotADirectory(PathBuf),

    /// I/O failure.
    #[error(transparent)]
    Io(#[from] std::io::Error),

    /// Catch-all for other failures.
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}
