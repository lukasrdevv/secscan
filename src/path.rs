//! Local-path validation. Rejects anything that looks like a URL.

use crate::error::{Error, Result};
use std::path::{Path, PathBuf};

/// Patterns that indicate the user passed a URL instead of a folder.
const URL_PREFIXES: &[&str] = &[
    "http://", "https://", "ftp://", "ftps://", "ssh://", "git://", "file://",
];

/// Returns `true` if `input` looks like a network URL rather than a filesystem path.
pub fn looks_like_url(input: &str) -> bool {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return false;
    }

    let lower = trimmed.to_ascii_lowercase();
    if URL_PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return true;
    }

    // Bare scheme-like forms: "example.com/repo", "github.com:org/repo"
    // Only treat as URL when there is a clear scheme separator with letters before it
    // and no path separators that would indicate a Windows drive or relative path.
    if let Some(idx) = lower.find("://") {
        let scheme = &lower[..idx];
        if !scheme.is_empty() && scheme.chars().all(|c| c.is_ascii_alphabetic()) {
            return true;
        }
    }

    false
}

/// Validate that `input` is a local directory path suitable for scanning.
///
/// Rejects URL-like strings with a clear error. Resolves relative paths against
/// the current working directory. Does not follow the path for writing — this
/// is read-only validation only.
pub fn validate_scan_path(input: &str) -> Result<PathBuf> {
    if looks_like_url(input) {
        return Err(Error::UrlNotAllowed(input.to_string()));
    }

    let path = Path::new(input);
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };

    if !absolute.exists() {
        return Err(Error::PathNotFound(absolute));
    }
    if !absolute.is_dir() {
        return Err(Error::NotADirectory(absolute));
    }

    Ok(absolute)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn rejects_http_urls() {
        assert!(looks_like_url("https://github.com/org/repo"));
        assert!(looks_like_url("http://example.com"));
        assert!(looks_like_url("  HTTPS://EXAMPLE.COM/path  "));
    }

    #[test]
    fn rejects_other_schemes() {
        assert!(looks_like_url("git://github.com/org/repo.git"));
        assert!(looks_like_url("ssh://git@github.com/org/repo"));
        assert!(looks_like_url("ftp://files.example.com"));
        assert!(looks_like_url("file:///etc/passwd"));
    }

    #[test]
    fn accepts_local_paths() {
        assert!(!looks_like_url("."));
        assert!(!looks_like_url("./src"));
        assert!(!looks_like_url("../project"));
        assert!(!looks_like_url("/tmp/project"));
        assert!(!looks_like_url("C:\\Users\\me\\project"));
        assert!(!looks_like_url("my-project"));
        assert!(!looks_like_url("path:with:colons"));
    }

    #[test]
    fn validate_rejects_url_with_clear_message() {
        let err = validate_scan_path("https://evil.example/scan").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("secscan scans folders only"),
            "unexpected message: {msg}"
        );
    }

    #[test]
    fn validate_accepts_existing_directory() {
        let dir = tempdir().unwrap();
        let result = validate_scan_path(dir.path().to_str().unwrap());
        assert!(result.is_ok());
    }

    #[test]
    fn validate_rejects_missing_path() {
        let err = validate_scan_path("/nonexistent/secscan/path/xyz").unwrap_err();
        assert!(matches!(err, Error::PathNotFound(_)));
    }

    #[test]
    fn validate_rejects_file_path() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("file.txt");
        std::fs::write(&file, "hi").unwrap();
        let err = validate_scan_path(file.to_str().unwrap()).unwrap_err();
        assert!(matches!(err, Error::NotADirectory(_)));
    }
}
