//! Heuristics for skipping binary files.

/// NUL byte anywhere in the first chunk ⇒ treat as binary.
const SAMPLE: usize = 8192;

/// Returns `true` if `bytes` look like binary content.
pub fn is_probably_binary(bytes: &[u8]) -> bool {
    let sample = &bytes[..bytes.len().min(SAMPLE)];
    if sample.contains(&0) {
        return true;
    }
    // High ratio of non-text control bytes (excluding common whitespace).
    let non_text = sample
        .iter()
        .filter(|&&b| b < 0x09 || (b > 0x0d && b < 0x20) || b == 0x7f)
        .count();
    if sample.is_empty() {
        return false;
    }
    (non_text as f64) / (sample.len() as f64) > 0.30
}

/// Convenience: read up to `SAMPLE` bytes from a path and test.
pub fn looks_binary(path: &std::path::Path) -> std::io::Result<bool> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut buf = vec![0u8; SAMPLE];
    let n = file.read(&mut buf)?;
    buf.truncate(n);
    Ok(is_probably_binary(&buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_not_binary() {
        assert!(!is_probably_binary(b"hello world\nfn main() {}"));
        assert!(!is_probably_binary("café résumé\n".as_bytes()));
    }

    #[test]
    fn nul_means_binary() {
        assert!(is_probably_binary(b"abc\0def"));
    }

    #[test]
    fn empty_is_text() {
        assert!(!is_probably_binary(b""));
    }

    #[test]
    fn high_control_ratio() {
        let mut buf = vec![0x01; 100];
        buf.extend_from_slice(b"ok");
        assert!(is_probably_binary(&buf));
    }
}
