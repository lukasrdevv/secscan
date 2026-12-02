//! Secret masking — never print a full secret.

/// Mask a secret for display: first 4 characters, an ellipsis, then the last 2.
///
/// Short values (&lt; 8 chars) become `<set>` so we never leak almost-complete secrets.
pub fn mask_secret(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    let n = chars.len();
    if n == 0 {
        return String::new();
    }
    if n < 8 {
        return "<set>".into();
    }
    let first: String = chars[..4].iter().collect();
    let last: String = chars[n - 2..].iter().collect();
    format!("{first}…{last}")
}

/// Build a display snippet for a finding on `line`.
///
/// Assignment-style lines become `NAME=<masked>` (or `NAME=<set>` when short).
/// Otherwise the bare masked secret is returned. Comment-only lines keep their
/// `#` prefix and only substitute the secret value.
pub fn mask_line_snippet(line: &str, secret: &str) -> String {
    if secret.is_empty() {
        return String::new();
    }
    let masked_val = mask_secret(secret);

    // Prefer KEY= / KEY: forms when the secret sits on the value side.
    if let Some(name) = assignment_name(line, secret) {
        return format!("{name}={masked_val}");
    }

    // Fall back: replace the raw secret in the line once, if present.
    if line.contains(secret) {
        return line.replacen(secret, &masked_val, 1).trim().to_string();
    }

    masked_val
}

fn assignment_name(line: &str, secret: &str) -> Option<String> {
    let trimmed = line.trim();
    // Strip a leading comment marker for name detection, but only when the
    // secret still appears after it (rare); comments are otherwise shown as-is
    // by callers that pass comment lines through unchanged.
    let working = trimmed.strip_prefix('#').map(str::trim).unwrap_or(trimmed);

    for sep in ['=', ':'] {
        if let Some((left, right)) = working.split_once(sep) {
            if right.contains(secret) || right.trim().trim_matches(['\'', '"']) == secret {
                let name = left.trim().trim_start_matches("export ").trim();
                if !name.is_empty()
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                {
                    return Some(name.to_string());
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_middle_with_ellipsis() {
        assert_eq!(mask_secret("AKIAIOSFODNN7EXAMPLE"), "AKIA…LE");
        let s = mask_secret("ABCDEFGHIJKLMNOPQRST");
        assert_eq!(s, "ABCD…ST");
    }

    #[test]
    fn short_becomes_set() {
        assert_eq!(mask_secret("short"), "<set>");
        assert_eq!(mask_secret("1234567"), "<set>");
    }

    #[test]
    fn never_echoes_full_long_secret() {
        let secret = "sk-abcdefghijklmnopqrstuvwxyz012345";
        let masked = mask_secret(secret);
        assert_ne!(masked, secret);
        assert!(!masked.contains("abcdefghijklmnopqrstuvwxyz"));
        assert!(masked.contains('…'));
    }

    #[test]
    fn assignment_snippet_masks_value() {
        let line = "OPENAI_API_KEY=sk-abcdefghijklmnopqrstuvwxyz012345";
        let secret = "sk-abcdefghijklmnopqrstuvwxyz012345";
        assert_eq!(
            mask_line_snippet(line, secret),
            "OPENAI_API_KEY=sk-a…45"
        );
    }

    #[test]
    fn short_assignment_uses_set() {
        assert_eq!(mask_line_snippet("TOKEN=abc", "abc"), "TOKEN=<set>");
    }
}
