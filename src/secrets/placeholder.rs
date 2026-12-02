//! Detect placeholder / dummy secret values to cut false positives.

/// Whole-value placeholders (matched case-insensitively after trim/quote strip).
const EXACT_PLACEHOLDERS: &[&str] = &[
    "your_key_here",
    "your-key-here",
    "your_api_key",
    "your_token",
    "your_secret",
    "api_key_here",
    "changeme",
    "change_me",
    "replace_me",
    "insert_key",
    "todo",
    "fixme",
    "example",
    "sample",
    "dummy",
    "placeholder",
    "xxxx",
    "yyyy",
    "zzzz",
    "password",
    "secret",
    "redacted",
    "not_a_secret",
    "test_key",
    "testkey",
    "fake",
    "null",
    "undefined",
    "none",
];

/// Substrings that strongly indicate a placeholder when they dominate the value.
const STRONG_SUBSTRINGS: &[&str] = &[
    "your_key_here",
    "your-key-here",
    "your_api_key",
    "your_token",
    "your_secret",
    "api_key_here",
    "changeme",
    "change_me",
    "replace_me",
    "insert_",
    "placeholder",
    "redacted",
    "not_a_secret",
    "<your",
    "xxx",
    "yyy",
    "zzz",
];

/// Soft markers — only count as placeholder when the value is short or mostly non-random.
const SOFT_MARKERS: &[&str] = &["example", "sample", "dummy", "test", "fake", "todo"];

/// Returns `true` if `value` looks like a documentation / fixture placeholder.
pub fn is_placeholder(value: &str) -> bool {
    let trimmed = value
        .trim()
        .trim_matches(|c| c == '\'' || c == '"' || c == '`');
    if trimmed.is_empty() {
        return true;
    }

    let lower = trimmed.to_ascii_lowercase();

    if EXACT_PLACEHOLDERS.iter().any(|p| *p == lower) {
        return true;
    }

    // All same character, or mostly x/0/\*
    if trimmed.len() >= 4 {
        let first = trimmed.chars().next().unwrap();
        if trimmed.chars().all(|c| c == first) && matches!(first, 'x' | 'X' | '0' | '*' | '.' | '-')
        {
            return true;
        }
    }

    // ENV var / template references
    if trimmed.starts_with('$') || lower.contains("${") || lower.contains("{{") {
        return true;
    }
    if lower.contains("process.env") {
        return true;
    }

    for needle in STRONG_SUBSTRINGS {
        if lower.contains(needle) {
            return true;
        }
    }

    // Soft markers: require a distinct segment. Avoid treating provider prefixes
    // like `sk_test_` / `rk_test_` as placeholders.
    for marker in SOFT_MARKERS {
        if lower == *marker {
            return true;
        }
        if *marker == "test"
            && (lower.starts_with("sk_test_")
                || lower.starts_with("rk_test_")
                || lower.starts_with("pk_test_"))
        {
            continue;
        }
        // e.g. "sk-example", "example_secret_value", "my-example-key"
        if lower.starts_with(&format!("{marker}-"))
            || lower.starts_with(&format!("{marker}_"))
            || lower.ends_with(&format!("-{marker}"))
            || lower.ends_with(&format!("_{marker}"))
            || lower.contains(&format!("-{marker}-"))
            || lower.contains(&format!("_{marker}_"))
            || lower.contains(&format!("={marker}"))
        {
            return true;
        }
    }

    looks_sequential_or_keyboard(&lower)
}

fn looks_sequential_or_keyboard(s: &str) -> bool {
    const PATTERNS: &[&str] = &[
        "abcdefghijklmnopqrstuvwxyz",
        "0123456789",
        "qwertyuiop",
        "asdfghjkl",
        "zxcvbnm",
    ];
    for p in PATTERNS {
        if s.len() >= 6 && p.contains(s) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_common_placeholders() {
        assert!(is_placeholder("your_key_here"));
        assert!(is_placeholder("xxxx"));
        assert!(is_placeholder("XXXXXXXXXXXXXXXX"));
        assert!(is_placeholder("example_secret_value"));
        assert!(is_placeholder("${API_KEY}"));
        assert!(is_placeholder("sk-example"));
        assert!(is_placeholder("changeme"));
        assert!(is_placeholder("REDACTED"));
    }

    #[test]
    fn allows_realish_values() {
        // Amazon's documentation access key id ends with EXAMPLE but is still a
        // realistic-looking AKIA token — do not treat trailing EXAMPLE alone as FP.
        assert!(!is_placeholder("AKIAIOSFODNN7EXAMPLE"));
        assert!(!is_placeholder("sk-proj-AbCdEfGhIjKlMnOpQrStUvWx"));
        assert!(!is_placeholder(concat!(
            "xoxb-",
            "0000000000",
            "-",
            "secscanFixture"
        )));
        assert!(!is_placeholder(concat!(
            "ghp_",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef1234"
        )));
    }
}
