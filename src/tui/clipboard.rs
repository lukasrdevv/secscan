//! Clipboard helper — only ever copies fix-prompt text (masked).

use crate::fixprompt::copy_to_clipboard;

/// Copy a fix prompt. Callers must pass already-rendered (masked) prompt text.
pub fn copy_fix_prompt(text: &str) -> anyhow::Result<()> {
    // Defence in depth: refuse obvious raw AWS key shapes that are not masked.
    // Masked form always contains `*` for secrets ≥ 8 chars.
    if looks_like_unmasked_secret(text) {
        return Err(anyhow::anyhow!(
            "refusing to copy text that looks like an unmasked secret"
        ));
    }
    copy_to_clipboard(text)
}

fn looks_like_unmasked_secret(text: &str) -> bool {
    // Heuristic: classic AWS access key without asterisks nearby.
    for word in text.split_whitespace() {
        if word.len() == 20
            && word.starts_with("AKIA")
            && word.chars().all(|c| c.is_ascii_alphanumeric())
            && !word.contains('*')
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_masked() {
        assert!(!looks_like_unmasked_secret(
            "Fix AKIA**************LE in .env. Change nothing else."
        ));
    }

    #[test]
    fn flags_raw_akia() {
        assert!(looks_like_unmasked_secret(
            "rotate AKIAIOSFODNN7EXAMPLE now"
        ));
    }
}
