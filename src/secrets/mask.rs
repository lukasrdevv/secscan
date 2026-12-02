//! Secret masking — never print a full secret.

/// Mask a secret for display: keep the first 4 and last 2 characters.
///
/// Short values (&lt; 8 chars) are fully replaced with asterisks so we never
/// leak almost-complete secrets.
pub fn mask_secret(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    let n = chars.len();
    if n == 0 {
        return String::new();
    }
    if n < 8 {
        return "*".repeat(n);
    }
    let mut out = String::with_capacity(n);
    for (i, ch) in chars.into_iter().enumerate() {
        if i < 4 || i >= n - 2 {
            out.push(ch);
        } else {
            out.push('*');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_middle() {
        // 20 chars → first 4 + 14 stars + last 2
        assert_eq!(mask_secret("AKIAIOSFODNN7EXAMPLE"), "AKIA**************LE");
        let s = mask_secret("ABCDEFGHIJKLMNOPQRST");
        assert_eq!(&s[..4], "ABCD");
        assert_eq!(&s[s.len() - 2..], "ST");
        assert!(s[4..s.len() - 2].chars().all(|c| c == '*'));
        assert_eq!(s.len(), 20);
    }

    #[test]
    fn short_fully_masked() {
        assert_eq!(mask_secret("short"), "*****");
        assert_eq!(mask_secret("1234567"), "*******");
    }

    #[test]
    fn never_echoes_full_long_secret() {
        let secret = "sk-abcdefghijklmnopqrstuvwxyz012345";
        let masked = mask_secret(secret);
        assert_ne!(masked, secret);
        assert!(!masked.contains("abcdefghijklmnopqrstuvwxyz"));
    }
}
