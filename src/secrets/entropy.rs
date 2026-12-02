//! Shannon entropy helpers for false-positive reduction.

/// Shannon entropy of `s` in bits per character (base-2).
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    let mut len = 0u32;
    for b in s.bytes() {
        counts[b as usize] += 1;
        len += 1;
    }
    let len_f = f64::from(len);
    let mut entropy = 0.0;
    for &c in &counts {
        if c == 0 {
            continue;
        }
        let p = f64::from(c) / len_f;
        entropy -= p * p.log2();
    }
    entropy
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn low_for_repeated() {
        assert!(shannon_entropy("aaaaaaaaaa") < 1.0);
        assert!(shannon_entropy("xxxx") < 1.0);
    }

    #[test]
    fn higher_for_randomish() {
        let s = "K7mP9qR2vX4nL8wY";
        assert!(shannon_entropy(s) > 3.5);
    }

    #[test]
    fn empty_is_zero() {
        assert_eq!(shannon_entropy(""), 0.0);
    }
}
