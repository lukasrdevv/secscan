//! Stable short finding identifiers.

use std::hash::{Hash, Hasher};

/// Stable short id from rule + file + line (8 hex chars).
///
/// Intentionally ignores masked snippet so the id stays stable across
/// re-scans of the same location.
pub fn finding_id(rule_id: &str, file: &str, line: usize) -> String {
    let mut hasher = FnHasher(0xcbf2_9ce4_8422_2325);
    rule_id.hash(&mut hasher);
    0u8.hash(&mut hasher);
    file.replace('\\', "/").hash(&mut hasher);
    0u8.hash(&mut hasher);
    line.hash(&mut hasher);
    format!("{:08x}", hasher.finish() as u32)
}

/// Minimal FNV-1a 64-bit hasher (no extra deps).
struct FnHasher(u64);

impl Hasher for FnHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        let mut h = self.0;
        for b in bytes {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x1000_0000_01b3);
        }
        self.0 = h;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_and_short() {
        let a = finding_id("aws-access-key", "leak.env", 1);
        let b = finding_id("aws-access-key", "leak.env", 1);
        assert_eq!(a, b);
        assert_eq!(a.len(), 8);
        assert_ne!(a, finding_id("aws-access-key", "leak.env", 2));
        assert_ne!(a, finding_id("openai-api-key", "leak.env", 1));
    }
}
