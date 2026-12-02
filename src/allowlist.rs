//! Path allowlists from `.secscan.toml`.

use globset::{Glob, GlobSet, GlobSetBuilder};
use std::path::Path;

/// Compiled path allowlist.
#[derive(Debug, Default)]
pub struct PathAllowlist {
    set: Option<GlobSet>,
}

impl PathAllowlist {
    pub fn from_globs(globs: &[String]) -> anyhow::Result<Self> {
        if globs.is_empty() {
            return Ok(Self { set: None });
        }
        let mut builder = GlobSetBuilder::new();
        for g in globs {
            builder.add(Glob::new(g)?);
        }
        Ok(Self {
            set: Some(builder.build()?),
        })
    }

    pub fn is_allowed(&self, relative: &Path) -> bool {
        let Some(set) = &self.set else {
            return false;
        };
        let s = relative.to_string_lossy().replace('\\', "/");
        set.is_match(s.as_str()) || set.is_match(relative)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn matches_fixture_paths() {
        let al =
            PathAllowlist::from_globs(&["**/fixtures/**".into(), "**/testdata/**".into()]).unwrap();
        assert!(al.is_allowed(Path::new("tests/fixtures/aws.env")));
        assert!(al.is_allowed(Path::new("testdata/keys.txt")));
        assert!(!al.is_allowed(Path::new("src/main.rs")));
    }
}
