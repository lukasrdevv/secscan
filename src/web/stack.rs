//! Detect the web stack from project files (offline heuristics).

use serde::Serialize;
use std::path::Path;

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct Stack {
    pub nextjs: bool,
    pub express: bool,
    pub hono: bool,
    pub fastify: bool,
    pub vite: bool,
    pub react: bool,
    pub vercel: bool,
    pub netlify: bool,
    pub nginx: bool,
    pub docker: bool,
}

impl Stack {
    pub fn labels(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        if self.nextjs {
            v.push("Next.js");
        }
        if self.express {
            v.push("Express");
        }
        if self.hono {
            v.push("Hono");
        }
        if self.fastify {
            v.push("Fastify");
        }
        if self.vite {
            v.push("Vite");
        }
        if self.react {
            v.push("React");
        }
        if self.vercel {
            v.push("Vercel");
        }
        if self.netlify {
            v.push("Netlify");
        }
        if self.nginx {
            v.push("nginx");
        }
        if self.docker {
            v.push("Docker");
        }
        v
    }
}

/// Infer frameworks/tools from filenames and package.json contents.
pub fn detect_stack(root: &Path) -> Stack {
    let mut stack = Stack::default();

    if exists(root, "next.config.js")
        || exists(root, "next.config.mjs")
        || exists(root, "next.config.ts")
        || exists(root, "next.config.cjs")
    {
        stack.nextjs = true;
    }
    if exists(root, "vite.config.js")
        || exists(root, "vite.config.ts")
        || exists(root, "vite.config.mjs")
    {
        stack.vite = true;
    }
    if exists(root, "vercel.json") {
        stack.vercel = true;
    }
    if exists(root, "netlify.toml") || exists(root, "_headers") || exists(root, "public/_headers") {
        stack.netlify = true;
    }
    if exists(root, "Dockerfile") || exists(root, "dockerfile") {
        stack.docker = true;
    }
    if exists(root, "nginx.conf") || dir_has_nginx(root) {
        stack.nginx = true;
    }

    if let Ok(pkg) = std::fs::read_to_string(root.join("package.json")) {
        let lower = pkg.to_ascii_lowercase();
        if lower.contains("\"next\"") {
            stack.nextjs = true;
        }
        if lower.contains("\"express\"") {
            stack.express = true;
        }
        if lower.contains("\"hono\"") {
            stack.hono = true;
        }
        if lower.contains("\"fastify\"") {
            stack.fastify = true;
        }
        if lower.contains("\"vite\"") {
            stack.vite = true;
        }
        if lower.contains("\"react\"") {
            stack.react = true;
        }
    }

    stack
}

fn exists(root: &Path, name: &str) -> bool {
    root.join(name).exists()
}

fn dir_has_nginx(root: &Path) -> bool {
    for candidate in ["nginx", "deploy/nginx", "config/nginx"] {
        let p = root.join(candidate);
        if p.is_dir() {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn detects_next_and_vercel() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("next.config.mjs"), "export default {};").unwrap();
        fs::write(dir.path().join("vercel.json"), "{}").unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"dependencies":{"next":"14.0.0","react":"18.0.0"}}"#,
        )
        .unwrap();
        let s = detect_stack(dir.path());
        assert!(s.nextjs);
        assert!(s.vercel);
        assert!(s.react);
    }
}
