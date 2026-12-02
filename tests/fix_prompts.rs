//! Fix-prompt completeness, safety, and snapshot tests.

use assert_cmd::Command;
use predicates::prelude::*;
use secscan::fixprompt::{
    render_fix_prompt, secret_rule_meta, validate_placeholders, web_rule_meta, AiTool,
    FixPromptFinding,
};
use secscan::secrets::{load_builtin_rules, mask_secret, scan_content};
use secscan::severity::Severity;
use secscan::tui::{render_test_frame, App, Screen, UserConfig};
use std::path::Path;
use tempfile::tempdir;

/// Count sentences without treating `.env` / `` `file.ts` `` dots as terminators.
fn sentence_count(text: &str) -> usize {
    // Drop backtick spans entirely (paths, code, `.env` mentions).
    let mut plain = String::new();
    let mut in_bt = false;
    for c in text.chars() {
        if c == '`' {
            in_bt = !in_bt;
            continue;
        }
        if !in_bt {
            plain.push(c);
        }
    }

    // Neutralize remaining filename/extension dots.
    let chars: Vec<char> = plain.chars().collect();
    let mut cleaned = String::with_capacity(chars.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '.' {
            let prev = i.checked_sub(1).map(|j| chars[j]);
            let next = chars.get(i + 1).copied();
            let hidden_file = matches!(prev, None | Some(' ' | '(' | '\n'))
                && next.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
            let extension = prev.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
                && next.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '*');
            if hidden_file || extension {
                cleaned.push(' ');
                i += 1;
                continue;
            }
        }
        cleaned.push(chars[i]);
        i += 1;
    }

    cleaned
        .split(['.', '!', '?'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .count()
}

#[test]
fn every_secret_rule_has_fix_prompt_fields() {
    let set = load_builtin_rules().expect("builtin rules must load");
    assert!(!set.is_empty());
    for rule in &set.rules {
        assert!(
            !rule.what_is_wrong.trim().is_empty(),
            "{}: empty what_is_wrong",
            rule.id
        );
        assert!(
            !rule.why_it_matters.trim().is_empty(),
            "{}: empty why_it_matters",
            rule.id
        );
        assert!(
            !rule.fix_prompt_template.trim().is_empty(),
            "{}: empty fix_prompt_template",
            rule.id
        );
        validate_placeholders(&rule.fix_prompt_template)
            .unwrap_or_else(|e| panic!("{}: {e}", rule.id));
    }
}

#[test]
fn every_risky_and_web_catalog_entry_is_valid() {
    for id in [
        "risky-dotenv",
        "risky-dotenv-tracked",
        "risky-ssh-key",
        "risky-key-material",
        "risky-credentials-json",
        "risky-public-secret-file",
    ] {
        let meta = secret_rule_meta(id).unwrap_or_else(|| panic!("missing meta for {id}"));
        assert!(!meta.what_is_wrong.is_empty(), "{id}");
        validate_placeholders(meta.fix_prompt_template).unwrap_or_else(|e| panic!("{id}: {e}"));
    }

    // Spot-check a few web ids; catalog unit tests cover the full table.
    for id in [
        "web-missing-content_security_policy",
        "web-cookie-missing-httponly",
        "web-cors-wildcard-credentials",
        "web-docker-latest-tag",
    ] {
        let meta = web_rule_meta(id).expect("web meta");
        assert!(!meta.what_is_wrong.is_empty(), "{id}");
        validate_placeholders(meta.fix_prompt_template).unwrap_or_else(|e| panic!("{id}: {e}"));
    }
}

#[test]
fn snapshot_every_secret_rule_prompt() {
    let set = load_builtin_rules().unwrap();
    let mut map = serde_json::Map::new();
    for rule in &set.rules {
        let finding = FixPromptFinding::new(
            rule.id.clone(),
            rule.severity,
            "src/example.ts",
            12,
            Some("abcd…yz".into()),
            rule.what_is_wrong.clone(),
            rule.why_it_matters.clone(),
            rule.fix_prompt_template.clone(),
            "TypeScript",
            "Next.js",
            true,
            None,
        );
        let prompt = render_fix_prompt(&finding, AiTool::Generic);
        map.insert(rule.id.clone(), serde_json::Value::String(prompt));
    }
    insta::assert_json_snapshot!("secret_rule_fix_prompts", serde_json::Value::Object(map));
}

#[test]
fn snapshot_risky_and_selected_web_prompts() {
    let mut map = serde_json::Map::new();
    for id in [
        "risky-dotenv",
        "risky-dotenv-tracked",
        "risky-ssh-key",
        "web-missing-content_security_policy",
        "web-cookie-missing-httponly",
        "web-cors-wildcard",
    ] {
        let meta = secret_rule_meta(id)
            .or_else(|| web_rule_meta(id))
            .unwrap_or_else(|| panic!("missing {id}"));
        let finding = FixPromptFinding::new(
            id,
            Severity::High,
            "next.config.ts",
            1,
            Some("****".into()),
            meta.what_is_wrong,
            meta.why_it_matters,
            meta.fix_prompt_template,
            "TypeScript",
            "Next.js",
            id.starts_with("risky-"),
            None,
        );
        map.insert(
            id.to_string(),
            serde_json::Value::String(render_fix_prompt(&finding, AiTool::Generic)),
        );
    }
    insta::assert_json_snapshot!("catalog_fix_prompts", serde_json::Value::Object(map));
}

#[test]
fn fix_prompts_never_contain_raw_secret() {
    // Deliberately fake but recognisable key material.
    let raw = "sk-abcdefghijklmnopqrstuvwxyzABCDEF";
    let dir = tempdir().unwrap();
    let root = dir.path();
    std::fs::write(
        root.join("leak.ts"),
        format!("export const key = \"{raw}\";\n"),
    )
    .unwrap();

    let rules = load_builtin_rules().unwrap();
    let hits = scan_content(&rules, Path::new("leak.ts"), &format!("key={raw}\n"));
    assert!(
        hits.iter().any(|h| h.rule_id == "openai-api-key"),
        "expected openai hit: {hits:?}"
    );

    let mut outputs = Vec::new();
    for h in &hits {
        let finding = FixPromptFinding::from_secret(h, "unknown");
        outputs.push(render_fix_prompt(&finding, AiTool::Generic));
        outputs.push(render_fix_prompt(&finding, AiTool::Cursor));
        outputs.push(serde_json::to_string(h).unwrap());
    }

    // Also exercise the CLI fix --all --out path.
    let out_md = root.join("fix-prompts.md");
    Command::cargo_bin("secscan")
        .unwrap()
        .args([
            "fix",
            "--all",
            "--path",
            root.to_str().unwrap(),
            "--source",
            "secrets",
            "--out",
            out_md.to_str().unwrap(),
        ])
        .assert()
        .success();
    outputs.push(std::fs::read_to_string(&out_md).unwrap());

    let table = Command::cargo_bin("secscan")
        .unwrap()
        .args([
            "secrets",
            root.to_str().unwrap(),
            "--fix-prompts",
            "--fail-on",
            "low",
        ])
        .output()
        .unwrap();
    outputs.push(String::from_utf8_lossy(&table.stdout).into_owned());
    outputs.push(String::from_utf8_lossy(&table.stderr).into_owned());

    let json = Command::cargo_bin("secscan")
        .unwrap()
        .args([
            "secrets",
            root.to_str().unwrap(),
            "--format",
            "json",
            "--fail-on",
            "low",
        ])
        .output()
        .unwrap();
    outputs.push(String::from_utf8_lossy(&json.stdout).into_owned());

    let sarif = Command::cargo_bin("secscan")
        .unwrap()
        .args([
            "secrets",
            root.to_str().unwrap(),
            "--format",
            "sarif",
            "--fail-on",
            "low",
        ])
        .output()
        .unwrap();
    outputs.push(String::from_utf8_lossy(&sarif.stdout).into_owned());

    for (i, out) in outputs.iter().enumerate() {
        assert!(!out.contains(raw), "output #{i} leaked raw secret:\n{out}");
        // Masked form may appear; full raw must not.
        assert!(
            !out.contains("sk-abcdefghijklmnopqrstuvwxyz"),
            "output #{i} leaked long raw prefix"
        );
    }

    // Sanity: masked form is present somewhere.
    let masked = mask_secret(raw);
    assert!(
        outputs.iter().any(|o| o.contains(&masked)),
        "expected masked form {masked} in some output"
    );
}

#[test]
fn fix_command_prints_single_prompt() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    std::fs::write(
        root.join("a.env"),
        "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n",
    )
    .unwrap();

    let json = Command::cargo_bin("secscan")
        .unwrap()
        .args([
            "secrets",
            root.to_str().unwrap(),
            "--format",
            "json",
            "--fail-on",
            "low",
        ])
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    let id = v["findings"][0]["id"].as_str().expect("finding id");

    Command::cargo_bin("secscan")
        .unwrap()
        .args([
            "fix",
            id,
            "--path",
            root.to_str().unwrap(),
            "--source",
            "secrets",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Change nothing else."))
        .stdout(predicate::str::contains("----- fix prompt -----"));
}

#[test]
fn tool_flag_changes_only_prefix() {
    let finding = FixPromptFinding::new(
        "openai-api-key",
        Severity::Critical,
        "src/lib/openai.ts",
        12,
        Some("OPENAI_API_KEY=sk-p…Zq".into()),
        "There is a hardcoded OpenAI API key.",
        "Leaked keys can be abused.",
        "In `{file}` line {line} there is a hardcoded OpenAI API key (`{masked_snippet}`). Move it to an environment variable. Change nothing else.",
        "TypeScript",
        "Next.js",
        true,
        None,
    );
    let generic = render_fix_prompt(&finding, AiTool::Generic);
    let cursor = render_fix_prompt(&finding, AiTool::Cursor);
    assert!(cursor.starts_with("@src/lib/openai.ts "));
    assert!(!cursor.starts_with("Edit "));
    assert!(generic.contains("src/lib/openai.ts"));
    assert!(cursor.contains("this file"));
    assert_eq!(cursor.matches("src/lib/openai.ts").count(), 1);
}

#[test]
fn rendered_path_appears_at_most_once_and_no_edit_opener() {
    let set = load_builtin_rules().unwrap();
    let mut cases: Vec<(String, String, String)> = set
        .rules
        .iter()
        .map(|rule| {
            (
                rule.id.clone(),
                rule.what_is_wrong.clone(),
                rule.fix_prompt_template.clone(),
            )
        })
        .collect();

    for id in [
        "risky-dotenv",
        "risky-dotenv-tracked",
        "risky-ssh-key",
        "risky-key-material",
        "risky-credentials-json",
        "risky-public-secret-file",
        "web-missing-content_security_policy",
        "web-cors-wildcard",
        "web-docker-latest-tag",
    ] {
        let meta = secret_rule_meta(id)
            .or_else(|| web_rule_meta(id))
            .unwrap_or_else(|| panic!("missing {id}"));
        cases.push((
            id.to_string(),
            meta.what_is_wrong.to_string(),
            meta.fix_prompt_template.to_string(),
        ));
    }

    let path = "src/example.ts";
    for (id, what, template) in cases {
        validate_placeholders(&template).unwrap_or_else(|e| panic!("{id}: {e}"));
        assert!(
            !template.trim_start().starts_with("Edit"),
            "{id}: template starts with Edit"
        );
        let finding = FixPromptFinding::new(
            id.clone(),
            Severity::High,
            path,
            12,
            Some("abcd…yz".into()),
            what,
            "matters",
            template,
            "TypeScript",
            "Next.js",
            true,
            None,
        );
        for tool in [AiTool::Generic, AiTool::Cursor, AiTool::Claude] {
            let prompt = render_fix_prompt(&finding, tool);
            assert!(
                !prompt.trim_start().starts_with("Edit"),
                "{id}/{tool:?}: prompt starts with Edit:\n{prompt}"
            );
            let count = prompt.matches(path).count();
            assert!(
                count <= 1,
                "{id}/{tool:?}: path appears {count} times:\n{prompt}"
            );
        }
    }
}

#[test]
fn wording_limits_for_all_rules() {
    let set = load_builtin_rules().unwrap();
    let mut metas: Vec<(&str, &str, &str)> = set
        .rules
        .iter()
        .map(|r| {
            (
                r.id.as_str(),
                r.what_is_wrong.as_str(),
                r.fix_prompt_template.as_str(),
            )
        })
        .collect();

    for id in [
        "risky-dotenv",
        "risky-dotenv-tracked",
        "risky-ssh-key",
        "risky-key-material",
        "risky-credentials-json",
        "risky-public-secret-file",
    ] {
        let m = secret_rule_meta(id).unwrap();
        metas.push((id, m.what_is_wrong, m.fix_prompt_template));
    }
    for (id, m) in [
        (
            "web-missing-content_security_policy",
            web_rule_meta("web-missing-content_security_policy").unwrap(),
        ),
        (
            "web-cors-wildcard",
            web_rule_meta("web-cors-wildcard").unwrap(),
        ),
        (
            "web-docker-secret-env",
            web_rule_meta("web-docker-secret-env").unwrap(),
        ),
    ] {
        metas.push((id, m.what_is_wrong, m.fix_prompt_template));
    }

    // Full web catalog
    // (spot-check above + secret/risky; expand via catalog unit test coverage)

    for (id, what, template) in metas {
        let what_n = sentence_count(what);
        assert!(
            what_n <= 2,
            "{id}: what_is_wrong has {what_n} sentences (max 2): {what}"
        );
        let finding = FixPromptFinding::new(
            id,
            Severity::Medium,
            "f.ts",
            1,
            Some("ab…yz".into()),
            what,
            "why",
            template,
            "TypeScript",
            "unknown",
            false,
            None,
        );
        let prompt = render_fix_prompt(&finding, AiTool::Generic);
        let prompt_n = sentence_count(&prompt);
        assert!(
            prompt_n <= 6,
            "{id}: fix prompt has {prompt_n} sentences (max 6):\n{prompt}"
        );
        assert!(
            prompt.trim_end().ends_with("Change nothing else."),
            "{id}: prompt must end with Change nothing else."
        );
    }
}

#[test]
fn wording_limits_web_catalog() {
    // Re-check every web template reachable via common prefixes / known ids used in production.
    let ids = [
        "web-missing-content_security_policy",
        "web-missing-strict_transport_security",
        "web-missing-x_content_type_options",
        "web-missing-referrer_policy",
        "web-missing-permissions_policy",
        "web-missing-frame_ancestors",
        "web-missing-headers-config",
        "web-csp-unsafe",
        "web-csp-wildcard",
        "web-cookie-missing-httponly",
        "web-cookie-missing-secure",
        "web-cookie-missing-samesite",
        "web-cors-wildcard-credentials",
        "web-cors-wildcard",
        "web-cors-reflect-origin",
        "web-public-env-secret",
        "web-server-secret-in-client",
        "web-dangerously-set-inner-html",
        "web-innerhtml",
        "web-eval",
        "web-sql-concat",
        "web-child-process-exec",
        "web-tls-reject-unauthorized",
        "web-math-random-token",
        "web-weak-password-hash",
        "web-hardcoded-jwt-secret",
        "web-public-sourcemap",
        "web-public-sensitive-file",
        "web-robots-sensitive-path",
        "web-deps-unpinned",
        "web-deps-git-url",
        "web-deps-install-script",
        "web-deps-audit-reminder",
        "web-docker-latest-tag",
        "web-docker-user-root",
        "web-docker-no-user",
        "web-docker-secret-env",
        "web-docker-missing-dockerignore",
        "web-docker-dockerignore-env",
    ];
    for id in ids {
        let meta = web_rule_meta(id).unwrap();
        assert!(
            sentence_count(meta.what_is_wrong) <= 2,
            "{id}: what_is_wrong too long"
        );
        let finding = FixPromptFinding::new(
            id,
            Severity::Medium,
            "cfg.ts",
            1,
            None,
            meta.what_is_wrong,
            meta.why_it_matters,
            meta.fix_prompt_template,
            "TypeScript",
            "Next.js",
            false,
            None,
        );
        let prompt = render_fix_prompt(&finding, AiTool::Generic);
        assert!(
            sentence_count(&prompt) <= 6,
            "{id}: prompt too long:\n{prompt}"
        );
        assert!(prompt.trim_end().ends_with("Change nothing else."));
        assert!(!prompt.trim_start().starts_with("Edit"));
        assert!(prompt.matches("cfg.ts").count() <= 1);
    }
}

#[test]
fn env_fixture_never_leaks_raw_keys_anywhere() {
    let sk = "sk-abcdefghijklmnopqrstuvwxyzABCDEF123456";
    let service_role =
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.service_role_fake_payload_xxxxxxxxxxxxxxxx";
    let dir = tempdir().unwrap();
    let root = dir.path();
    std::fs::write(
        root.join(".env"),
        format!("OPENAI_API_KEY={sk}\nSUPABASE_SERVICE_ROLE_KEY={service_role}\n# comment stays\n"),
    )
    .unwrap();

    let mut outputs = Vec::new();

    for format in ["table", "json", "sarif"] {
        let out = Command::cargo_bin("secscan")
            .unwrap()
            .args([
                "secrets",
                root.to_str().unwrap(),
                "--format",
                format,
                "--fail-on",
                "low",
            ])
            .output()
            .unwrap();
        outputs.push(String::from_utf8_lossy(&out.stdout).into_owned());
        outputs.push(String::from_utf8_lossy(&out.stderr).into_owned());
    }

    let with_prompts = Command::cargo_bin("secscan")
        .unwrap()
        .args([
            "secrets",
            root.to_str().unwrap(),
            "--fix-prompts",
            "--fail-on",
            "low",
        ])
        .output()
        .unwrap();
    outputs.push(String::from_utf8_lossy(&with_prompts.stdout).into_owned());

    let md = root.join("out.md");
    Command::cargo_bin("secscan")
        .unwrap()
        .args([
            "fix",
            "--all",
            "--path",
            root.to_str().unwrap(),
            "--source",
            "secrets",
            "--out",
            md.to_str().unwrap(),
        ])
        .assert()
        .success();
    outputs.push(std::fs::read_to_string(&md).unwrap());

    // Render a TUI results frame from scan hits.
    let rules = load_builtin_rules().unwrap();
    let content = std::fs::read_to_string(root.join(".env")).unwrap();
    let hits = scan_content(&rules, Path::new(".env"), &content);
    assert!(!hits.is_empty(), "expected secret hits in .env");
    let cfg = UserConfig::default();
    let mut app = App::new(root.to_path_buf(), &cfg);
    app.findings = hits
        .iter()
        .map(|h| FixPromptFinding::from_secret(h, "unknown"))
        .collect();
    app.rebuild_visible();
    app.screen = Screen::Results;
    outputs.push(render_test_frame(&app, 120, 36));

    // Clipboard text candidates
    for f in &app.findings {
        outputs.push(render_fix_prompt(f, AiTool::Generic));
        outputs.push(render_fix_prompt(f, AiTool::Cursor));
    }

    for (i, out) in outputs.iter().enumerate() {
        assert!(!out.contains(sk), "output #{i} leaked sk key:\n{out}");
        assert!(
            !out.contains(service_role),
            "output #{i} leaked service_role:\n{out}"
        );
        assert!(
            !out.contains("abcdefghijklmnopqrstuvwxyzABCDEF"),
            "output #{i} leaked sk body"
        );
    }

    // Masked forms should appear somewhere.
    let masked_sk = mask_secret(sk);
    assert!(
        outputs
            .iter()
            .any(|o| o.contains(&masked_sk) || o.contains('…')),
        "expected masked output"
    );
}
