//! Fix-prompt completeness, safety, and snapshot tests.

use assert_cmd::Command;
use predicates::prelude::*;
use secscan::fixprompt::{
    render_fix_prompt, secret_rule_meta, validate_placeholders, web_rule_meta, AiTool,
    FixPromptFinding,
};
use secscan::secrets::{load_builtin_rules, mask_secret, scan_content};
use secscan::severity::Severity;
use std::path::Path;
use tempfile::tempdir;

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
            Some("abcd**************yz".into()),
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
        Some("sk-p**************Zq".into()),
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
    assert!(cursor.ends_with(generic.trim()) || cursor.contains(generic.trim()));
}
